#!/usr/bin/env python3
"""Refresh Anthropic source data and render plaintext/nftables/Cloudflare exports."""

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data/anthropic.json"
MIN_PREFIXLEN = {4: 16, 6: 29}
MAX_IPV4_ADDRESSES = 1_000_000
USER_AGENT = "robotic-blocklist-updater (+https://github.com/geri4/robotic)"
SOURCES = {
    "organization": "https://rdap.arin.net/registry/entity/AP-2440",
    "asn": "https://rdap.arin.net/registry/autnum/{asn}",
    "routing": "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}&min_peers_seeing=10&sourceapp=robotic",
    "crawlers": "https://claude.com/crawling/bots.json",
    "services": "https://platform.claude.com/docs/en/api/ip-addresses.md",
}


def utc(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def timestamp(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def networks(values):
    result = set()
    for value in values:
        network = ipaddress.ip_network(value, strict=True)
        minimum = MIN_PREFIXLEN[network.version]
        if not network.is_global or network.is_multicast or network.prefixlen < minimum:
            raise ValueError(f"Refusing non-public or overly broad prefix: {value}")
        result.add(network)
    return sorted(result, key=lambda n: (n.version, int(n.network_address), n.prefixlen))


def collapsed(values):
    parsed = networks(values)
    return [
        str(network)
        for version in (4, 6)
        for network in ipaddress.collapse_addresses(n for n in parsed if n.version == version)
    ]


def fetch(url):
    return subprocess.run(
        [
            "curl", "--fail", "--silent", "--show-error", "--location",
            "--proto", "=https", "--proto-redir", "=https",
            "--connect-timeout", "15", "--max-time", "60",
            "--retry", "3", "--retry-delay", "2", "--retry-all-errors",
            "--user-agent", USER_AGENT,
            url,
        ],
        check=True, capture_output=True, text=True, encoding="utf-8",
    ).stdout


def fetch_json(url):
    return json.loads(fetch(url))


def service_prefixes(markdown):
    section = re.search(
        r"^## Outbound IP addresses\s*\n(.*?)(?=^## |\Z)", markdown, re.M | re.S
    )
    if not section:
        raise ValueError("Service documentation has no Outbound IP addresses section")
    blocks = re.findall(r"^```[^\n]*\n(.*?)^```[ \t]*$", section[1], re.M | re.S)
    values = []
    for block in blocks:
        for raw_line in block.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if line:
                values.append(line)
    if not values:
        raise ValueError("Service documentation supplied no source prefixes")
    return [str(network) for network in networks(values)]


def crawler_prefixes(feed):
    utc(feed["creationTime"])
    values = []
    for entry in feed["prefixes"]:
        if len(entry) != 1 or next(iter(entry)) not in ("ipv4Prefix", "ipv6Prefix"):
            raise ValueError(f"Unexpected crawler prefix entry: {entry}")
        key, value = next(iter(entry.items()))
        if ipaddress.ip_network(value, strict=True).version != int(key[3]):
            raise ValueError(f"Wrong address family in crawler entry: {entry}")
        values.append(value)
    if not values:
        raise ValueError("Crawler feed supplied no prefixes")
    return [str(network) for network in networks(values)]


def normalize_crawlers(feed):
    normalized = crawler_prefixes(feed)
    entries = []
    for prefix in normalized:
        net = ipaddress.ip_network(prefix, strict=True)
        key = "ipv4Prefix" if net.version == 4 else "ipv6Prefix"
        entries.append({key: str(net)})
    return {
        "creationTime": feed["creationTime"],
        "prefixes": entries,
    }


def semantic_snapshot(data):
    return {
        "schema_version": data["schema_version"],
        "routing_min_peers_seeing": data.get("routing_min_peers_seeing"),
        "asns": [
            {
                "asn": record["asn"],
                "name": record["name"],
                "prefixes": [str(n) for n in networks(record["prefixes"])],
            }
            for record in sorted(data["asns"], key=lambda r: r["asn"])
        ],
        "crawlers": crawler_prefixes(data["crawlers"]),
        "service_prefixes": [str(n) for n in networks(data["service_prefixes"])],
    }


def write_atomic(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def refresh():
    organization = fetch_json(SOURCES["organization"])
    asns = set()
    for record in organization["autnums"]:
        if record["startAutnum"] != record["endAutnum"]:
            raise ValueError("Unexpected ASN range in organization record")
        asns.add(record["startAutnum"])
    if organization["handle"] != "AP-2440" or not asns:
        raise ValueError("Missing Anthropic organization/ASN registrations")
    records = []
    for asn in sorted(asns):
        registration = fetch_json(SOURCES["asn"].format(asn=asn))
        registrant = any(
            entity["handle"] == "AP-2440" and "registrant" in entity.get("roles", [])
            for entity in registration["entities"]
        )
        if not registrant or registration["startAutnum"] != asn or registration["endAutnum"] != asn:
            raise ValueError(f"AS{asn} is not registered to Anthropic")
        response = fetch_json(SOURCES["routing"].format(asn=asn))
        if response["status"] != "ok" or response["status_code"] != 200:
            raise ValueError(f"Routing query failed for AS{asn}")
        routing = response["data"]
        if int(routing["resource"]) != asn:
            raise ValueError(f"Routing response does not match AS{asn}")
        observed = min(utc(routing["query_endtime"]), utc(routing["latest_time"]))
        prefixes = [
            entry["prefix"] for entry in routing["prefixes"]
            if any(utc(t["starttime"]) <= observed <= utc(t["endtime"])
                   for t in entry["timelines"])
        ]
        records.append({
            "asn": asn,
            "name": registration["name"],
            "observed_at": timestamp(observed),
            "prefixes": [str(network) for network in networks(prefixes)],
        })
    return {
        "schema_version": 1,
        "updated_at": timestamp(datetime.now(timezone.utc)),
        "sources": SOURCES,
        "routing_min_peers_seeing": 10,
        "asns": records,
        "crawlers": normalize_crawlers(fetch_json(SOURCES["crawlers"])),
        "service_prefixes": service_prefixes(fetch(SOURCES["services"])),
    }


def render(data):
    if data["schema_version"] != 1:
        raise ValueError("Unsupported data schema")
    utc(data["updated_at"])
    asns = [record["asn"] for record in data["asns"]]
    if (not asns or len(set(asns)) != len(asns)
            or any(type(asn) is not int or not 1 <= asn <= 4294967295 for asn in asns)):
        raise ValueError("Expected unique, valid ASN numbers")
    routes = [prefix for record in data["asns"] for prefix in record["prefixes"]]
    if not routes or not data["service_prefixes"]:
        raise ValueError("Refusing an empty routing or service dataset")
    crawlers = collapsed(crawler_prefixes(data["crawlers"]))
    services = collapsed(data["service_prefixes"])
    sources = collapsed(crawlers + services)
    all_prefixes = collapsed(routes + sources)
    ipv4_addresses = sum(
        net.num_addresses
        for p in all_prefixes
        if (net := ipaddress.ip_network(p, strict=True)).version == 4
    )
    if ipv4_addresses > MAX_IPV4_ADDRESSES:
        raise ValueError(
            f"Refusing excessive IPv4 blocklist size: {ipv4_addresses} addresses (limit {MAX_IPV4_ADDRESSES})"
        )
    sets = []
    for version in (4, 6):
        members = [prefix for prefix in all_prefixes if ipaddress.ip_network(prefix).version == version]
        block = f"    set source_ipv{version} {{\n        type ipv{version}_addr\n        flags interval\n"
        if members:
            block += "        elements = {\n" + ",\n".join("            " + p for p in members) + "\n        }\n"
        sets.append(block + "    }")
    nft = (
        "# Generated from data/anthropic.json; update with data/update.py.\n"
        "# Add first so replacing this table also works on the initial load.\n"
        "add table inet block_anthropic\n"
        "delete table inet block_anthropic\n\n"
        "table inet block_anthropic {\n" + "\n\n".join(sets) + "\n\n"
        "    chain input {\n"
        "        type filter hook input priority -10; policy accept;\n"
        "        ct state established,related accept\n"
        "        ip saddr @source_ipv4 counter drop\n"
        "        ip6 saddr @source_ipv6 counter drop\n"
        "    }\n}\n"
    )
    sorted_asns = sorted(asns)
    asn_set = " ".join(str(asn) for asn in sorted_asns)
    rule = (
        "(\n"
        f"  ip.src.asnum in {{{asn_set}}}\n"
        "  or ip.src in $anthropic_sources\n)\n"
    )
    inline = rule.replace("$anthropic_sources", "{\n" + "\n".join("    " + p for p in sources) + "\n  }")
    if len(inline.encode("utf-8")) > 4096:
        print("Inline Cloudflare expression exceeds 4096 bytes; use sources.csv and rule.txt", file=sys.stderr)
    nginx = (
        "# Generated from data/anthropic.json; update with data/update.py.\n"
        "# Include inside an http, server, or location block.\n"
        + "".join(f"deny {p};\n" for p in all_prefixes)
    )
    caddy = (
        "# Generated from data/anthropic.json; update with data/update.py.\n"
        "# Import this file in your Caddyfile, then add `import block_anthropic` inside a site block.\n"
        "(block_anthropic) {\n"
        "\t@anthropic {\n"
        + "".join(f"\t\tremote_ip {p}\n" for p in all_prefixes)
        + "\t}\n"
        "\trespond @anthropic 403\n"
        "}\n"
    )
    return {
        ROOT / "data/ips.txt": "\n".join(all_prefixes) + "\n",
        ROOT / "data/crawlers.txt": "\n".join(crawlers) + "\n",
        ROOT / "data/services.txt": "\n".join(services) + "\n",
        ROOT / "data/asns.txt": "\n".join(str(asn) for asn in sorted_asns) + "\n",
        ROOT / "anthropic.nft": nft,
        ROOT / "cloudflare/sources.csv": "\n".join(sources) + "\n",
        ROOT / "cloudflare/rule.txt": rule,
        ROOT / "cloudflare/rule-inline.txt": inline,
        ROOT / "nginx/block-anthropic.conf": nginx,
        ROOT / "caddy/block-anthropic.caddy": caddy,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--render", action="store_true", help="regenerate exports from local data without fetching")
    mode.add_argument("--check", action="store_true", help="check local data/export consistency without writing or fetching")
    args = parser.parse_args()
    unchanged = False
    if args.render or args.check:
        data = json.loads(DATA.read_text(encoding="utf-8"))
    else:
        data = refresh()
        if DATA.exists():
            existing = json.loads(DATA.read_text(encoding="utf-8"))
            if semantic_snapshot(data) == semantic_snapshot(existing):
                data = existing
                unchanged = True
    outputs = render(data)
    outputs[DATA] = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if args.check:
        stale = [str(path.relative_to(ROOT)) for path, text in outputs.items()
                 if not path.exists() or path.read_text(encoding="utf-8") != text]
        if stale:
            raise ValueError("Files differ from local data: " + ", ".join(stale))
        print("Exports match data/anthropic.json")
        return
    stale = [path for path, text in outputs.items()
             if not path.exists() or path.read_text(encoding="utf-8") != text]
    if unchanged and not stale:
        print("No source changes detected; exports are up to date")
        return
    # Complete all fetching and validation before changing checked-in files.
    for path in stale:
        write_atomic(path, outputs[path])
    print("Updated source data and blocklist exports")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            detail = error.stderr.strip() or str(error)
        else:
            detail = str(error)
        sys.exit(f"Update failed: {detail}")
