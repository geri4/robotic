import contextlib
import copy
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "data"))

import update  # noqa: E402


def sample_data():
    return {
        "schema_version": 1,
        "updated_at": "2026-12-20T12:01:20Z",
        "sources": update.SOURCES,
        "routing_min_peers_seeing": 10,
        "asns": [
            {
                "asn": 399358,
                "name": "ANTHROPIC",
                "observed_at": "2026-12-19T16:00:00Z",
                "prefixes": [
                    "160.79.104.0/23",
                    "2607:6bc0::/48",
                ],
            },
            {
                "asn": 60808,
                "name": "AP-2440-60808",
                "observed_at": "2026-12-19T16:00:00Z",
                "prefixes": ["209.249.57.0/24"],
            },
        ],
        "crawlers": {
            "creationTime": "2026-12-19T23:26:35Z",
            "prefixes": [
                {"ipv4Prefix": "216.73.216.0/22"},
                {"ipv4Prefix": "34.162.230.222/32"},
            ],
        },
        "service_prefixes": [
            "153.61.208.0/20",
            "160.79.104.0/21",
        ],
    }


class TestValidationAndParsing(unittest.TestCase):
    def test_networks_valid_and_sorted(self):
        result = update.networks(["2607:6bc0::/48", "160.79.104.0/21", "34.162.230.222/32"])
        self.assertEqual(
            [str(n) for n in result],
            ["34.162.230.222/32", "160.79.104.0/21", "2607:6bc0::/48"],
        )

    def test_networks_rejects_private_and_broad(self):
        for bad in ("10.0.0.0/24", "127.0.0.1/32", "224.0.0.0/24", "8.0.0.0/8", "1.0.0.0/15", "2001::/28"):
            with self.subTest(prefix=bad):
                with self.assertRaises(ValueError):
                    update.networks([bad])

    def test_networks_rejects_host_bits(self):
        with self.assertRaises(ValueError):
            update.networks(["160.79.104.1/24"])

    def test_collapsed_merges_overlapping_prefixes(self):
        result = update.collapsed(["160.79.104.0/23", "160.79.104.0/21", "2607:6bc0::/48"])
        self.assertEqual(result, ["160.79.104.0/21", "2607:6bc0::/48"])

    def test_service_prefixes_ignores_comments_and_blanks(self):
        markdown = (
            "# Title\n\n"
            "## Outbound IP addresses\n\n"
            "```text\n"
            "# Primary range\n"
            "160.79.104.0/21  # inline comment\n\n"
            "153.61.208.0/20\n"
            "```\n\n"
            "## Other section\n"
            "```\n"
            "1.1.1.1/32\n"
            "```\n"
        )
        self.assertEqual(
            update.service_prefixes(markdown),
            ["153.61.208.0/20", "160.79.104.0/21"],
        )

    def test_service_prefixes_missing_section_raises(self):
        with self.assertRaises(ValueError):
            update.service_prefixes("# No outbound section here\n")

    def test_crawler_prefixes_validates_family_and_keys(self):
        with self.assertRaises(ValueError):
            update.crawler_prefixes({
                "creationTime": "2026-12-19T23:26:35Z",
                "prefixes": [{"ipv6Prefix": "34.162.230.222/32"}],
            })
        with self.assertRaises(ValueError):
            update.crawler_prefixes({
                "creationTime": "2026-12-19T23:26:35Z",
                "prefixes": [{"unknown": "34.162.230.222/32"}],
            })
        with self.assertRaises(ValueError):
            update.crawler_prefixes({
                "creationTime": "2026-12-19T23:26:35Z",
                "prefixes": [],
            })

    def test_normalize_crawlers_sorts_entries(self):
        feed = {
            "creationTime": "2026-12-19T23:26:35Z",
            "prefixes": [
                {"ipv4Prefix": "216.73.216.0/22"},
                {"ipv4Prefix": "34.162.230.222/32"},
            ],
        }
        normalized = update.normalize_crawlers(feed)
        self.assertEqual(
            normalized["prefixes"],
            [
                {"ipv4Prefix": "34.162.230.222/32"},
                {"ipv4Prefix": "216.73.216.0/22"},
            ],
        )


class TestSemanticSnapshotAndRender(unittest.TestCase):
    def test_semantic_snapshot_ignores_timestamps_and_order(self):
        a = sample_data()
        b = copy.deepcopy(a)
        b["updated_at"] = "2026-12-27T03:17:00Z"
        b["asns"][0]["observed_at"] = "2026-12-26T16:00:00Z"
        b["asns"].reverse()
        b["crawlers"]["creationTime"] = "2026-12-26T23:00:00Z"
        b["crawlers"]["prefixes"].reverse()
        self.assertEqual(update.semantic_snapshot(a), update.semantic_snapshot(b))

    def test_semantic_snapshot_detects_prefix_change(self):
        a = sample_data()
        b = copy.deepcopy(a)
        b["service_prefixes"].append("203.0.113.0/24")
        # Use a public non-documentation IP for valid networks() check
        b["service_prefixes"][-1] = "198.51.100.0/24"
        with self.assertRaises(ValueError):
            update.semantic_snapshot(b)
        b["service_prefixes"][-1] = "153.61.224.0/24"
        self.assertNotEqual(update.semantic_snapshot(a), update.semantic_snapshot(b))

    def test_render_rejects_excessive_ipv4_size(self):
        data = sample_data()
        # 16 x /16 = 1,048,576 IPv4 addresses > MAX_IPV4_ADDRESSES (1,000,000)
        data["service_prefixes"] = [f"153.{i}.0.0/16" for i in range(1, 17)]
        with self.assertRaises(ValueError):
            update.render(data)

    def test_render_warns_when_inline_rule_exceeds_4096_bytes(self):
        data = sample_data()
        # Generate > 200 distinct /32s to exceed 4096 bytes in rule-inline.txt
        data["crawlers"]["prefixes"] = [
            {"ipv4Prefix": f"34.162.{i // 100}.{(i % 100) * 2}/32"}
            for i in range(250)
        ]
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            outputs = update.render(data)
        self.assertIn("exceeds 4096 bytes", stderr.getvalue())
        self.assertGreater(len(outputs[ROOT / "cloudflare/rule-inline.txt"].encode("utf-8")), 4096)

    def test_checked_in_data_renders_cleanly(self):
        data = json.loads(update.DATA.read_text(encoding="utf-8"))
        outputs = update.render(data)
        expected_paths = (
            "data/ips.txt",
            "data/crawlers.txt",
            "data/services.txt",
            "data/asns.txt",
            "anthropic.nft",
            "cloudflare/sources.csv",
            "cloudflare/rule.txt",
            "cloudflare/rule-inline.txt",
            "nginx/block-anthropic.conf",
            "caddy/block-anthropic.caddy",
        )
        for rel in expected_paths:
            self.assertIn(ROOT / rel, outputs)
        self.assertIn("ct state established,related accept", outputs[ROOT / "anthropic.nft"])
        self.assertIn("deny 160.79.104.0/21;", outputs[ROOT / "nginx/block-anthropic.conf"])
        self.assertIn("remote_ip 160.79.104.0/21", outputs[ROOT / "caddy/block-anthropic.caddy"])
        self.assertIn("399358\n", outputs[ROOT / "data/asns.txt"])


if __name__ == "__main__":
    unittest.main()
