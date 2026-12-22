# Robotic

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)

Block known Anthropic source networks (registered ASNs and published crawler/service addresses) with nftables, Cloudflare, Nginx, or Caddy.

## Why This Exists

From https://github.com/the-shop/mitnc/tree/main#why-this-exists
> On December 18, 2026, Anthropic announced ([*Expanding our safeguards on AI research*](https://www.anthropic.com/news/expanding-safeguards-ai-research)) that starting with its next Opus model it will block public users from conducting LLM pretraining research (pretraining data, tokenizers, model architectures, optimizers, and scaling, at all model sizes) and cap released models' AI R&D capabilities — while keeping its own internal research models uncapped.
>
> Public builders should not have to donate code, research, benchmarks, or prose to a lab that restricts public AI R&D while keeping its own internal research models unrestricted.

## Plaintext Lists

- [data/ips.txt](data/ips.txt) — All collapsed IPv4/IPv6 prefixes (ASNs + crawlers + services)
- [data/crawlers.txt](data/crawlers.txt) — Published crawler prefixes only
- [data/services.txt](data/services.txt) — Published outbound service prefixes only
- [data/asns.txt](data/asns.txt) — Registered Anthropic ASN numbers

> **Note on cloud IPs:** Some crawler entries (e.g., `34.x.x.x/32`) are cloud-hosted addresses that may eventually be reassigned by the cloud provider. Refresh periodically and review diffs before applying.

## nftables

Review [anthropic.nft](anthropic.nft), then validate and load it:

```sh
sudo nft --check --file anthropic.nft
sudo nft --file anthropic.nft
```

This replaces only `inet block_anthropic`, leaving other tables intact. It allows
`ct state established,related` packets so host-initiated outbound connections
continue working, while dropping unsolicited inbound traffic on all host-input
ports/protocols. Remove the `ct state established,related accept` line if you
want strict bidirectional dropping.

> **Docker / forwarded traffic:** `hook input` only filters traffic destined for
> the host itself, not forwarded container traffic (`forward` / `prerouting`).
> For services running in Docker, block at your reverse proxy (Nginx/Caddy) or
> Cloudflare WAF instead, or adapt the ruleset to a `prerouting`/`forward` chain.

For persistence, copy the file to `/etc/nftables.d/anthropic.nft` and add this to
your existing nftables configuration after any reset commands:

```nft
include "/etc/nftables.d/anthropic.nft"
```

To uninstall, remove the include and run:

```sh
sudo nft delete table inet block_anthropic
```

## Cloudflare

Create a **WAF custom rule**, paste
[rule-inline.txt](cloudflare/rule-inline.txt) into the Expression Editor, choose
**Block**, and deploy. It covers all proxied hostnames in the zone unless you
add a hostname condition.

Alternatively, use a reusable IP list:

1. Create an account-level custom **IP** list named `anthropic_sources`.
2. Import [sources.csv](cloudflare/sources.csv), without a header.
3. Create a WAF custom rule using [rule.txt](cloudflare/rule.txt), with action **Block**.

CSV imports add/update entries; remove withdrawn addresses explicitly when
refreshing. List quotas depend on your plan. If the inline rule exceeds
Cloudflare's 4096-byte expression limit, use the list-backed rule.

## Nginx

Include [nginx/block-anthropic.conf](nginx/block-anthropic.conf) inside an
`http`, `server`, or `location` block:

```nginx
include /path/to/nginx/block-anthropic.conf;
```

Then test and reload:

```sh
sudo nginx -t && sudo systemctl reload nginx
```

## Caddy

Import [caddy/block-anthropic.caddy](caddy/block-anthropic.caddy) at the top of
your `Caddyfile`, then enable the snippet inside any site block:

```caddyfile
import /path/to/caddy/block-anthropic.caddy

example.com {
    import block_anthropic
    # ...
}
```

## Update & Testing

Automated refreshes run weekly via GitHub Actions (Mondays at 03:17 UTC) and
open a pull request only when actual ASNs or prefixes change.

Local updates require Python 3.10+ and `curl`:

```sh
python3 data/update.py
```

Refreshes [data/anthropic.json](data/anthropic.json) and all exports; applies no
firewall changes. Source URLs and timestamps are recorded in the JSON. Review
the diff before deploying.

Useful flags and checks:

```sh
python3 data/update.py --render              # Regenerate exports from local data without fetching
python3 data/update.py --check               # Check export consistency without writing or fetching
python3 -m unittest discover -s tests -v     # Run unit tests
```

## License

Licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE).
