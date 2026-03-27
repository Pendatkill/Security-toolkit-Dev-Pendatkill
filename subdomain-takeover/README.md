# Subdomain Takeover Checker

**Developer:** pendatkill
**Category:** Recon
**Version:** 1.0.0

## Description

Discovers subdomains via Certificate Transparency (crt.sh) and checks each one for subdomain takeover vulnerabilities — dangling CNAME records pointing to unclaimed cloud services. Passive detection only; no registration or claim is performed.

## Features

- Automatic subdomain discovery via crt.sh certificate logs
- Supports custom subdomain list from file
- 20+ cloud service fingerprints: GitHub Pages, AWS S3, Heroku, Netlify, Vercel, Azure, Shopify, Fastly, Zendesk, Surge.sh, Webflow, Squarespace, and more
- Dangling CNAME detection (NXDOMAIN)
- HTTP response body fingerprint verification (no false positives from CNAME alone)
- Concurrent scanning with configurable threads
- JSON output for pipeline integration

## Usage

```bash
# Discover subdomains automatically via crt.sh then check
python subdomain_takeover.py -d example.com

# Use a custom subdomain list
python subdomain_takeover.py -d example.com -s subdomains.txt

# JSON output
python subdomain_takeover.py -d example.com --json -o results.json

# Custom thread count
python subdomain_takeover.py -d example.com --threads 40
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-d, --domain` | Target domain | required |
| `-s, --subs` | File with subdomains (one per line) | — (auto-discover) |
| `--threads` | Concurrent threads | `20` |
| `--json` | Output results as JSON | false |
| `-o, --output` | Save JSON to file | — |

## How It Works

1. Fetches known subdomains from crt.sh certificate transparency logs
2. For each subdomain: resolves DNS, looks up CNAME via Google DNS-over-HTTPS
3. Matches CNAME target against 20+ cloud service patterns
4. Fetches the subdomain's HTTP response and checks for "unclaimed" error fingerprints
5. Flags as vulnerable only when BOTH CNAME pattern AND response fingerprint match (or CNAME is NXDOMAIN)

## Detected Services

| Service | Severity | Detection Method |
|---------|----------|-----------------|
| AWS S3 | CRITICAL | CNAME + NoSuchBucket response |
| GitHub Pages | HIGH | CNAME + "isn't a GitHub Pages site" |
| Netlify | HIGH | CNAME + "Not Found - Request ID" |
| Vercel | HIGH | CNAME + "deployment could not be found" |
| Azure | HIGH | CNAME + "404 Web Site not found" |
| Heroku | HIGH | CNAME + "No such app" |
| Fastly | HIGH | CNAME + "unknown domain" |
| Surge.sh | HIGH | CNAME + "project not found" |
| Dangling CNAME | HIGH | CNAME exists but NXDOMAIN |
| Shopify | MEDIUM | CNAME + "shop is currently unavailable" |
| Pantheon | MEDIUM | CNAME + "404 error unknown site" |
| Zendesk | MEDIUM | CNAME + "help center no longer exists" |
| WordPress.com | MEDIUM | CNAME + "Do you want to register" |
| Squarespace | MEDIUM | CNAME + "No Such Account" |
| ... | ... | ... |

## Output Example

```
══════════════════════════════════════════════════════════════
  SUBDOMAIN TAKEOVER CHECKER — pendatkill
  Domain  : example.com
  Checked : 45  |  Vulnerable: 2
══════════════════════════════════════════════════════════════

── Vulnerable Subdomains ──────────────────────────────────────

  [CRITICAL] old-shop.example.com
       Service     : AWS S3
       Evidence    : CNAME → old-shop.example.com.s3.amazonaws.com
       HTTP Status : 404
       How to claim: Create S3 bucket with matching name in same region

  [HIGH] staging.example.com
       Service     : Heroku
       Evidence    : CNAME → staging-example.herokudns.com
       HTTP Status : 404
       How to claim: Register a Heroku app with the matching name
```

## Ethical Use

Subdomain takeover scanning is **passive recon** — no services are registered or claimed. Only use on domains you own or have written authorization to test.
