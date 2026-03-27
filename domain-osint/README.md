# 🔍 Domain OSINT Tool

**Developer:** pendatkill | **Category:** Passive Reconnaissance

Performs passive OSINT reconnaissance on a target domain using only public data sources — no active scanning or intrusive probes. Collects DNS records (A, AAAA, MX, TXT, NS, CNAME), IP geolocation, WHOIS/RDAP registration data, subdomains from certificate transparency logs (crt.sh), and checks for email security misconfigurations (SPF, DMARC, DNSSEC).

## Usage

```bash
# Human-readable report (default)
python domain_osint.py -d example.com

# JSON output to stdout
python domain_osint.py -d example.com --json

# Save JSON results to file
python domain_osint.py -d example.com --json -o recon.json
```

## Arguments

| Flag | Description |
|------|-------------|
| `-d / --domain` | Target domain (required) |
| `--json` | Print full JSON output to stdout |
| `-o / --output` | Save JSON results to a file |

## Data Sources

| Module | Source | Notes |
|--------|--------|-------|
| DNS records | Google Public DNS (DoH) | A, AAAA, MX, TXT, NS, CNAME |
| IP geolocation | ip-api.com | Country, city, ISP, ASN (no API key needed) |
| WHOIS / RDAP | rdap.org | Registrar, creation/expiry dates, status |
| Subdomains | crt.sh certificate transparency | Discovers historical and current subdomains |
| SPF / DMARC | Google DoH TXT lookup | Checks email authentication configuration |
| DNSSEC | Google DoH AD flag | Validates DNSSEC chain |

## Security Checks

- **SPF missing** → HIGH (email spoofing risk)
- **SPF `+all`** → CRITICAL (any server can send as this domain)
- **SPF `~all`** → LOW (soft fail; recommend `-all`)
- **DMARC missing** → HIGH (no enforcement)
- **DMARC `p=none`** → MEDIUM (monitoring only, not enforced)
- **DNSSEC not validated** → LOW (AD flag not set)

## Dependencies

Standard library only (`socket`, `urllib`, `json`, `argparse`).
