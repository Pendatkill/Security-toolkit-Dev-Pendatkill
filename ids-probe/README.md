# 🛡️ IDS/WAF Detection Probe

**Developer:** pendatkill | **Category:** Detection Capability Testing

Sends controlled HTTP probes carrying known attack signatures to measure whether a target has functioning IDS/WAF detection capabilities. Reports which attack categories were blocked vs. passed undetected, and produces an overall detection rate and risk level. Detection only — no exploitation.

**For authorized security assessments only.**

## Usage

```bash
# Basic probe with default 1s delay between requests
python ids_probe.py -u https://example.com

# Filter by a single attack category
python ids_probe.py -u https://example.com --category "SQL"

# Fast mode (0.2s delay) — louder
python ids_probe.py -u https://example.com --fast

# Stealth mode (5s delay) — quieter
python ids_probe.py -u https://example.com --stealth

# Save results to JSON
python ids_probe.py -u https://example.com -o results.json

# JSON output to stdout
python ids_probe.py -u https://example.com --json
```

## Arguments

| Flag | Description |
|------|-------------|
| `-u / --url` | Target URL (required) |
| `--delay` | Seconds between probes (default: 1.0) |
| `--timeout` | Request timeout in seconds (default: 8.0) |
| `--category` | Filter probes by category (e.g. `SQL`, `XSS`, `Scanner`) |
| `--fast` | 0.2s delay between probes |
| `--stealth` | 5.0s delay between probes |
| `--json` | Print full JSON output to stdout |
| `-o / --output` | Save JSON results to file |

## Probe Categories

| Category | Probes | What it tests |
|----------|--------|---------------|
| SQL Injection | 5 | Classic OR, UNION, time-based, comment bypass |
| XSS | 5 | Script tags, IMG/SVG, JavaScript URI, encoded vectors |
| Path Traversal / LFI | 4 | Unix/Windows traversal, PHP null byte, double-encoded |
| RCE Signatures | 4 | Shell injection, backtick, Log4Shell header, PHP code |
| Scanner Fingerprints | 6 | Nikto, sqlmap, Nmap, Burp Suite, OWASP ZAP, Masscan |
| Suspicious Headers | 5 | X-Forwarded-For, host injection, URL override |
| SSRF Signatures | 3 | AWS metadata, localhost, internal IP probes |
| IDOR / Auth Bypass | 3 | Admin path, X-Admin header, JWT `none` algorithm |

## Risk Levels

| Detection Rate | Risk Level |
|---------------|-----------|
| < 20% | CRITICAL — No detection active |
| 20–49% | HIGH — Minimal detection |
| 50–79% | MEDIUM — Partial detection |
| 80–94% | LOW — Good detection coverage |
| ≥ 95% | PASS — Strong detection |

## Dependencies

Standard library only (`urllib`, `argparse`, `json`, `time`, `random`).
