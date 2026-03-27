# 🛡️ WAF Detector

**Developer:** pendatkill | **Category:** Infrastructure Recon / Audit Scoping

Fingerprints Web Application Firewalls via HTTP response headers, cookies, and body patterns. Uses passive analysis + a single non-malicious probe request. Helps auditors scope their assessment and plan bypass-aware testing.

## Usage

```bash
python waf_detector.py -u https://example.com
python waf_detector.py -u https://example.com --json -o waf_report.json
```

## Detected WAFs

Cloudflare, AWS WAF, Akamai, Imperva Incapsula, F5 BIG-IP ASM, Sucuri, Fastly, ModSecurity, Barracuda, Fortinet FortiWeb, Varnish, Wordfence, Pantheon AGCDN (13+ signatures).

## Detection Method

1. **Normal GET request** — analyze response headers and cookies
2. **Probe request** with XSS-like parameter — check for WAF block pages and response differences

Each detection reports confidence level: `HIGH`, `MEDIUM`, or `LOW` with specific evidence.

## Note

No detection ≠ no WAF. Some WAFs are transparent or have custom fingerprints not in the database.

## Dependencies

Standard library only.
