# 🔍 HTTP Security Header Analyzer

**Developer:** pendatkill | **Category:** Web Security Audit

Analyzes HTTP security headers on any target URL. Detects missing, weak, or misconfigured headers and identifies information-disclosure headers that leak server technology.

## Usage

```bash
# Basic scan
python http_header_analyzer.py -u https://target.com

# JSON output
python http_header_analyzer.py -u target.com --json

# Save results
python http_header_analyzer.py -u target.com --json -o results.json

# No redirect follow
python http_header_analyzer.py -u target.com --no-redirects
```

## What it checks

| Header | Severity |
|--------|----------|
| Strict-Transport-Security (HSTS) | HIGH |
| Content-Security-Policy (CSP) | HIGH |
| X-Frame-Options | MEDIUM |
| X-Content-Type-Options | MEDIUM |
| Cache-Control | MEDIUM |
| Referrer-Policy | LOW |
| Permissions-Policy | LOW |
| X-XSS-Protection | LOW |

Also detects leaky headers: `Server`, `X-Powered-By`, `X-AspNet-Version`, and more.

## Grading

`A+` → `A` → `B` → `C` → `D` → `F`

## Dependencies

```bash
pip install requests
```
