# 🔒 TLS/SSL Certificate Analyzer

**Developer:** pendatkill | **Category:** Infrastructure Security Audit

Audits TLS/SSL certificates on any host: expiry dates, hostname validation, protocol versions, cipher suites, and common misconfigurations.

## Usage

```bash
# Basic scan (port 443)
python tls_analyzer.py -H example.com

# Custom port
python tls_analyzer.py -H mail.example.com -p 465

# JSON output
python tls_analyzer.py -H example.com --json

# Save results
python tls_analyzer.py -H example.com --json -o tls_report.json
```

## What it checks

- Certificate expiry (warns at 30 days, critical at 7)
- Hostname / SAN validation
- Self-signed certificate detection
- Deprecated protocols: SSLv2, SSLv3, TLS 1.0, TLS 1.1
- Weak cipher suites: RC4, DES, 3DES, MD5, NULL, EXPORT, ANON
- Key strength below minimum
- Subject Alternative Names presence

## Grading

| Grade | Condition |
|-------|-----------|
| A+ | No issues |
| B+ | Only LOW issues |
| B  | MEDIUM issues |
| C  | 1 HIGH issue |
| D  | 2+ HIGH issues |
| F  | Any CRITICAL |

## Dependencies

No external dependencies — uses Python `ssl` and `socket` standard library.
