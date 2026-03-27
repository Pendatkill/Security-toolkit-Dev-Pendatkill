# 🌐 CORS Misconfiguration Tester

**Developer:** pendatkill | **Category:** Web Security Audit

Tests CORS policies for misconfigurations that could allow cross-origin data theft. Sends multiple origin probes and analyzes `Access-Control-Allow-Origin` / `Access-Control-Allow-Credentials` responses.

## Usage

```bash
python cors_tester.py -u https://api.example.com
python cors_tester.py -u https://example.com --json -o cors_findings.json
python cors_tester.py -u https://example.com --no-preflight
```

## Test Probes

| Probe | Detects |
|-------|---------|
| Foreign domain | Arbitrary origin reflection |
| `null` origin | Sandbox iframe exploitation |
| Subdomain of target | Subdomain takeover + CORS chain |
| Prefix/suffix match | Loose regex bypass |
| `localhost` / `127.0.0.1` | Dev server exposure |
| Same origin | Baseline (should pass) |

## Critical Findings

`Reflected origin + Access-Control-Allow-Credentials: true` = **CRITICAL** — attacker can steal authenticated API responses.

## Dependencies

Standard library only.
