# 🔑 JWT Token Analyzer

**Developer:** pendatkill | **Category:** Authentication Audit

Decodes and audits JWT tokens without needing the secret. Detects weak algorithms, missing expiry, dangerous header injections, sensitive data in payload, and more.

## Usage

```bash
python jwt_analyzer.py -t "eyJhbGciOiJIUzI1NiJ9..."
python jwt_analyzer.py -f token.txt --json
python jwt_analyzer.py -t "eyJ..." -o findings.json
```

## What it checks

- Algorithm security (`none`, HS256 vs RS256, unknown algs)
- `jku` / `x5u` header injection (JWKS URL manipulation)
- `kid` SQL/path injection patterns
- Expiry (`exp`) — missing, expired, excessively long lifetime
- Sensitive claims (`password`, `secret`, `api_key`, PII fields)
- Missing `iss` / `sub` / `aud` binding claims
- Empty or missing signature

## Grading

| Grade | Condition |
|-------|-----------|
| A+ | No issues |
| B+ | Only LOW issues |
| B  | MEDIUM issues |
| C  | HIGH issues |
| F  | Any CRITICAL (e.g. `alg:none`) |

## Dependencies

Standard library only.
