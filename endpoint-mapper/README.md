# Endpoint Mapper

**Developer:** pendatkill
**Category:** Web
**Version:** 1.0.0

## Description

Probes web applications for sensitive, exposed, or misconfigured endpoints across 6 categories (200+ paths). Classifies responses using content pattern analysis to identify secrets, directory listings, debug pages, and cloud metadata endpoints.

## Features

- 200+ sensitive paths across 6 categories
- Content pattern analysis: detects exposed secrets, private keys, AWS credentials, database configs, Git config, directory listings, stack traces, debug info, internal IPs
- Concurrent scanning (configurable threads)
- Category filtering — scan only specific endpoint groups
- Severity classification (CRITICAL → INFO) per finding
- JSON output for pipeline integration

## Usage

```bash
# Full scan
python endpoint_mapper.py -u https://example.com

# Scan a specific category only
python endpoint_mapper.py -u https://example.com --category "Configuration & Credentials"

# JSON output
python endpoint_mapper.py -u https://example.com --json -o results.json

# Custom timeout and threads
python endpoint_mapper.py -u https://example.com --timeout 8 --threads 50
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-u, --url` | Target URL | required |
| `--category` | Limit to one category (or `all`) | `all` |
| `--timeout` | Request timeout in seconds | `5` |
| `--threads` | Concurrent threads | `30` |
| `--json` | Output results as JSON | false |
| `-o, --output` | Save JSON to file | — |

## Endpoint Categories

| Category | Examples | Count |
|----------|---------|-------|
| Admin / Control Panels | /admin, /wp-admin, /phpmyadmin, /jenkins, /grafana | 30+ |
| API & Documentation | /swagger, /graphql, /actuator, /api/v1, /health | 35+ |
| Configuration & Credentials | /.env, /config.json, /.htpasswd, /id_rsa | 40+ |
| Backup & Source Files | /.git, /backup.zip, /db.sql, /docker-compose.yml | 40+ |
| Debug & Dev Endpoints | /phpinfo.php, /server-status, /error.log, /console | 25+ |
| Cloud & Infrastructure | /metadata, /latest/meta-data, /_ah/admin | 10+ |

## Content Pattern Analysis

When a 200/201 response is found, the body is inspected for:

| Pattern | Severity |
|---------|----------|
| API key / secret / token in content | CRITICAL |
| PEM private key (`-----BEGIN PRIVATE KEY-----`) | CRITICAL |
| AWS access key (`AKIA...`) | CRITICAL |
| Database config (`DB_PASSWORD=`, `DATABASE_URL=`) | HIGH |
| Git config (`[core]`, `[remote`) | HIGH |
| PHP config exposure (`define('DB_`) | HIGH |
| Directory listing (`Index of /`) | MEDIUM |
| Stack trace / exception | MEDIUM |
| PHP debug info (`phpinfo()`) | MEDIUM |
| Internal IP address | LOW |
| Email address | INFO |

## Output Example

```
══════════════════════════════════════════════════════════════
  ENDPOINT MAPPER — pendatkill
  Target  : https://example.com
  Probed  : 212 paths  |  Found: 5
══════════════════════════════════════════════════════════════

  ── Configuration & Credentials ──────────────────────────

  [CRITICAL] [200] https://example.com/.env
         ⚠ Secret/Key Exposed
         ⚠ Database Config

  ── Admin / Control Panels ──────────────────────────────

  [MEDIUM] [200] https://example.com/admin
         Admin Panel — requires authentication check

  ── Backup & Source Files ────────────────────────────────

  [HIGH] [200] https://example.com/.git/config
         ⚠ Git Config
```

## Ethical Use

Endpoint mapping is a **passive web assessment technique** — no exploits are executed and no data is modified. Only run against applications you own or have written authorization to test.
