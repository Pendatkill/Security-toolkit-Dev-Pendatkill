# Vulnerability Scanner

**Developer:** pendatkill
**Category:** Network
**Version:** 1.0.0

## Description

Detects vulnerable service versions by grabbing banners from open TCP ports and matching them against a local CVE knowledge base with 19+ signature rules. Optionally enriches findings with live CVSS scores and descriptions from the NIST NVD API v2.

Detection only — no exploitation. Always use on systems you are authorized to assess.

## Features

- Banner grabbing on TCP ports (SSH, FTP, HTTP, SMTP, databases, etc.)
- 19+ vulnerability signatures covering Apache, OpenSSH, nginx, OpenSSL, PHP, IIS, vsftpd, Samba, Redis, MongoDB, MySQL, Elasticsearch, Tomcat
- CVE IDs included with each finding
- Optional NVD API enrichment (CVSS scores, official descriptions)
- 5 port presets: `top20`, `top50`, `web`, `db`, `infra`
- Custom port ranges supported
- JSON output for pipeline integration

## Usage

```bash
# Scan top 50 ports
python vuln_scanner.py -H example.com

# Scan a specific preset
python vuln_scanner.py -H example.com -p web

# Scan custom ports
python vuln_scanner.py -H example.com -p 22,80,443,8080,3306

# Enable NVD API enrichment
python vuln_scanner.py -H example.com --nvd

# JSON output
python vuln_scanner.py -H example.com --json -o results.json
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-H, --host` | Target hostname or IP | required |
| `-p, --ports` | Port preset or comma-separated list | `top50` |
| `--nvd` | Enrich findings from NIST NVD API | false |
| `--timeout` | Connection timeout in seconds | `3.0` |
| `--threads` | Max concurrent threads | `50` |
| `--json` | Output results as JSON | false |
| `-o, --output` | Save JSON to file | — |

## Port Presets

| Preset | Ports |
|--------|-------|
| `top20` | 21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 27017, 9200, 9300, 5000 |
| `top50` | top20 + additional common service ports |
| `web` | 80, 443, 8080, 8443, 8000, 8888 |
| `db` | 3306, 5432, 6379, 27017, 9200, 1433, 5984, 7474 |
| `infra` | 22, 21, 25, 110, 143, 445, 111, 2049, 161, 389, 636 |

## Output Example

```
══════════════════════════════════════════════════════════════
  VULNERABILITY SCANNER — pendatkill
  Host    : 192.168.1.10
  Ports   : 50 scanned  |  Findings: 3
══════════════════════════════════════════════════════════════

── Port 22 (SSH) ──────────────────────────────────────────
  Banner: SSH-2.0-OpenSSH_7.4

  [HIGH] OpenSSH < 8.x
         CVEs: CVE-2023-38408, CVE-2023-51385
         Outdated OpenSSH — multiple RCE/auth bypass CVEs in versions < 8.x
         Remediation: Upgrade to OpenSSH 9.x+
```

## Signatures

| Service | Severity | CVEs |
|---------|----------|------|
| Apache 2.4.49-2.4.50 | CRITICAL | CVE-2021-41773, CVE-2021-42013 |
| vsftpd 2.x | CRITICAL | CVE-2011-2523 |
| Samba 3-4.x | CRITICAL | CVE-2017-7494, CVE-2021-44142 |
| OpenSSL 0.x/1.x | CRITICAL | CVE-2022-0778, CVE-2014-0160 |
| OpenSSH < 8.x | HIGH | CVE-2023-38408, CVE-2023-51385 |
| PHP < 8.x | HIGH | CVE-2022-31625, CVE-2019-11043 |
| Redis 1-6.x | HIGH | CVE-2022-0543, CVE-2021-32762 |
| Elasticsearch < 8.x | HIGH | CVE-2021-22144, CVE-2020-7014 |
| Apache Tomcat | HIGH | CVE-2020-1938, CVE-2022-34305 |
| nginx 0.x/1.x | MEDIUM | CVE-2021-23017, CVE-2022-41741 |
| MongoDB < 5.x | MEDIUM | CVE-2021-20328, CVE-2019-2389 |
| ... | ... | ... |

## Ethical Use

This tool is for **authorized security assessments only**. Banner grabbing and version detection are passive — no exploits are executed. Always obtain written permission before scanning any system.
