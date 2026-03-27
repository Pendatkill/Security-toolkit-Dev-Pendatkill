# Ethical Security Toolkit — Unified Launcher

**Developer:** pendatkill
**Version:** 1.1.0

## Overview

`toolkit.py` is the Metasploit-inspired orchestrator for the entire toolkit. It chains multiple scanners, runs them as a coordinated assessment profile, and generates a consolidated HTML report from all findings.

## Quick Start

```bash
# List all tools and profiles
python toolkit.py --list

# Run a single tool
python toolkit.py --tool http-headers --target https://example.com
python toolkit.py --tool tls --target example.com
python toolkit.py --tool password --target "MyPassword123"
python toolkit.py --tool hashes --target "5f4dcc3b5aa765d61d8327deb882cf99"

# Run a profile (with output + auto-report)
python toolkit.py --profile web-full --target https://example.com --out ./results/
python toolkit.py --profile network --target 192.168.1.10 --out ./results/
python toolkit.py --profile full --target example.com --out ./results/
```

## Assessment Profiles

| Profile | Description | Tools |
|---------|-------------|-------|
| `web-full` | Complete web application audit | waf, http-headers, tls, cors, endpoints |
| `network` | Network-level audit | ports, vulns |
| `recon` | Passive reconnaissance | osint, subdomains |
| `full` | Full-scope assessment | all web + network + recon (9 tools) |

## Individual Tools

| Tool | Description | Target Type |
|------|-------------|------------|
| `http-headers` | HTTP security header analysis | URL |
| `tls` | TLS/SSL certificate audit | hostname |
| `cors` | CORS misconfiguration test | URL |
| `waf` | WAF fingerprinting | URL |
| `endpoints` | Sensitive endpoint discovery | URL |
| `ports` | TCP port scan | hostname/IP |
| `vulns` | Vulnerability detection (banner + CVE) | hostname/IP |
| `osint` | Passive domain OSINT | domain |
| `subdomains` | Subdomain takeover check | domain |
| `secrets` | Hardcoded secrets scan | local path |
| `jwt` | JWT token analysis | token string |
| `hashes` | Hash identification | hash string |
| `password` | Password policy audit | password string |
| `report` | Generate HTML report from JSON | JSON file path |

## Options

| Flag | Description |
|------|-------------|
| `--tool NAME` | Run a single tool |
| `--profile NAME` | Run an assessment profile |
| `--target VALUE` | Target (URL, hostname, IP, file path, or token) |
| `--out DIR` | Output directory for JSON results + HTML report |
| `--list` | List all available tools and profiles |
| `--version` | Show version |

## How Profiles Work

When you run a profile with `--out`:

1. Each tool runs sequentially, saving its results to `{out}/{tool-name}.json`
2. After all tools complete, the orchestrator loads all JSON files
3. All findings are merged into a single consolidated report
4. A `consolidated_report.html` is generated in the output directory

```
results/
├── waf.json
├── http-headers.json
├── tls.json
├── cors.json
├── endpoints.json
└── consolidated_report.html   ← auto-generated
```

## Consolidated Report

The HTML report includes:
- Executive summary with total finding counts
- Severity breakdown bar chart (CRITICAL / HIGH / MEDIUM / LOW / INFO)
- All findings sorted by severity with remediation guidance
- Tool attribution per finding
- Metadata: target, date, analyst, profile used

## Example Full-Scope Run

```bash
python toolkit.py --profile full --target example.com --out ./pentest-example-com/

# Output:
# ▶ waf:          WAF fingerprinting
# ▶ http-headers: HTTP security header analysis
# ▶ tls:          TLS/SSL certificate audit
# ▶ cors:         CORS misconfiguration test
# ▶ endpoints:    Sensitive endpoint discovery
# ▶ ports:        TCP port scan
# ▶ vulns:        Vulnerability detection
# ▶ osint:        Passive domain OSINT
# ▶ subdomains:   Subdomain takeover check
# ▶ Generating consolidated report...
# ✅ Report: ./pentest-example-com/consolidated_report.html
#
# Assessment Complete — 47.3s
#   ✅  waf
#   ✅  http-headers
#   ✅  tls
#   ...
```

## Extending the Toolkit

To add a new tool to the orchestrator:

1. Create your tool module in a subdirectory following the existing pattern
2. Add it to the `TOOLS` dict in `toolkit.py`:
```python
"my-tool": {
    "module":   BASE / "my-tool" / "my_tool.py",
    "desc":     "Short description",
    "args":     lambda t: ["-u", t],
    "category": "web",
},
```
3. Optionally add it to a `PROFILE`
4. Ensure it supports `--json` and `-o` flags for report integration

## Ethical Use

This orchestrator chains authorized assessment tools only. No exploits are executed. Always obtain written permission before running a profile against any system or domain.
