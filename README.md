# 🛡️ Ethical Security Toolkit

> **Developer:** pendatkill
> **Purpose:** Collection of ethical cybersecurity utilities for auditors and security professionals.
> **License:** MIT — For authorized use only. Always obtain proper written permission before running any tool against systems you don't own.

---

## ⚠️ Legal Disclaimer

All tools in this repository are designed exclusively for **authorized security assessments**, **penetration testing with written consent**, and **educational purposes**. Misuse of these tools against systems without explicit authorization is illegal and unethical. The author assumes no responsibility for unauthorized use.

---

## 🚀 Unified Launcher (Metasploit-style)

The `toolkit.py` orchestrator chains all tools into assessment profiles and generates consolidated HTML reports.

```bash
# List all tools and profiles
python toolkit.py --list

# Run a full web application audit
python toolkit.py --profile web-full --target https://example.com --out ./results/

# Run a full-scope assessment
python toolkit.py --profile full --target example.com --out ./results/

# Run a single tool
python toolkit.py --tool http-headers --target https://example.com
```

**Assessment Profiles:**

| Profile | Tools Chained |
|---------|--------------|
| `web-full` | waf → http-headers → tls → cors → endpoints |
| `network` | ports → vulns |
| `recon` | osint → subdomains |
| `full` | All 9 active scanning modules |

See [TOOLKIT.md](./TOOLKIT.md) for full documentation.

---

## 🧰 Tools (15)

### 🌐 Web Security
| Tool | Description | Deps |
|------|-------------|------|
| [http-header-analyzer](./http-header-analyzer/) | Analyzes HTTP security headers — missing, weak, or leaky | `requests` |
| [cors-tester](./cors-tester/) | Tests CORS policies for origin reflection, wildcard, and credential misconfigurations | stdlib |
| [waf-detector](./waf-detector/) | Fingerprints WAFs via headers, cookies, and body patterns (13+ signatures) | stdlib |
| [endpoint-mapper](./endpoint-mapper/) | Probes 200+ sensitive paths: admin panels, configs, backups, debug endpoints, cloud metadata | stdlib |

### 🔐 Authentication & Crypto
| Tool | Description | Deps |
|------|-------------|------|
| [jwt-analyzer](./jwt-analyzer/) | Decodes JWTs and audits algorithms, expiry, header injections, sensitive claims | stdlib |
| [tls-analyzer](./tls-analyzer/) | Audits TLS/SSL: cert expiry, deprecated protocols, weak ciphers | stdlib |
| [hash-identifier](./hash-identifier/) | Identifies hash types by pattern and rates their security; computes hashes | stdlib |
| [password-auditor](./password-auditor/) | Audits passwords against NIST/OWASP policies — entropy, patterns, breach DB (HIBP) | stdlib |

### 🌍 Network
| Tool | Description | Deps |
|------|-------------|------|
| [port-scanner](./port-scanner/) | Multi-threaded TCP port scanner with banner grabbing, presets (top20/50/web/db/infra) | stdlib |
| [vuln-scanner](./vuln-scanner/) | Banner-based CVE detection with 19+ signatures; optional NVD API enrichment | stdlib |

### 🔎 Reconnaissance
| Tool | Description | Deps |
|------|-------------|------|
| [domain-osint](./domain-osint/) | Passive recon: DNS, IP geolocation, WHOIS/RDAP, subdomains via crt.sh, SPF/DMARC | stdlib |
| [subdomain-takeover](./subdomain-takeover/) | Detects dangling CNAMEs pointing to 20+ unclaimed cloud services | stdlib |

### 🔑 Code Analysis
| Tool | Description | Deps |
|------|-------------|------|
| [secret-scanner](./secret-scanner/) | Scans source code for 25+ secret patterns: AWS keys, GitHub tokens, JWTs, DB strings | stdlib |

### 📊 Reporting
| Tool | Description | Deps |
|------|-------------|------|
| [audit-report-generator](./audit-report-generator/) | Converts any tool's JSON output into a professional HTML report with severity charts | stdlib |

---

## 📁 Repository Structure

```
ethical-security-toolkit/
├── toolkit.py                    ← Unified launcher / orchestrator
├── TOOLKIT.md                    ← Orchestrator documentation
├── README.md                     ← This file
│
├── http-header-analyzer/
├── cors-tester/
├── waf-detector/
├── endpoint-mapper/
├── jwt-analyzer/
├── tls-analyzer/
├── hash-identifier/
├── password-auditor/
├── port-scanner/
├── vuln-scanner/
├── domain-osint/
├── subdomain-takeover/
├── secret-scanner/
├── audit-report-generator/
│
├── tests.py                      ← Test suite v1 (tools 1-5, 32 tests)
├── tests_v2.py                   ← Test suite v2 (tools 6-10, 47 tests)
└── test_suite_v3.py              ← Test suite v3 (tools 11-15, 79 tests)
```

---

## 🧪 Running Tests

```bash
# Test suite v1 — tools 1-5
python tests.py

# Test suite v2 — tools 6-10
python tests_v2.py

# Test suite v3 — tools 11-15 + orchestrator
python test_suite_v3.py
```

All test suites use Python's built-in `unittest` framework with local HTTP servers for integration tests. No external test dependencies required.

**Test coverage: 158 tests across 3 suites — all passing.**

---

## 🔧 Dependencies

All tools use Python 3.10+ stdlib only, **except**:
- `http-header-analyzer` requires `requests` (`pip install requests`)

---

## 📖 Individual Tool Docs

Each tool directory contains its own `README.md` with:
- Detailed usage and flags
- Output format examples
- Signature/pattern tables
- Ethical use notes

---

## 🗺️ Roadmap

- [ ] CVE Lookup CLI — search NIST NVD by keyword or CVE ID
- [ ] Email Security Auditor — SPF, DKIM, DMARC, MX analysis
- [ ] HTTP Request Smuggler Detector — TE.CL / CL.TE detection
- [ ] Open Redirect Scanner — parameter-based redirect detection
- [ ] Clickjacking Tester — X-Frame-Options and CSP frame-ancestors
- [ ] SSRF Probe — server-side request forgery detection points
- [ ] Cookie Auditor — Secure, HttpOnly, SameSite attribute audit

---

## 📜 License

MIT License. See [LICENSE](./LICENSE) for details.

**For authorized use only.** This toolkit is built for ethical security professionals. Never run these tools against systems you don't own or don't have explicit written permission to test.

---

*Crafted with precision by **pendatkill***
