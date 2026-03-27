#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          VULNERABILITY SCANNER                       ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical security auditing          ║
╚══════════════════════════════════════════════════════╝

Detects service versions via banner grabbing and matches
against a local CVE knowledge base + NVD API lookup.
Detection only — no exploitation. For authorized use only.
"""

import argparse
import concurrent.futures
import json
import re
import socket
import sys
import urllib.request
import urllib.error
from datetime import datetime

__version__ = "1.0.0"
__author__  = "pendatkill"

# ── Local vulnerability signatures ────────────────────────────────────────────
# Format: (regex_pattern, service_name, cve_ids, severity, description, remediation)

VULN_SIGNATURES = [
    # OpenSSH
    (r"OpenSSH[_ ]([5-7]\.[0-9])",
     "OpenSSH < 8.x", ["CVE-2023-38408","CVE-2023-51385"], "HIGH",
     "Outdated OpenSSH — multiple RCE/auth bypass CVEs in versions < 8.x",
     "Upgrade to OpenSSH 9.x+"),

    (r"OpenSSH[_ ](8\.[0-3])",
     "OpenSSH 8.0-8.3", ["CVE-2020-15778","CVE-2021-41617"], "MEDIUM",
     "Outdated OpenSSH 8.0-8.3 — scp path traversal and privilege separation issues",
     "Upgrade to OpenSSH 9.x+"),

    # Apache HTTP Server
    (r"Apache/([12]\.[0-9]+\.[0-9]+)",
     "Apache HTTP Server", ["CVE-2021-41773","CVE-2021-42013","CVE-2022-22721"], "CRITICAL",
     "Apache HTTP Server 1.x/2.x — check for path traversal (CVE-2021-41773) if version is 2.4.49/2.4.50",
     "Upgrade to Apache 2.4.54+"),

    (r"Apache/2\.4\.(4[0-9]|50)\b",
     "Apache 2.4.49-2.4.50", ["CVE-2021-41773","CVE-2021-42013"], "CRITICAL",
     "CRITICAL: Apache 2.4.49/2.4.50 — path traversal and RCE without authentication",
     "IMMEDIATE: upgrade to 2.4.51+"),

    # nginx
    (r"nginx/([01]\.[0-9]+\.[0-9]+)",
     "nginx", ["CVE-2021-23017","CVE-2022-41741"], "MEDIUM",
     "Outdated nginx — DNS resolver off-by-one, memory corruption in older versions",
     "Upgrade to nginx 1.25.x+"),

    # OpenSSL
    (r"OpenSSL[/ ]([01]\.[0-9]+\.[0-9]+[a-z]*)",
     "OpenSSL 0.x/1.x", ["CVE-2022-0778","CVE-2014-0160","CVE-2016-2107"], "CRITICAL",
     "Outdated OpenSSL — includes Heartbleed era. Check specific version against NVD",
     "Upgrade to OpenSSL 3.x"),

    (r"OpenSSL[/ ](3\.0\.[0-6])\b",
     "OpenSSL 3.0.0-3.0.6", ["CVE-2022-3602","CVE-2022-3786"], "HIGH",
     "OpenSSL 3.0.0-3.0.6 — buffer overflow in X.509 certificate verification",
     "Upgrade to OpenSSL 3.0.7+"),

    # PHP
    (r"PHP/([4-7]\.[0-9]+\.[0-9]+)",
     "PHP < 8.x", ["CVE-2022-31625","CVE-2021-21703","CVE-2019-11043"], "HIGH",
     "Outdated PHP — numerous RCE, type confusion and buffer overflow CVEs",
     "Upgrade to PHP 8.2+"),

    # Microsoft IIS
    (r"Microsoft-IIS/([1-9]\.[0-9])",
     "Microsoft IIS", ["CVE-2017-7269","CVE-2015-1635"], "HIGH",
     "Outdated IIS — check version against KB security bulletins",
     "Apply latest Windows security patches and upgrade IIS"),

    # ProFTPD
    (r"ProFTPD[/ ]([01]\.[3-5]\.[0-9]+)",
     "ProFTPD", ["CVE-2020-9273","CVE-2019-18217"], "HIGH",
     "Outdated ProFTPD — use-after-free and OOB read vulnerabilities",
     "Upgrade to ProFTPD 1.3.7+"),

    # vsftpd
    (r"vsftpd ([2-3]\.[0-9]\.[0-9])",
     "vsftpd", ["CVE-2011-2523"], "CRITICAL",
     "vsftpd 2.3.4 — backdoor inserted in source code (checks for :) in username)",
     "Upgrade to vsftpd 3.0.5+"),

    # Samba
    (r"Samba ([3-4]\.[0-9]+\.[0-9]+)",
     "Samba", ["CVE-2017-7494","CVE-2021-44142"], "CRITICAL",
     "Outdated Samba — SambaCry (CVE-2017-7494) RCE and recent heap overflow",
     "Upgrade to Samba 4.17+"),

    # Redis
    (r"Redis[/ ]([1-6]\.[0-9]+\.[0-9]+)",
     "Redis", ["CVE-2022-0543","CVE-2021-32762"], "HIGH",
     "Potentially vulnerable Redis — Lua sandbox escape and integer overflow CVEs",
     "Upgrade to Redis 7.x and ensure auth is required"),

    # MongoDB
    (r"MongoDB[/ ]([1-4]\.[0-9]+\.[0-9]+)",
     "MongoDB < 5.x", ["CVE-2021-20328","CVE-2019-2389"], "MEDIUM",
     "Outdated MongoDB — client-side field level encryption bypass and info disclosure",
     "Upgrade to MongoDB 6.x+"),

    # MySQL / MariaDB
    (r"MySQL[/ ]([5]\.[0-6]\.[0-9]+)",
     "MySQL 5.x", ["CVE-2021-2180","CVE-2020-14765"], "HIGH",
     "Outdated MySQL 5.x — multiple InnoDB/privilege escalation CVEs",
     "Upgrade to MySQL 8.0+"),

    # Elasticsearch
    (r"elasticsearch[/ ]([0-7]\.[0-9]+\.[0-9]+)",
     "Elasticsearch < 8.x", ["CVE-2021-22144","CVE-2020-7014"], "HIGH",
     "Outdated Elasticsearch — potential unauthenticated remote code execution",
     "Upgrade to Elasticsearch 8.x and enable TLS+auth"),

    # Tomcat
    (r"Apache Tomcat/([1-9]\.[0-9]+\.[0-9]+)",
     "Apache Tomcat", ["CVE-2020-1938","CVE-2022-34305"], "HIGH",
     "Apache Tomcat — Ghostcat AJP connector (CVE-2020-1938) in versions < 9.0.31",
     "Upgrade to Tomcat 10.1.x+ and disable AJP if unused"),

    # Default credentials indicators
    (r"(default|admin|test|demo)\s+(password|credentials|login)",
     "Default Credentials Warning", ["N/A"], "CRITICAL",
     "Banner suggests default credentials may be in use",
     "Change all default credentials immediately"),

    # Exposed debug/dev info
    (r"(debug|development|staging|test)\s+(mode|server|environment)",
     "Debug/Dev Mode Exposed", ["N/A"], "HIGH",
     "Service banner exposes debug or development mode information",
     "Disable debug mode in production environments"),
]

# ── NVD API lookup ────────────────────────────────────────────────────────────

def nvd_lookup(cve_id: str, timeout: int = 6) -> dict:
    """Query NIST NVD API v2 for CVE details."""
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    req = urllib.request.Request(url, headers={
        "User-Agent": f"SecurityAudit/1.0 ({__author__})"
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read())
            vulns = data.get("vulnerabilities", [])
            if not vulns:
                return {}
            cve_data = vulns[0].get("cve", {})
            metrics  = cve_data.get("metrics", {})

            # Extract CVSS score
            cvss_score = None
            cvss_vector = None
            for key in ("cvssMetricV31","cvssMetricV30","cvssMetricV2"):
                if key in metrics and metrics[key]:
                    m = metrics[key][0]
                    cvss_score  = m.get("cvssData",{}).get("baseScore")
                    cvss_vector = m.get("cvssData",{}).get("vectorString","")
                    break

            # Extract description
            descs = cve_data.get("descriptions", [])
            desc  = next((d["value"] for d in descs if d["lang"] == "en"), "")

            return {
                "id":          cve_id,
                "score":       cvss_score,
                "vector":      cvss_vector,
                "description": desc[:300],
                "published":   cve_data.get("published","")[:10],
            }
    except Exception:
        return {"id": cve_id, "score": None, "vector": "", "description": "NVD lookup failed (offline?)", "published": ""}

# ── Banner grabber ────────────────────────────────────────────────────────────

HTTP_BANNERS = {80, 443, 8080, 8443, 8000, 8888}

def grab_banner(host: str, port: int, timeout: float = 3.0) -> str:
    """Grab service banner from open port."""
    probes = {
        21:  None,
        22:  None,
        25:  None,
        110: None,
        143: None,
        3306:None,
        5432:None,
        6379: b"INFO server\r\n",
        27017:None,
        9200: b"GET / HTTP/1.0\r\n\r\n",
    }
    if port in HTTP_BANNERS:
        probe = b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n"
    else:
        probe = probes.get(port, b"")

    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            if probe:
                s.sendall(probe)
            s.settimeout(timeout)
            data = s.recv(2048).decode("utf-8", errors="replace").strip()
            # Clean control chars
            return re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', data)
    except Exception:
        return ""

# ── Vulnerability matcher ─────────────────────────────────────────────────────

def match_vulnerabilities(banner: str, host: str, port: int) -> list[dict]:
    findings = []
    for pattern, service, cves, severity, desc, remediation in VULN_SIGNATURES:
        m = re.search(pattern, banner, re.IGNORECASE)
        if m:
            findings.append({
                "service":     service,
                "severity":    severity,
                "cves":        cves,
                "description": desc,
                "remediation": remediation,
                "matched_version": m.group(0),
                "host":        host,
                "port":        port,
                "banner":      banner[:200],
            })
    return findings

# ── Scanner ───────────────────────────────────────────────────────────────────

def scan_host(host: str, ports: list[int], timeout: float = 3.0,
              nvd_lookup_enabled: bool = False, threads: int = 50) -> dict:
    ip = host
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        pass

    all_findings = []
    banners      = {}

    def probe_port(port):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                banner = grab_banner(ip, port, timeout)
                return port, banner
        except Exception:
            return port, None

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(probe_port, p): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            port, banner = future.result()
            if banner is not None:
                banners[port] = banner

    for port, banner in sorted(banners.items()):
        findings = match_vulnerabilities(banner, host, port)
        all_findings.extend(findings)

    # Optional NVD lookup
    if nvd_lookup_enabled and all_findings:
        cve_cache = {}
        all_cves  = list({c for f in all_findings for c in f["cves"] if c != "N/A"})
        for cve in all_cves[:10]:  # limit API calls
            cve_cache[cve] = nvd_lookup(cve)
        for f in all_findings:
            f["nvd_details"] = [cve_cache.get(c,{}) for c in f["cves"] if c != "N/A"]

    sev_order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}
    all_findings.sort(key=lambda x: sev_order.get(x["severity"],9))

    counts = {}
    for f in all_findings:
        counts[f["severity"]] = counts.get(f["severity"],0)+1

    return {
        "developer":    __author__,
        "timestamp":    datetime.now().isoformat(),
        "host":         host,
        "ip":           ip,
        "ports_probed": len(ports),
        "open_ports":   len(banners),
        "findings":     len(all_findings),
        "severity_counts": counts,
        "banners":      {str(k): v[:150] for k,v in banners.items()},
        "vulnerabilities": all_findings,
    }

# ── Output ────────────────────────────────────────────────────────────────────

SEVERITY_COLOR = {
    "CRITICAL":"\033[95m","HIGH":"\033[91m","MEDIUM":"\033[93m",
    "LOW":"\033[94m","OK":"\033[92m","INFO":"\033[96m","RESET":"\033[0m"
}
def color(t,l): return f"{SEVERITY_COLOR.get(l,'')}{t}{SEVERITY_COLOR['RESET']}"

def print_report(data: dict):
    print(f"""
{'═'*62}
  VULNERABILITY SCANNER — pendatkill
  Host    : {data['host']}  ({data['ip']})
  Probed  : {data['ports_probed']} ports  |  Open: {data['open_ports']}
  Findings: {data['findings']}
  Date    : {data['timestamp'][:19]}
{'═'*62}
""")

    if data["banners"]:
        print("── Service Banners ──────────────────────────────────────────\n")
        for port, banner in data["banners"].items():
            first_line = banner.split('\n')[0][:80]
            print(f"  [{port}] {first_line}")
        print()

    if not data["vulnerabilities"]:
        print(f"  {color('✅  No known vulnerabilities detected in banners.', 'OK')}\n")
    else:
        print("── Vulnerabilities ──────────────────────────────────────────\n")
        for v in data["vulnerabilities"]:
            sev = v["severity"]
            print(f"  {color(f'[{sev}]', sev)} Port {v['port']} — {v['service']}")
            print(f"  CVEs       : {', '.join(v['cves'])}")
            print(f"  Description: {v['description']}")
            print(f"  Remediation: {color(v['remediation'], 'OK')}")
            if v.get("nvd_details"):
                for d in v["nvd_details"]:
                    if d.get("score"):
                        print(f"  CVSS Score : {d['score']} — {d.get('description','')[:100]}")
            print()

    sc = data["severity_counts"]
    print(f"{'─'*62}")
    print(f"  {color('CRITICAL', 'CRITICAL')}: {sc.get('CRITICAL',0)}  "
          f"{color('HIGH', 'HIGH')}: {sc.get('HIGH',0)}  "
          f"{color('MEDIUM', 'MEDIUM')}: {sc.get('MEDIUM',0)}  "
          f"{color('LOW', 'LOW')}: {sc.get('LOW',0)}")
    print(f"{'═'*62}\n")

# ── CLI ───────────────────────────────────────────────────────────────────────

DEFAULT_PORTS = [21,22,25,53,80,110,143,443,445,3306,3389,5432,6379,8080,8443,9200,27017]

def main():
    parser = argparse.ArgumentParser(description="Vulnerability Scanner — pendatkill")
    parser.add_argument("-H","--host",    required=True)
    parser.add_argument("-p","--ports",   default=",".join(map(str,DEFAULT_PORTS)))
    parser.add_argument("--timeout",      type=float, default=3.0)
    parser.add_argument("--nvd",          action="store_true", help="Enrich with NVD API lookup")
    parser.add_argument("--threads",      type=int, default=50)
    parser.add_argument("--json",         action="store_true")
    parser.add_argument("-o","--output",  help="Save JSON to file")
    args = parser.parse_args()

    ports = []
    for part in args.ports.split(","):
        part = part.strip()
        if "-" in part:
            a,b = part.split("-")
            ports.extend(range(int(a),int(b)+1))
        else:
            ports.append(int(part))

    print(f"[pendatkill] Vulnerability scan: {args.host} — {len(ports)} ports")
    if args.nvd:
        print("  NVD API enrichment enabled")
    data = scan_host(args.host, ports, args.timeout, args.nvd, args.threads)

    if args.json or args.output:
        out = json.dumps(data, indent=2, default=str)
        if args.output:
            with open(args.output,"w") as f: f.write(out)
            print(f"[✓] Saved to {args.output}")
        if args.json: print(out)
    else:
        print_report(data)

if __name__ == "__main__":
    main()
