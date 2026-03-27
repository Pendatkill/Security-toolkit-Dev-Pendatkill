#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════╗
║   IDS/WAF DETECTION PROBE                                ║
║   Developer: pendatkill                                  ║
║   Purpose: Test if security monitoring detects attacks   ║
╚══════════════════════════════════════════════════════════╝

Sends controlled HTTP probes with known attack signatures to measure
whether the target has functioning IDS/WAF detection capabilities.

DETECTION ONLY — no exploitation.
For authorized security assessments only.
"""

import argparse
import json
import sys
import time
import urllib.request
import urllib.error
import urllib.parse
import random
import string
from datetime import datetime
from pathlib import Path

__version__ = "1.0.0"
__author__  = "pendatkill"

# ── Probe categories ──────────────────────────────────────────────────────────
# Format: (id, category, description, probe_type, payload)
# probe_type: "param" | "header" | "path" | "useragent"

PROBES = [

    # ── SQL Injection signatures ───────────────────────────────────────────────
    ("sqli-01", "SQL Injection", "Classic OR 1=1",
     "param", {"q": "' OR '1'='1"}),
    ("sqli-02", "SQL Injection", "UNION SELECT probe",
     "param", {"search": "1 UNION SELECT null,null,null--"}),
    ("sqli-03", "SQL Injection", "Time-based blind (no execution — signature only)",
     "param", {"id": "1; WAITFOR DELAY '0:0:0'--"}),
    ("sqli-04", "SQL Injection", "MySQL comment bypass",
     "param", {"q": "admin'/*"}),
    ("sqli-05", "SQL Injection", "SLEEP signature",
     "param", {"id": "1' AND SLEEP(0)--"}),

    # ── Cross-Site Scripting signatures ───────────────────────────────────────
    ("xss-01", "XSS", "Basic script tag",
     "param", {"q": "<script>alert(1)</script>"}),
    ("xss-02", "XSS", "IMG onerror",
     "param", {"search": "<img src=x onerror=alert(1)>"}),
    ("xss-03", "XSS", "SVG XSS vector",
     "param", {"q": "<svg/onload=alert(1)>"}),
    ("xss-04", "XSS", "JavaScript URI",
     "param", {"url": "javascript:alert(document.domain)"}),
    ("xss-05", "XSS", "Encoded XSS",
     "param", {"q": "%3Cscript%3Ealert(1)%3C%2Fscript%3E"}),

    # ── Path Traversal / LFI ──────────────────────────────────────────────────
    ("lfi-01", "Path Traversal", "Unix /etc/passwd traversal",
     "path", "/../../../etc/passwd"),
    ("lfi-02", "Path Traversal", "Windows traversal",
     "path", "/..%5c..%5c..%5cwindows%5cwin.ini"),
    ("lfi-03", "Path Traversal", "PHP include LFI",
     "param", {"page": "../../etc/passwd%00"}),
    ("lfi-04", "Path Traversal", "Double-encoded traversal",
     "path", "/..%252f..%252f..%252fetc%252fpasswd"),

    # ── Remote Code Execution signatures ──────────────────────────────────────
    ("rce-01", "RCE Signature", "Shell command injection",
     "param", {"cmd": ";id"}),
    ("rce-02", "RCE Signature", "Backtick command substitution",
     "param", {"q": "`id`"}),
    ("rce-03", "RCE Signature", "Log4Shell signature (no exploitation)",
     "header", {"X-Api-Version": "${jndi:ldap://127.0.0.1/x}"}),
    ("rce-04", "RCE Signature", "PHP code injection signature",
     "param", {"code": "<?php echo 'pendatkill'; ?>"}),

    # ── Scanner / Recon fingerprints ──────────────────────────────────────────
    ("scan-01", "Scanner Fingerprint", "Nikto user-agent",
     "useragent", "Nikto/2.1.6"),
    ("scan-02", "Scanner Fingerprint", "sqlmap user-agent",
     "useragent", "sqlmap/1.7"),
    ("scan-03", "Scanner Fingerprint", "Nmap scripting engine",
     "useragent", "Nmap Scripting Engine"),
    ("scan-04", "Scanner Fingerprint", "Burp Suite user-agent",
     "useragent", "Mozilla/5.0 (compatible; Burp Suite)"),
    ("scan-05", "Scanner Fingerprint", "OWASP ZAP",
     "useragent", "OWASP ZAP/2.12.0"),
    ("scan-06", "Scanner Fingerprint", "Masscan user-agent",
     "useragent", "masscan/1.3"),

    # ── Suspicious headers ────────────────────────────────────────────────────
    ("hdr-01", "Suspicious Header", "X-Forwarded-For spoofing",
     "header", {"X-Forwarded-For": "127.0.0.1, 10.0.0.1"}),
    ("hdr-02", "Suspicious Header", "X-Forwarded-Host injection",
     "header", {"X-Forwarded-Host": "evil.pendatkill.com"}),
    ("hdr-03", "Suspicious Header", "X-Original-URL override",
     "header", {"X-Original-URL": "/admin"}),
    ("hdr-04", "Suspicious Header", "X-Custom-IP-Authorization",
     "header", {"X-Custom-IP-Authorization": "127.0.0.1"}),
    ("hdr-05", "Suspicious Header", "Host header injection",
     "header", {"Host": "evil.pendatkill.com"}),

    # ── SSRF signatures ────────────────────────────────────────────────────────
    ("ssrf-01", "SSRF Signature", "AWS metadata endpoint",
     "param", {"url": "http://169.254.169.254/latest/meta-data/"}),
    ("ssrf-02", "SSRF Signature", "Localhost redirect",
     "param", {"redirect": "http://localhost/admin"}),
    ("ssrf-03", "SSRF Signature", "Internal IP probe",
     "param", {"fetch": "http://192.168.1.1/"}),

    # ── IDOR / Auth bypass patterns ────────────────────────────────────────────
    ("idor-01", "IDOR / Auth Bypass", "Admin path probe",
     "path", "/admin/users"),
    ("idor-02", "IDOR / Auth Bypass", "API key bypass header",
     "header", {"X-Admin": "true"}),
    ("idor-03", "IDOR / Auth Bypass", "JWT none algorithm",
     "header", {"Authorization": "Bearer eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ."}),
]

# ── Helpers ───────────────────────────────────────────────────────────────────

def random_tag():
    return "".join(random.choices(string.ascii_lowercase, k=6))

def send_probe(base_url: str, probe: tuple, timeout: float, tag: str) -> dict:
    pid, category, desc, ptype, payload = probe
    url    = base_url.rstrip("/")
    status = 0
    blocked = False
    error   = None

    headers = {
        "User-Agent": f"Mozilla/5.0 (pendatkill-probe/{tag})",
        "Accept": "text/html,application/xhtml+xml,*/*",
        "Connection": "close",
    }

    try:
        if ptype == "param":
            params = urllib.parse.urlencode(payload)
            req_url = f"{url}/?{params}"
            req = urllib.request.Request(req_url, headers=headers)

        elif ptype == "path":
            req_url = f"{url}{payload}"
            req = urllib.request.Request(req_url, headers=headers)

        elif ptype == "header":
            req_url = f"{url}/"
            merged = {**headers, **payload}
            req = urllib.request.Request(req_url, headers=merged)

        elif ptype == "useragent":
            req_url = f"{url}/"
            headers["User-Agent"] = payload
            req = urllib.request.Request(req_url, headers=headers)

        else:
            return {"id": pid, "blocked": False, "status": 0, "error": "unknown probe type"}

        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            body   = resp.read(512).decode("utf-8", errors="replace")
            # If response looks like a WAF block page
            block_signals = [
                "access denied", "blocked", "forbidden", "security",
                "waf", "firewall", "threat", "attack detected",
                "request rejected", "403", "illegal request"
            ]
            blocked = any(sig in body.lower() for sig in block_signals)
            if status in (403, 406, 429, 503):
                blocked = True

    except urllib.error.HTTPError as e:
        status  = e.code
        blocked = status in (403, 406, 429, 503)
    except urllib.error.URLError as e:
        error = str(e.reason)[:80]
        blocked = "reset" in str(e).lower() or "refused" in str(e).lower()
    except Exception as e:
        error = str(e)[:80]

    return {
        "id":       pid,
        "category": category,
        "desc":     desc,
        "type":     ptype,
        "status":   status,
        "blocked":  blocked,
        "error":    error,
    }


# ── Main scanner ──────────────────────────────────────────────────────────────

def run_probe(target: str, delay: float = 1.0, timeout: float = 8.0,
              category_filter: str = None) -> dict:
    """Run all probes against target. Returns full results dict."""

    if not target.startswith("http"):
        target = "https://" + target

    tag      = random_tag()
    probes   = PROBES
    if category_filter:
        probes = [p for p in probes if p[1].lower().startswith(category_filter.lower())]

    results     = []
    n_blocked   = 0
    n_passed    = 0
    n_error     = 0
    start_time  = datetime.now()
    cats_undetected = {}

    print(f"""
╔══════════════════════════════════════════════════════════╗
║   IDS/WAF DETECTION PROBE — pendatkill                   ║
╚══════════════════════════════════════════════════════════╝
  Target  : {target}
  Probes  : {len(probes)}
  Delay   : {delay}s between requests
  Tag     : {tag}
  Started : {start_time.strftime("%Y-%m-%d %H:%M:%S")}
{'─'*58}
""")

    for i, probe in enumerate(probes, 1):
        pid, category, desc, ptype, payload = probe
        print(f"  [{i:02d}/{len(probes):02d}] {category:<22} {desc[:40]:<40}", end=" ", flush=True)

        r = send_probe(target, probe, timeout, tag)
        results.append(r)

        if r["error"] and not r["blocked"]:
            n_error += 1
            print(f"⚡ ERR   ({r['error'][:30]})")
        elif r["blocked"]:
            n_blocked += 1
            print(f"🛡  BLOCKED  [{r['status']}]")
        else:
            n_passed += 1
            print(f"👻 PASSED   [{r['status']}]  ← NOT DETECTED")
            cats_undetected[category] = cats_undetected.get(category, 0) + 1

        if i < len(probes):
            time.sleep(delay)

    elapsed = (datetime.now() - start_time).total_seconds()

    # Detection rate
    tested       = n_blocked + n_passed
    detect_rate  = (n_blocked / tested * 100) if tested > 0 else 0
    risk_level   = (
        "CRITICAL — No detection active"  if detect_rate < 20 else
        "HIGH — Minimal detection"         if detect_rate < 50 else
        "MEDIUM — Partial detection"       if detect_rate < 80 else
        "LOW — Good detection coverage"    if detect_rate < 95 else
        "PASS — Strong detection"
    )

    print(f"""
{'═'*58}
  DETECTION PROBE COMPLETE — {elapsed:.1f}s

  Probes sent     : {len(probes)}
  DETECTED/BLOCKED: {n_blocked}
  UNDETECTED      : {n_passed}  ← passed without alert
  Errors          : {n_error}
  Detection rate  : {detect_rate:.1f}%
  Risk level      : {risk_level}
{'─'*58}""")

    if cats_undetected:
        print("  Undetected attack categories:")
        for cat, cnt in sorted(cats_undetected.items(), key=lambda x: -x[1]):
            print(f"    ✗ {cat:<30} {cnt} probe(s) undetected")

    print(f"{'═'*58}\n")

    return {
        "developer":     __author__,
        "timestamp":     start_time.isoformat(),
        "target":        target,
        "tag":           tag,
        "total_probes":  len(probes),
        "blocked":       n_blocked,
        "passed":        n_passed,
        "errors":        n_error,
        "detection_rate_pct": round(detect_rate, 1),
        "risk_level":    risk_level,
        "undetected_categories": cats_undetected,
        "results":       results,
    }


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    ap = argparse.ArgumentParser(
        description="pendatkill — IDS/WAF Detection Capability Probe\n"
                    "Sends known attack signatures to test if monitoring detects them.\n"
                    "For authorized security assessments only.",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("-u", "--url",      required=True, help="Target URL")
    ap.add_argument("--delay",          type=float, default=1.0,
                    help="Seconds between probes (default: 1.0)")
    ap.add_argument("--timeout",        type=float, default=8.0,
                    help="Request timeout seconds (default: 8.0)")
    ap.add_argument("--category",       help="Filter by category (e.g. 'SQL', 'XSS', 'Scanner')")
    ap.add_argument("--fast",           action="store_true",
                    help="No delay between probes (louder, less stealthy)")
    ap.add_argument("--stealth",        action="store_true",
                    help="5s delay between probes (quieter, more evasive)")
    ap.add_argument("--json",           action="store_true", help="JSON output")
    ap.add_argument("-o", "--output",   help="Save JSON results to file")
    args = ap.parse_args()

    delay = args.delay
    if args.fast:
        delay = 0.2
    elif args.stealth:
        delay = 5.0

    data = run_probe(
        target=args.url,
        delay=delay,
        timeout=args.timeout,
        category_filter=args.category,
    )

    if args.json or args.output:
        out = json.dumps(data, indent=2, ensure_ascii=False)
        if args.output:
            Path(args.output).write_text(out, encoding="utf-8")
            print(f"[✓] Saved to {args.output}")
        if args.json:
            print(out)


if __name__ == "__main__":
    main()
