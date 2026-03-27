#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          HTTP SECURITY HEADER ANALYZER               ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical security auditing          ║
╚══════════════════════════════════════════════════════╝

Analyzes HTTP security headers on a target URL and reports
misconfigurations, missing headers and recommendations.
For authorized use only.
"""

import argparse
import json
import sys
from datetime import datetime

try:
    import requests
    requests.packages.urllib3.disable_warnings()
except ImportError:
    print("[!] Missing dependency: pip install requests")
    sys.exit(1)

# ── Security header definitions ──────────────────────────────────────────────

HEADERS_DB = {
    "Strict-Transport-Security": {
        "description": "Forces HTTPS connections (HSTS)",
        "severity": "HIGH",
        "recommended": "max-age=31536000; includeSubDomains; preload",
        "checks": lambda v: (
            "max-age" in v.lower(),
            "includesubdomains" in v.lower(),
            "preload" in v.lower()
        )
    },
    "Content-Security-Policy": {
        "description": "Prevents XSS and data injection attacks",
        "severity": "HIGH",
        "recommended": "default-src 'self'; script-src 'self'",
        "checks": lambda v: (
            "default-src" in v.lower() or "script-src" in v.lower(),
            "unsafe-inline" not in v.lower(),
            "unsafe-eval" not in v.lower()
        )
    },
    "X-Frame-Options": {
        "description": "Prevents clickjacking attacks",
        "severity": "MEDIUM",
        "recommended": "DENY or SAMEORIGIN",
        "checks": lambda v: (
            v.upper() in ("DENY", "SAMEORIGIN"),
            True,
            True
        )
    },
    "X-Content-Type-Options": {
        "description": "Prevents MIME-type sniffing",
        "severity": "MEDIUM",
        "recommended": "nosniff",
        "checks": lambda v: (
            v.lower() == "nosniff",
            True,
            True
        )
    },
    "Referrer-Policy": {
        "description": "Controls referrer information leakage",
        "severity": "LOW",
        "recommended": "strict-origin-when-cross-origin",
        "checks": lambda v: (
            v.lower() in ("no-referrer", "strict-origin", "strict-origin-when-cross-origin", "same-origin"),
            True,
            True
        )
    },
    "Permissions-Policy": {
        "description": "Controls browser feature access",
        "severity": "LOW",
        "recommended": "camera=(), microphone=(), geolocation=()",
        "checks": lambda v: (
            len(v) > 5,
            True,
            True
        )
    },
    "X-XSS-Protection": {
        "description": "Legacy XSS filter (deprecated but checked)",
        "severity": "LOW",
        "recommended": "0 (disabled — rely on CSP instead)",
        "checks": lambda v: (
            True,
            True,
            True
        )
    },
    "Cache-Control": {
        "description": "Controls caching of sensitive data",
        "severity": "MEDIUM",
        "recommended": "no-store, no-cache for sensitive pages",
        "checks": lambda v: (
            "no-store" in v.lower() or "no-cache" in v.lower(),
            True,
            True
        )
    },
}

LEAKY_HEADERS = [
    "Server", "X-Powered-By", "X-AspNet-Version",
    "X-AspNetMvc-Version", "X-Generator", "X-Drupal-Cache",
    "X-WordPress", "Via", "X-Backend-Server"
]

SEVERITY_COLOR = {
    "HIGH":   "\033[91m",   # red
    "MEDIUM": "\033[93m",   # yellow
    "LOW":    "\033[94m",   # blue
    "INFO":   "\033[96m",   # cyan
    "OK":     "\033[92m",   # green
    "RESET":  "\033[0m"
}

def color(text, level):
    return f"{SEVERITY_COLOR.get(level,'')}{text}{SEVERITY_COLOR['RESET']}"

# ── Core analysis ─────────────────────────────────────────────────────────────

def analyze(url: str, timeout: int = 10, follow_redirects: bool = True) -> dict:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        resp = requests.get(
            url,
            timeout=timeout,
            verify=False,
            allow_redirects=follow_redirects,
            headers={"User-Agent": "SecurityAudit/1.0 (pendatkill - authorized scan)"}
        )
    except requests.exceptions.ConnectionError:
        return {"error": f"Cannot connect to {url}"}
    except requests.exceptions.Timeout:
        return {"error": f"Timeout connecting to {url}"}

    headers = {k.lower(): v for k, v in resp.headers.items()}
    results = {
        "url": url,
        "final_url": resp.url,
        "status_code": resp.status_code,
        "timestamp": datetime.now().isoformat(),
        "developer": "pendatkill",
        "security_headers": {},
        "leaky_headers": [],
        "score": 0,
        "max_score": 0,
        "summary": {}
    }

    # Check security headers
    for header, meta in HEADERS_DB.items():
        key = header.lower()
        present = key in headers
        value = headers.get(key, "")
        findings = []

        if present:
            try:
                checks = meta["checks"](value)
                passed = sum(1 for c in checks if c)
                total  = len(checks)
            except Exception:
                passed, total = 0, 1
            points = passed
        else:
            points, total = 0, 1

        results["max_score"] += 2
        results["score"] += (2 if present and points == total else 1 if present else 0)

        results["security_headers"][header] = {
            "present": present,
            "value": value if present else None,
            "severity": meta["severity"],
            "description": meta["description"],
            "recommended": meta["recommended"],
            "status": "✅ OK" if (present and points == total) else ("⚠️  WEAK" if present else "❌ MISSING")
        }

    # Check leaky headers
    for lh in LEAKY_HEADERS:
        if lh.lower() in headers:
            results["leaky_headers"].append({
                "header": lh,
                "value": headers[lh.lower()],
                "risk": "Information disclosure — reveals server technology"
            })

    # Summary counts
    statuses = [v["status"] for v in results["security_headers"].values()]
    results["summary"] = {
        "ok":      sum(1 for s in statuses if "OK" in s),
        "weak":    sum(1 for s in statuses if "WEAK" in s),
        "missing": sum(1 for s in statuses if "MISSING" in s),
        "leaky":   len(results["leaky_headers"]),
        "grade":   _grade(results["score"], results["max_score"])
    }

    return results

def _grade(score, max_score):
    if max_score == 0: return "N/A"
    pct = score / max_score
    if pct >= 0.90: return "A+"
    if pct >= 0.80: return "A"
    if pct >= 0.70: return "B"
    if pct >= 0.55: return "C"
    if pct >= 0.40: return "D"
    return "F"

# ── Output ────────────────────────────────────────────────────────────────────

def print_report(data: dict):
    if "error" in data:
        print(color(f"\n[✗] ERROR: {data['error']}", "HIGH"))
        return

    print(f"""
{'═'*60}
  HTTP SECURITY HEADER ANALYZER — pendatkill
  Target  : {data['url']}
  Status  : {data['status_code']}
  Date    : {data['timestamp'][:19]}
{'═'*60}""")

    print("\n── Security Headers ─────────────────────────────────────────\n")
    for header, info in data["security_headers"].items():
        sev_c = {"HIGH":"HIGH","MEDIUM":"MEDIUM","LOW":"LOW"}.get(info["severity"], "INFO")
        status_c = "OK" if "OK" in info["status"] else ("MEDIUM" if "WEAK" in info["status"] else "HIGH")
        print(f"  {color(info['status'], status_c)}  {header}")
        print(f"         Severity : {color(info['severity'], sev_c)}")
        if info["value"]:
            val = info["value"][:80] + ("…" if len(info["value"]) > 80 else "")
            print(f"         Value    : {val}")
        else:
            print(f"         Suggested: {info['recommended']}")
        print()

    if data["leaky_headers"]:
        print("── Information Disclosure ───────────────────────────────────\n")
        for lh in data["leaky_headers"]:
            print(f"  {color('⚠ LEAK', 'MEDIUM')}  {lh['header']}: {lh['value']}")
            print(f"         Risk: {lh['risk']}\n")

    s = data["summary"]
    grade_color = "OK" if s["grade"] in ("A+","A") else ("MEDIUM" if s["grade"] == "B" else "HIGH")
    print(f"── Score ─────────────────────────────────────────────────────\n")
    print(f"  Grade   : {color(s['grade'], grade_color)}")
    print(f"  OK      : {color(s['ok'], 'OK')}   Weak: {color(s['weak'], 'MEDIUM')}   Missing: {color(s['missing'], 'HIGH')}")
    print(f"  Leaky   : {color(s['leaky'], 'MEDIUM' if s['leaky'] else 'OK')}")
    print(f"\n{'═'*60}\n")

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="HTTP Security Header Analyzer — pendatkill",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example:\n  python http_header_analyzer.py -u https://example.com\n  python http_header_analyzer.py -u example.com --json"
    )
    parser.add_argument("-u", "--url",     required=True, help="Target URL or domain")
    parser.add_argument("--timeout",       type=int, default=10, help="Request timeout in seconds")
    parser.add_argument("--no-redirects",  action="store_true", help="Do not follow redirects")
    parser.add_argument("--json",          action="store_true", help="Output results as JSON")
    parser.add_argument("-o", "--output",  help="Save JSON results to file")

    args = parser.parse_args()
    data = analyze(args.url, args.timeout, not args.no_redirects)

    if args.json or args.output:
        out = json.dumps(data, indent=2, ensure_ascii=False)
        if args.output:
            with open(args.output,"w") as f:
                f.write(out)
            print(f"[✓] Results saved to {args.output}")
        if args.json:
            print(out)
    else:
        print_report(data)

if __name__ == "__main__":
    main()
