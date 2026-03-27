#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          CORS MISCONFIGURATION TESTER                ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical security auditing          ║
╚══════════════════════════════════════════════════════╝

Tests Cross-Origin Resource Sharing (CORS) policies for
misconfigurations that could allow unauthorized cross-origin
data access. For authorized use only.
"""

import argparse
import json
import sys
import urllib.request
import urllib.error
from datetime import datetime
from urllib.parse import urlparse

__version__ = "1.0.0"
__author__  = "pendatkill"

SEVERITY_COLOR = {
    "CRITICAL": "\033[95m", "HIGH": "\033[91m",
    "MEDIUM": "\033[93m",   "LOW":  "\033[94m",
    "OK":     "\033[92m",   "INFO": "\033[96m", "RESET": "\033[0m"
}
def color(text, lvl):
    return f"{SEVERITY_COLOR.get(lvl,'')}{text}{SEVERITY_COLOR['RESET']}"

# ── Test origin payloads ──────────────────────────────────────────────────────

def build_test_origins(target_url: str) -> list[tuple[str, str, str]]:
    """Returns list of (origin, label, expected_issue) tuples."""
    parsed   = urlparse(target_url)
    base_host = parsed.netloc
    scheme    = parsed.scheme

    return [
        # Wildcard catch-all
        ("https://evil.com",                       "Foreign domain",
         "CRITICAL: Reflects arbitrary origin"),
        ("null",                                   "Null origin (sandbox iframe)",
         "HIGH: Null origin reflected — sandbox/file exploitable"),
        (f"{scheme}://{base_host}.evil.com",       "Subdomain of target",
         "HIGH: Suffix match — subdomain takeover exploitable"),
        (f"https://evil{base_host}",               "Prefix match of target",
         "HIGH: Prefix match bypass"),
        (f"{scheme}://not{base_host}",             "Contains target host string",
         "MEDIUM: Loose contains() match"),
        (f"{scheme}://{base_host}",                "Same origin",
         "INFO: Legitimate — same origin reflected"),
        ("https://localhost",                       "localhost",
         "MEDIUM: localhost origin reflected — dev server exposed?"),
        ("https://127.0.0.1",                      "127.0.0.1",
         "MEDIUM: Loopback origin reflected"),
    ]

# ── HTTP request ──────────────────────────────────────────────────────────────

def cors_request(url: str, origin: str, method: str = "GET",
                 timeout: int = 8) -> dict:
    """Send request with Origin header and parse CORS response headers."""
    req = urllib.request.Request(url, method=method)
    req.add_header("Origin", origin)
    req.add_header("User-Agent", f"CORSTester/1.0 ({__author__} - authorized scan)")
    if method == "OPTIONS":
        req.add_header("Access-Control-Request-Method", "POST")
        req.add_header("Access-Control-Request-Headers", "content-type,authorization")

    def _h(headers, name):
        """Case-insensitive header lookup."""
        nl = name.lower()
        for k, v in headers.items():
            if k.lower() == nl:
                return v
        return ""

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {
                "status":    resp.status,
                "acao":      _h(resp.headers, "access-control-allow-origin"),
                "acac":      _h(resp.headers, "access-control-allow-credentials"),
                "acam":      _h(resp.headers, "access-control-allow-methods"),
                "acah":      _h(resp.headers, "access-control-allow-headers"),
                "vary":      _h(resp.headers, "vary"),
                "error":     None,
            }
    except urllib.error.HTTPError as e:
        return {
            "status": e.code,
            "acao":   _h(e.headers, "access-control-allow-origin"),
            "acac":   _h(e.headers, "access-control-allow-credentials"),
            "acam": "", "acah": "", "vary": "",
            "error": None,
        }
    except Exception as e:
        return {"status": 0, "acao":"","acac":"","acam":"","acah":"","vary":"","error":str(e)}

# ── Evaluator ─────────────────────────────────────────────────────────────────

def evaluate_response(origin: str, label: str, resp: dict, url: str) -> list[dict]:
    issues = []
    acao = resp["acao"].strip()
    acac = resp["acac"].strip().lower()
    parsed = urlparse(url)

    if resp["error"]:
        return []
    if not acao:
        return []  # No ACAO header = CORS blocked = good

    credentials = acac == "true"

    # Wildcard
    if acao == "*":
        sev = "HIGH" if not credentials else "CRITICAL"
        issues.append({
            "severity": sev,
            "test_origin": origin,
            "label": label,
            "issue": "Wildcard ACAO (*) returned",
            "detail": "Any origin can read responses" + (" WITH credentials" if credentials else ""),
            "acao": acao,
            "credentials": credentials,
        })
        return issues

    # Reflected origin
    if acao == origin:
        if origin == "null":
            issues.append({
                "severity": "HIGH",
                "test_origin": origin,
                "label": label,
                "issue": "Null origin reflected",
                "detail": "Attacker can use sandboxed iframe to exploit",
                "acao": acao,
                "credentials": credentials,
            })
        elif origin in ("https://localhost","https://127.0.0.1"):
            issues.append({
                "severity": "MEDIUM",
                "test_origin": origin,
                "label": label,
                "issue": "Loopback/localhost origin reflected",
                "detail": "Potential local service CORS bypass",
                "acao": acao,
                "credentials": credentials,
            })
        elif origin == f"{parsed.scheme}://{parsed.netloc}":
            pass  # same-origin reflection is expected and fine
        else:
            sev = "CRITICAL" if credentials else "HIGH"
            issues.append({
                "severity": sev,
                "test_origin": origin,
                "label": label,
                "issue": f"Arbitrary origin reflected: {origin}",
                "detail": ("Cross-origin read WITH credentials — token theft possible" if credentials
                           else "Cross-origin read possible from any origin"),
                "acao": acao,
                "credentials": credentials,
            })

    return issues

# ── Main analysis ─────────────────────────────────────────────────────────────

def analyze(url: str, timeout: int = 8, test_preflight: bool = True) -> dict:
    if not url.startswith(("http://","https://")):
        url = "https://" + url

    all_issues   = []
    test_results = []
    test_origins = build_test_origins(url)

    for origin, label, _ in test_origins:
        resp = cors_request(url, origin, "GET", timeout)
        issues = evaluate_response(origin, label, resp, url)
        test_results.append({
            "origin": origin,
            "label":  label,
            "acao":   resp["acao"],
            "credentials": resp["acac"],
            "status": resp["status"],
            "issues": issues,
        })
        all_issues.extend(issues)

        # Preflight OPTIONS
        if test_preflight and resp["acao"]:
            pre = cors_request(url, origin, "OPTIONS", timeout)
            if pre["acao"] and pre["acao"] == origin:
                pre_issues = evaluate_response(origin, f"{label} (preflight)", pre, url)
                all_issues.extend(pre_issues)

    sev_order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
    all_issues.sort(key=lambda x: sev_order.get(x["severity"],9))

    def grade(issues):
        sevs = [i["severity"] for i in issues]
        if "CRITICAL" in sevs: return "F"
        if "HIGH" in sevs:     return "D"
        if "MEDIUM" in sevs:   return "C"
        if "LOW" in sevs:      return "B"
        return "A+"

    counts = {}
    for i in all_issues:
        counts[i["severity"]] = counts.get(i["severity"],0) + 1

    return {
        "developer":   __author__,
        "timestamp":   datetime.now().isoformat(),
        "url":         url,
        "total_tests": len(test_origins),
        "issues_found": len(all_issues),
        "severity_counts": counts,
        "grade":       grade(all_issues),
        "issues":      all_issues,
        "test_results":test_results,
    }

# ── Output ────────────────────────────────────────────────────────────────────

def print_report(data: dict):
    grade_c = "OK" if data["grade"] == "A+" else ("MEDIUM" if data["grade"] in ("B","C") else "HIGH")
    print(f"""
{'═'*62}
  CORS MISCONFIGURATION TESTER — pendatkill
  URL     : {data['url']}
  Tests   : {data['total_tests']}  |  Issues: {data['issues_found']}
  Date    : {data['timestamp'][:19]}
{'═'*62}
""")
    if not data["issues"]:
        print(f"  {color('✅  No CORS misconfigurations detected!', 'OK')}\n")
    else:
        print("── Issues Found ─────────────────────────────────────────────\n")
        for iss in data["issues"]:
            sev = iss["severity"]
            cred = color("+ credentials","HIGH") if iss.get("credentials") else ""
            print(f"  {color(f'[{sev}]', sev):<22} {iss['issue']} {cred}")
            print(f"  {'':10} Origin : {iss['test_origin']}")
            print(f"  {'':10} ACAO   : {iss['acao']}")
            print(f"  {'':10} Detail : {iss['detail']}\n")

    print(f"── Grade ────────────────────────────────────────────────────\n")
    print(f"  {color(data['grade'], grade_c)}  ({data['issues_found']} issue(s))\n")
    print(f"{'═'*62}\n")

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="CORS Misconfiguration Tester — pendatkill")
    parser.add_argument("-u","--url",    required=True)
    parser.add_argument("--timeout",    type=int, default=8)
    parser.add_argument("--no-preflight",action="store_true")
    parser.add_argument("--json",       action="store_true")
    parser.add_argument("-o","--output",help="Save JSON output")

    args = parser.parse_args()
    data = analyze(args.url, args.timeout, not args.no_preflight)

    if args.json or args.output:
        out = json.dumps(data, indent=2)
        if args.output:
            with open(args.output,"w") as f: f.write(out)
            print(f"[✓] Saved to {args.output}")
        if args.json:
            print(out)
    else:
        print_report(data)

if __name__ == "__main__":
    main()
