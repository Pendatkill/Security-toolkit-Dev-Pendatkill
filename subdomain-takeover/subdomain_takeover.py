#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          SUBDOMAIN TAKEOVER CHECKER                  ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical security auditing          ║
╚══════════════════════════════════════════════════════╝

Checks subdomains for takeover vulnerabilities: CNAME
pointing to unclaimed services (GitHub Pages, S3, Heroku,
Shopify, etc.) or dangling DNS records. Passive only.
For authorized use only.
"""

import argparse
import json
import re
import socket
import sys
import urllib.request
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

__version__ = "1.0.0"
__author__  = "pendatkill"

# ── Service fingerprints ──────────────────────────────────────────────────────
# (service_name, cname_pattern, response_fingerprint, severity, instructions)

TAKEOVER_SIGNATURES = [
    ("GitHub Pages",
     r"\.github\.io$|github\.io$",
     r"There isn't a GitHub Pages site here|404 - File or directory not found",
     "HIGH",
     "Create a GitHub repo matching the CNAME to claim the subdomain"),

    ("AWS S3",
     r"\.s3\.amazonaws\.com$|\.s3-website[.-]",
     r"NoSuchBucket|The specified bucket does not exist|BucketNotFound",
     "CRITICAL",
     "Create S3 bucket with matching name in same region"),

    ("AWS S3 (website)",
     r"s3-website",
     r"NoSuchBucket|404|The specified bucket does not exist",
     "CRITICAL",
     "Create the S3 bucket — anyone can register it and serve content"),

    ("Heroku",
     r"\.herokudns\.com$|\.herokuapp\.com$",
     r"No such app|herokussl\.com|There's nothing here",
     "HIGH",
     "Register a Heroku app with the matching name"),

    ("Shopify",
     r"\.myshopify\.com$|\.shopify\.com$",
     r"Sorry, this shop is currently unavailable|Only one step away",
     "MEDIUM",
     "Register the Shopify store name"),

    ("Fastly",
     r"\.global\.ssl\.fastly\.net$|\.fastly\.net$",
     r"Fastly error: unknown domain|Please check that this domain",
     "HIGH",
     "Configure a Fastly service with this domain"),

    ("Pantheon",
     r"\.pantheonsite\.io$",
     r"404 error unknown site|The gods are wise|pantheon",
     "MEDIUM",
     "Create a Pantheon site matching the subdomain"),

    ("Tumblr",
     r"\.tumblr\.com$",
     r"Whatever you were looking for doesn't live here|There's nothing here",
     "MEDIUM",
     "Create a Tumblr blog matching the subdomain"),

    ("WordPress.com",
     r"\.wordpress\.com$",
     r"Do you want to register|doesn't exist",
     "MEDIUM",
     "Register the WordPress.com site"),

    ("Ghost",
     r"\.ghost\.io$",
     r"The thing you were looking for is no longer here|404",
     "MEDIUM",
     "Register the Ghost.io blog"),

    ("Surge.sh",
     r"\.surge\.sh$",
     r"project not found|surge.sh",
     "HIGH",
     "Deploy to surge.sh with the matching domain"),

    ("Netlify",
     r"\.netlify\.app$|\.netlify\.com$",
     r"Not Found - Request ID|netlify",
     "HIGH",
     "Create a Netlify site with matching subdomain"),

    ("Vercel",
     r"\.vercel\.app$",
     r"The deployment could not be found|vercel\.com",
     "HIGH",
     "Deploy a Vercel project with matching domain"),

    ("Azure",
     r"\.azurewebsites\.net$|\.azure\.com$|\.cloudapp\.azure\.com$",
     r"404 Web Site not found|Microsoft Azure|no website configured",
     "HIGH",
     "Create an Azure Web App with the matching name"),

    ("ReadTheDocs",
     r"\.readthedocs\.io$",
     r"project doesn't exist|readthedocs",
     "MEDIUM",
     "Create a ReadTheDocs project"),

    ("Zendesk",
     r"\.zendesk\.com$",
     r"Help Center Closed|Oops, this help center no longer exists",
     "MEDIUM",
     "Register the Zendesk subdomain"),

    ("Intercom",
     r"\.intercom\.io$",
     r"This page is reserved for|Uh oh. That page doesn",
     "MEDIUM",
     "Register the Intercom workspace"),

    ("Strikingly",
     r"\.strikingly\.com$",
     r"Page Not Found|doesn't exist here",
     "MEDIUM",
     "Register the Strikingly site"),

    ("Unbounce",
     r"\.unbounce\.com$",
     r"The requested URL was not found|unbounce",
     "MEDIUM",
     "Register the Unbounce page"),

    ("Squarespace",
     r"\.squarespace\.com$",
     r"The site you're looking for|No Such Account",
     "MEDIUM",
     "Register the Squarespace site"),

    ("Webflow",
     r"\.webflow\.io$",
     r"The page you are looking for doesn't exist|webflow",
     "MEDIUM",
     "Register the Webflow project"),

    ("Dangling CNAME (NXDOMAIN)",
     r".*",
     r"NXDOMAIN",
     "HIGH",
     "CNAME target doesn't exist — register it to take over"),
]

SEVERITY_COLOR = {
    "CRITICAL":"\033[95m","HIGH":"\033[91m","MEDIUM":"\033[93m",
    "LOW":"\033[94m","OK":"\033[92m","INFO":"\033[96m","RESET":"\033[0m"
}
def color(t,l): return f"{SEVERITY_COLOR.get(l,'')}{t}{SEVERITY_COLOR['RESET']}"

# ── DNS resolver ──────────────────────────────────────────────────────────────

def get_cname(subdomain: str) -> str | None:
    """Get CNAME for a subdomain via DoH."""
    try:
        url = f"https://dns.google/resolve?name={subdomain}&type=CNAME"
        req = urllib.request.Request(url, headers={"User-Agent":f"SecurityAudit ({__author__})"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read())
            answers = data.get("Answer",[])
            for a in answers:
                if a.get("type") == 5:
                    return a.get("data","").rstrip(".")
    except Exception:
        pass
    return None

def resolves(subdomain: str) -> bool:
    """Check if subdomain resolves to an IP."""
    try:
        socket.getaddrinfo(subdomain, None, socket.AF_INET)
        return True
    except socket.gaierror:
        return False

def fetch_body(url: str, timeout: int = 6) -> tuple[int, str]:
    """Fetch HTTP body and status."""
    try:
        req = urllib.request.Request(url, headers={
            "User-Agent": f"SecurityAudit/1.0 ({__author__})"
        })
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(4096).decode("utf-8","replace")
    except urllib.error.HTTPError as e:
        try:    body = e.read(4096).decode("utf-8","replace")
        except: body = ""
        return e.code, body
    except Exception:
        return 0, ""

# ── Takeover checker ──────────────────────────────────────────────────────────

def check_subdomain(subdomain: str) -> dict:
    result = {
        "subdomain": subdomain,
        "resolves":  False,
        "cname":     None,
        "status_code": None,
        "vulnerable": False,
        "service":   None,
        "severity":  None,
        "evidence":  None,
        "instructions": None,
    }

    # Resolve
    result["resolves"] = resolves(subdomain)
    result["cname"]    = get_cname(subdomain)

    # Fetch HTTP response
    status, body = fetch_body(f"https://{subdomain}")
    if status == 0:
        status, body = fetch_body(f"http://{subdomain}")
    result["status_code"] = status if status else None

    cname   = result["cname"] or ""
    content = body + cname

    # Check each takeover signature
    for service, cname_pat, resp_pat, severity, instructions in TAKEOVER_SIGNATURES:
        cname_match = bool(re.search(cname_pat, cname, re.IGNORECASE)) if cname_pat != r".*" else False
        resp_match  = bool(resp_pat and re.search(resp_pat, content, re.IGNORECASE))

        # Positive: CNAME points to service AND body has unclaimed fingerprint
        if cname_match and resp_match:
            result["vulnerable"]    = True
            result["service"]       = service
            result["severity"]      = severity
            result["evidence"]      = f"CNAME → {cname}"
            result["instructions"]  = instructions
            break
        # NXDOMAIN dangling CNAME
        elif cname and not result["resolves"] and "NXDOMAIN" in resp_pat:
            result["vulnerable"]    = True
            result["service"]       = "Dangling CNAME"
            result["severity"]      = "HIGH"
            result["evidence"]      = f"CNAME → {cname} (NXDOMAIN)"
            result["instructions"]  = "CNAME target is unregistered — claim it"
            break

    return result

# ── Subdomain sources ─────────────────────────────────────────────────────────

def get_subdomains_crtsh(domain: str) -> list[str]:
    """Fetch subdomains from crt.sh."""
    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        req = urllib.request.Request(url, headers={
            "User-Agent": f"SecurityAudit/1.0 ({__author__})",
            "Accept": "application/json"
        })
        with urllib.request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read())
        subs = set()
        for entry in data:
            for n in entry.get("name_value","").split("\n"):
                n = n.strip().lstrip("*.").lower()
                if n.endswith(f".{domain}") or n == domain:
                    subs.add(n)
        return sorted(subs - {domain})
    except Exception:
        return []

# ── Main scan ─────────────────────────────────────────────────────────────────

def scan(domain: str, subdomains: list[str] = None,
         threads: int = 20) -> dict:

    if subdomains is None:
        print(f"  [~] Fetching subdomains from crt.sh for {domain}...")
        subdomains = get_subdomains_crtsh(domain)
        print(f"  [~] Found {len(subdomains)} subdomains. Checking for takeover...")

    results = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(check_subdomain, sub): sub for sub in subdomains}
        for future in as_completed(futures):
            results.append(future.result())

    vulnerable  = [r for r in results if r["vulnerable"]]
    safe        = [r for r in results if not r["vulnerable"]]
    sev_order   = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}
    vulnerable.sort(key=lambda x: sev_order.get(x.get("severity","LOW"),9))

    counts = {}
    for v in vulnerable:
        counts[v["severity"]] = counts.get(v["severity"],0)+1

    return {
        "developer":    __author__,
        "timestamp":    datetime.now().isoformat(),
        "domain":       domain,
        "total_checked": len(subdomains),
        "vulnerable":   len(vulnerable),
        "safe":         len(safe),
        "severity_counts": counts,
        "findings":     vulnerable,
        "all_results":  results,
    }

# ── Output ────────────────────────────────────────────────────────────────────

def print_report(data: dict):
    print(f"""
{'═'*62}
  SUBDOMAIN TAKEOVER CHECKER — pendatkill
  Domain  : {data['domain']}
  Checked : {data['total_checked']}  |  Vulnerable: {data['vulnerable']}
  Date    : {data['timestamp'][:19]}
{'═'*62}
""")
    if not data["findings"]:
        print(f"  {color('✅  No takeover vulnerabilities found!', 'OK')}\n")
    else:
        print("── Vulnerable Subdomains ─────────────────────────────────────\n")
        for f in data["findings"]:
            sev = f["severity"]
            print(f"  {color(f'[{sev}]', sev)} {f['subdomain']}")
            print(f"       Service     : {f['service']}")
            print(f"       Evidence    : {f['evidence']}")
            print(f"       HTTP Status : {f['status_code']}")
            print(f"       How to claim: {color(f['instructions'], 'OK')}\n")

    sc = data["severity_counts"]
    if sc:
        print(f"{'─'*62}")
        print(f"  {color('CRITICAL', 'CRITICAL')}: {sc.get('CRITICAL',0)}  "
              f"{color('HIGH', 'HIGH')}: {sc.get('HIGH',0)}  "
              f"{color('MEDIUM', 'MEDIUM')}: {sc.get('MEDIUM',0)}")
    print(f"{'═'*62}\n")

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Subdomain Takeover Checker — pendatkill")
    parser.add_argument("-d","--domain",  required=True)
    parser.add_argument("-s","--subs",    help="File with subdomains (one per line)")
    parser.add_argument("--threads",      type=int, default=20)
    parser.add_argument("--json",         action="store_true")
    parser.add_argument("-o","--output",  help="Save JSON to file")
    args = parser.parse_args()

    subdomains = None
    if args.subs:
        subdomains = [l.strip() for l in open(args.subs) if l.strip()]
        print(f"[pendatkill] Loaded {len(subdomains)} subdomains from file")
    else:
        print(f"[pendatkill] Subdomain Takeover — {args.domain}")

    data = scan(args.domain, subdomains, args.threads)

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
