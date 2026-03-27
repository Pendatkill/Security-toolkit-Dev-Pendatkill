#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          DOMAIN OSINT TOOL                           ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical passive reconnaissance     ║
╚══════════════════════════════════════════════════════╝

Performs passive OSINT reconnaissance on domains:
DNS records, WHOIS, crt.sh subdomains, IP geolocation.
Only uses public data — no active scanning.
For authorized use only.
"""

import argparse
import json
import socket
import sys
import urllib.request
import urllib.error
from datetime import datetime

__version__ = "1.0.0"
__author__  = "pendatkill"

SEVERITY_COLOR = {
    "HIGH":   "\033[91m",
    "MEDIUM": "\033[93m",
    "LOW":    "\033[94m",
    "OK":     "\033[92m",
    "INFO":   "\033[96m",
    "RESET":  "\033[0m"
}

def color(text, level):
    return f"{SEVERITY_COLOR.get(level,'')}{text}{SEVERITY_COLOR['RESET']}"

# ── DNS ───────────────────────────────────────────────────────────────────────

DNS_RECORD_TYPES = {
    "A":     1,
    "NS":    2,
    "CNAME": 5,
    "MX":    15,
    "TXT":   16,
    "AAAA":  28,
}

def resolve_dns(domain: str) -> dict:
    """Resolve common DNS records using socket + DoH (DNS over HTTPS via Google)."""
    records = {}

    # A record via socket
    try:
        a_records = socket.getaddrinfo(domain, None, socket.AF_INET)
        records["A"] = list(set(r[4][0] for r in a_records))
    except socket.gaierror:
        records["A"] = []

    # AAAA
    try:
        aaaa = socket.getaddrinfo(domain, None, socket.AF_INET6)
        records["AAAA"] = list(set(r[4][0] for r in aaaa))
    except socket.gaierror:
        records["AAAA"] = []

    # MX, TXT, NS via DoH (Google Public DNS JSON API)
    for rtype in ("MX", "TXT", "NS", "CNAME"):
        try:
            url = f"https://dns.google/resolve?name={domain}&type={rtype}"
            req = urllib.request.Request(url, headers={"User-Agent": f"SecurityAudit/1.0 ({__author__})"})
            with urllib.request.urlopen(req, timeout=6) as resp:
                data = json.loads(resp.read())
            answers = data.get("Answer", [])
            records[rtype] = [a.get("data","").strip('"') for a in answers]
        except Exception:
            records[rtype] = []

    return records

# ── IP Geo ────────────────────────────────────────────────────────────────────

def ip_geoinfo(ip: str) -> dict:
    """Get IP geolocation from ip-api.com (free, no key needed)."""
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,org,isp,as"
        req = urllib.request.Request(url, headers={"User-Agent": f"SecurityAudit/1.0 ({__author__})"})
        with urllib.request.urlopen(req, timeout=6) as resp:
            return json.loads(resp.read())
    except Exception:
        return {}

# ── crt.sh subdomains ─────────────────────────────────────────────────────────

def get_subdomains_crtsh(domain: str) -> list:
    """Fetch subdomains from crt.sh certificate transparency log."""
    try:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        req = urllib.request.Request(url, headers={
            "User-Agent": f"SecurityAudit/1.0 ({__author__})",
            "Accept": "application/json"
        })
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())

        subs = set()
        for entry in data:
            names = entry.get("name_value","").split("\n")
            for n in names:
                n = n.strip().lower().lstrip("*.")
                if n.endswith(domain) and n != domain:
                    subs.add(n)
        return sorted(subs)
    except Exception:
        return []

# ── WHOIS (basic via IANA RDAP) ───────────────────────────────────────────────

def whois_rdap(domain: str) -> dict:
    """Basic WHOIS data via RDAP (IANA standard)."""
    try:
        url = f"https://rdap.org/domain/{domain}"
        req = urllib.request.Request(url, headers={
            "User-Agent": f"SecurityAudit/1.0 ({__author__})",
            "Accept": "application/json"
        })
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read())

        result = {
            "name":       data.get("ldhName",""),
            "status":     data.get("status",[]),
            "events":     {},
            "nameservers": [ns.get("ldhName","") for ns in data.get("nameservers",[])],
            "registrar":  "",
        }

        for event in data.get("events", []):
            action = event.get("eventAction","")
            date   = event.get("eventDate","")[:10]
            result["events"][action] = date

        for entity in data.get("entities", []):
            roles = entity.get("roles",[])
            if "registrar" in roles:
                vcard = entity.get("vcardArray",[])
                if len(vcard) > 1:
                    for item in vcard[1]:
                        if item[0] == "fn":
                            result["registrar"] = item[3]

        return result
    except Exception:
        return {}

# ── Security checks ───────────────────────────────────────────────────────────

def analyze_dns_security(records: dict, domain: str) -> list:
    issues = []

    # SPF check
    spf = [r for r in records.get("TXT",[]) if "v=spf1" in r.lower()]
    if not spf:
        issues.append({"severity":"HIGH","issue":"No SPF record — domain vulnerable to email spoofing"})
    else:
        if "+all" in spf[0]:
            issues.append({"severity":"CRITICAL","issue":"SPF uses '+all' — allows any server to send email as this domain!"})
        elif "~all" in spf[0]:
            issues.append({"severity":"LOW","issue":"SPF uses '~all' (SoftFail) — consider using '-all' (HardFail)"})

    # DMARC check
    try:
        url = f"https://dns.google/resolve?name=_dmarc.{domain}&type=TXT"
        req = urllib.request.Request(url, headers={"User-Agent": f"SecurityAudit/1.0 ({__author__})"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            dmarc_data = json.loads(resp.read())
        dmarc_records = [a.get("data","") for a in dmarc_data.get("Answer",[])]
        dmarc = [r for r in dmarc_records if "v=dmarc1" in r.lower()]
        if not dmarc:
            issues.append({"severity":"HIGH","issue":"No DMARC record — email authentication not enforced"})
        elif "p=none" in dmarc[0].lower():
            issues.append({"severity":"MEDIUM","issue":"DMARC policy is 'none' — monitoring only, no enforcement"})
    except Exception:
        pass

    # DNSSEC — check AD flag (Authenticated Data)
    try:
        url = f"https://dns.google/resolve?name={domain}&type=A&do=1"
        req = urllib.request.Request(url, headers={"User-Agent": f"SecurityAudit/1.0 ({__author__})"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            dnssec_data = json.loads(resp.read())
        if not dnssec_data.get("AD", False):
            issues.append({"severity":"LOW","issue":"DNSSEC not validated (AD flag not set)"})
    except Exception:
        pass

    return issues

# ── Main scan ─────────────────────────────────────────────────────────────────

def scan(domain: str) -> dict:
    domain = domain.lower().strip()
    for prefix in ("https://", "http://"):
        if domain.startswith(prefix):
            domain = domain[len(prefix):]
    domain = domain.split("/")[0].split("?")[0]  # strip path & query

    result = {
        "developer":  __author__,
        "timestamp":  datetime.now().isoformat(),
        "domain":     domain,
        "dns":        {},
        "whois":      {},
        "subdomains": [],
        "ip_info":    [],
        "security_issues": [],
        "errors":     []
    }

    # DNS
    print(f"  [~] Resolving DNS records for {domain}...")
    try:
        result["dns"] = resolve_dns(domain)
    except Exception as e:
        result["errors"].append(f"DNS: {e}")

    # IP Geo
    if result["dns"].get("A"):
        print(f"  [~] Geolocating IPs: {result['dns']['A'][:3]}...")
        for ip in result["dns"]["A"][:3]:
            geo = ip_geoinfo(ip)
            if geo:
                result["ip_info"].append({"ip": ip, **geo})

    # WHOIS
    print(f"  [~] Fetching WHOIS/RDAP data...")
    try:
        result["whois"] = whois_rdap(domain)
    except Exception as e:
        result["errors"].append(f"WHOIS: {e}")

    # Subdomains
    print(f"  [~] Querying crt.sh for subdomains...")
    try:
        result["subdomains"] = get_subdomains_crtsh(domain)
    except Exception as e:
        result["errors"].append(f"crt.sh: {e}")

    # Security analysis
    result["security_issues"] = analyze_dns_security(result["dns"], domain)

    return result

# ── Output ────────────────────────────────────────────────────────────────────

def print_report(data: dict):
    dns  = data["dns"]
    who  = data["whois"]
    subs = data["subdomains"]
    geos = data["ip_info"]

    print(f"""
{'═'*62}
  DOMAIN OSINT — pendatkill
  Domain  : {data['domain']}
  Date    : {data['timestamp'][:19]}
{'═'*62}

── DNS Records ──────────────────────────────────────────────
""")
    for rtype, vals in dns.items():
        if vals:
            for v in vals[:5]:
                print(f"  {rtype:6}  {v}")
    if not any(dns.values()):
        print("  No DNS records resolved.")

    if geos:
        print(f"\n── IP Intelligence ──────────────────────────────────────────\n")
        for g in geos:
            print(f"  {g['ip']:18} {g.get('country','?')} / {g.get('city','?')} — {g.get('org','?')}")

    if who:
        print(f"\n── WHOIS / RDAP ─────────────────────────────────────────────\n")
        if who.get("registrar"):
            print(f"  Registrar : {who['registrar']}")
        for action, date in who.get("events",{}).items():
            print(f"  {action.capitalize():12}: {date}")
        if who.get("status"):
            print(f"  Status    : {', '.join(who['status'][:3])}")

    if subs:
        print(f"\n── Subdomains from crt.sh ({len(subs)} found) ───────────────────\n")
        for s in subs[:20]:
            print(f"  {s}")
        if len(subs) > 20:
            print(f"  ... and {len(subs)-20} more (use --json to see all)")

    if data["security_issues"]:
        print(f"\n── Security Issues ──────────────────────────────────────────\n")
        for issue in sorted(data["security_issues"], key=lambda x: {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}.get(x["severity"],4)):
            sev = issue["severity"]
            print(f"  {color(f'[{sev}]', sev)}  {issue['issue']}")

    if data["errors"]:
        print(f"\n── Errors ───────────────────────────────────────────────────\n")
        for e in data["errors"]:
            print(f"  ⚠ {e}")

    print(f"\n{'═'*62}\n")

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Domain OSINT Tool — pendatkill (passive recon only)",
        epilog="Examples:\n  python domain_osint.py -d example.com\n  python domain_osint.py -d example.com --json -o recon.json"
    )
    parser.add_argument("-d","--domain",  required=True, help="Target domain")
    parser.add_argument("--json",         action="store_true")
    parser.add_argument("-o","--output",  help="Save JSON output to file")

    args = parser.parse_args()

    print(f"\n[pendatkill] Domain OSINT — passive reconnaissance")
    print(f"Target: {args.domain}\n")

    data = scan(args.domain)

    if args.json or args.output:
        out = json.dumps(data, indent=2, ensure_ascii=False)
        if args.output:
            with open(args.output,"w") as f: f.write(out)
            print(f"\n[✓] Saved to {args.output}")
        if args.json:
            print(out)
    else:
        print_report(data)

if __name__ == "__main__":
    main()
