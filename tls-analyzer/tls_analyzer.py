#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          TLS/SSL CERTIFICATE ANALYZER                ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical security auditing          ║
╚══════════════════════════════════════════════════════╝

Audits TLS/SSL certificates: expiry, chain, cipher suites,
protocol versions, and common misconfigurations.
For authorized use only.
"""

import argparse
import json
import socket
import ssl
import sys
from datetime import datetime, timezone

# ── Weak/insecure definitions ─────────────────────────────────────────────────

DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHERS_KEYWORDS = [
    "RC4", "MD5", "DES", "EXPORT", "NULL", "ANON", "ADH", "AECDH",
    "3DES", "CBC3", "RC2", "IDEA", "SEED", "CAMELLIA"
]
STRONG_KEY_SIZES = {"RSA": 2048, "DSA": 2048, "EC": 256}
EXPIRY_WARNING_DAYS = 30
EXPIRY_CRITICAL_DAYS = 7

SEVERITY_COLOR = {
    "CRITICAL": "\033[95m",
    "HIGH":     "\033[91m",
    "MEDIUM":   "\033[93m",
    "LOW":      "\033[94m",
    "OK":       "\033[92m",
    "INFO":     "\033[96m",
    "RESET":    "\033[0m"
}

def color(text, level):
    return f"{SEVERITY_COLOR.get(level,'')}{text}{SEVERITY_COLOR['RESET']}"

# ── Analysis ──────────────────────────────────────────────────────────────────

def get_cert_info(hostname: str, port: int = 443, timeout: int = 10) -> dict:
    issues = []

    # Create SSL context
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # we grab raw info; judge ourselves

    try:
        conn = ctx.wrap_socket(
            socket.create_connection((hostname, port), timeout=timeout),
            server_hostname=hostname
        )
    except socket.timeout:
        return {"error": f"Connection timed out to {hostname}:{port}"}
    except ConnectionRefusedError:
        return {"error": f"Connection refused at {hostname}:{port}"}
    except socket.gaierror:
        return {"error": f"Could not resolve hostname: {hostname}"}
    except ssl.SSLError as e:
        return {"error": f"SSL Error: {e}"}
    except Exception as e:
        return {"error": str(e)}

    cert      = conn.getpeercert()
    cipher    = conn.cipher()          # (name, protocol, bits)
    tls_ver   = conn.version()
    conn.close()

    # ── Certificate dates ──────────────────────────────────────────────────
    not_before_str = cert.get("notBefore", "")
    not_after_str  = cert.get("notAfter", "")
    now = datetime.now(timezone.utc)

    def parse_ssl_date(s):
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
            try:
                return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        return None

    not_before = parse_ssl_date(not_before_str)
    not_after  = parse_ssl_date(not_after_str)
    days_left  = (not_after - now).days if not_after else None

    if days_left is not None:
        if days_left < 0:
            issues.append({"severity": "CRITICAL", "issue": f"Certificate EXPIRED {abs(days_left)} day(s) ago"})
        elif days_left <= EXPIRY_CRITICAL_DAYS:
            issues.append({"severity": "CRITICAL", "issue": f"Certificate expires in {days_left} day(s)!"})
        elif days_left <= EXPIRY_WARNING_DAYS:
            issues.append({"severity": "HIGH", "issue": f"Certificate expires soon: {days_left} days"})

    # ── Protocol version ───────────────────────────────────────────────────
    if tls_ver in DEPRECATED_PROTOCOLS:
        issues.append({"severity": "CRITICAL", "issue": f"Deprecated protocol in use: {tls_ver}"})
    elif tls_ver == "TLSv1.2":
        issues.append({"severity": "LOW", "issue": "TLS 1.2 in use — TLS 1.3 preferred"})

    # ── Cipher suite ──────────────────────────────────────────────────────
    cipher_name = cipher[0] if cipher else "Unknown"
    cipher_bits = cipher[2] if cipher else 0
    for weak in WEAK_CIPHERS_KEYWORDS:
        if weak in cipher_name.upper():
            issues.append({"severity": "HIGH", "issue": f"Weak cipher in use: {cipher_name}"})
            break
    if cipher_bits and cipher_bits < 128:
        issues.append({"severity": "CRITICAL", "issue": f"Cipher key too short: {cipher_bits} bits"})

    # ── Subject / SAN ─────────────────────────────────────────────────────
    subject = dict(x[0] for x in cert.get("subject", []))
    issuer  = dict(x[0] for x in cert.get("issuer", []))
    san     = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]

    if not san:
        issues.append({"severity": "MEDIUM", "issue": "No Subject Alternative Names (SAN) — deprecated CN-only cert"})

    # Check hostname match
    try:
        ssl.match_hostname(cert, hostname)
        hostname_match = True
    except ssl.CertificateError:
        hostname_match = False
        issues.append({"severity": "CRITICAL", "issue": f"Hostname mismatch! Certificate does not cover {hostname}"})

    # Self-signed check
    self_signed = subject == issuer
    if self_signed:
        issues.append({"severity": "HIGH", "issue": "Self-signed certificate detected"})

    return {
        "developer":      "pendatkill",
        "timestamp":      now.isoformat(),
        "host":           hostname,
        "port":           port,
        "tls_version":    tls_ver,
        "cipher": {
            "name":     cipher_name,
            "bits":     cipher_bits,
            "protocol": cipher[1] if cipher else None
        },
        "certificate": {
            "subject":        subject,
            "issuer":         issuer,
            "san":            san,
            "not_before":     not_before_str,
            "not_after":      not_after_str,
            "days_remaining": days_left,
            "hostname_match": hostname_match,
            "self_signed":    self_signed,
            "serial_number":  cert.get("serialNumber", ""),
        },
        "issues":    issues,
        "grade":     _grade(issues),
        "issue_count": len(issues)
    }

def _grade(issues):
    if not issues: return "A+"
    severities = [i["severity"] for i in issues]
    if "CRITICAL" in severities: return "F"
    if severities.count("HIGH") >= 2: return "D"
    if "HIGH" in severities: return "C"
    if "MEDIUM" in severities: return "B"
    return "B+"

# ── Output ────────────────────────────────────────────────────────────────────

def print_report(data: dict):
    if "error" in data:
        print(color(f"\n[✗] ERROR: {data['error']}", "HIGH"))
        return

    cert = data["certificate"]
    gr_c = "OK" if data["grade"] in ("A+","A") else ("MEDIUM" if data["grade"].startswith("B") else "HIGH")

    days = cert["days_remaining"]
    days_c = "OK" if days and days > 30 else ("MEDIUM" if days and days > 7 else "CRITICAL")

    print(f"""
{'═'*62}
  TLS/SSL CERTIFICATE ANALYZER — pendatkill
  Host    : {data['host']}:{data['port']}
  Date    : {data['timestamp'][:19]}
{'═'*62}

── Certificate ──────────────────────────────────────────────
  Subject : {cert['subject'].get('commonName', 'N/A')}
  Issuer  : {cert['issuer'].get('organizationName', cert['issuer'].get('commonName','N/A'))}
  Valid   : {cert['not_before']} → {cert['not_after']}
  Expires : {color(f"{days} days", days_c) if days is not None else 'Unknown'}
  SAN     : {', '.join(cert['san'][:5]) or color('None', 'HIGH')}
  Hostname: {color('✅ Match', 'OK') if cert['hostname_match'] else color('❌ MISMATCH', 'CRITICAL')}
  Self-sig: {color('⚠ Yes', 'HIGH') if cert['self_signed'] else color('No', 'OK')}

── TLS Configuration ────────────────────────────────────────
  Protocol: {color(data['tls_version'], 'OK' if 'TLS' in data['tls_version'] and '1.3' in data['tls_version'] else 'MEDIUM')}
  Cipher  : {data['cipher']['name']} ({data['cipher']['bits']} bits)
""")

    if data["issues"]:
        print("── Issues Found ─────────────────────────────────────────────\n")
        for issue in sorted(data["issues"], key=lambda x: {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}.get(x["severity"],4)):
            sev = issue['severity']
            print(f"  {color(f'[{sev}]', sev)}  {issue['issue']}")
        print()
    else:
        print(f"  {color('✅  No issues found!', 'OK')}\n")

    print(f"── Grade ────────────────────────────────────────────────────\n")
    print(f"  {color(data['grade'], gr_c)}  ({data['issue_count']} issue(s) detected)")
    print(f"\n{'═'*62}\n")

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="TLS/SSL Certificate Analyzer — pendatkill",
        epilog="Examples:\n  python tls_analyzer.py -H example.com\n  python tls_analyzer.py -H example.com -p 8443 --json"
    )
    parser.add_argument("-H", "--host",    required=True, help="Target hostname")
    parser.add_argument("-p", "--port",    type=int, default=443, help="Port (default: 443)")
    parser.add_argument("--timeout",       type=int, default=10)
    parser.add_argument("--json",          action="store_true")
    parser.add_argument("-o", "--output",  help="Save JSON output to file")

    args = parser.parse_args()
    data = get_cert_info(args.host, args.port, args.timeout)

    if args.json or args.output:
        out = json.dumps(data, indent=2, default=str)
        if args.output:
            with open(args.output,"w") as f: f.write(out)
            print(f"[✓] Saved to {args.output}")
        if args.json:
            print(out)
    else:
        print_report(data)

if __name__ == "__main__":
    main()
