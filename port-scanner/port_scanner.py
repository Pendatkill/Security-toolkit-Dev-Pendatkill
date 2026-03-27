#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          TCP PORT SCANNER                            ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical security auditing          ║
╚══════════════════════════════════════════════════════╝

Fast TCP port scanner with service fingerprinting and
banner grabbing. Supports single hosts, ranges, and
common port presets. For authorized use only.
"""

import argparse
import concurrent.futures
import json
import re
import socket
import sys
from datetime import datetime

__version__ = "1.0.0"
__author__  = "pendatkill"

# ── Service database ──────────────────────────────────────────────────────────

COMMON_PORTS = {
    21:   "FTP",        22:   "SSH",        23:   "Telnet",
    25:   "SMTP",       53:   "DNS",        67:   "DHCP",
    69:   "TFTP",       80:   "HTTP",       110:  "POP3",
    111:  "RPC",        119:  "NNTP",       123:  "NTP",
    135:  "MSRPC",      137:  "NetBIOS-NS", 139:  "NetBIOS",
    143:  "IMAP",       161:  "SNMP",       179:  "BGP",
    194:  "IRC",        389:  "LDAP",       443:  "HTTPS",
    445:  "SMB",        465:  "SMTPS",      500:  "IKE",
    514:  "Syslog",     515:  "LPD",        587:  "SMTP-TLS",
    631:  "IPP",        636:  "LDAPS",      993:  "IMAPS",
    995:  "POP3S",      1080: "SOCKS",      1194: "OpenVPN",
    1433: "MSSQL",      1521: "Oracle",     1723: "PPTP",
    2049: "NFS",        2181: "Zookeeper",  2375: "Docker",
    2376: "Docker-TLS", 3000: "Dev-HTTP",   3306: "MySQL",
    3389: "RDP",        4444: "Metasploit", 4848: "GlassFish",
    5000: "Flask/UPnP", 5432: "PostgreSQL", 5601: "Kibana",
    5672: "RabbitMQ",   5900: "VNC",        5984: "CouchDB",
    6379: "Redis",      6443: "K8s-API",    7001: "WebLogic",
    8000: "HTTP-Alt",   8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    8888: "Jupyter",    9000: "PHP-FPM",    9090: "Prometheus",
    9200: "Elasticsearch", 9300: "ES-Transport", 9418: "Git",
    10250:"Kubelet",    11211:"Memcached",  27017:"MongoDB",
    27018:"MongoDB-shard", 50070:"Hadoop", 61616:"ActiveMQ",
}

RISK_PORTS = {
    21, 23, 69, 135, 137, 139, 161, 445, 512, 513, 514,
    1433, 1521, 2375, 3306, 3389, 4444, 5432, 5900,
    5984, 6379, 7001, 8888, 9200, 11211, 27017, 50070
}

PORT_PRESETS = {
    "top20":  [21,22,23,25,53,80,110,139,143,443,445,993,995,1433,3306,3389,5900,8080,8443,27017],
    "top50":  [21,22,23,25,53,80,110,111,119,135,139,143,161,194,389,443,445,465,500,514,
               587,631,636,993,995,1080,1433,1521,1723,2049,3306,3389,4444,5000,5432,5900,
               5984,6379,7001,8000,8080,8443,8888,9200,11211,27017,50070,61616],
    "web":    [80,443,8000,8008,8080,8081,8443,8888,9000,9090,3000,4000,5000],
    "db":     [1433,1521,3306,5432,5984,6379,9200,11211,27017,27018,50070],
    "infra":  [22,23,25,53,67,110,143,161,179,389,445,636,993,995,2049],
}

SEVERITY_COLOR = {
    "HIGH":   "\033[91m", "MEDIUM": "\033[93m",
    "LOW":    "\033[94m", "OK":     "\033[92m",
    "INFO":   "\033[96m", "RESET":  "\033[0m"
}

def color(text, lvl):
    return f"{SEVERITY_COLOR.get(lvl,'')}{text}{SEVERITY_COLOR['RESET']}"

# ── Core scanner ──────────────────────────────────────────────────────────────

def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    """Attempt to grab a service banner."""
    probes = {
        80:  b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n",
        8080:b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n",
        443: b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n",
        21:  None,  # FTP sends banner on connect
        22:  None,  # SSH sends banner on connect
        25:  None,  # SMTP sends banner on connect
    }
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            probe = probes.get(port, b"")
            if probe:
                s.sendall(probe)
            s.settimeout(timeout)
            banner = s.recv(1024).decode("utf-8", errors="replace").strip()
            # Clean up: take first meaningful line
            first_line = banner.split("\n")[0][:120].strip()
            return re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]', '', first_line)
    except Exception:
        return ""

def scan_port(host: str, port: int, timeout: float, grab: bool) -> dict | None:
    """Scan a single port. Returns dict if open, None if closed."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            banner = grab_banner(host, port, timeout) if grab else ""
            service = COMMON_PORTS.get(port, "unknown")
            risk = "HIGH" if port in RISK_PORTS else ("MEDIUM" if service != "unknown" else "LOW")
            return {
                "port":    port,
                "state":   "open",
                "service": service,
                "banner":  banner,
                "risk":    risk,
            }
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None

def resolve_host(host: str) -> tuple[str, str]:
    """Return (ip, hostname)."""
    try:
        ip = socket.gethostbyname(host)
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = host
        return ip, hostname
    except socket.gaierror as e:
        raise ValueError(f"Cannot resolve host '{host}': {e}")

def parse_ports(spec: str) -> list[int]:
    """Parse port spec: '80,443', '1-1024', 'top20', etc."""
    spec = spec.strip().lower()
    if spec in PORT_PRESETS:
        return PORT_PRESETS[spec]
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)

# ── Main scan ─────────────────────────────────────────────────────────────────

def scan(host: str, ports: list[int], timeout: float = 1.0,
         threads: int = 100, grab_banners: bool = True) -> dict:

    ip, hostname = resolve_host(host)
    start_time = datetime.now()

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(scan_port, ip, p, timeout, grab_banners): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                results.append(result)

    results.sort(key=lambda x: x["port"])
    elapsed = (datetime.now() - start_time).total_seconds()

    risk_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in results:
        risk_counts[r["risk"]] = risk_counts.get(r["risk"], 0) + 1

    return {
        "developer":    __author__,
        "timestamp":    start_time.isoformat(),
        "host":         host,
        "ip":           ip,
        "hostname":     hostname,
        "ports_scanned": len(ports),
        "open_ports":   len(results),
        "elapsed_sec":  round(elapsed, 2),
        "risk_summary": risk_counts,
        "results":      results,
    }

# ── Output ────────────────────────────────────────────────────────────────────

def print_report(data: dict):
    r = data
    print(f"""
{'═'*62}
  TCP PORT SCANNER — pendatkill
  Host    : {r['host']}  ({r['ip']})
  Scanned : {r['ports_scanned']} ports in {r['elapsed_sec']}s
  Open    : {r['open_ports']}
  Date    : {r['timestamp'][:19]}
{'═'*62}
""")
    if not r["results"]:
        print(f"  {color('No open ports found.', 'OK')}\n")
        return

    print(f"  {'PORT':<8} {'STATE':<8} {'SERVICE':<16} {'RISK':<8} BANNER")
    print(f"  {'─'*6} {'─'*6} {'─'*14} {'─'*6} {'─'*30}")

    for p in r["results"]:
        risk_c = {"HIGH":"HIGH","MEDIUM":"MEDIUM","LOW":"LOW"}.get(p["risk"],"INFO")
        svc    = p["service"][:14]
        banner = p["banner"][:50] if p["banner"] else ""
        port_c = "HIGH" if p["port"] in RISK_PORTS else "OK"
        print(f"  {color(str(p['port'])+'/', port_c):<16} {'open':<8} {svc:<16} "
              f"{color(p['risk'], risk_c):<16} {banner}")

    rs = r["risk_summary"]
    print(f"""
{'─'*62}
  Risk Summary:  {color(f"HIGH: {rs.get('HIGH',0)}", 'HIGH')}  "
              f"{color(f"MEDIUM: {rs.get('MEDIUM',0)}", 'MEDIUM')}  "
              f"{color(f"LOW: {rs.get('LOW',0)}", 'LOW')}
{'═'*62}
""")

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="TCP Port Scanner — pendatkill",
        epilog="""Presets: top20, top50, web, db, infra
Examples:
  python port_scanner.py -H 192.168.1.1 -p top20
  python port_scanner.py -H example.com -p 1-1024 --threads 200
  python port_scanner.py -H 10.0.0.1 -p 80,443,8080 --json"""
    )
    parser.add_argument("-H","--host",     required=True)
    parser.add_argument("-p","--ports",    default="top20",
                        help="Ports: '80,443', '1-1024', or preset (top20/top50/web/db/infra)")
    parser.add_argument("--timeout",       type=float, default=1.0)
    parser.add_argument("--threads",       type=int,   default=100)
    parser.add_argument("--no-banners",    action="store_true")
    parser.add_argument("--json",          action="store_true")
    parser.add_argument("-o","--output",   help="Save JSON to file")

    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)
    except Exception as e:
        print(f"[✗] Invalid port specification: {e}")
        sys.exit(1)

    print(f"[pendatkill] Scanning {args.host} — {len(ports)} ports...")
    data = scan(args.host, ports, args.timeout, args.threads, not args.no_banners)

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
