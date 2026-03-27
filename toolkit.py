#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║   ETHICAL SECURITY TOOLKIT — UNIFIED LAUNCHER               ║
║   Developer : pendatkill                                     ║
║   Purpose   : Orchestrated ethical security assessments      ║
╚══════════════════════════════════════════════════════════════╝

Central launcher for all toolkit modules. Run individual tools
or launch a full-scope assessment that chains multiple scanners
and generates a consolidated HTML report.

For authorized use only. Always obtain written permission.
"""

import argparse
import json
import os
import sys
import subprocess
from datetime import datetime
from pathlib import Path

__version__ = "1.1.0"
__author__  = "pendatkill"
BASE        = Path(__file__).parent

# ── Tool registry ─────────────────────────────────────────────────────────────

TOOLS = {
    "http-headers": {
        "module": BASE / "http-header-analyzer"  / "http_header_analyzer.py",
        "desc":   "HTTP security header analysis",
        "args":   lambda t: ["-u", t],
        "category": "web",
    },
    "tls": {
        "module": BASE / "tls-analyzer"  / "tls_analyzer.py",
        "desc":   "TLS/SSL certificate audit",
        "args":   lambda t: ["-H", t],
        "category": "web",
    },
    "cors": {
        "module": BASE / "cors-tester" / "cors_tester.py",
        "desc":   "CORS misconfiguration test",
        "args":   lambda t: ["-u", t],
        "category": "web",
    },
    "waf": {
        "module": BASE / "waf-detector" / "waf_detector.py",
        "desc":   "WAF fingerprinting",
        "args":   lambda t: ["-u", t],
        "category": "web",
    },
    "endpoints": {
        "module": BASE / "endpoint-mapper" / "endpoint_mapper.py",
        "desc":   "Sensitive endpoint discovery",
        "args":   lambda t: ["-u", t],
        "category": "web",
    },
    "ports": {
        "module": BASE / "port-scanner" / "port_scanner.py",
        "desc":   "TCP port scan",
        "args":   lambda t: ["-H", t, "-p", "top50"],
        "category": "network",
    },
    "vulns": {
        "module": BASE / "vuln-scanner" / "vuln_scanner.py",
        "desc":   "Vulnerability detection (banner + CVE)",
        "args":   lambda t: ["-H", t],
        "category": "network",
    },
    "osint": {
        "module": BASE / "domain-osint" / "domain_osint.py",
        "desc":   "Passive domain OSINT",
        "args":   lambda t: ["-d", t],
        "category": "recon",
    },
    "subdomains": {
        "module": BASE / "subdomain-takeover" / "subdomain_takeover.py",
        "desc":   "Subdomain takeover check",
        "args":   lambda t: ["-d", t],
        "category": "recon",
    },
    "secrets": {
        "module": BASE / "secret-scanner" / "secret_scanner.py",
        "desc":   "Hardcoded secrets scan (for local paths)",
        "args":   lambda t: ["-t", t],
        "category": "code",
    },
    "jwt": {
        "module": BASE / "jwt-analyzer" / "jwt_analyzer.py",
        "desc":   "JWT token analysis",
        "args":   lambda t: ["-t", t],
        "category": "auth",
    },
    "hashes": {
        "module": BASE / "hash-identifier" / "hash_identifier.py",
        "desc":   "Hash identification",
        "args":   lambda t: ["-i", t],
        "category": "crypto",
    },
    "password": {
        "module": BASE / "password-auditor" / "password_auditor.py",
        "desc":   "Password policy audit",
        "args":   lambda t: ["-p", t],
        "category": "auth",
    },
    "report": {
        "module": BASE / "audit-report-generator" / "audit_report_generator.py",
        "desc":   "Generate HTML audit report from JSON",
        "args":   lambda t: ["-i", t],
        "category": "reporting",
    },
}

# ── Assessment profiles ───────────────────────────────────────────────────────

PROFILES = {
    "web-full": {
        "desc":  "Complete web application audit",
        "tools": ["waf","http-headers","tls","cors","endpoints"],
    },
    "network": {
        "desc":  "Network-level audit",
        "tools": ["ports","vulns"],
    },
    "recon": {
        "desc":  "Passive reconnaissance",
        "tools": ["osint","subdomains"],
    },
    "full": {
        "desc":  "Full-scope assessment (all web + network + recon)",
        "tools": ["waf","http-headers","tls","cors","endpoints","ports","vulns","osint","subdomains"],
    },
}

# ── Colors ────────────────────────────────────────────────────────────────────

C = {
    "cyan":   "\033[96m", "green":  "\033[92m", "yellow": "\033[93m",
    "red":    "\033[91m", "purple": "\033[95m", "bold":   "\033[1m",
    "reset":  "\033[0m",
}
def c(text, key): return f"{C.get(key,'')}{text}{C['reset']}"

# ── Runner ────────────────────────────────────────────────────────────────────

def run_tool(name: str, target: str, extra_args: list = None,
             json_output: bool = False, output_file: str = None) -> int:
    tool = TOOLS.get(name)
    if not tool:
        print(f"  [✗] Unknown tool: {name}")
        return 1

    cmd = [sys.executable, str(tool["module"])] + tool["args"](target)
    if extra_args:
        cmd += extra_args
    if json_output and output_file:
        cmd += ["--json", "-o", output_file]
    elif json_output:
        cmd += ["--json"]
    elif output_file:
        cmd += ["-o", output_file]

    print(f"\n  {c('▶', 'cyan')} {c(name, 'bold')}: {tool['desc']}")
    print(f"  {c('─'*56, 'cyan')}")

    result = subprocess.run(cmd, capture_output=False)
    return result.returncode

def run_profile(profile_name: str, target: str, output_dir: str = None) -> dict:
    profile = PROFILES.get(profile_name)
    if not profile:
        print(f"[✗] Unknown profile: {profile_name}")
        sys.exit(1)

    print(f"""
{c('╔══════════════════════════════════════════════════════════╗','cyan')}
{c('║','cyan')}  {c('ETHICAL SECURITY TOOLKIT — pendatkill', 'bold')}                   {c('║','cyan')}
{c('║','cyan')}  Profile : {c(profile['desc'], 'yellow'):<51}{c('║','cyan')}
{c('║','cyan')}  Target  : {target:<51}{c('║','cyan')}
{c('║','cyan')}  Tools   : {len(profile['tools'])} modules                                     {c('║','cyan')}
{c('╚══════════════════════════════════════════════════════════╝','cyan')}
""")

    results    = {}
    json_files = {}
    start      = datetime.now()

    for tool_name in profile["tools"]:
        out_file = None
        if output_dir:
            Path(output_dir).mkdir(parents=True, exist_ok=True)
            out_file = str(Path(output_dir) / f"{tool_name}.json")

        ret = run_tool(tool_name, target, json_output=bool(output_dir),
                       output_file=out_file)
        results[tool_name] = "✅" if ret == 0 else "❌"
        if out_file and Path(out_file).exists():
            json_files[tool_name] = out_file

    elapsed = (datetime.now() - start).total_seconds()

    # Summary
    print(f"\n{c('─'*60,'cyan')}")
    print(f"  {c('Assessment Complete', 'bold')} — {elapsed:.1f}s")
    for tool_name, status in results.items():
        print(f"    {status}  {tool_name}")

    # Auto-generate report
    if output_dir and json_files:
        print(f"\n  {c('▶','cyan')} Generating consolidated report...")
        _generate_consolidated_report(target, profile_name, json_files, output_dir)

    print(f"{c('═'*60,'cyan')}\n")
    return results

def _generate_consolidated_report(target: str, profile: str,
                                   json_files: dict, output_dir: str):
    sys.path.insert(0, str(BASE / "audit-report-generator"))
    try:
        import audit_report_generator as ar
    except ImportError:
        return

    all_findings = []
    for tool_name, path in json_files.items():
        try:
            report = ar.from_json_file(path)
            all_findings.extend(report.get("findings",[]))
        except Exception:
            pass

    if not all_findings:
        return

    consolidated = {
        "meta": {
            "target":         target,
            "analyst":        __author__,
            "date":           datetime.now().strftime("%Y-%m-%d"),
            "tool":           f"ethical-security-toolkit (profile: {profile})",
            "scope":          f"Automated assessment — {profile} profile",
            "classification": "CONFIDENTIAL",
        },
        "summary": {
            "executive_summary": (
                f"Automated {profile} assessment of {target} completed on "
                f"{datetime.now().strftime('%Y-%m-%d')}. "
                f"A total of {len(all_findings)} findings were identified across "
                f"{len(json_files)} scan modules. Review each finding and apply "
                f"remediations in order of severity."
            )
        },
        "findings": all_findings,
    }

    html = ar.build_html(consolidated)
    report_path = Path(output_dir) / "consolidated_report.html"
    report_path.write_text(html, encoding="utf-8")
    print(f"  {c('✅','green')} Report: {report_path}")

# ── CLI ───────────────────────────────────────────────────────────────────────

BANNER = f"""
{c('╔══════════════════════════════════════════════════════════╗','cyan')}
{c('║','cyan')}   {c('ETHICAL SECURITY TOOLKIT  v' + __version__, 'bold')}                          {c('║','cyan')}
{c('║','cyan')}   {c('Developer: pendatkill', 'cyan')}                                   {c('║','cyan')}
{c('║','cyan')}   {c('For authorized use only', 'yellow')}                                {c('║','cyan')}
{c('╚══════════════════════════════════════════════════════════╝','cyan')}
"""

def main():
    parser = argparse.ArgumentParser(
        description="Ethical Security Toolkit — unified launcher (pendatkill)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
TOOLS:
{"".join(f"  {name:<16} {info['desc']}{chr(10)}" for name, info in TOOLS.items())}
PROFILES:
{"".join(f"  {name:<16} {info['desc']}{chr(10)}" for name, info in PROFILES.items())}
EXAMPLES:
  toolkit.py --tool http-headers --target https://example.com
  toolkit.py --tool tls --target example.com
  toolkit.py --profile web-full --target https://example.com --out ./results/
  toolkit.py --profile full --target example.com --out ./results/ --report
  toolkit.py --list
"""
    )
    parser.add_argument("--tool",    choices=list(TOOLS.keys()), help="Run a single tool")
    parser.add_argument("--profile", choices=list(PROFILES.keys()), help="Run an assessment profile")
    parser.add_argument("--target",  help="Target (URL, hostname, IP, file path, or token)")
    parser.add_argument("--out",     help="Output directory for JSON results + report")
    parser.add_argument("--list",    action="store_true", help="List all available tools and profiles")
    parser.add_argument("--version", action="store_true")
    args = parser.parse_args()

    if args.version:
        print(f"ethical-security-toolkit v{__version__} — pendatkill")
        return

    if args.list:
        print(BANNER)
        print(c("  TOOLS", "bold"))
        for cat in set(t["category"] for t in TOOLS.values()):
            print(f"\n    {c(cat.upper(), 'cyan')}")
            for name, info in TOOLS.items():
                if info["category"] == cat:
                    print(f"      {c(name,'bold'):<20} {info['desc']}")
        print(f"\n  {c('PROFILES', 'bold')}")
        for name, info in PROFILES.items():
            tools_str = ", ".join(info["tools"])
            print(f"    {c(name,'bold'):<16} {info['desc']}")
            print(f"    {'':16} Tools: {tools_str}")
        print()
        return

    if not args.target and not args.list:
        parser.print_help()
        sys.exit(0)

    print(BANNER)

    if args.tool:
        run_tool(args.tool, args.target, output_file=args.out)
    elif args.profile:
        run_profile(args.profile, args.target, args.out)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
