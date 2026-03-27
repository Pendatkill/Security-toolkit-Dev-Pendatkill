#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          HARDCODED SECRETS SCANNER                   ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical security auditing          ║
╚══════════════════════════════════════════════════════╝

Scans source code files and directories for hardcoded secrets:
API keys, passwords, tokens, private keys, connection strings.
For authorized use on code you own or have permission to audit.
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

# ── Secret patterns ───────────────────────────────────────────────────────────

PATTERNS = [
    # Generic high-entropy strings on key-like variable names
    ("Generic API Key",        "HIGH",   r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']([A-Za-z0-9\-_]{20,})["\']'),
    ("Generic Secret/Token",   "HIGH",   r'(?i)(secret|token|passwd|password|pwd|auth)\s*[=:]\s*["\']([^"\']{8,})["\']'),
    ("AWS Access Key ID",      "CRITICAL",r'AKIA[0-9A-Z]{16}'),
    ("AWS Secret Access Key",  "CRITICAL",r'(?i)aws[_-]?secret[_-]?access[_-]?key\s*[=:]\s*["\']([A-Za-z0-9/+=]{40})["\']'),
    ("GitHub Token",           "CRITICAL",r'ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}'),
    ("Google API Key",         "HIGH",   r'AIza[0-9A-Za-z\-_]{35}'),
    ("Stripe Secret Key",      "CRITICAL",r'sk_live_[0-9a-zA-Z]{24,}'),
    ("Stripe Publishable Key", "MEDIUM", r'pk_live_[0-9a-zA-Z]{24,}'),
    ("Slack Bot Token",        "HIGH",   r'xoxb-[0-9]{11}-[0-9]{11}-[A-Za-z0-9]{24}'),
    ("Slack Webhook",          "HIGH",   r'https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+'),
    ("Twilio Key",             "HIGH",   r'SK[0-9a-fA-F]{32}'),
    ("JWT Token",              "MEDIUM", r'eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*'),
    ("RSA Private Key",        "CRITICAL",r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----'),
    ("PEM Certificate",        "MEDIUM", r'-----BEGIN CERTIFICATE-----'),
    ("Private Key File Ref",   "HIGH",   r'(?i)(private[_-]?key|id_rsa|\.pem)\s*[=:]\s*["\']([^"\']+)["\']'),
    ("DB Connection String",   "CRITICAL",r'(?i)(mysql|postgresql|mongodb|redis|mssql):\/\/[^:]+:[^@]+@[^\s"\']+'),
    ("Basic Auth in URL",      "HIGH",   r'https?://[^:]+:[^@]+@[^\s"\']+'),
    ("Hardcoded Password var", "HIGH",   r'(?i)(password|passwd|pwd)\s*=\s*["\'](?!.*\{)[^"\']{6,}["\']'),
    ("SSH DSA Key",            "CRITICAL",r'-----BEGIN DSA PRIVATE KEY-----'),
    ("SendGrid Key",           "HIGH",   r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}'),
    ("Mailgun Key",            "HIGH",   r'key-[0-9a-zA-Z]{32}'),
    ("Heroku API Key",         "HIGH",   r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'),
    ("NPM Token",              "HIGH",   r'npm_[A-Za-z0-9]{36}'),
    ("Cloudinary URL",         "HIGH",   r'cloudinary://[0-9]+:[A-Za-z0-9_\-]+@[a-z]+'),
    ("Telegram Bot Token",     "HIGH",   r'[0-9]{8,10}:[A-Za-z0-9_\-]{35}'),
]

# File extensions to scan
SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php",
    ".cs", ".cpp", ".c", ".h", ".env", ".yaml", ".yml", ".json", ".xml",
    ".toml", ".ini", ".cfg", ".conf", ".sh", ".bash", ".zsh", ".tf",
    ".properties", ".gradle", ".config", ".plist"
}

# Paths to always skip
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env",
    ".tox", "dist", "build", ".idea", ".vscode", "vendor", "bower_components"
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_COLOR = {
    "CRITICAL": "\033[95m",
    "HIGH":     "\033[91m",
    "MEDIUM":   "\033[93m",
    "LOW":      "\033[94m",
    "OK":       "\033[92m",
    "RESET":    "\033[0m"
}

def color(text, level):
    return f"{SEVERITY_COLOR.get(level,'')}{text}{SEVERITY_COLOR['RESET']}"

# ── Scanner ───────────────────────────────────────────────────────────────────

def mask(value: str) -> str:
    """Mask sensitive values in output."""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]

def scan_content(content: str, filepath: str) -> list:
    findings = []
    lines = content.splitlines()
    for pattern_name, severity, pattern in PATTERNS:
        for match in re.finditer(pattern, content, re.MULTILINE):
            # Find line number
            line_no = content[:match.start()].count("\n") + 1
            line_content = lines[line_no - 1].strip() if line_no <= len(lines) else ""
            # Mask the matched value
            matched = match.group(0)
            masked = mask(matched)
            findings.append({
                "file":     filepath,
                "line":     line_no,
                "type":     pattern_name,
                "severity": severity,
                "match":    masked,
                "context":  line_content[:120]
            })
    return findings

def scan_file(path: Path) -> list:
    if path.suffix.lower() not in SCAN_EXTENSIONS:
        return []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
        return scan_content(content, str(path))
    except (PermissionError, OSError):
        return []

def scan_path(target: str, max_size_mb: float = 5.0) -> dict:
    path = Path(target).resolve()
    all_findings = []
    files_scanned = 0
    files_skipped = 0

    if path.is_file():
        all_findings = scan_file(path)
        files_scanned = 1
    elif path.is_dir():
        for root, dirs, files in os.walk(path):
            # Prune skip dirs
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fname in files:
                fp = Path(root) / fname
                if fp.stat().st_size > max_size_mb * 1024 * 1024:
                    files_skipped += 1
                    continue
                findings = scan_file(fp)
                all_findings.extend(findings)
                files_scanned += 1
    else:
        return {"error": f"Path not found: {target}"}

    # Deduplicate by (file, line, type)
    seen = set()
    unique = []
    for f in all_findings:
        key = (f["file"], f["line"], f["type"])
        if key not in seen:
            seen.add(key)
            unique.append(f)

    # Sort by severity then file
    unique.sort(key=lambda x: (SEVERITY_ORDER.get(x["severity"], 9), x["file"], x["line"]))

    counts = {}
    for f in unique:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    return {
        "developer":     "pendatkill",
        "target":        str(path),
        "timestamp":     datetime.now().isoformat(),
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "total_findings": len(unique),
        "severity_counts": counts,
        "findings":       unique
    }

# ── Output ────────────────────────────────────────────────────────────────────

def print_report(data: dict):
    if "error" in data:
        print(color(f"\n[✗] {data['error']}", "HIGH"))
        return

    print(f"""
{'═'*62}
  HARDCODED SECRETS SCANNER — pendatkill
  Target  : {data['target']}
  Date    : {data['timestamp'][:19]}
  Scanned : {data['files_scanned']} files  |  Skipped: {data['files_skipped']}
{'═'*62}""")

    if not data["findings"]:
        print(f"\n  {color('✅  No secrets found!', 'OK')}\n")
    else:
        total = data['total_findings']
        print(f"\n  {color(f'⚠  {total} potential secret(s) found!', 'HIGH')}\n")
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            group = [f for f in data["findings"] if f["severity"] == sev]
            if not group:
                continue
            print(f"  ── {color(sev, sev)} ({len(group)}) ──────────────────────────────────\n")
            for f in group:
                print(f"    📄 {f['file']}:{f['line']}")
                print(f"       Type   : {f['type']}")
                print(f"       Match  : {color(f['match'], sev)}")
                print(f"       Context: {f['context'][:100]}")
                print()

    sc = data["severity_counts"]
    print(f"── Summary ────────────────────────────────────────────────────")
    print(f"  {color('CRITICAL', 'CRITICAL')}: {sc.get('CRITICAL',0)}  |  "
          f"{color('HIGH', 'HIGH')}: {sc.get('HIGH',0)}  |  "
          f"{color('MEDIUM', 'MEDIUM')}: {sc.get('MEDIUM',0)}  |  "
          f"{color('LOW', 'LOW')}: {sc.get('LOW',0)}")
    print(f"{'═'*62}\n")

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Hardcoded Secrets Scanner — pendatkill",
        epilog="Examples:\n  python secret_scanner.py -t ./myproject\n  python secret_scanner.py -t app.py --json -o findings.json"
    )
    parser.add_argument("-t", "--target",  required=True, help="File or directory to scan")
    parser.add_argument("--max-size",      type=float, default=5.0, help="Max file size to scan in MB (default: 5)")
    parser.add_argument("--json",          action="store_true", help="Output as JSON")
    parser.add_argument("-o", "--output",  help="Save results to JSON file")

    args = parser.parse_args()
    data = scan_path(args.target, args.max_size)

    if args.json or args.output:
        out = json.dumps(data, indent=2, ensure_ascii=False)
        if args.output:
            with open(args.output,"w") as f: f.write(out)
            print(f"[✓] Results saved to {args.output}")
        if args.json:
            print(out)
    else:
        print_report(data)

if __name__ == "__main__":
    main()
