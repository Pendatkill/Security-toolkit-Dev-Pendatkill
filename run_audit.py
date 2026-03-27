#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════╗
║   RUN_AUDIT — pendatkill ethical-security-toolkit        ║
║   Lanza todos los módulos en secuencia y genera reporte  ║
╚══════════════════════════════════════════════════════════╝

Uso:
    python -X utf8 run_audit.py --target https://www.airzonecontrol.com
    python -X utf8 run_audit.py --target example.com --profile web
    python -X utf8 run_audit.py --target example.com --profile full
"""

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

__author__ = "pendatkill"

BASE = Path(__file__).parent
RESULTS_DIR = BASE / "results"

PROFILES = {
    "web": [
        ("waf",          ["waf-detector/waf_detector.py",          "-u", "{url}", "--json", "-o", "{out}/waf.json"]),
        ("http-headers", ["http-header-analyzer/http_header_analyzer.py", "-u", "{url}", "--json", "-o", "{out}/http-headers.json"]),
        ("tls",          ["tls-analyzer/tls_analyzer.py",          "-H", "{host}", "--json", "-o", "{out}/tls.json"]),
        ("cors",         ["cors-tester/cors_tester.py",            "-u", "{url}", "--json", "-o", "{out}/cors.json"]),
        ("endpoints",    ["endpoint-mapper/endpoint_mapper.py",    "-u", "{url}", "--json", "-o", "{out}/endpoints.json"]),
    ],
    "recon": [
        ("osint",      ["domain-osint/domain_osint.py",          "-d", "{domain}", "--json", "-o", "{out}/osint.json"]),
        ("subdomains", ["subdomain-takeover/subdomain_takeover.py", "-d", "{domain}", "--json", "-o", "{out}/subdomains.json"]),
    ],
    "network": [
        ("ports", ["port-scanner/port_scanner.py", "-H", "{host}", "-p", "top20", "--json", "-o", "{out}/ports.json"]),
        ("vulns", ["vuln-scanner/vuln_scanner.py",  "-H", "{host}", "-p", "top20", "--json", "-o", "{out}/vulns.json"]),
    ],
}
PROFILES["full"] = PROFILES["web"] + PROFILES["recon"] + PROFILES["network"]


def parse_target(raw: str):
    """Return (url, host, domain) from a target string."""
    target = raw.strip().rstrip("/")
    if not target.startswith("http"):
        target = "https://" + target
    from urllib.parse import urlparse
    p = urlparse(target)
    host   = p.netloc or p.path
    domain = host.lstrip("www.")
    url    = target
    return url, host, domain


def run_module(name, args_template, url, host, domain, out_dir):
    """Run one toolkit module. Returns (ok, findings_count, error_msg)."""
    out_dir_str = str(out_dir).replace("\\", "/")
    args = [
        a.replace("{url}", url)
         .replace("{host}", host)
         .replace("{domain}", domain)
         .replace("{out}", out_dir_str)
        for a in args_template
    ]
    script = BASE / args[0]
    cmd = [sys.executable, "-X", "utf8", str(script)] + args[1:]

    print(f"  ▶  {name:<16}", end="", flush=True)
    t0 = time.time()
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=120,
            env={**os.environ, "PYTHONUTF8": "1"},
        )
        elapsed = time.time() - t0
        # Find the output JSON
        out_file = None
        for a in args:
            if a.endswith(".json"):
                out_file = Path(a)
                break

        findings = 0
        error_msg = None
        if out_file and out_file.exists():
            try:
                data = json.loads(out_file.read_text(encoding="utf-8", errors="replace"))
                if "error" in data and len(data) == 1:
                    error_msg = data["error"]
                else:
                    # Count findings across common output shapes
                    for key in ("findings", "results", "headers", "issues", "open_ports"):
                        if key in data and isinstance(data[key], list):
                            findings = len(data[key])
                            break
            except Exception as e:
                error_msg = f"JSON parse error: {e}"
        else:
            stderr = result.stderr.decode("utf-8", errors="replace")
            error_msg = stderr.strip()[:120] if stderr.strip() else "No output file"

        if error_msg:
            print(f"  ERROR ({elapsed:.1f}s) — {error_msg[:80]}")
            return False, 0, error_msg
        else:
            print(f"  OK    ({elapsed:.1f}s) — {findings} findings")
            return True, findings, None

    except subprocess.TimeoutExpired:
        print(f"  TIMEOUT (>120s)")
        return False, 0, "Timeout"
    except Exception as e:
        print(f"  EXCEPTION — {e}")
        return False, 0, str(e)


def collect_findings(out_dir: Path) -> list:
    """Merge all findings from JSON files in out_dir."""
    all_findings = []
    for jf in sorted(out_dir.glob("*.json")):
        if jf.name == "combined.json":
            continue
        try:
            data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
            if "error" in data and len(data) == 1:
                continue
            # Pull findings from each known shape
            for key in ("findings", "results", "issues"):
                if key in data and isinstance(data[key], list):
                    for f in data[key]:
                        if isinstance(f, dict):
                            f.setdefault("source_tool", jf.stem)
                            all_findings.append(f)
        except Exception:
            pass
    return all_findings


def generate_html_report(target, out_dir, summary, start_time, elapsed_total):
    """Write a self-contained HTML audit report."""
    findings = collect_findings(out_dir)
    date_str = start_time.strftime("%Y-%m-%d %H:%M:%S")

    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda f: severity_order.get(f.get("severity","INFO"), 5))

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = f.get("severity", "INFO").upper()
        if sev in counts:
            counts[sev] += 1

    sev_colors = {
        "CRITICAL": "#dc2626", "HIGH": "#ea580c",
        "MEDIUM":   "#d97706", "LOW":  "#16a34a", "INFO": "#2563eb"
    }

    def badge(sev):
        c = sev_colors.get(sev, "#6b7280")
        return f'<span style="background:{c};color:#fff;padding:2px 8px;border-radius:4px;font-size:0.75rem;font-weight:700">{sev}</span>'

    def finding_row(f):
        sev  = f.get("severity", "INFO").upper()
        tool = f.get("source_tool", f.get("tool",""))
        desc = f.get("description", f.get("desc", f.get("message", str(f)[:120])))
        rem  = f.get("remediation", f.get("recommendation", ""))
        host = f.get("host", f.get("url", f.get("path", "")))
        return f"""
        <tr>
          <td style="padding:10px 6px">{badge(sev)}</td>
          <td style="padding:10px 6px;font-size:0.8rem;color:#64748b">{tool}</td>
          <td style="padding:10px 6px;font-weight:500">{desc[:200]}</td>
          <td style="padding:10px 6px;font-size:0.8rem;color:#64748b">{host[:80]}</td>
          <td style="padding:10px 6px;font-size:0.8rem">{rem[:150]}</td>
        </tr>"""

    rows_html = "\n".join(finding_row(f) for f in findings) if findings else \
        '<tr><td colspan="5" style="padding:20px;text-align:center;color:#64748b">No findings detected</td></tr>'

    module_rows = ""
    for name, ok, count, err in summary:
        status_html = '<span style="color:#16a34a;font-weight:700">✓ OK</span>' if ok else \
                      f'<span style="color:#dc2626;font-weight:700">✗ ERROR</span>'
        err_html = f'<span style="font-size:0.75rem;color:#94a3b8">{(err or "")[:80]}</span>'
        module_rows += f"""
        <tr>
          <td style="padding:8px 12px;font-weight:500">{name}</td>
          <td style="padding:8px 12px">{status_html}</td>
          <td style="padding:8px 12px;text-align:center">{count if ok else "—"}</td>
          <td style="padding:8px 12px">{err_html}</td>
        </tr>"""

    bar_items = ""
    total = max(sum(counts.values()), 1)
    for sev, cnt in counts.items():
        if cnt == 0:
            continue
        w = max(int(cnt / total * 300), 16)
        c = sev_colors[sev]
        bar_items += f'<div style="display:flex;align-items:center;gap:8px;margin:4px 0">' \
                     f'<span style="width:70px;font-size:0.8rem;font-weight:600;color:{c}">{sev}</span>' \
                     f'<div style="width:{w}px;height:18px;background:{c};border-radius:3px"></div>' \
                     f'<span style="font-size:0.85rem;font-weight:700">{cnt}</span></div>'

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Audit Report — {target}</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#f8fafc;color:#1e293b}}
    .header{{background:linear-gradient(135deg,#1e293b 0%,#334155 100%);color:#fff;padding:32px 48px}}
    .header h1{{font-size:1.6rem;font-weight:700;margin-bottom:4px}}
    .header .sub{{color:#94a3b8;font-size:0.9rem}}
    .badge-red{{background:#dc2626;color:#fff;padding:2px 10px;border-radius:20px;font-size:0.75rem;font-weight:700}}
    .container{{max-width:1100px;margin:0 auto;padding:24px 24px}}
    .card{{background:#fff;border-radius:10px;box-shadow:0 1px 4px rgba(0,0,0,.08);padding:24px;margin-bottom:20px}}
    .card h2{{font-size:1rem;font-weight:700;color:#334155;margin-bottom:16px;border-bottom:1px solid #e2e8f0;padding-bottom:8px}}
    table{{width:100%;border-collapse:collapse}}
    th{{text-align:left;padding:8px 6px;font-size:0.75rem;text-transform:uppercase;letter-spacing:.04em;color:#94a3b8;border-bottom:2px solid #e2e8f0}}
    tr:hover{{background:#f8fafc}}
    .meta{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px;margin-bottom:20px}}
    .meta-item{{background:#fff;border-radius:8px;padding:16px;box-shadow:0 1px 3px rgba(0,0,0,.06);text-align:center}}
    .meta-item .val{{font-size:2rem;font-weight:800;line-height:1}}
    .meta-item .lbl{{font-size:0.75rem;color:#94a3b8;margin-top:4px}}
    .footer{{text-align:center;padding:20px;color:#94a3b8;font-size:0.8rem}}
  </style>
</head>
<body>
<div class="header">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
    <div>
      <div style="color:#94a3b8;font-size:0.75rem;text-transform:uppercase;letter-spacing:.08em;margin-bottom:4px">
        pendatkill / ethical-security-toolkit
      </div>
      <h1>Security Audit Report</h1>
      <div class="sub">Target: <strong style="color:#fff">{target}</strong> &nbsp;|&nbsp; {date_str} &nbsp;|&nbsp; {elapsed_total:.0f}s</div>
    </div>
    <div style="text-align:right">
      <div style="font-size:2.5rem;font-weight:800">{sum(counts.values())}</div>
      <div style="color:#94a3b8;font-size:0.8rem">Total Findings</div>
    </div>
  </div>
</div>

<div class="container">

  <!-- Severity summary -->
  <div class="meta">
    <div class="meta-item"><div class="val" style="color:#dc2626">{counts["CRITICAL"]}</div><div class="lbl">CRITICAL</div></div>
    <div class="meta-item"><div class="val" style="color:#ea580c">{counts["HIGH"]}</div><div class="lbl">HIGH</div></div>
    <div class="meta-item"><div class="val" style="color:#d97706">{counts["MEDIUM"]}</div><div class="lbl">MEDIUM</div></div>
    <div class="meta-item"><div class="val" style="color:#16a34a">{counts["LOW"]}</div><div class="lbl">LOW</div></div>
    <div class="meta-item"><div class="val" style="color:#2563eb">{counts["INFO"]}</div><div class="lbl">INFO</div></div>
  </div>

  <!-- Severity bar chart -->
  <div class="card">
    <h2>Severity Distribution</h2>
    {bar_items if bar_items else '<p style="color:#94a3b8;font-size:0.9rem">No findings to chart</p>'}
  </div>

  <!-- Module status -->
  <div class="card">
    <h2>Module Execution Summary</h2>
    <table>
      <thead><tr><th>Module</th><th>Status</th><th style="text-align:center">Findings</th><th>Notes</th></tr></thead>
      <tbody>{module_rows}</tbody>
    </table>
  </div>

  <!-- All findings -->
  <div class="card">
    <h2>Findings ({len(findings)})</h2>
    <table>
      <thead><tr><th>Severity</th><th>Module</th><th>Description</th><th>Target / Path</th><th>Remediation</th></tr></thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>

</div>
<div class="footer">
  Generated by <strong>pendatkill / ethical-security-toolkit</strong> &mdash;
  For authorized security assessments only.
</div>
</body>
</html>"""

    out_path = out_dir / f"reporte_{target.replace('https://','').replace('http://','').replace('/','_').replace('.','_')}.html"
    out_path.write_text(html, encoding="utf-8")
    return out_path


def main():
    ap = argparse.ArgumentParser(description="pendatkill — Run full ethical audit")
    ap.add_argument("--target",  required=True, help="Target URL, hostname, or domain")
    ap.add_argument("--profile", default="full",
                    choices=["web","recon","network","full"],
                    help="Assessment profile (default: full)")
    ap.add_argument("--out",     help="Output directory (default: results/<target>)")
    args = ap.parse_args()

    url, host, domain = parse_target(args.target)
    safe_name = host.replace(".", "_").replace(":", "_")
    out_dir   = Path(args.out) if args.out else RESULTS_DIR / safe_name
    out_dir.mkdir(parents=True, exist_ok=True)

    start_time = datetime.now()
    modules    = PROFILES[args.profile]

    print(f"""
╔══════════════════════════════════════════════════════════╗
║   pendatkill / ethical-security-toolkit                  ║
║   AUDIT RUNNER                                           ║
╚══════════════════════════════════════════════════════════╝
  Target  : {url}
  Host    : {host}
  Domain  : {domain}
  Profile : {args.profile} ({len(modules)} modules)
  Output  : {out_dir}
  Started : {start_time.strftime("%Y-%m-%d %H:%M:%S")}
{'─'*58}
""")

    summary = []
    for name, tpl in modules:
        ok, count, err = run_module(name, tpl, url, host, domain, out_dir)
        summary.append((name, ok, count, err))

    elapsed = (datetime.now() - start_time).total_seconds()

    print(f"\n{'─'*58}")
    print(f"  Generating HTML report...")
    report_path = generate_html_report(host, out_dir, summary, start_time, elapsed)
    print(f"  Report saved: {report_path}")

    ok_count  = sum(1 for _, ok, _, _ in summary if ok)
    err_count = len(summary) - ok_count
    print(f"""
{'═'*58}
  AUDIT COMPLETE — {elapsed:.1f}s
  Modules: {ok_count} OK  |  {err_count} failed
  Report : {report_path}
{'═'*58}
""")


if __name__ == "__main__":
    main()
