#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║        AUDIT REPORT GENERATOR                        ║
║        Developer: pendatkill                         ║
║        Purpose: Ethical security auditing            ║
╚══════════════════════════════════════════════════════╝

Generates professional HTML audit reports from JSON findings
produced by any tool in the ethical-security-toolkit.
For authorized use only.
"""

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path

__version__ = "1.0.0"
__author__  = "pendatkill"

# ── CVSS Severity mapping ─────────────────────────────────────────────────────

SEVERITY_META = {
    "CRITICAL": {"color": "#7c3aed", "bg": "#f3e8ff", "badge": "#7c3aed", "score_range": "9.0–10.0"},
    "HIGH":     {"color": "#dc2626", "bg": "#fef2f2", "badge": "#dc2626", "score_range": "7.0–8.9"},
    "MEDIUM":   {"color": "#d97706", "bg": "#fffbeb", "badge": "#d97706", "score_range": "4.0–6.9"},
    "LOW":      {"color": "#2563eb", "bg": "#eff6ff", "badge": "#2563eb", "score_range": "0.1–3.9"},
    "INFO":     {"color": "#6b7280", "bg": "#f9fafb", "badge": "#6b7280", "score_range": "0.0"},
}

# ── HTML Template ─────────────────────────────────────────────────────────────

def build_html(report: dict) -> str:
    meta    = report.get("meta", {})
    summary = report.get("summary", {})
    findings = report.get("findings", [])
    target  = meta.get("target", "Unknown Target")
    analyst = meta.get("analyst", __author__)
    date    = meta.get("date", datetime.now().strftime("%Y-%m-%d"))
    scope   = meta.get("scope", "Full assessment")
    tool    = meta.get("tool", "ethical-security-toolkit")
    classification = meta.get("classification", "CONFIDENTIAL")

    total = len(findings)
    counts = {}
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        counts[sev] = sum(1 for f in findings if f.get("severity","").upper() == sev)

    # Sort findings: CRITICAL first
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_findings = sorted(findings, key=lambda x: order.get(x.get("severity","INFO").upper(), 9))

    finding_cards = ""
    for i, f in enumerate(sorted_findings, 1):
        sev     = f.get("severity", "INFO").upper()
        sm      = SEVERITY_META.get(sev, SEVERITY_META["INFO"])
        title   = f.get("title", f.get("type", f"Finding #{i}"))
        desc    = f.get("description", f.get("context", "No description provided."))
        rec     = f.get("recommendation", f.get("recommended", "Review and remediate according to security best practices."))
        loc     = f.get("location", f.get("file", f.get("host", f.get("url", "N/A"))))
        ref     = f.get("reference", "")
        cvss    = f.get("cvss", sm["score_range"])

        ref_html = f'<a href="{ref}" target="_blank" style="color:#6366f1;font-size:0.82rem;">{ref}</a>' if ref else "—"

        finding_cards += f"""
        <div class="finding-card" style="border-left:4px solid {sm['color']}; background:{sm['bg']};">
          <div class="finding-header">
            <span class="finding-num">#{i:02d}</span>
            <span class="badge" style="background:{sm['badge']};">{sev}</span>
            <span class="finding-title">{title}</span>
          </div>
          <div class="finding-body">
            <div class="finding-row"><span class="label">Location</span><code>{loc}</code></div>
            <div class="finding-row"><span class="label">CVSS Range</span><span>{cvss}</span></div>
            <div class="finding-row"><span class="label">Description</span><p>{desc}</p></div>
            <div class="finding-row"><span class="label">Recommendation</span><p class="rec">{rec}</p></div>
            <div class="finding-row"><span class="label">Reference</span>{ref_html}</div>
          </div>
        </div>"""

    bar_data = ""
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        c = counts[sev]
        if c == 0 or total == 0:
            continue
        pct = round(c / total * 100)
        sm  = SEVERITY_META[sev]
        bar_data += f"""
            <div class="bar-row">
              <span class="bar-label">{sev}</span>
              <div class="bar-track"><div class="bar-fill" style="width:{pct}%;background:{sm['color']};"></div></div>
              <span class="bar-count">{c}</span>
            </div>"""

    exec_summary = summary.get("executive_summary", "This assessment identified security findings that require remediation. Please review each finding and apply the recommended mitigations in order of severity.")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Security Audit Report — {target}</title>
<style>
  :root {{
    --purple: #7c3aed; --red: #dc2626; --amber: #d97706;
    --blue: #2563eb; --gray: #6b7280; --dark: #0f172a;
    --text: #1e293b; --muted: #64748b; --border: #e2e8f0;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #f8fafc; color: var(--text); }}
  a {{ color: var(--purple); }}

  /* Cover */
  .cover {{
    background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 60%, #312e81 100%);
    color: white; padding: 4rem 3rem 3rem; min-height: 260px;
    display: flex; flex-direction: column; justify-content: space-between;
  }}
  .cover-top {{ display: flex; justify-content: space-between; align-items: flex-start; }}
  .brand {{ font-size: 0.8rem; letter-spacing: 0.15em; text-transform: uppercase; opacity: 0.6; }}
  .classification {{
    background: rgba(239,68,68,0.2); border: 1px solid rgba(239,68,68,0.5);
    border-radius: 4px; padding: 0.25em 0.75em; font-size: 0.75rem;
    letter-spacing: 0.1em; color: #fca5a5;
  }}
  .cover h1 {{ font-size: clamp(1.6rem,4vw,2.4rem); font-weight: 700; margin: 1.5rem 0 0.5rem; }}
  .cover-target {{ font-size: 1.1rem; opacity: 0.75; margin-bottom: 2rem; }}
  .cover-meta {{ display: flex; gap: 2rem; flex-wrap: wrap; opacity: 0.6; font-size: 0.85rem; }}
  .cover-meta span b {{ opacity: 1; color: white; }}

  /* Layout */
  .page {{ max-width: 960px; margin: 0 auto; padding: 2rem 1.5rem; }}

  /* Section */
  .section {{ margin-bottom: 2.5rem; }}
  .section-title {{
    font-size: 1rem; font-weight: 700; letter-spacing: 0.06em;
    text-transform: uppercase; color: var(--muted);
    border-bottom: 2px solid var(--border); padding-bottom: 0.5rem; margin-bottom: 1.25rem;
  }}

  /* Stats grid */
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit,minmax(120px,1fr)); gap: 1rem; margin-bottom: 2rem; }}
  .stat-card {{
    background: white; border-radius: 12px; padding: 1.2rem 1rem;
    text-align: center; border: 1px solid var(--border);
    box-shadow: 0 1px 3px rgba(0,0,0,0.06);
  }}
  .stat-num {{ font-size: 2.2rem; font-weight: 800; line-height: 1; }}
  .stat-label {{ font-size: 0.75rem; color: var(--muted); margin-top: 0.3rem; text-transform: uppercase; letter-spacing: 0.08em; }}

  /* Bar chart */
  .bar-row {{ display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.6rem; }}
  .bar-label {{ width: 80px; font-size: 0.8rem; font-weight: 600; color: var(--muted); }}
  .bar-track {{ flex: 1; height: 10px; background: #e2e8f0; border-radius: 999px; overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 999px; transition: width 0.5s ease; }}
  .bar-count {{ width: 30px; text-align: right; font-size: 0.85rem; font-weight: 700; color: var(--text); }}

  /* Executive summary */
  .exec-box {{
    background: white; border: 1px solid var(--border); border-radius: 12px;
    padding: 1.5rem; font-size: 0.95rem; line-height: 1.7; color: var(--text);
  }}

  /* Finding cards */
  .finding-card {{
    background: white; border-radius: 12px; margin-bottom: 1.25rem;
    border: 1px solid var(--border); overflow: hidden;
    box-shadow: 0 1px 4px rgba(0,0,0,0.05);
  }}
  .finding-header {{
    display: flex; align-items: center; gap: 0.75rem;
    padding: 0.9rem 1.25rem; border-bottom: 1px solid var(--border);
  }}
  .finding-num {{ font-size: 0.8rem; font-weight: 700; color: var(--muted); }}
  .badge {{
    color: white; font-size: 0.7rem; font-weight: 700;
    letter-spacing: 0.08em; padding: 0.2em 0.6em; border-radius: 999px;
  }}
  .finding-title {{ font-weight: 600; font-size: 0.95rem; }}
  .finding-body {{ padding: 1rem 1.25rem; display: flex; flex-direction: column; gap: 0.6rem; }}
  .finding-row {{ display: flex; gap: 1rem; align-items: flex-start; }}
  .label {{ min-width: 120px; font-size: 0.78rem; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; padding-top: 0.15rem; }}
  .finding-row p {{ font-size: 0.9rem; line-height: 1.6; margin: 0; }}
  .finding-row code {{ font-size: 0.85rem; background: #f1f5f9; padding: 0.15em 0.4em; border-radius: 4px; }}
  .rec {{ color: #166534; }}

  /* Footer */
  .footer {{
    text-align: center; padding: 2rem 1rem;
    font-size: 0.8rem; color: var(--muted); border-top: 1px solid var(--border);
  }}

  @media print {{
    body {{ background: white; }}
    .page {{ max-width: 100%; padding: 1rem; }}
  }}
</style>
</head>
<body>

<div class="cover">
  <div class="cover-top">
    <span class="brand">pendatkill · ethical-security-toolkit</span>
    <span class="classification">⚠ {classification}</span>
  </div>
  <div>
    <h1>Security Audit Report</h1>
    <div class="cover-target">🎯 {target}</div>
    <div class="cover-meta">
      <span>Date: <b>{date}</b></span>
      <span>Analyst: <b>{analyst}</b></span>
      <span>Tool: <b>{tool}</b></span>
      <span>Scope: <b>{scope}</b></span>
    </div>
  </div>
</div>

<div class="page">

  <div class="section">
    <div class="section-title">📊 Summary</div>
    <div class="stats">
      <div class="stat-card">
        <div class="stat-num" style="color:#1e293b;">{total}</div>
        <div class="stat-label">Total Findings</div>
      </div>
      <div class="stat-card">
        <div class="stat-num" style="color:#7c3aed;">{counts['CRITICAL']}</div>
        <div class="stat-label">Critical</div>
      </div>
      <div class="stat-card">
        <div class="stat-num" style="color:#dc2626;">{counts['HIGH']}</div>
        <div class="stat-label">High</div>
      </div>
      <div class="stat-card">
        <div class="stat-num" style="color:#d97706;">{counts['MEDIUM']}</div>
        <div class="stat-label">Medium</div>
      </div>
      <div class="stat-card">
        <div class="stat-num" style="color:#2563eb;">{counts['LOW']}</div>
        <div class="stat-label">Low</div>
      </div>
    </div>
    {bar_data and f'<div class="bar-chart">{bar_data}</div>' or ''}
  </div>

  <div class="section">
    <div class="section-title">📝 Executive Summary</div>
    <div class="exec-box">{exec_summary}</div>
  </div>

  <div class="section">
    <div class="section-title">🔍 Findings ({total})</div>
    {finding_cards if finding_cards else '<p style="color:#6b7280;padding:1rem;">No findings recorded.</p>'}
  </div>

</div>

<div class="footer">
  Generated by <strong>pendatkill · ethical-security-toolkit v{__version__}</strong> on {datetime.now().strftime("%Y-%m-%d %H:%M:%S")} —
  This report is {classification}. Handle accordingly.
</div>

</body>
</html>"""

# ── Report builder ────────────────────────────────────────────────────────────

def from_json_file(path: str) -> dict:
    """Load findings from a raw tool JSON output or a structured report JSON."""
    with open(path) as f:
        data = json.load(f)

    # Auto-detect tool format and normalize
    findings = []

    # HTTP header analyzer output
    if "security_headers" in data:
        target = data.get("url", path)
        for hdr, info in data["security_headers"].items():
            if "MISSING" in info.get("status","") or "WEAK" in info.get("status",""):
                status = "MISSING" if "MISSING" in info["status"] else "WEAK"
                findings.append({
                    "title": f"{hdr} — {status}",
                    "severity": info["severity"],
                    "location": target,
                    "description": info["description"],
                    "recommendation": f"Add header: {info['recommended']}",
                    "cvss": SEVERITY_META.get(info["severity"],{}).get("score_range",""),
                })
        for lh in data.get("leaky_headers", []):
            findings.append({
                "title": f"Information Disclosure: {lh['header']}",
                "severity": "MEDIUM",
                "location": target,
                "description": f"Header `{lh['header']}` reveals: {lh['value']}",
                "recommendation": "Remove or mask this header in your web server configuration.",
            })
        tool = "http-header-analyzer"

    # Secret scanner output
    elif "findings" in data and "files_scanned" in data:
        target = data.get("target", path)
        for f in data["findings"]:
            findings.append({
                "title": f["type"],
                "severity": f["severity"],
                "location": f"{f['file']}:{f['line']}",
                "description": f"Potential hardcoded secret detected. Context: `{f['context'][:100]}`",
                "recommendation": "Remove hardcoded credential. Use environment variables or a secrets manager.",
            })
        tool = "secret-scanner"

    # TLS analyzer output
    elif "certificate" in data and "tls_version" in data:
        target = f"{data.get('host','?')}:{data.get('port',443)}"
        for issue in data.get("issues", []):
            findings.append({
                "title": issue["issue"],
                "severity": issue["severity"],
                "location": target,
                "description": issue["issue"],
                "recommendation": "Update TLS configuration following NIST SP 800-52 Rev.2 guidelines.",
                "reference": "https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final"
            })
        tool = "tls-analyzer"

    # Already structured report
    elif "findings" in data and "meta" in data:
        return data

    else:
        # Generic fallback
        target = path
        tool   = "manual"
        if isinstance(data, list):
            findings = data
        else:
            findings = data.get("findings", [])

    return {
        "meta": {
            "target":   target,
            "analyst":  __author__,
            "date":     datetime.now().strftime("%Y-%m-%d"),
            "tool":     tool,
            "scope":    "Automated scan",
            "classification": "CONFIDENTIAL",
        },
        "summary": {"executive_summary": ""},
        "findings": findings
    }


def build_from_manual(target: str, analyst: str) -> dict:
    """Interactive builder for manual findings."""
    print(f"\nBuilding manual report for: {target}")
    print("Enter findings (empty title to stop)\n")
    findings = []
    i = 1
    while True:
        print(f"Finding #{i}:")
        title = input("  Title (empty to finish): ").strip()
        if not title:
            break
        sev   = input("  Severity [CRITICAL/HIGH/MEDIUM/LOW/INFO]: ").strip().upper() or "MEDIUM"
        loc   = input("  Location/URL/File: ").strip()
        desc  = input("  Description: ").strip()
        rec   = input("  Recommendation: ").strip()
        findings.append({"title": title, "severity": sev, "location": loc,
                          "description": desc, "recommendation": rec})
        i += 1

    summary = input("\nExecutive summary (one paragraph): ").strip()
    return {
        "meta": {"target": target, "analyst": analyst,
                 "date": datetime.now().strftime("%Y-%m-%d"),
                 "tool": "manual", "scope": "Manual assessment",
                 "classification": "CONFIDENTIAL"},
        "summary": {"executive_summary": summary},
        "findings": findings
    }

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Audit Report Generator — pendatkill",
        epilog="""Examples:
  python audit_report_generator.py -i results.json -o report.html
  python audit_report_generator.py -i http_scan.json -o report.html --target example.com
  python audit_report_generator.py --manual --target example.com -o report.html"""
    )
    parser.add_argument("-i", "--input",   help="JSON findings file (from any toolkit tool)")
    parser.add_argument("-o", "--output",  default="audit_report.html", help="Output HTML file")
    parser.add_argument("--target",        help="Override target name in report")
    parser.add_argument("--analyst",       default=__author__, help="Analyst name")
    parser.add_argument("--classification",default="CONFIDENTIAL")
    parser.add_argument("--manual",        action="store_true", help="Enter findings interactively")

    args = parser.parse_args()

    if args.manual:
        target = args.target or input("Target: ").strip()
        report = build_from_manual(target, args.analyst)
    elif args.input:
        report = from_json_file(args.input)
        if args.target:
            report["meta"]["target"] = args.target
        report["meta"]["analyst"] = args.analyst
        report["meta"]["classification"] = args.classification
    else:
        parser.print_help()
        sys.exit(1)

    html = build_html(report)
    out  = Path(args.output)
    out.write_text(html, encoding="utf-8")

    total = len(report["findings"])
    print(f"\n[✓] Report generated: {out.resolve()}")
    print(f"    Target  : {report['meta']['target']}")
    print(f"    Findings: {total}")
    print(f"    Analyst : {report['meta']['analyst']}")

if __name__ == "__main__":
    main()
