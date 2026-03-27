# 📄 Audit Report Generator

**Developer:** pendatkill | **Category:** Reporting

Generates professional HTML audit reports from JSON findings produced by any tool in the ethical-security-toolkit. Supports auto-detection of output formats from `http-header-analyzer`, `secret-scanner`, `tls-analyzer`, and a generic fallback for any custom JSON. Includes CVSS severity mapping, color-coded finding cards, an executive summary section, and a bar chart breakdown.

## Usage

```bash
# Generate report from a tool's JSON output
python audit_report_generator.py -i results.json -o report.html

# Override target name
python audit_report_generator.py -i http_scan.json -o report.html --target example.com

# Enter findings interactively (manual assessment)
python audit_report_generator.py --manual --target example.com -o report.html

# Set classification label and analyst name
python audit_report_generator.py -i results.json -o report.html --classification "INTERNAL" --analyst "Your Name"
```

## Arguments

| Flag | Description |
|------|-------------|
| `-i / --input` | JSON findings file (from any toolkit tool) |
| `-o / --output` | Output HTML file (default: `audit_report.html`) |
| `--target` | Override target name shown in report |
| `--analyst` | Analyst name (default: pendatkill) |
| `--classification` | Document classification label (default: `CONFIDENTIAL`) |
| `--manual` | Enter findings interactively via CLI prompts |

## Supported Input Formats

Auto-detected from JSON structure:

- **http-header-analyzer** — reads `security_headers` and `leaky_headers`
- **secret-scanner** — reads `findings` + `files_scanned`
- **tls-analyzer** — reads `certificate`, `tls_version`, and `issues`
- **Structured report** — any JSON with `findings` + `meta` keys (passthrough)
- **Generic fallback** — list of findings or `{"findings": [...]}` from any source

## Output

A single self-contained `.html` file with:

- Cover page (target, analyst, date, classification)
- Findings summary with severity counters and horizontal bar chart
- Executive summary paragraph
- Color-coded finding cards sorted by severity (CRITICAL → INFO), each showing location, CVSS range, description, recommendation, and reference link

## Dependencies

Standard library only (`json`, `argparse`, `datetime`, `pathlib`).
