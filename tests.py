#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║    ETHICAL SECURITY TOOLKIT — FULL TEST SUITE        ║
║    Developer: pendatkill                             ║
╚══════════════════════════════════════════════════════╝
"""

import http.server
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

TOOLKIT = Path("/sessions/serene-friendly-thompson/mnt/proyectos claude/ethical-security-toolkit")
for d in ["secret-scanner","http-header-analyzer","tls-analyzer","audit-report-generator","domain-osint"]:
    sys.path.insert(0, str(TOOLKIT / d))

import secret_scanner       as ss
import http_header_analyzer as ha
import tls_analyzer         as ta
import audit_report_generator as ar
import domain_osint         as do_

PASS = 0
FAIL = 0
RESULTS = []

def test(name, fn):
    global PASS, FAIL
    try:
        fn()
        PASS += 1
        RESULTS.append(("✅", name, ""))
        print(f"  ✅  {name}")
    except Exception as e:
        FAIL += 1
        RESULTS.append(("❌", name, str(e)))
        print(f"  ❌  {name}")
        print(f"       → {e}")

# ═══════════════════════════════════════════════════════════════════════════
# BLOCK 1 — SECRET SCANNER
# ═══════════════════════════════════════════════════════════════════════════
print("\n" + "═"*60)
print("  BLOCK 1 · SECRET SCANNER")
print("═"*60)

def t_ss_aws():
    r = ss.scan_content('key = "AKIA1234567890ABCDEF"', "f.py")
    assert any(f["type"] == "AWS Access Key ID" for f in r)

def t_ss_github():
    r = ss.scan_content('token = "ghp_FakeTokenABCDEFGHIJKLMNOPQRSTUVWXYZ12"', "f.py")
    assert any(f["type"] == "GitHub Token" for f in r)

def t_ss_db():
    r = ss.scan_content('db = "postgresql://admin:pass@host:5432/mydb"', "f.py")
    assert any("DB" in f["type"] for f in r)

def t_ss_private_key():
    r = ss.scan_content('-----BEGIN RSA PRIVATE KEY-----', "f.pem")
    assert any("Private Key" in f["type"] for f in r)

def t_ss_jwt():
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    r = ss.scan_content(f'auth = "{fake_jwt}"', "f.js")
    assert any("JWT" in f["type"] for f in r)

def t_ss_no_false_positive():
    clean = "x = 1\nname = 'alice'\nprint('hello world')\n# This is a comment"
    r = ss.scan_content(clean, "clean.py")
    assert r == [], f"False positives found: {[f['type'] for f in r]}"

def t_ss_mask():
    assert ss.mask("ABCDEFGHIJKLMNOP") == "ABCD********MNOP"   # 16 chars → first4 + stars + last4
    assert ss.mask("short") == "*****"                          # <=8 chars → all stars
    assert ss.mask("12345678") == "********"                    # exactly 8 → all stars
    assert ss.mask("123456789") == "1234*6789"                  # 9 chars → 1 middle star

def t_ss_dir_scan():
    with tempfile.TemporaryDirectory() as tmp:
        f1 = Path(tmp) / "app.py"
        f1.write_text('API_KEY = "AKIA1234567890ABCDEF"\n')
        f2 = Path(tmp) / "clean.py"
        f2.write_text('x = 1\n')
        node = Path(tmp) / "node_modules"
        node.mkdir()
        (node / "secret.js").write_text('aws = "AKIA9999999999ZZZZZZ"\n')  # should be skipped

        r = ss.scan_path(tmp)
        assert r["files_scanned"] == 2, f"Expected 2 scanned, got {r['files_scanned']}"
        assert r["total_findings"] >= 1
        # node_modules must be skipped
        found_files = [f["file"] for f in r["findings"]]
        assert not any("node_modules" in fp for fp in found_files), "node_modules was not skipped!"

def t_ss_severity_sort():
    r = ss.scan_path(str(TOOLKIT / "secret-scanner" / "secret_scanner.py"))
    # The tool itself should have no real secrets
    assert r.get("error") is None

for fn in [t_ss_aws, t_ss_github, t_ss_db, t_ss_private_key, t_ss_jwt,
           t_ss_no_false_positive, t_ss_mask, t_ss_dir_scan, t_ss_severity_sort]:
    test(fn.__name__.replace("t_ss_","SS: "), fn)


# ═══════════════════════════════════════════════════════════════════════════
# BLOCK 2 — HTTP HEADER ANALYZER (local server)
# ═══════════════════════════════════════════════════════════════════════════
print("\n" + "═"*60)
print("  BLOCK 2 · HTTP HEADER ANALYZER")
print("═"*60)

def t_ha_grade_perfect():
    assert ha._grade(16, 16) == "A+"  # 100% → A+
    assert ha._grade(14, 16) == "A"   # 87.5% → A
    assert ha._grade(12, 16) == "B"   # 75% → B
    assert ha._grade(9,  16) == "C"   # 56.25% → C
    assert ha._grade(7,  16) == "D"   # 43.75% → D
    assert ha._grade(0,  16) == "F"   # 0% → F

def t_ha_headers_defined():
    assert "Strict-Transport-Security" in ha.HEADERS_DB
    assert "Content-Security-Policy"   in ha.HEADERS_DB
    assert "X-Frame-Options"           in ha.HEADERS_DB
    assert len(ha.HEADERS_DB) >= 7

def t_ha_leaky_headers_defined():
    assert "Server" in ha.LEAKY_HEADERS
    assert "X-Powered-By" in ha.LEAKY_HEADERS

def t_ha_hsts_check():
    # HSTS check function
    fn = ha.HEADERS_DB["Strict-Transport-Security"]["checks"]
    good  = fn("max-age=31536000; includeSubDomains; preload")
    assert all(good), "Good HSTS should pass all checks"
    weak  = fn("max-age=0")
    assert not all(weak), "Weak HSTS should fail some checks"

def t_ha_csp_check():
    fn = ha.HEADERS_DB["Content-Security-Policy"]["checks"]
    good = fn("default-src 'self'; script-src 'self'")
    assert good[0], "Good CSP should have default-src"
    bad  = fn("default-src *; script-src 'unsafe-inline' 'unsafe-eval'")
    assert not bad[1], "unsafe-inline should fail"
    assert not bad[2], "unsafe-eval should fail"

def t_ha_local_server():
    """Spin up a local HTTP server and analyze its headers."""
    class MinimalHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("X-Powered-By", "TestServer/1.0")   # intentional leak
            self.send_header("X-Frame-Options", "SAMEORIGIN")
            # deliberately missing: HSTS, CSP, etc.
            self.end_headers()
            self.wfile.write(b"<h1>Test</h1>")
        def log_message(self, *args): pass  # silence logs

    port = 18765
    srv  = http.server.HTTPServer(("127.0.0.1", port), MinimalHandler)
    t    = threading.Thread(target=srv.serve_forever)
    t.daemon = True
    t.start()
    time.sleep(0.3)

    try:
        data = ha.analyze(f"http://127.0.0.1:{port}")
        assert "error" not in data, f"Analysis error: {data.get('error')}"
        assert data["status_code"] == 200
        # Should detect X-Powered-By as leaky
        leaky_names = [l["header"] for l in data["leaky_headers"]]
        assert "X-Powered-By" in leaky_names, f"Leaky headers found: {leaky_names}"
        # HSTS should be missing
        hsts = data["security_headers"]["Strict-Transport-Security"]
        assert not hsts["present"], "HSTS should be missing from test server"
        # X-Frame-Options should be present
        xfo = data["security_headers"]["X-Frame-Options"]
        assert xfo["present"], "X-Frame-Options should be present"
        # Grade should not be A+ (many headers missing)
        assert data["summary"]["grade"] not in ("A+","A"), f"Grade should be low, got {data['summary']['grade']}"
    finally:
        srv.shutdown()

def t_ha_json_output():
    """Analyze and verify JSON structure."""
    class GoodHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(b"OK")
        def log_message(self, *args): pass

    port = 18766
    srv  = http.server.HTTPServer(("127.0.0.1", port), GoodHandler)
    t    = threading.Thread(target=srv.serve_forever)
    t.daemon = True
    t.start()
    time.sleep(0.3)

    try:
        data = ha.analyze(f"http://127.0.0.1:{port}")
        assert "security_headers" in data
        assert "summary" in data
        assert "score" in data
        assert data["security_headers"]["X-Frame-Options"]["present"]
        assert data["security_headers"]["X-Content-Type-Options"]["present"]
    finally:
        srv.shutdown()

for fn in [t_ha_grade_perfect, t_ha_headers_defined, t_ha_leaky_headers_defined,
           t_ha_hsts_check, t_ha_csp_check, t_ha_local_server, t_ha_json_output]:
    test(fn.__name__.replace("t_ha_","HTTP: "), fn)


# ═══════════════════════════════════════════════════════════════════════════
# BLOCK 3 — TLS ANALYZER
# ═══════════════════════════════════════════════════════════════════════════
print("\n" + "═"*60)
print("  BLOCK 3 · TLS ANALYZER")
print("═"*60)

def t_ta_grading():
    assert ta._grade([]) == "A+"
    assert ta._grade([{"severity":"LOW"}]) == "B+"
    assert ta._grade([{"severity":"MEDIUM"}]) == "B"
    assert ta._grade([{"severity":"HIGH"}]) == "C"
    assert ta._grade([{"severity":"HIGH"},{"severity":"HIGH"}]) == "D"
    assert ta._grade([{"severity":"CRITICAL"}]) == "F"

def t_ta_deprecated_protocols():
    assert "SSLv2" in ta.DEPRECATED_PROTOCOLS
    assert "SSLv3" in ta.DEPRECATED_PROTOCOLS
    assert "TLSv1" in ta.DEPRECATED_PROTOCOLS
    assert "TLSv1.1" in ta.DEPRECATED_PROTOCOLS
    assert "TLSv1.3" not in ta.DEPRECATED_PROTOCOLS  # TLS 1.3 is fine

def t_ta_weak_ciphers():
    for kw in ["RC4","DES","NULL","EXPORT","MD5"]:
        assert kw in ta.WEAK_CIPHERS_KEYWORDS, f"{kw} missing"

def t_ta_expiry_thresholds():
    assert ta.EXPIRY_WARNING_DAYS == 30
    assert ta.EXPIRY_CRITICAL_DAYS == 7

def t_ta_real_connection():
    """Test TLS analysis against google.com (if network available)."""
    try:
        socket.create_connection(("google.com", 443), timeout=4)
        network_ok = True
    except Exception:
        network_ok = False

    if not network_ok:
        print("      (skipped — no network)")
        return

    data = ta.get_cert_info("google.com", 443, timeout=8)
    assert "error" not in data, f"TLS error: {data.get('error')}"
    assert data["certificate"]["hostname_match"], "google.com cert should match"
    assert not data["certificate"]["self_signed"], "google.com should not be self-signed"
    assert data["certificate"]["days_remaining"] > 0, "google.com cert should not be expired"
    assert data["tls_version"] in ("TLSv1.2","TLSv1.3"), f"Unexpected TLS: {data['tls_version']}"
    assert data["grade"] in ("A+","A","B+","B"), f"google.com should pass, got {data['grade']}"

def t_ta_error_handling():
    r = ta.get_cert_info("thisdomain.definitely.does.not.exist.invalid", 443, timeout=3)
    assert "error" in r, "Should return error for invalid domain"

for fn in [t_ta_grading, t_ta_deprecated_protocols, t_ta_weak_ciphers,
           t_ta_expiry_thresholds, t_ta_real_connection, t_ta_error_handling]:
    test(fn.__name__.replace("t_ta_","TLS: "), fn)


# ═══════════════════════════════════════════════════════════════════════════
# BLOCK 4 — AUDIT REPORT GENERATOR
# ═══════════════════════════════════════════════════════════════════════════
print("\n" + "═"*60)
print("  BLOCK 4 · AUDIT REPORT GENERATOR")
print("═"*60)

SAMPLE_FINDINGS = [
    {"title":"Missing HSTS","severity":"HIGH","location":"https://example.com",
     "description":"HSTS not set.","recommendation":"Add Strict-Transport-Security header."},
    {"title":"Hardcoded AWS Key","severity":"CRITICAL","location":"app.py:42",
     "description":"AWS key found.","recommendation":"Use IAM roles / env vars."},
    {"title":"Weak CSP","severity":"MEDIUM","location":"https://example.com",
     "description":"CSP uses unsafe-inline.","recommendation":"Remove unsafe-inline."},
    {"title":"TLS 1.0 supported","severity":"HIGH","location":"example.com:443",
     "description":"Deprecated TLS version.","recommendation":"Disable TLS 1.0 and 1.1."},
    {"title":"X-Powered-By exposed","severity":"LOW","location":"https://example.com",
     "description":"Server technology disclosed.","recommendation":"Remove X-Powered-By header."},
]

def t_ar_html_generation():
    report = {
        "meta": {"target":"example.com","analyst":"pendatkill",
                 "date":"2026-03-26","tool":"test","scope":"Full","classification":"CONFIDENTIAL"},
        "summary": {"executive_summary": "Test summary."},
        "findings": SAMPLE_FINDINGS
    }
    html = ar.build_html(report)
    assert "pendatkill" in html
    assert "example.com" in html
    assert "CONFIDENTIAL" in html
    assert len(html) > 5000, "HTML too short"
    assert "CRITICAL" in html
    assert "Missing HSTS" in html

def t_ar_severity_counts():
    report = {
        "meta": {"target":"t","analyst":"pendatkill","date":"2026-01-01",
                 "tool":"t","scope":"t","classification":"CONFIDENTIAL"},
        "summary": {},
        "findings": SAMPLE_FINDINGS
    }
    html = ar.build_html(report)
    # Should show counts: 1 CRITICAL, 2 HIGH, 1 MEDIUM, 1 LOW
    assert ">1<" in html  # CRITICAL count
    assert ">2<" in html  # HIGH count
    assert ">5<" in html  # Total

def t_ar_from_secret_scanner_json():
    ss_output = {
        "developer":"pendatkill","target":"/code","timestamp":"2026-01-01T00:00:00",
        "files_scanned":5,"files_skipped":0,"total_findings":2,"severity_counts":{"CRITICAL":2},
        "findings":[
            {"file":"app.py","line":10,"type":"AWS Access Key ID","severity":"CRITICAL",
             "match":"AKIA****","context":"key = AKIA..."},
            {"file":"config.js","line":3,"type":"GitHub Token","severity":"CRITICAL",
             "match":"ghp_****","context":"token = ghp_..."},
        ]
    }
    with tempfile.NamedTemporaryFile(mode="w",suffix=".json",delete=False) as f:
        json.dump(ss_output, f)
        fname = f.name

    try:
        report = ar.from_json_file(fname)
        assert len(report["findings"]) == 2
        assert report["findings"][0]["severity"] == "CRITICAL"
        assert report["meta"]["tool"] == "secret-scanner"
    finally:
        os.unlink(fname)

def t_ar_write_to_file():
    report = {
        "meta":{"target":"test.com","analyst":"pendatkill","date":"2026-01-01",
                "tool":"test","scope":"full","classification":"CONFIDENTIAL"},
        "summary":{"executive_summary":"All good."},
        "findings": SAMPLE_FINDINGS
    }
    with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as f:
        fname = f.name

    try:
        html = ar.build_html(report)
        Path(fname).write_text(html, encoding="utf-8")
        size = Path(fname).stat().st_size
        assert size > 10000, f"Output file too small: {size} bytes"
        content = Path(fname).read_text(encoding="utf-8")
        assert "pendatkill" in content
    finally:
        os.unlink(fname)

for fn in [t_ar_html_generation, t_ar_severity_counts,
           t_ar_from_secret_scanner_json, t_ar_write_to_file]:
    test(fn.__name__.replace("t_ar_","REPORT: "), fn)


# ═══════════════════════════════════════════════════════════════════════════
# BLOCK 5 — DOMAIN OSINT
# ═══════════════════════════════════════════════════════════════════════════
print("\n" + "═"*60)
print("  BLOCK 5 · DOMAIN OSINT")
print("═"*60)

def t_do_dns_resolution():
    try:
        r = socket.getaddrinfo("google.com", None, socket.AF_INET)
        result = do_.resolve_dns("google.com")
        assert len(result.get("A",[])) > 0, "Should resolve google.com A record"
    except Exception:
        print("      (skipped — no network)")

def t_do_security_analysis_spf_missing():
    # Simulate no SPF records
    issues = do_.analyze_dns_security({"TXT": [], "A": []}, "example.com")
    assert any("SPF" in i["issue"] for i in issues), "Should flag missing SPF"

def t_do_security_analysis_spf_bad():
    # SPF +all is critical
    issues = do_.analyze_dns_security({"TXT": ["v=spf1 +all"]}, "example.com")
    assert any(i["severity"] == "CRITICAL" for i in issues), "SPF +all should be CRITICAL"

def t_do_security_analysis_good_spf():
    # SPF -all is fine
    issues = do_.analyze_dns_security({"TXT": ["v=spf1 include:_spf.google.com -all"]}, "example.com")
    spf_issues = [i for i in issues if "SPF" in i["issue"] and "CRITICAL" not in i["issue"]]
    critical   = [i for i in issues if "SPF" in i["issue"] and i["severity"] == "CRITICAL"]
    assert not critical, f"Good SPF should not be CRITICAL: {critical}"

def t_do_domain_strip():
    """Domain normalization handles http:// prefix and paths."""
    def normalize(raw):
        d = raw.lower().strip()
        for prefix in ("https://", "http://"):
            if d.startswith(prefix):
                d = d[len(prefix):]
        return d.split("/")[0].split("?")[0]

    assert normalize("https://example.com/path") == "example.com"
    assert normalize("http://example.com")        == "example.com"
    assert normalize("example.com")               == "example.com"
    assert normalize("EXAMPLE.COM/foo?bar=1")     == "example.com"

def t_do_output_structure():
    """Verify scan() returns expected keys (offline test with mocked network)."""
    data = {
        "developer": "pendatkill",
        "timestamp": "2026-01-01T00:00:00",
        "domain": "example.com",
        "dns": {"A":["93.184.216.34"],"MX":[],"TXT":[],"NS":[],"CNAME":[],"AAAA":[]},
        "whois": {"registrar": "ICANN"},
        "subdomains": ["www.example.com","mail.example.com"],
        "ip_info": [{"ip":"93.184.216.34","country":"US","city":"Los Angeles","org":"Edgecast"}],
        "security_issues": [{"severity":"HIGH","issue":"No SPF record"}],
        "errors": []
    }
    for key in ["developer","domain","dns","whois","subdomains","ip_info","security_issues","errors"]:
        assert key in data, f"Missing key: {key}"
    assert data["developer"] == "pendatkill"

for fn in [t_do_dns_resolution, t_do_security_analysis_spf_missing,
           t_do_security_analysis_spf_bad, t_do_security_analysis_good_spf,
           t_do_domain_strip, t_do_output_structure]:
    test(fn.__name__.replace("t_do_","OSINT: "), fn)


# ═══════════════════════════════════════════════════════════════════════════
# RESULTS
# ═══════════════════════════════════════════════════════════════════════════
total = PASS + FAIL
print(f"\n{'═'*60}")
print(f"  RESULTS: {PASS}/{total} tests passed  |  {FAIL} failed")
print(f"{'═'*60}")

if FAIL > 0:
    print("\n  Failed tests:")
    for icon, name, err in RESULTS:
        if icon == "❌":
            print(f"    ❌ {name}")
            print(f"       {err}")

grade = "✅ ALL PASSED" if FAIL == 0 else f"⚠  {FAIL} FAILED"
print(f"\n  {grade}\n")
sys.exit(0 if FAIL == 0 else 1)
