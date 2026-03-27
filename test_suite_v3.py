#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║   TEST SUITE v3 — ethical-security-toolkit               ║
║   Developer : pendatkill                                  ║
║   Covers    : Tools 11-15 + toolkit.py orchestrator      ║
╚══════════════════════════════════════════════════════════╝

Tools tested:
  11. vuln-scanner/vuln_scanner.py
  12. subdomain-takeover/subdomain_takeover.py
  13. endpoint-mapper/endpoint_mapper.py
  14. password-auditor/password_auditor.py
  15. toolkit.py  (unified launcher)
"""

import json
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch, MagicMock

# ── paths ──────────────────────────────────────────────────────────────────────
# Works whether the file is run from the repo root or from a parent directory
_here = Path(__file__).parent
REPO  = _here if (_here / "toolkit.py").exists() else _here / "mnt" / "proyectos claude" / "ethical-security-toolkit"
sys.path.insert(0, str(REPO / "vuln-scanner"))
sys.path.insert(0, str(REPO / "subdomain-takeover"))
sys.path.insert(0, str(REPO / "endpoint-mapper"))
sys.path.insert(0, str(REPO / "password-auditor"))
sys.path.insert(0, str(REPO))

import vuln_scanner      as vs
import subdomain_takeover as st
import endpoint_mapper   as em
import password_auditor  as pa
import toolkit           as tk

# ══════════════════════════════════════════════════════════════════════════════
# 11. VULN SCANNER
# ══════════════════════════════════════════════════════════════════════════════

class TestVulnScannerConstants(unittest.TestCase):
    """Test signature database and helpers.
    VULN_SIGNATURES is a list of 6-tuples:
      (pattern, service_name, cve_ids, severity, description, remediation)
    """

    def test_signatures_exist(self):
        self.assertGreater(len(vs.VULN_SIGNATURES), 10)

    def test_each_signature_is_6_tuple(self):
        """Every signature is a 6-element tuple."""
        for sig in vs.VULN_SIGNATURES:
            self.assertEqual(len(sig), 6,
                             f"Expected 6-tuple, got {len(sig)}: {sig}")

    def test_severity_values_valid(self):
        valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
        for sig in vs.VULN_SIGNATURES:
            pattern, service, cves, severity, desc, remediation = sig
            self.assertIn(severity, valid,
                          f"Bad severity '{severity}' in service '{service}'")

    def test_service_names_populated(self):
        for sig in vs.VULN_SIGNATURES:
            pattern, service, cves, severity, desc, remediation = sig
            self.assertTrue(service.strip(), "Empty service name in signature")

    def test_pattern_is_string(self):
        for sig in vs.VULN_SIGNATURES:
            pattern, service, cves, severity, desc, remediation = sig
            self.assertIsInstance(pattern, str)

    def test_match_apache_banner(self):
        """Apache/2.4.49 should match at least one signature."""
        import re
        banner = "Apache/2.4.49 (Ubuntu)"
        matched = [s for s in vs.VULN_SIGNATURES
                   if re.search(s[0], banner, re.IGNORECASE)]
        self.assertGreater(len(matched), 0, "Apache banner not matched by any signature")

    def test_match_openssh_banner(self):
        import re
        banner = "SSH-2.0-OpenSSH_7.4"
        matched = [s for s in vs.VULN_SIGNATURES
                   if re.search(s[0], banner, re.IGNORECASE)]
        self.assertGreater(len(matched), 0, "OpenSSH banner not matched")

    def test_match_vsftpd_banner(self):
        import re
        banner = "220 (vsFTPd 2.3.4)"
        matched = [s for s in vs.VULN_SIGNATURES
                   if re.search(s[0], banner, re.IGNORECASE)]
        self.assertGreater(len(matched), 0, "vsftpd 2.3.4 banner not matched")

    def test_no_match_generic_banner(self):
        """A clean, unrecognised banner should return no matches."""
        import re
        banner = "SomeObscureServer/9.9.9"
        matched = [s for s in vs.VULN_SIGNATURES
                   if re.search(s[0], banner, re.IGNORECASE)]
        self.assertEqual(len(matched), 0)

    def test_grab_banner_no_host(self):
        """Banner grab to a non-existent host returns empty string gracefully."""
        result = vs.grab_banner("192.0.2.1", 9999, timeout=1)
        # grab_banner returns "" on failure, not None
        self.assertIsNotNone(result)
        self.assertIsInstance(result, str)

    def test_match_vulnerabilities_returns_list(self):
        """match_vulnerabilities is the core matching function."""
        result = vs.match_vulnerabilities("Apache/2.4.49", "192.0.2.1", 80)
        self.assertIsInstance(result, list)
        self.assertGreater(len(result), 0, "Apache 2.4.49 should produce findings")

    def test_match_vulnerabilities_critical_vsftpd(self):
        banner = "220 (vsFTPd 2.3.4)"
        result = vs.match_vulnerabilities(banner, "192.0.2.1", 21)
        crits = [f for f in result if f["severity"] == "CRITICAL"]
        self.assertGreater(len(crits), 0, "vsftpd 2.3.4 should produce CRITICAL finding")

    def test_match_vulnerabilities_empty_banner(self):
        result = vs.match_vulnerabilities("", "192.0.2.1", 80)
        self.assertEqual(result, [])

    def test_finding_has_required_keys(self):
        result = vs.match_vulnerabilities("Apache/2.4.49", "192.0.2.1", 80)
        for key in ("service","severity","cves","description","remediation"):
            self.assertIn(key, result[0], f"Missing key '{key}' in finding")


# ══════════════════════════════════════════════════════════════════════════════
# 12. SUBDOMAIN TAKEOVER
# ══════════════════════════════════════════════════════════════════════════════

class TestSubdomainTakeover(unittest.TestCase):

    def test_signatures_loaded(self):
        self.assertGreater(len(st.TAKEOVER_SIGNATURES), 10)

    def test_signature_tuple_structure(self):
        for sig in st.TAKEOVER_SIGNATURES:
            self.assertEqual(len(sig), 5,
                             f"Expected 5-tuple, got {len(sig)}: {sig}")
            service, cname_pat, resp_pat, severity, instructions = sig
            self.assertIsInstance(service,      str)
            self.assertIsInstance(cname_pat,    str)
            self.assertIsInstance(resp_pat,     str)
            self.assertIsInstance(instructions, str)
            self.assertIn(severity, {"CRITICAL","HIGH","MEDIUM","LOW"})

    def test_github_pages_signature_present(self):
        services = [s[0] for s in st.TAKEOVER_SIGNATURES]
        self.assertIn("GitHub Pages", services)

    def test_aws_s3_signature_present(self):
        services = [s[0] for s in st.TAKEOVER_SIGNATURES]
        self.assertIn("AWS S3", services)

    def test_get_cname_bad_domain(self):
        """cname lookup for a nonexistent domain returns None (or empty)."""
        result = st.get_cname("nonexistent-xyz-abc-123.example.com")
        self.assertIsNone(result)

    def test_resolves_false_for_fake_host(self):
        self.assertFalse(st.resolves("this-definitely-does-not-exist-xyz.example.invalid"))

    def test_fetch_body_bad_host(self):
        """fetch_body to a refused/unreachable host should return (0, "") or just not raise."""
        status, body = st.fetch_body("http://127.0.0.1:19999", timeout=1)
        # Connection refused on a closed port → (0, "")
        self.assertEqual(status, 0)
        self.assertEqual(body, "")

    def test_check_subdomain_returns_dict(self):
        """check_subdomain should return a dict with expected keys."""
        result = st.check_subdomain("192.0.2.1")  # non-routable
        self.assertIsInstance(result, dict)
        for key in ("subdomain","resolves","cname","vulnerable","severity"):
            self.assertIn(key, result)

    def test_check_subdomain_non_routable_not_vulnerable(self):
        result = st.check_subdomain("192.0.2.1")
        self.assertFalse(result["vulnerable"])

    def test_crt_sh_returns_list(self):
        """get_subdomains_crtsh should always return a list."""
        result = st.get_subdomains_crtsh("nonexistent.example.invalid")
        self.assertIsInstance(result, list)

    def test_scan_empty_subdomains(self):
        """scan() with an empty subdomain list should return zero findings."""
        data = st.scan("example.com", subdomains=[], threads=1)
        self.assertEqual(data["vulnerable"], 0)
        self.assertEqual(data["total_checked"], 0)
        self.assertIsInstance(data["findings"], list)


# ══════════════════════════════════════════════════════════════════════════════
# Local HTTP server for endpoint-mapper tests
# ══════════════════════════════════════════════════════════════════════════════

EM_PORT = 19800

_EM_STARTED = False
_em_lock = threading.Lock()

class _EMHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/admin":
            self.send_response(200)
            self.send_header("Content-Type","text/html")
            self.end_headers()
            self.wfile.write(b"<h1>Admin Panel</h1>")
        elif self.path == "/.env":
            self.send_response(200)
            self.send_header("Content-Type","text/plain")
            self.end_headers()
            self.wfile.write(b"DB_PASSWORD=secret123\nAPI_KEY=abc123")
        elif self.path == "/robots.txt":
            self.send_response(200)
            self.send_header("Content-Type","text/plain")
            self.end_headers()
            self.wfile.write(b"User-agent: *\nDisallow: /admin")
        elif self.path == "/api/v1":
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.end_headers()
            self.wfile.write(b'{"version":"1.0"}')
        else:
            self.send_response(404)
            self.end_headers()
    def log_message(self, *a): pass

def _start_em_server():
    global _EM_STARTED
    with _em_lock:
        if not _EM_STARTED:
            srv = HTTPServer(("127.0.0.1", EM_PORT), _EMHandler)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            time.sleep(0.3)
            _EM_STARTED = True

_start_em_server()

# ══════════════════════════════════════════════════════════════════════════════
# 13. ENDPOINT MAPPER
# ══════════════════════════════════════════════════════════════════════════════

class TestEndpointMapper(unittest.TestCase):

    def test_sensitive_paths_loaded(self):
        self.assertGreater(len(em.ALL_PATHS), 50,
                           "Expected at least 50 sensitive paths")

    def test_all_paths_have_category(self):
        for category, path in em.ALL_PATHS:
            self.assertTrue(category.strip(), "Empty category")
            self.assertTrue(path.startswith("/"), f"Path should start with /: {path}")

    def test_categories_present(self):
        cats = {c for c, _ in em.ALL_PATHS}
        for expected in ("Admin / Control Panels", "API & Documentation",
                         "Configuration & Credentials"):
            self.assertIn(expected, cats)

    def test_interesting_patterns_defined(self):
        self.assertGreater(len(em.INTERESTING_PATTERNS), 5)

    def test_probe_404(self):
        """A 404 path should return None."""
        result = em.probe(f"http://127.0.0.1:{EM_PORT}", "/nonexistent-xyz", "Test", timeout=3)
        self.assertIsNone(result)

    def test_probe_admin_200(self):
        result = em.probe(f"http://127.0.0.1:{EM_PORT}", "/admin", "Admin / Control Panels", timeout=3)
        self.assertIsNotNone(result)
        self.assertEqual(result["status"], 200)

    def test_probe_env_detects_secret(self):
        result = em.probe(f"http://127.0.0.1:{EM_PORT}", "/.env",
                          "Configuration & Credentials", timeout=3)
        self.assertIsNotNone(result)
        # Should detect DB_PASSWORD or API_KEY as secret
        high_or_crit = any(f["severity"] in ("CRITICAL","HIGH") for f in result["findings"])
        self.assertTrue(high_or_crit, "/.env with credentials should produce HIGH+ finding")

    def test_probe_robots_txt(self):
        result = em.probe(f"http://127.0.0.1:{EM_PORT}", "/robots.txt", "Debug & Dev Endpoints", timeout=3)
        self.assertIsNotNone(result)

    def test_scan_returns_dict(self):
        data = em.scan(f"http://127.0.0.1:{EM_PORT}", timeout=3, threads=5)
        self.assertIsInstance(data, dict)
        self.assertIn("found",    data)
        self.assertIn("results",  data)
        self.assertIn("target",   data)

    def test_scan_finds_admin(self):
        data = em.scan(f"http://127.0.0.1:{EM_PORT}", timeout=3, threads=10)
        urls = [r["url"] for r in data["results"]]
        self.assertTrue(any("/admin" in u for u in urls),
                        "/admin should be found by scanner")

    def test_scan_finds_env(self):
        data = em.scan(f"http://127.0.0.1:{EM_PORT}", timeout=3, threads=10)
        urls = [r["url"] for r in data["results"]]
        self.assertTrue(any(".env" in u for u in urls),
                        "/.env should be found by scanner")

    def test_result_structure(self):
        data = em.scan(f"http://127.0.0.1:{EM_PORT}", timeout=3, threads=5)
        for r in data["results"]:
            for key in ("url","path","category","status","severity","findings"):
                self.assertIn(key, r, f"Missing key '{key}' in result")

    def test_severity_counts_populated(self):
        data = em.scan(f"http://127.0.0.1:{EM_PORT}", timeout=3, threads=10)
        self.assertIsInstance(data["severity_counts"], dict)


# ══════════════════════════════════════════════════════════════════════════════
# 14. PASSWORD AUDITOR
# ══════════════════════════════════════════════════════════════════════════════

class TestPasswordAuditor(unittest.TestCase):

    # ── helpers ───────────────────────────────────────────────────────────────

    def test_entropy_empty(self):
        self.assertEqual(pa.entropy_bits(""), 0.0)

    def test_entropy_all_lower(self):
        e = pa.entropy_bits("abcdefgh")
        # charset=26, len=8 → log2(26)*8 ≈ 37.6
        self.assertAlmostEqual(e, round(4.7 * 8, 2), delta=1.0)

    def test_entropy_mixed(self):
        e = pa.entropy_bits("Abc1!")
        self.assertGreater(e, 20)

    def test_charset_size_lower_only(self):
        self.assertEqual(pa.charset_size("abc"), 26)

    def test_charset_size_mixed(self):
        self.assertEqual(pa.charset_size("Abc1!"), 26 + 26 + 10 + 32)

    def test_crack_time_instant(self):
        result = pa.crack_time_estimate(0)
        self.assertEqual(result, "Instant")

    def test_crack_time_seconds(self):
        # 2^10 / 1e10 / 2 = very fast but > 0
        result = pa.crack_time_estimate(5)
        self.assertIn(result, ("Instant", "1 seconds"))

    def test_crack_time_millions(self):
        result = pa.crack_time_estimate(200)
        self.assertIn("years", result.lower())

    # ── analyze_password ──────────────────────────────────────────────────────

    def test_common_password_critical(self):
        data = pa.analyze_password("password", "owasp", check_hibp=False)
        crits = [i for i in data["issues"] if i["severity"] == "CRITICAL"
                 and i["rule"] == "Common Password"]
        self.assertGreater(len(crits), 0, "'password' should flag CRITICAL")

    def test_short_password_high(self):
        data = pa.analyze_password("abc", "owasp", check_hibp=False)
        highs = [i for i in data["issues"] if i["severity"] in ("HIGH","CRITICAL")
                 and i["rule"] == "Length"]
        self.assertGreater(len(highs), 0, "3-char password should flag length HIGH")

    def test_keyboard_pattern_detected(self):
        data = pa.analyze_password("qwerty123", "owasp", check_hibp=False)
        kp = [i for i in data["issues"] if i["rule"] == "Keyboard Pattern"]
        self.assertGreater(len(kp), 0, "qwerty123 should trigger keyboard pattern")

    def test_strong_password_no_critical_high(self):
        data = pa.analyze_password("Xk9#mPqL2@vZ$nW7", "owasp", check_hibp=False)
        bad = [i for i in data["issues"] if i["severity"] in ("CRITICAL","HIGH")]
        self.assertEqual(bad, [], f"Strong password should have no CRITICAL/HIGH: {bad}")

    def test_repeated_chars_detected(self):
        data = pa.analyze_password("aaaa1234BCDE!@", "owasp", check_hibp=False)
        reps = [i for i in data["issues"] if i["rule"] == "Repetition"]
        self.assertGreater(len(reps), 0, "aaaa should trigger repetition warning")

    def test_sequential_detected(self):
        data = pa.analyze_password("abc12345XY!", "owasp", check_hibp=False)
        seq = [i for i in data["issues"] if i["rule"] == "Sequential"]
        self.assertGreater(len(seq), 0, "abc/123 should trigger sequential warning")

    def test_date_pattern_detected(self):
        data = pa.analyze_password("Summer2023!", "owasp", check_hibp=False)
        dates = [i for i in data["issues"] if i["rule"] == "Date Pattern"]
        self.assertGreater(len(dates), 0, "year 2023 should trigger date pattern")

    def test_score_between_0_100(self):
        for pwd in ["a", "password", "Xk9#mPqL2@vZ$nW7"]:
            data = pa.analyze_password(pwd, "owasp", check_hibp=False)
            self.assertGreaterEqual(data["score"], 0)
            self.assertLessEqual(data["score"],   100)

    def test_strength_field_valid(self):
        valid = {"STRONG","GOOD","FAIR","WEAK","VERY_WEAK"}
        for pwd in ["a", "password", "Xk9#mPqL2@vZ$nW7"]:
            data = pa.analyze_password(pwd, "owasp", check_hibp=False)
            self.assertIn(data["strength"], valid)

    def test_compliant_field_is_bool(self):
        data = pa.analyze_password("Test1234!", "owasp", check_hibp=False)
        self.assertIsInstance(data["compliant"], bool)

    def test_nist_policy_lower_min_length(self):
        """NIST allows 8-char passwords without complexity — short pwd is HIGH not CRITICAL."""
        data = pa.analyze_password("shortpwd", "nist", check_hibp=False)
        # 8 chars satisfies NIST min_length=8
        length_issues = [i for i in data["issues"] if i["rule"] == "Length"
                         and i["severity"] == "HIGH"]
        self.assertEqual(length_issues, [],
                         "8-char password should pass NIST length check")

    def test_strict_policy_rejects_12_chars_no_special(self):
        data = pa.analyze_password("Abcdefghijkl1", "strict", check_hibp=False)
        # strict requires min 14 chars
        length_issues = [i for i in data["issues"] if i["rule"] == "Length"]
        self.assertGreater(len(length_issues), 0)

    def test_result_has_required_keys(self):
        data = pa.analyze_password("TestPassword1!", "owasp", check_hibp=False)
        for key in ("policy","length","entropy_bits","crack_time",
                    "score","strength","issues","compliant"):
            self.assertIn(key, data, f"Missing key '{key}' in result")

    def test_policies_defined(self):
        self.assertIn("nist",   pa.POLICIES)
        self.assertIn("owasp",  pa.POLICIES)
        self.assertIn("strict", pa.POLICIES)
        self.assertIn("basic",  pa.POLICIES)

    def test_common_passwords_set_not_empty(self):
        self.assertGreater(len(pa.COMMON_PASSWORDS), 50)

    def test_admin123_in_common(self):
        self.assertIn("admin123", pa.COMMON_PASSWORDS)


# ══════════════════════════════════════════════════════════════════════════════
# 15. TOOLKIT.PY — unified launcher
# ══════════════════════════════════════════════════════════════════════════════

class TestToolkit(unittest.TestCase):

    def test_tools_registry_populated(self):
        self.assertGreater(len(tk.TOOLS), 10)

    def test_profiles_registry_populated(self):
        self.assertGreater(len(tk.PROFILES), 3)

    def test_each_tool_has_required_keys(self):
        for name, tool in tk.TOOLS.items():
            self.assertIn("module",   tool, f"'{name}' missing 'module'")
            self.assertIn("desc",     tool, f"'{name}' missing 'desc'")
            self.assertIn("args",     tool, f"'{name}' missing 'args'")
            self.assertIn("category", tool, f"'{name}' missing 'category'")

    def test_each_profile_has_tools_list(self):
        for name, profile in tk.PROFILES.items():
            self.assertIn("tools", profile, f"Profile '{name}' missing 'tools'")
            self.assertIsInstance(profile["tools"], list)
            self.assertGreater(len(profile["tools"]), 0)

    def test_profile_tools_exist_in_registry(self):
        for pname, profile in tk.PROFILES.items():
            for tname in profile["tools"]:
                self.assertIn(tname, tk.TOOLS,
                              f"Profile '{pname}' references unknown tool '{tname}'")

    def test_tool_args_callable(self):
        for name, tool in tk.TOOLS.items():
            self.assertTrue(callable(tool["args"]),
                            f"Tool '{name}' args must be callable")

    def test_tool_args_returns_list(self):
        for name, tool in tk.TOOLS.items():
            result = tool["args"]("example.com")
            self.assertIsInstance(result, list,
                                  f"Tool '{name}' args() must return list")

    def test_web_full_profile_tools(self):
        expected = {"waf","http-headers","tls","cors","endpoints"}
        actual   = set(tk.PROFILES["web-full"]["tools"])
        self.assertEqual(actual, expected)

    def test_full_profile_contains_web_and_network(self):
        full_tools = set(tk.PROFILES["full"]["tools"])
        for t in ("waf","http-headers","ports","vulns","osint"):
            self.assertIn(t, full_tools,
                          f"'full' profile should contain '{t}'")

    def test_network_profile_has_ports_and_vulns(self):
        tools = tk.PROFILES["network"]["tools"]
        self.assertIn("ports", tools)
        self.assertIn("vulns", tools)

    def test_recon_profile_has_osint_and_subdomains(self):
        tools = tk.PROFILES["recon"]["tools"]
        self.assertIn("osint",      tools)
        self.assertIn("subdomains", tools)

    def test_module_paths_exist(self):
        missing = []
        for name, tool in tk.TOOLS.items():
            if not Path(tool["module"]).exists():
                missing.append(f"{name} → {tool['module']}")
        self.assertEqual(missing, [],
                         "Missing module files:\n" + "\n".join(missing))

    def test_run_tool_unknown_returns_1(self):
        rc = tk.run_tool("nonexistent-tool-xyz", "example.com")
        self.assertEqual(rc, 1)

    def test_run_tool_password_audit(self):
        """run_tool for 'password' should succeed (exit 0)."""
        import tempfile, os
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            tmpfile = f.name
        try:
            rc = tk.run_tool("password", "TestPassword1!", output_file=tmpfile)
            self.assertEqual(rc, 0, f"'password' tool returned non-zero exit code {rc}")
        finally:
            if os.path.exists(tmpfile):
                os.unlink(tmpfile)

    def test_run_tool_hashes(self):
        """run_tool for 'hashes' should succeed."""
        rc = tk.run_tool("hashes", "5f4dcc3b5aa765d61d8327deb882cf99")
        self.assertEqual(rc, 0)

    def test_run_tool_jwt_invalid_token(self):
        """run_tool for 'jwt' with a malformed token should still exit 0 or 1."""
        rc = tk.run_tool("jwt", "not.a.jwt")
        self.assertIn(rc, (0, 1))

    def test_categories_cover_expected_domains(self):
        cats = {tool["category"] for tool in tk.TOOLS.values()}
        for expected in ("web","network","recon","auth","crypto"):
            self.assertIn(expected, cats)


# ══════════════════════════════════════════════════════════════════════════════
# Runner
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("""
╔══════════════════════════════════════════════════════════╗
║   TEST SUITE v3 — ethical-security-toolkit               ║
║   Tools 11-15 + toolkit.py                               ║
╚══════════════════════════════════════════════════════════╝
""")
    loader  = unittest.TestLoader()
    suite   = unittest.TestSuite()
    for cls in [
        TestVulnScannerConstants,
        TestSubdomainTakeover,
        TestEndpointMapper,
        TestPasswordAuditor,
        TestToolkit,
    ]:
        suite.addTests(loader.loadTestsFromTestCase(cls))

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    print(f"\n{'═'*60}")
    print(f"  Tests run  : {result.testsRun}")
    print(f"  Failures   : {len(result.failures)}")
    print(f"  Errors     : {len(result.errors)}")
    status = "✅  ALL PASSED" if result.wasSuccessful() else "❌  SOME FAILED"
    print(f"  Status     : {status}")
    print(f"{'═'*60}\n")
    sys.exit(0 if result.wasSuccessful() else 1)
