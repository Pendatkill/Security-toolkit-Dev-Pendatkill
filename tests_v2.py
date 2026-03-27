#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║    ETHICAL SECURITY TOOLKIT — TEST SUITE v2          ║
║    Tools 6-10  |  Developer: pendatkill              ║
╚══════════════════════════════════════════════════════╝
"""

import base64
import http.server
import json
import sys
import threading
import time
from pathlib import Path

TOOLKIT = Path("/sessions/serene-friendly-thompson/mnt/proyectos claude/ethical-security-toolkit")
for d in ["port-scanner","jwt-analyzer","cors-tester","hash-identifier","waf-detector"]:
    sys.path.insert(0, str(TOOLKIT / d))

import port_scanner    as ps
import jwt_analyzer    as ja
import cors_tester     as ct
import hash_identifier as hi
import waf_detector    as wd

PASS = 0; FAIL = 0; RESULTS = []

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
# BLOCK 6 — PORT SCANNER
# ═══════════════════════════════════════════════════════════════════════════
print("\n" + "═"*60)
print("  BLOCK 6 · PORT SCANNER")
print("═"*60)

def t_ps_parse_ports_csv():
    assert ps.parse_ports("80,443,8080") == [80, 443, 8080]

def t_ps_parse_ports_range():
    r = ps.parse_ports("20-25")
    assert r == [20,21,22,23,24,25]

def t_ps_parse_ports_preset_top20():
    p = ps.parse_ports("top20")
    assert 80 in p and 443 in p and 22 in p
    assert len(p) == 20

def t_ps_parse_ports_preset_web():
    p = ps.parse_ports("web")
    assert 80 in p and 443 in p and 8080 in p

def t_ps_parse_ports_mixed():
    p = ps.parse_ports("22,80,100-103")
    assert 22 in p and 80 in p and 100 in p and 103 in p

def t_ps_risk_ports():
    assert 3389 in ps.RISK_PORTS   # RDP
    assert 27017 in ps.RISK_PORTS  # MongoDB
    assert 6379 in ps.RISK_PORTS   # Redis
    assert 2375 in ps.RISK_PORTS   # Docker (unauthenticated)

def t_ps_service_names():
    assert ps.COMMON_PORTS[22]  == "SSH"
    assert ps.COMMON_PORTS[80]  == "HTTP"
    assert ps.COMMON_PORTS[443] == "HTTPS"
    assert ps.COMMON_PORTS[3306]== "MySQL"

def t_ps_local_open_port():
    """Start a local server and verify scanner finds it."""
    import socket
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 19876))
    srv.listen(1)
    try:
        result = ps.scan_port("127.0.0.1", 19876, timeout=2.0, grab=False)
        assert result is not None, "Port should be detected as open"
        assert result["state"] == "open"
        assert result["port"] == 19876
    finally:
        srv.close()

def t_ps_closed_port():
    result = ps.scan_port("127.0.0.1", 19877, timeout=1.0, grab=False)
    assert result is None, "Closed port should return None"

def t_ps_resolve_localhost():
    ip, hostname = ps.resolve_host("127.0.0.1")
    assert ip == "127.0.0.1"

def t_ps_scan_result_structure():
    data = ps.scan("127.0.0.1", [19878], timeout=1.0, threads=1, grab_banners=False)
    assert "developer" in data and data["developer"] == "pendatkill"
    assert "open_ports" in data
    assert "ports_scanned" in data and data["ports_scanned"] == 1
    assert "results" in data
    assert "elapsed_sec" in data

for fn in [t_ps_parse_ports_csv, t_ps_parse_ports_range, t_ps_parse_ports_preset_top20,
           t_ps_parse_ports_preset_web, t_ps_parse_ports_mixed, t_ps_risk_ports,
           t_ps_service_names, t_ps_local_open_port, t_ps_closed_port,
           t_ps_resolve_localhost, t_ps_scan_result_structure]:
    test(fn.__name__.replace("t_ps_","PORT: "), fn)


# ═══════════════════════════════════════════════════════════════════════════
# BLOCK 7 — JWT ANALYZER
# ═══════════════════════════════════════════════════════════════════════════
print("\n" + "═"*60)
print("  BLOCK 7 · JWT ANALYZER")
print("═"*60)

def make_jwt(header: dict, payload: dict, sig: str = "fakesig") -> str:
    def b64(d): return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{b64(header)}.{b64(payload)}.{sig}"

def t_jwt_decode_valid():
    token = make_jwt({"alg":"HS256","typ":"JWT"}, {"sub":"user1","exp":9999999999})
    data = ja.analyze(token)
    assert "error" not in data
    assert data["header"]["alg"] == "HS256"
    assert data["payload"]["sub"] == "user1"

def t_jwt_none_algorithm():
    token = make_jwt({"alg":"none","typ":"JWT"}, {"sub":"user1"})
    data = ja.analyze(token)
    assert any(i["severity"] == "CRITICAL" for i in data["issues"])
    assert data["grade"] == "F"

def t_jwt_no_expiry():
    token = make_jwt({"alg":"RS256","typ":"JWT"}, {"sub":"user1","iss":"auth.example.com"})
    data = ja.analyze(token)
    issues = [i for i in data["issues"] if "exp" in i["detail"].lower() or "expir" in i["detail"].lower()]
    assert len(issues) > 0, "Should flag missing expiry"

def t_jwt_expired():
    token = make_jwt({"alg":"RS256","typ":"JWT"}, {"sub":"u","exp":1000000})  # expired long ago
    data = ja.analyze(token)
    assert data["times"]["status"] == "EXPIRED"
    exp_issues = [i for i in data["issues"] if "EXPIRED" in i["detail"].upper() or "expired" in i["detail"].lower()]
    assert len(exp_issues) > 0

def t_jwt_sensitive_claim():
    token = make_jwt({"alg":"RS256"}, {"sub":"u","exp":9999999999,"password":"s3cr3t"})
    data = ja.analyze(token)
    sens = [i for i in data["issues"] if i["category"] == "Sensitive Data"]
    assert len(sens) > 0, "Should flag 'password' claim"
    assert any(i["severity"] == "CRITICAL" for i in sens)

def t_jwt_jku_header():
    token = make_jwt({"alg":"RS256","typ":"JWT","jku":"https://evil.com/keys"},
                     {"sub":"u","exp":9999999999})
    data = ja.analyze(token)
    jku_issues = [i for i in data["issues"] if "jku" in i["detail"].lower()]
    assert len(jku_issues) > 0

def t_jwt_invalid_format():
    data = ja.analyze("not.a.valid.jwt.at.all.extra")
    assert "error" in data

def t_jwt_strong_algo():
    token = make_jwt({"alg":"RS256","typ":"JWT"},
                     {"sub":"u","exp":9999999999,"iss":"auth.example.com","aud":"app"})
    data = ja.analyze(token)
    alg_issues = [i for i in data["issues"] if i["category"] == "Algorithm"]
    assert len(alg_issues) == 0, f"RS256 should not flag algorithm issues, got: {alg_issues}"

def t_jwt_grade_structure():
    token = make_jwt({"alg":"RS256"},
                     {"sub":"u","exp":9999999999,"iss":"auth.example.com"})
    data = ja.analyze(token)
    assert "grade" in data
    assert data["grade"] in ("A+","B+","B","C","D","F")
    assert "developer" in data and data["developer"] == "pendatkill"

for fn in [t_jwt_decode_valid, t_jwt_none_algorithm, t_jwt_no_expiry, t_jwt_expired,
           t_jwt_sensitive_claim, t_jwt_jku_header, t_jwt_invalid_format,
           t_jwt_strong_algo, t_jwt_grade_structure]:
    test(fn.__name__.replace("t_jwt_","JWT: "), fn)


# ═══════════════════════════════════════════════════════════════════════════
# BLOCK 8 — CORS TESTER
# ═══════════════════════════════════════════════════════════════════════════
print("\n" + "═"*60)
print("  BLOCK 8 · CORS TESTER")
print("═"*60)

def t_cors_build_origins():
    origins = ct.build_test_origins("https://example.com")
    labels = [o[1] for o in origins]
    assert "Foreign domain" in labels
    assert "Null origin (sandbox iframe)" in labels
    assert "Same origin" in labels
    assert len(origins) >= 6

def t_cors_eval_wildcard():
    resp = {"acao": "*", "acac": "", "status": 200, "error": None}
    issues = ct.evaluate_response("https://evil.com","Foreign",resp,"https://example.com")
    assert len(issues) > 0
    assert issues[0]["severity"] in ("HIGH","CRITICAL")

def t_cors_eval_wildcard_with_creds():
    resp = {"acao": "*", "acac": "true", "status": 200, "error": None}
    issues = ct.evaluate_response("https://evil.com","Foreign",resp,"https://example.com")
    assert any(i["severity"] == "CRITICAL" for i in issues)

def t_cors_eval_reflected_evil():
    resp = {"acao": "https://evil.com", "acac": "", "status": 200, "error": None}
    issues = ct.evaluate_response("https://evil.com","Foreign",resp,"https://example.com")
    assert len(issues) > 0
    assert any(i["severity"] in ("HIGH","CRITICAL") for i in issues)

def t_cors_eval_null():
    resp = {"acao": "null", "acac": "", "status": 200, "error": None}
    issues = ct.evaluate_response("null","Null",resp,"https://example.com")
    assert len(issues) > 0
    assert any(i["severity"] == "HIGH" for i in issues)

def t_cors_eval_no_acao():
    resp = {"acao": "", "acac": "", "status": 200, "error": None}
    issues = ct.evaluate_response("https://evil.com","Foreign",resp,"https://example.com")
    assert len(issues) == 0, "No ACAO = no issue"

def t_cors_local_server_no_cors():
    """Server with no CORS headers should report no issues."""
    class NoCORSHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK")
        def log_message(self, *a): pass

    import socket
    port = 19900
    srv  = http.server.HTTPServer(("127.0.0.1", port), NoCORSHandler)
    t    = threading.Thread(target=srv.serve_forever); t.daemon=True; t.start()
    time.sleep(0.2)
    try:
        data = ct.analyze(f"http://127.0.0.1:{port}", timeout=3, test_preflight=False)
        assert data["issues_found"] == 0
        assert data["grade"] == "A+"
    finally:
        srv.shutdown()

def t_cors_local_server_wildcard():
    """Server reflecting wildcard ACAO should be flagged."""
    class WildcardHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin","*")
            self.end_headers()
            self.wfile.write(b"OK")
        def log_message(self, *a): pass

    port = 19901
    srv  = http.server.HTTPServer(("127.0.0.1", port), WildcardHandler)
    t    = threading.Thread(target=srv.serve_forever); t.daemon=True; t.start()
    time.sleep(0.2)
    try:
        data = ct.analyze(f"http://127.0.0.1:{port}", timeout=3, test_preflight=False)
        assert data["issues_found"] > 0
        assert any(i["severity"] in ("HIGH","CRITICAL") for i in data["issues"])
    finally:
        srv.shutdown()

def t_cors_reflected_with_credentials():
    """Reflected origin + credentials = CRITICAL."""
    class ReflectCredHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            origin = self.headers.get("Origin","https://unknown.com")
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.end_headers()
            self.wfile.write(b"OK")
        def log_message(self, *a): pass

    port = 19902
    srv  = http.server.HTTPServer(("127.0.0.1", port), ReflectCredHandler)
    t    = threading.Thread(target=srv.serve_forever); t.daemon=True; t.start()
    time.sleep(0.2)
    try:
        data = ct.analyze(f"http://127.0.0.1:{port}", timeout=3, test_preflight=False)
        assert any(i["severity"] == "CRITICAL" for i in data["issues"]), \
            f"Expected CRITICAL, got: {data['issues']}"
    finally:
        srv.shutdown()

for fn in [t_cors_build_origins, t_cors_eval_wildcard, t_cors_eval_wildcard_with_creds,
           t_cors_eval_reflected_evil, t_cors_eval_null, t_cors_eval_no_acao,
           t_cors_local_server_no_cors, t_cors_local_server_wildcard,
           t_cors_reflected_with_credentials]:
    test(fn.__name__.replace("t_cors_","CORS: "), fn)


# ═══════════════════════════════════════════════════════════════════════════
# BLOCK 9 — HASH IDENTIFIER
# ═══════════════════════════════════════════════════════════════════════════
print("\n" + "═"*60)
print("  BLOCK 9 · HASH IDENTIFIER")
print("═"*60)

def t_hi_identify_md5():
    result = hi.identify("5f4dcc3b5aa765d61d8327deb882cf99")
    names = [m["name"] for m in result]
    assert "MD5" in names

def t_hi_identify_sha1():
    result = hi.identify("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")
    names = [m["name"] for m in result]
    assert "SHA-1" in names

def t_hi_identify_sha256():
    result = hi.identify("a" * 64)
    names = [m["name"] for m in result]
    assert "SHA-256" in names

def t_hi_identify_sha512():
    result = hi.identify("a" * 128)
    names = [m["name"] for m in result]
    assert "SHA-512" in names

def t_hi_identify_bcrypt():
    bcrypt_hash = "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"
    result = hi.identify(bcrypt_hash)
    names = [m["name"] for m in result]
    assert "bcrypt" in names

def t_hi_identify_argon2():
    argon2_hash = "$argon2id$v=19$m=65536,t=2,p=1$abc$xyz"
    result = hi.identify(argon2_hash)
    names = [m["name"] for m in result]
    assert "Argon2" in names

def t_hi_security_ratings():
    md5_m = hi.identify("5f4dcc3b5aa765d61d8327deb882cf99")
    md5_secs = [m["security"] for m in md5_m if m["name"] == "MD5"]
    assert "BROKEN" in md5_secs

    sha256_m = hi.identify("a"*64)
    sha_secs = [m["security"] for m in sha256_m if "SHA-256" in m["name"]]
    assert "STRONG" in sha_secs

def t_hi_compute_sha256():
    digest = hi.compute_hash("password", "sha256")
    assert digest == "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"

def t_hi_compute_md5():
    digest = hi.compute_hash("password", "md5")
    assert digest == "5f4dcc3b5aa765d61d8327deb882cf99"

def t_hi_compute_sha512():
    digest = hi.compute_hash("test", "sha512")
    assert len(digest) == 128

def t_hi_compute_all():
    results = hi.compute_all("hello")
    assert "sha256" in results
    assert "md5" in results
    assert "sha512" in results
    for h in results.values():
        assert isinstance(h, str) and len(h) > 0

def t_hi_entropy():
    low_e  = hi.shannon_entropy("aaaaaaaaaa")
    high_e = hi.shannon_entropy("aB3!xZ9#mQ")
    assert low_e < high_e

def t_hi_unknown_hash():
    result = hi.identify("ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ")  # 32 non-hex chars
    assert len(result) > 0  # fallback must always return something

for fn in [t_hi_identify_md5, t_hi_identify_sha1, t_hi_identify_sha256,
           t_hi_identify_sha512, t_hi_identify_bcrypt, t_hi_identify_argon2,
           t_hi_security_ratings, t_hi_compute_sha256, t_hi_compute_md5,
           t_hi_compute_sha512, t_hi_compute_all, t_hi_entropy, t_hi_unknown_hash]:
    test(fn.__name__.replace("t_hi_","HASH: "), fn)


# ═══════════════════════════════════════════════════════════════════════════
# BLOCK 10 — WAF DETECTOR
# ═══════════════════════════════════════════════════════════════════════════
print("\n" + "═"*60)
print("  BLOCK 10 · WAF DETECTOR")
print("═"*60)

def t_waf_signatures_loaded():
    assert len(wd.WAF_SIGNATURES) >= 10
    names = [s["name"] for s in wd.WAF_SIGNATURES]
    assert "Cloudflare" in names
    assert "AWS WAF" in names
    assert "ModSecurity" in names

def t_waf_no_waf_detected():
    """Plain server with no WAF headers should not be detected."""
    class PlainHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Server","Apache/2.4")
            self.send_header("Content-Type","text/html")
            self.end_headers()
            self.wfile.write(b"<h1>Hello</h1>")
        def log_message(self, *a): pass

    port = 19950
    srv  = http.server.HTTPServer(("127.0.0.1", port), PlainHandler)
    t    = threading.Thread(target=srv.serve_forever); t.daemon=True; t.start()
    time.sleep(0.2)
    try:
        data = wd.detect(f"http://127.0.0.1:{port}", timeout=3)
        assert "error" not in data
        assert not data["waf_detected"]
        assert data["detections"] == []
    finally:
        srv.shutdown()

def t_waf_cloudflare_detected():
    """Server sending Cloudflare headers should be identified."""
    class CFHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Server","cloudflare")
            self.send_header("CF-RAY","7a1b2c3d4e5f-LAX")
            self.send_header("CF-Cache-Status","HIT")
            self.end_headers()
            self.wfile.write(b"OK")
        def log_message(self, *a): pass

    port = 19951
    srv  = http.server.HTTPServer(("127.0.0.1", port), CFHandler)
    t    = threading.Thread(target=srv.serve_forever); t.daemon=True; t.start()
    time.sleep(0.2)
    try:
        data = wd.detect(f"http://127.0.0.1:{port}", timeout=3)
        assert data["waf_detected"]
        names = [d["waf"] for d in data["detections"]]
        assert "Cloudflare" in names
    finally:
        srv.shutdown()

def t_waf_response_structure():
    data = wd.detect("http://127.0.0.1:19999", timeout=1)
    # Either an error or a valid structure
    if "error" in data:
        pass  # Connection refused — that's fine for this test
    else:
        for key in ["developer","url","waf_detected","detections","header_observations"]:
            assert key in data
        assert data["developer"] == "pendatkill"

def t_waf_probe_path():
    assert "waf_probe" in wd.PROBE_PATH
    assert "script" in wd.PROBE_PATH.lower()

for fn in [t_waf_signatures_loaded, t_waf_no_waf_detected, t_waf_cloudflare_detected,
           t_waf_response_structure, t_waf_probe_path]:
    test(fn.__name__.replace("t_waf_","WAF: "), fn)


# ═══════════════════════════════════════════════════════════════════════════
# FINAL RESULTS
# ═══════════════════════════════════════════════════════════════════════════
total = PASS + FAIL
print(f"\n{'═'*60}")
print(f"  RESULTS: {PASS}/{total} tests passed  |  {FAIL} failed")
print(f"{'═'*60}")
if FAIL:
    print("\n  Failed tests:")
    for icon,name,err in RESULTS:
        if icon == "❌":
            print(f"    ❌ {name}")
            if err: print(f"       {err}")
grade = "✅ ALL PASSED" if FAIL == 0 else f"⚠  {FAIL} FAILED"
print(f"\n  {grade}\n")
sys.exit(0 if FAIL == 0 else 1)
