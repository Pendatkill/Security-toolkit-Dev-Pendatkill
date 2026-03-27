#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          ENDPOINT MAPPER                             ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical security auditing          ║
╚══════════════════════════════════════════════════════╝

Maps web application endpoints: probes common sensitive
paths (admin panels, backups, configs, API docs) and
identifies exposed resources. For authorized use only.
"""

import argparse
import concurrent.futures
import json
import re
import sys
import urllib.request
import urllib.error
from datetime import datetime
from urllib.parse import urljoin, urlparse

__version__ = "1.0.0"
__author__  = "pendatkill"

# ── Wordlist ──────────────────────────────────────────────────────────────────

SENSITIVE_PATHS = {
    "Admin / Control Panels": [
        "/admin", "/admin/", "/admin/login", "/administrator",
        "/adminpanel", "/manage", "/management", "/dashboard",
        "/wp-admin", "/wp-login.php", "/wp-admin/admin-ajax.php",
        "/phpmyadmin", "/phpmyadmin/", "/pma", "/phpMyAdmin",
        "/cpanel", "/whm", "/plesk", "/directadmin",
        "/jenkins", "/jenkins/login", "/:8080/jenkins",
        "/grafana", "/kibana", "/portainer",
        "/admin.php", "/admin.html", "/admin/index.php",
        "/backend", "/backend/login", "/control",
        "/panel", "/controlpanel", "/siteadmin",
    ],
    "API & Documentation": [
        "/api", "/api/v1", "/api/v2", "/api/v3",
        "/api/swagger", "/swagger", "/swagger-ui",
        "/swagger-ui.html", "/swagger/index.html",
        "/swagger.json", "/swagger.yaml",
        "/openapi.json", "/openapi.yaml",
        "/api-docs", "/api/docs", "/docs",
        "/redoc", "/graphql", "/graphql/console",
        "/graphiql", "/__graphql",
        "/rest", "/rest/v1", "/rest/api",
        "/v1", "/v2", "/v3",
        "/api/health", "/health", "/healthz",
        "/status", "/ping", "/metrics",
        "/actuator", "/actuator/health",
        "/actuator/env", "/actuator/beans",
    ],
    "Configuration & Credentials": [
        "/.env", "/.env.local", "/.env.production",
        "/.env.development", "/.env.backup",
        "/config.php", "/config.json", "/config.yaml",
        "/config.yml", "/config.xml", "/configuration.php",
        "/settings.php", "/settings.py", "/settings.json",
        "/database.yml", "/database.php",
        "/wp-config.php", "/wp-config.php.bak",
        "/application.properties", "/application.yml",
        "/.htaccess", "/.htpasswd",
        "/web.config", "/web.config.bak",
        "/secrets.json", "/secrets.yaml",
        "/credentials.json", "/credentials.xml",
        "/.aws/credentials", "/.ssh/id_rsa",
        "/id_rsa", "/id_dsa", "/server.key",
        "/private.key", "/privkey.pem",
    ],
    "Backup & Source Files": [
        "/backup", "/backup.zip", "/backup.tar.gz",
        "/backup.sql", "/db.sql", "/dump.sql",
        "/database.sql", "/data.sql",
        "/site.zip", "/website.zip",
        "/backup/", "/backups/",
        "/old/", "/bak/", "/temp/",
        "/.git", "/.git/HEAD", "/.git/config",
        "/.git/COMMIT_EDITMSG",
        "/.svn", "/.svn/entries",
        "/.hg", "/.DS_Store",
        "/Thumbs.db",
        "/.gitignore", "/.gitlab-ci.yml",
        "/Dockerfile", "/docker-compose.yml",
        "/docker-compose.yaml",
        "/.travis.yml", "/Jenkinsfile",
        "/README.md", "/CHANGELOG.md",
        "/package.json", "/composer.json",
        "/requirements.txt", "/Pipfile",
    ],
    "Debug & Dev Endpoints": [
        "/debug", "/debug/", "/test", "/dev",
        "/console", "/rails/console",
        "/php-info.php", "/phpinfo.php", "/info.php",
        "/server-status", "/server-info",
        "/status.php", "/status/",
        "/_profiler", "/_profiler/phpinfo",
        "/trace", "/trace.axd",
        "/elmah.axd", "/ScriptResource.axd",
        "/error_log", "/error.log", "/access.log",
        "/.well-known/security.txt",
        "/robots.txt", "/sitemap.xml",
        "/crossdomain.xml", "/clientaccesspolicy.xml",
    ],
    "Cloud & Infrastructure": [
        "/metadata", "/latest/meta-data",
        "/metadata/instance",
        "/openstack/latest/meta_data.json",
        "/.well-known/acme-challenge/",
        "/_ah/admin", "/_ah/api/explorer",
        "/s3", "/blob",
    ],
}

# Flatten paths for scanning
ALL_PATHS = [(category, path)
             for category, paths in SENSITIVE_PATHS.items()
             for path in paths]

# ── Response classifier ───────────────────────────────────────────────────────

INTERESTING_PATTERNS = {
    "Secret/Key Exposed":    (r"(api.?key|secret|password|token|credential)\s*[=:]\s*\S+", "CRITICAL"),
    "Private Key":           (r"-----BEGIN (RSA |EC )?PRIVATE KEY-----",                   "CRITICAL"),
    "AWS Credentials":       (r"AKIA[0-9A-Z]{16}",                                        "CRITICAL"),
    "Database Config":       (r"(DB_PASSWORD|DATABASE_URL|MYSQL_|POSTGRES_)\s*=",         "HIGH"),
    "Git Config":            (r"\[core\]|\[remote",                                        "HIGH"),
    "PHP Config Exposure":   (r"<\?php|\bdefine\(\s*'DB_",                                "HIGH"),
    "Directory Listing":     (r"Index of /|Directory listing for",                         "MEDIUM"),
    "Stack Trace":           (r"(Exception|Traceback|at com\.|at java\.|Fatal error)",     "MEDIUM"),
    "Debug Info":            (r"(phpinfo\(\)|Server API|PHP Version|System:)",             "MEDIUM"),
    "Internal IP Exposed":   (r"\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.1[6-9]\.\d+\.\d+)\b", "LOW"),
    "Email Exposed":         (r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",         "INFO"),
}

INTERESTING_STATUS = {200, 201, 204, 206, 301, 302, 401, 403, 405, 500, 503}
VULN_STATUS        = {200, 201}

SEVERITY_COLOR = {
    "CRITICAL":"\033[95m","HIGH":"\033[91m","MEDIUM":"\033[93m",
    "LOW":"\033[94m","OK":"\033[92m","INFO":"\033[96m","RESET":"\033[0m"
}
def color(t,l): return f"{SEVERITY_COLOR.get(l,'')}{t}{SEVERITY_COLOR['RESET']}"

# ── HTTP probe ────────────────────────────────────────────────────────────────

def probe(base_url: str, path: str, category: str,
          timeout: int = 5) -> dict | None:
    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
    req = urllib.request.Request(url, headers={
        "User-Agent": f"SecurityAudit/1.0 ({__author__})",
        "Accept":     "*/*",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            body   = resp.read(8192).decode("utf-8","replace")
            ctype  = dict(resp.headers).get("Content-Type","")
    except urllib.error.HTTPError as e:
        status = e.code
        try:    body = e.read(4096).decode("utf-8","replace")
        except: body = ""
        ctype  = ""
    except Exception:
        return None

    if status not in INTERESTING_STATUS:
        return None

    # Classify response
    severity = "INFO"
    findings = []
    if status in VULN_STATUS:
        for label, (pattern, sev) in INTERESTING_PATTERNS.items():
            if re.search(pattern, body, re.IGNORECASE):
                findings.append({"label": label, "severity": sev})
                if sev in ("CRITICAL","HIGH") and severity not in ("CRITICAL",):
                    severity = sev

        if not findings:
            severity = "MEDIUM" if status == 200 else "LOW"

    return {
        "url":      url,
        "path":     path,
        "category": category,
        "status":   status,
        "severity": severity,
        "content_type": ctype[:60],
        "size":     len(body),
        "findings": findings,
        "snippet":  body[:200].strip(),
    }

# ── Scanner ───────────────────────────────────────────────────────────────────

def scan(base_url: str, categories: list[str] = None,
         timeout: int = 5, threads: int = 30) -> dict:
    if not base_url.startswith(("http://","https://")):
        base_url = "https://" + base_url

    paths_to_scan = [(cat, path) for cat, path in ALL_PATHS
                     if categories is None or cat in categories]

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(probe, base_url, path, cat, timeout): (cat, path)
                   for cat, path in paths_to_scan}
        for future in concurrent.futures.as_completed(futures):
            r = future.result()
            if r:
                results.append(r)

    sev_order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
    results.sort(key=lambda x: (sev_order.get(x["severity"],9), x["status"]))

    counts = {}
    for r in results:
        counts[r["severity"]] = counts.get(r["severity"],0)+1

    return {
        "developer":    __author__,
        "timestamp":    datetime.now().isoformat(),
        "target":       base_url,
        "paths_probed": len(paths_to_scan),
        "found":        len(results),
        "severity_counts": counts,
        "results":      results,
    }

# ── Output ────────────────────────────────────────────────────────────────────

def print_report(data: dict):
    print(f"""
{'═'*62}
  ENDPOINT MAPPER — pendatkill
  Target  : {data['target']}
  Probed  : {data['paths_probed']} paths  |  Found: {data['found']}
  Date    : {data['timestamp'][:19]}
{'═'*62}
""")
    if not data["results"]:
        print(f"  {color('No sensitive endpoints found.', 'OK')}\n")
        return

    last_cat = None
    for r in data["results"]:
        if r["category"] != last_cat:
            last_cat = r["category"]
            print(f"  ── {r['category']} ──────────────────────────────\n")
        sev = r["severity"]
        print(f"  {color(f'[{sev}]', sev)} [{r['status']}] {r['url']}")
        if r["findings"]:
            for f in r["findings"]:
                fs = f["severity"]
                print(f"         {color('⚠ ' + f['label'], fs)}")
        elif r["snippet"]:
            snip = r["snippet"][:80].replace("\n"," ")
            print(f"         {snip}")
        print()

    sc = data["severity_counts"]
    print(f"{'─'*62}")
    for sev in ("CRITICAL","HIGH","MEDIUM","LOW","INFO"):
        if sc.get(sev):
            print(f"  {color(sev, sev)}: {sc[sev]}", end="   ")
    print(f"\n{'═'*62}\n")

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    cats = list(SENSITIVE_PATHS.keys())
    parser = argparse.ArgumentParser(description="Endpoint Mapper — pendatkill")
    parser.add_argument("-u","--url",    required=True)
    parser.add_argument("--category",   choices=cats+["all"], default="all",
                        help="Limit scan to specific category")
    parser.add_argument("--timeout",    type=int, default=5)
    parser.add_argument("--threads",    type=int, default=30)
    parser.add_argument("--json",       action="store_true")
    parser.add_argument("-o","--output",help="Save JSON to file")
    args = parser.parse_args()

    selected = None if args.category == "all" else [args.category]
    total = sum(len(v) for v in SENSITIVE_PATHS.values()) if not selected \
            else len(SENSITIVE_PATHS.get(args.category,[]))
    print(f"[pendatkill] Endpoint Mapper — {args.url} ({total} paths)")

    data = scan(args.url, selected, args.timeout, args.threads)

    if args.json or args.output:
        out = json.dumps(data, indent=2)
        if args.output:
            with open(args.output,"w") as f: f.write(out)
            print(f"[✓] Saved to {args.output}")
        if args.json: print(out)
    else:
        print_report(data)

if __name__ == "__main__":
    main()
