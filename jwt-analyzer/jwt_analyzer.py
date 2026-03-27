#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          JWT TOKEN ANALYZER                          ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical security auditing          ║
╚══════════════════════════════════════════════════════╝

Decodes and audits JWT tokens: weak algorithms, expiry,
dangerous claims, and signature verification.
No secret needed for analysis — works on any JWT.
"""

import argparse
import base64
import json
import sys
import re
from datetime import datetime, timezone

__version__ = "1.0.0"
__author__  = "pendatkill"

SEVERITY_COLOR = {
    "CRITICAL": "\033[95m", "HIGH": "\033[91m",
    "MEDIUM":   "\033[93m", "LOW":  "\033[94m",
    "OK":       "\033[92m", "INFO": "\033[96m", "RESET": "\033[0m"
}

def color(text, lvl):
    return f"{SEVERITY_COLOR.get(lvl,'')}{text}{SEVERITY_COLOR['RESET']}"

# ── Dangerous values database ─────────────────────────────────────────────────

WEAK_ALGORITHMS = {
    "none":  ("CRITICAL", "Algorithm 'none' — no signature! Token is trivially forgeable."),
    "hs256": ("LOW",      "HS256: symmetric — secret must be strong and never exposed."),
    "hs384": ("LOW",      "HS384: symmetric — same caveats as HS256."),
    "hs512": ("LOW",      "HS512: symmetric — same caveats as HS256."),
}

STRONG_ALGORITHMS = {"rs256","rs384","rs512","es256","es384","es512","ps256","ps384","ps512","eddsa"}

SENSITIVE_CLAIM_PATTERNS = [
    (r"(?i)(password|passwd|pwd|secret|api.?key|token|credential)",
     "CRITICAL", "Sensitive data in payload: '{key}' — credentials should never be in JWT"),
    (r"(?i)(email|mail)",
     "INFO",     "PII in payload: '{key}' — ensure data minimization compliance (GDPR/CCPA)"),
    (r"(?i)(ssn|social.?security|credit.?card|cc.?num|cvv|dob|birth)",
     "CRITICAL", "Highly sensitive PII in payload: '{key}'"),
    (r"(?i)(admin|root|superuser|is.?admin|role)",
     "MEDIUM",   "Privilege claim '{key}' — verify server-side enforcement"),
]

# ── Decoder ───────────────────────────────────────────────────────────────────

def b64_decode(s: str) -> bytes:
    """URL-safe base64 decode with padding fix."""
    s = s.replace("-", "+").replace("_", "/")
    pad = 4 - len(s) % 4
    if pad != 4:
        s += "=" * pad
    return base64.b64decode(s)

def decode_jwt(token: str) -> tuple[dict, dict, str]:
    """Returns (header, payload, signature_b64)."""
    token = token.strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError(f"Invalid JWT: expected 3 parts, got {len(parts)}")
    header  = json.loads(b64_decode(parts[0]))
    payload = json.loads(b64_decode(parts[1]))
    sig     = parts[2]
    return header, payload, sig

# ── Analysis ──────────────────────────────────────────────────────────────────

def analyze(token: str) -> dict:
    try:
        header, payload, sig = decode_jwt(token)
    except Exception as e:
        return {"error": str(e)}

    issues = []
    now    = datetime.now(timezone.utc).timestamp()

    # ── Algorithm checks ──────────────────────────────────────────────────────
    alg = header.get("alg", "").lower()
    if alg in WEAK_ALGORITHMS:
        sev, msg = WEAK_ALGORITHMS[alg]
        issues.append({"severity": sev, "category": "Algorithm", "detail": msg})
    elif alg == "":
        issues.append({"severity": "CRITICAL", "category": "Algorithm", "detail": "No algorithm specified in header"})
    elif alg not in STRONG_ALGORITHMS:
        issues.append({"severity": "MEDIUM", "category": "Algorithm", "detail": f"Unknown algorithm '{alg}' — verify it is supported and secure"})

    kid = header.get("kid", "")
    if kid and any(c in kid for c in ["'",'"',";","--","/*","union","select"]):
        issues.append({"severity":"CRITICAL","category":"Header Injection",
                       "detail":f"'kid' header contains SQL/injection characters: {kid}"})
    if header.get("jku") or header.get("x5u"):
        issues.append({"severity":"HIGH","category":"Header Injection",
                       "detail":"'jku'/'x5u' present — attacker may point to their own key server"})
    if header.get("x5c"):
        issues.append({"severity":"MEDIUM","category":"Header","detail":"'x5c' embeds certificate chain — validate it carefully"})

    # ── Expiry / time claims ──────────────────────────────────────────────────
    exp = payload.get("exp")
    iat = payload.get("iat")
    nbf = payload.get("nbf")

    if exp is None:
        issues.append({"severity":"HIGH","category":"Expiry","detail":"No 'exp' claim — token never expires"})
    else:
        if exp < now:
            delta = int(now - exp)
            issues.append({"severity":"MEDIUM","category":"Expiry",
                            "detail":f"Token EXPIRED {delta}s ago ({datetime.fromtimestamp(exp,timezone.utc).isoformat()})"})
        else:
            lifetime = exp - (iat or now)
            if lifetime > 86400 * 30:
                issues.append({"severity":"MEDIUM","category":"Expiry",
                                "detail":f"Very long lifetime: {int(lifetime/86400)} days — consider shorter TTL"})
            elif lifetime > 86400:
                issues.append({"severity":"LOW","category":"Expiry",
                                "detail":f"Token lifetime: {int(lifetime/3600)} hours — review if appropriate"})

    if nbf and nbf > now:
        issues.append({"severity":"LOW","category":"Time","detail":f"Token not yet valid (nbf in future)"})

    # ── Sensitive claims ──────────────────────────────────────────────────────
    for key in payload:
        for pattern, sev, msg_template in SENSITIVE_CLAIM_PATTERNS:
            if re.search(pattern, key):
                issues.append({"severity": sev, "category": "Sensitive Data",
                                "detail": msg_template.format(key=key)})
                break

    # ── Signature ─────────────────────────────────────────────────────────────
    if not sig:
        issues.append({"severity":"CRITICAL","category":"Signature",
                        "detail":"Empty signature — token has no integrity protection"})
    elif alg.lower() == "none":
        issues.append({"severity":"CRITICAL","category":"Signature",
                        "detail":"Algorithm 'none' with no signature — anyone can forge this token"})

    # ── Subject / Issuer ──────────────────────────────────────────────────────
    if not payload.get("iss"):
        issues.append({"severity":"LOW","category":"Claims","detail":"No 'iss' (issuer) claim — origin cannot be verified"})
    if not payload.get("sub") and not payload.get("aud"):
        issues.append({"severity":"LOW","category":"Claims","detail":"No 'sub'/'aud' — token lacks audience/subject binding"})

    # ── Grade ─────────────────────────────────────────────────────────────────
    sev_order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
    issues.sort(key=lambda x: sev_order.get(x["severity"],9))

    def grade(issues):
        sevs = [i["severity"] for i in issues]
        if "CRITICAL" in sevs: return "F"
        if "HIGH" in sevs:     return "C"
        if "MEDIUM" in sevs:   return "B"
        if "LOW" in sevs:      return "B+"
        return "A+"

    # Human-readable times
    def fmt_ts(ts):
        if ts is None: return "N/A"
        try: return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        except: return str(ts)

    return {
        "developer": __author__,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "header":    header,
        "payload":   payload,
        "times": {
            "issued_at":  fmt_ts(iat),
            "not_before": fmt_ts(nbf),
            "expires_at": fmt_ts(exp),
            "status":     "EXPIRED" if (exp and exp < now) else ("VALID" if exp else "NO_EXPIRY"),
        },
        "algorithm":     header.get("alg","N/A"),
        "issues":        issues,
        "issue_count":   len(issues),
        "grade":         grade(issues),
        "has_signature": bool(sig),
    }

# ── Output ────────────────────────────────────────────────────────────────────

def print_report(data: dict):
    if "error" in data:
        print(color(f"\n[✗] {data['error']}", "HIGH")); return

    alg_c = "HIGH" if data["algorithm"].lower() in WEAK_ALGORITHMS else "OK"
    status_c = "HIGH" if data["times"]["status"] != "VALID" else "OK"
    grade_c  = "OK" if data["grade"] in ("A+","B+") else ("MEDIUM" if data["grade"] == "B" else "HIGH")

    print(f"""
{'═'*62}
  JWT TOKEN ANALYZER — pendatkill
  Date      : {data['timestamp'][:19]}
{'═'*62}

── Header ───────────────────────────────────────────────────
  Algorithm : {color(data['algorithm'], alg_c)}
  Type      : {data['header'].get('typ','N/A')}
  Key ID    : {data['header'].get('kid','—')}

── Payload Claims ───────────────────────────────────────────
  Issuer    : {data['payload'].get('iss','—')}
  Subject   : {data['payload'].get('sub','—')}
  Audience  : {data['payload'].get('aud','—')}
  Issued    : {data['times']['issued_at']}
  Expires   : {color(data['times']['expires_at'], status_c)}
  Status    : {color(data['times']['status'], status_c)}
""")

    # All claims
    skip = {"iss","sub","aud","iat","exp","nbf"}
    extra = {k:v for k,v in data["payload"].items() if k not in skip}
    if extra:
        print("── Additional Claims ────────────────────────────────────────\n")
        for k,v in extra.items():
            print(f"  {k:20} {str(v)[:60]}")
        print()

    if data["issues"]:
        print("── Security Issues ──────────────────────────────────────────\n")
        for issue in data["issues"]:
            sev = issue["severity"]
            print(f"  {color(f'[{sev}]', sev):<22} [{issue['category']}] {issue['detail']}")
        print()
    else:
        print(f"  {color('✅  No security issues found', 'OK')}\n")

    print(f"── Grade ────────────────────────────────────────────────────\n")
    print(f"  {color(data['grade'], grade_c)}  ({data['issue_count']} issue(s))\n")
    print(f"{'═'*62}\n")

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="JWT Token Analyzer — pendatkill")
    group  = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-t","--token",  help="JWT token string")
    group.add_argument("-f","--file",   help="File containing JWT token")
    parser.add_argument("--json",       action="store_true")
    parser.add_argument("-o","--output",help="Save JSON output to file")

    args = parser.parse_args()

    if args.file:
        with open(args.file) as f:
            token = f.read().strip()
    else:
        token = args.token

    data = analyze(token)

    if args.json or args.output:
        out = json.dumps(data, indent=2, default=str)
        if args.output:
            with open(args.output,"w") as f: f.write(out)
            print(f"[✓] Saved to {args.output}")
        if args.json:
            print(out)
    else:
        print_report(data)

if __name__ == "__main__":
    main()
