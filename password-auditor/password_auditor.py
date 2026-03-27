#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          PASSWORD POLICY AUDITOR                     ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical security auditing          ║
╚══════════════════════════════════════════════════════╝

Audits password strength against configurable policies.
Detects weak patterns, common passwords, entropy analysis,
and generates compliance reports (NIST SP 800-63B, OWASP).
"""

import argparse
import hashlib
import json
import math
import re
import sys
import urllib.request
from datetime import datetime

__version__ = "1.0.0"
__author__  = "pendatkill"

SEVERITY_COLOR = {
    "CRITICAL":"\033[95m","HIGH":"\033[91m","MEDIUM":"\033[93m",
    "LOW":"\033[94m","OK":"\033[92m","INFO":"\033[96m","RESET":"\033[0m"
}
def color(t,l): return f"{SEVERITY_COLOR.get(l,'')}{t}{SEVERITY_COLOR['RESET']}"

# ── Common password list (top 200 — extended internal list) ───────────────────

COMMON_PASSWORDS = {
    "123456","password","123456789","12345678","12345","1234567","qwerty",
    "abc123","football","monkey","letmein","shadow","master","dragon",
    "111111","baseball","iloveyou","trustno1","sunshine","princess",
    "welcome","admin","login","pass","test","guest","1234","12341234",
    "password1","password123","p@ssw0rd","p@ssword","Pa$$w0rd","admin123",
    "root","toor","r00t","t00r","qwerty123","pass123","pass1234","password@1",
    "abc1234","123abc","1q2w3e","1q2w3e4r","qwertyuiop","asdfghjkl",
    "zxcvbnm","qazwsx","1qaz2wsx","letmein1","changeme","secret","000000",
    "111222","123321","654321","696969","121212","123123","666666","777777",
    "112233","102030","010203","11111111","22222222","33333333","99999999",
    "superman","batman","spiderman","michael","jessica","thomas","jordan",
    "hunter","ranger","buster","soccer","harley","dakota","pepper","cookie",
    "cheese","butter","flower","orange","purple","silver","mustang","tigger",
    "samantha","robert","george","joshua","daniel","andrew","matthew","steven",
    "ashley","amanda","jennifer","michelle","nicole","zaq1zaq1","qwerty!",
    "admin@123","administrator","Administrator","Admin@123","Root@123",
}

# ── Keyboard patterns ─────────────────────────────────────────────────────────

KEYBOARD_PATTERNS = [
    "qwerty","qwertyuiop","asdfghjkl","zxcvbnm","qweasdzxc",
    "1qaz2wsx","1q2w3e4r5t","zaq1xsw2","!qaz@wsx","qazwsxedc",
    "qzwxec","1234567890","0987654321","abcdefgh","zyxwvuts",
]

# ── Entropy calculator ────────────────────────────────────────────────────────

def charset_size(password: str) -> int:
    size = 0
    if re.search(r'[a-z]', password): size += 26
    if re.search(r'[A-Z]', password): size += 26
    if re.search(r'[0-9]', password): size += 10
    if re.search(r'[^a-zA-Z0-9]', password): size += 32
    return size or 26

def entropy_bits(password: str) -> float:
    cs = charset_size(password)
    if cs == 0 or len(password) == 0: return 0.0
    return round(math.log2(cs) * len(password), 2)

def crack_time_estimate(entropy: float) -> str:
    """Estimate offline crack time at 10^10 guesses/sec (GPU cluster)."""
    guesses_per_sec = 1e10
    combos = 2 ** entropy
    seconds = combos / guesses_per_sec / 2  # average case

    if seconds < 1:       return "Instant"
    if seconds < 60:      return f"{int(seconds)} seconds"
    if seconds < 3600:    return f"{int(seconds/60)} minutes"
    if seconds < 86400:   return f"{int(seconds/3600)} hours"
    if seconds < 2592000: return f"{int(seconds/86400)} days"
    if seconds < 31536000:return f"{int(seconds/2592000)} months"
    if seconds < 3.15e9:  return f"{int(seconds/31536000)} years"
    if seconds < 3.15e12: return f"{int(seconds/3.15e9)} thousand years"
    return "Millions of years"

# ── HaveIBeenPwned check ──────────────────────────────────────────────────────

def hibp_check(password: str) -> int:
    """Check password against HIBP API (k-anonymity model)."""
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        req = urllib.request.Request(url, headers={
            "User-Agent":     f"SecurityAudit/1.0 ({__author__})",
            "Add-Padding":    "true",
        })
        with urllib.request.urlopen(req, timeout=5) as resp:
            text = resp.read().decode()
        for line in text.splitlines():
            parts = line.split(":")
            if len(parts) == 2 and parts[0] == suffix:
                return int(parts[1])
    except Exception:
        pass
    return -1  # -1 = check failed (no network)

# ── Policy definitions ────────────────────────────────────────────────────────

POLICIES = {
    "nist":  {"min_length": 8,  "max_length": 128, "complexity": False,
              "check_breach": True, "desc": "NIST SP 800-63B"},
    "owasp": {"min_length": 10, "max_length": 128, "complexity": True,
              "check_breach": True, "desc": "OWASP ASVS 4.0"},
    "strict":{"min_length": 14, "max_length": 128, "complexity": True,
              "check_breach": True, "desc": "Strict Corporate Policy"},
    "basic": {"min_length": 8,  "max_length": 64,  "complexity": True,
              "check_breach": False, "desc": "Basic Policy"},
}

# ── Core analyzer ─────────────────────────────────────────────────────────────

def analyze_password(password: str, policy: str = "owasp",
                     check_hibp: bool = False) -> dict:
    pol  = POLICIES.get(policy, POLICIES["owasp"])
    issues = []
    score  = 100  # start at 100, deduct

    pwd_lower = password.lower()
    length    = len(password)
    ent       = entropy_bits(password)

    # ── Length ────────────────────────────────────────────────────────────────
    if length < pol["min_length"]:
        issues.append({"severity":"HIGH","rule":"Length",
                       "detail":f"Too short: {length} chars (min {pol['min_length']})"})
        score -= 30
    elif length < 12:
        issues.append({"severity":"MEDIUM","rule":"Length",
                       "detail":f"Short password: {length} chars (recommended ≥ 12)"})
        score -= 10
    if pol["max_length"] and length > pol["max_length"]:
        issues.append({"severity":"LOW","rule":"Length",
                       "detail":f"Exceeds max length: {length} (max {pol['max_length']})"})

    # ── Complexity (only if policy requires it) ────────────────────────────────
    if pol["complexity"]:
        missing = []
        if not re.search(r'[A-Z]', password): missing.append("uppercase")
        if not re.search(r'[a-z]', password): missing.append("lowercase")
        if not re.search(r'[0-9]', password): missing.append("number")
        if not re.search(r'[^a-zA-Z0-9]', password): missing.append("special char")
        if missing:
            issues.append({"severity":"MEDIUM","rule":"Complexity",
                           "detail":f"Missing character types: {', '.join(missing)}"})
            score -= len(missing) * 8

    # ── Common passwords ──────────────────────────────────────────────────────
    if pwd_lower in COMMON_PASSWORDS or password in COMMON_PASSWORDS:
        issues.append({"severity":"CRITICAL","rule":"Common Password",
                       "detail":"This password appears in common password lists"})
        score -= 60

    # ── Keyboard patterns ─────────────────────────────────────────────────────
    for kp in KEYBOARD_PATTERNS:
        if kp in pwd_lower or kp[::-1] in pwd_lower:
            issues.append({"severity":"HIGH","rule":"Keyboard Pattern",
                           "detail":f"Contains keyboard pattern: '{kp}'"})
            score -= 20
            break

    # ── Repeated characters ────────────────────────────────────────────────────
    if re.search(r'(.)\1{3,}', password):
        issues.append({"severity":"MEDIUM","rule":"Repetition",
                       "detail":"Contains 4+ repeated characters"})
        score -= 15

    # ── Sequential patterns ────────────────────────────────────────────────────
    if re.search(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde|xyz)', pwd_lower):
        issues.append({"severity":"LOW","rule":"Sequential",
                       "detail":"Contains sequential characters (123, abc…)"})
        score -= 10

    # ── Entropy ───────────────────────────────────────────────────────────────
    if ent < 30:
        issues.append({"severity":"HIGH","rule":"Low Entropy",
                       "detail":f"Very low entropy: {ent} bits (recommended ≥ 60)"})
        score -= 20
    elif ent < 50:
        issues.append({"severity":"MEDIUM","rule":"Entropy",
                       "detail":f"Moderate entropy: {ent} bits (recommended ≥ 60)"})
        score -= 10
    elif ent < 60:
        issues.append({"severity":"LOW","rule":"Entropy",
                       "detail":f"Entropy: {ent} bits (good, ≥ 60 is excellent)"})

    # ── HIBP / breach check ────────────────────────────────────────────────────
    hibp_count = -1
    if check_hibp or pol["check_breach"]:
        hibp_count = hibp_check(password)
        if hibp_count > 0:
            issues.append({"severity":"CRITICAL","rule":"Breach Database",
                           "detail":f"Password found {hibp_count:,}x in breach databases (HaveIBeenPwned)"})
            score -= 50
        elif hibp_count == 0:
            pass  # not found — good
        # -1 means check failed

    # ── Date/year patterns ────────────────────────────────────────────────────
    if re.search(r'(19[5-9]\d|20[0-2]\d)', password):
        issues.append({"severity":"LOW","rule":"Date Pattern",
                       "detail":"Contains a year — predictable pattern"})
        score -= 5

    # ── Final score & grade ────────────────────────────────────────────────────
    score = max(0, min(100, score))
    if score >= 90: strength = "STRONG"
    elif score >= 70: strength = "GOOD"
    elif score >= 50: strength = "FAIR"
    elif score >= 30: strength = "WEAK"
    else: strength = "VERY_WEAK"

    sev_order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
    issues.sort(key=lambda x: sev_order.get(x["severity"],9))

    return {
        "developer":     __author__,
        "timestamp":     datetime.now().isoformat(),
        "policy":        pol["desc"],
        "length":        length,
        "entropy_bits":  ent,
        "crack_time":    crack_time_estimate(ent),
        "charset_size":  charset_size(password),
        "score":         score,
        "strength":      strength,
        "hibp_count":    hibp_count,
        "issues":        issues,
        "issue_count":   len(issues),
        "compliant":     all(i["severity"] not in ("CRITICAL","HIGH") for i in issues),
    }

def audit_file(path: str, policy: str = "owasp") -> dict:
    """Audit multiple passwords from a file."""
    passwords = []
    with open(path) as f:
        for line in f:
            p = line.strip()
            if p and not p.startswith("#"):
                passwords.append(p)

    results = []
    for pwd in passwords:
        r = analyze_password(pwd, policy, check_hibp=False)
        r["password_masked"] = pwd[:2] + "*" * (len(pwd)-4) + pwd[-2:] if len(pwd) > 6 else "****"
        results.append(r)

    strengths = [r["strength"] for r in results]
    return {
        "developer":  __author__,
        "timestamp":  datetime.now().isoformat(),
        "total":      len(results),
        "policy":     POLICIES[policy]["desc"],
        "compliant":  sum(1 for r in results if r["compliant"]),
        "by_strength": {s: strengths.count(s) for s in set(strengths)},
        "results":    results,
    }

# ── Output ────────────────────────────────────────────────────────────────────

STRENGTH_COLOR = {
    "STRONG":"OK","GOOD":"OK","FAIR":"MEDIUM","WEAK":"HIGH","VERY_WEAK":"CRITICAL"
}

def print_single_report(data: dict, show_password: bool = False):
    sc = STRENGTH_COLOR.get(data["strength"],"INFO")
    cc = "OK" if data["compliant"] else "HIGH"
    hc = "OK" if data["hibp_count"] == 0 else ("HIGH" if data["hibp_count"] > 0 else "INFO")

    print(f"""
{'═'*62}
  PASSWORD POLICY AUDITOR — pendatkill
  Policy  : {data['policy']}
  Date    : {data['timestamp'][:19]}
{'═'*62}

── Metrics ──────────────────────────────────────────────────
  Length      : {data['length']} chars
  Entropy     : {data['entropy_bits']} bits  (charset {data['charset_size']})
  Crack Time  : {color(data['crack_time'], sc)}
  HIBP Breaches: {color(str(data['hibp_count']) if data['hibp_count'] >= 0 else 'Check failed', hc)}
""")

    if data["issues"]:
        print("── Issues ───────────────────────────────────────────────────\n")
        for i in data["issues"]:
            sev = i["severity"]
            print(f"  {color(f'[{sev}]', sev):<22} [{i['rule']}] {i['detail']}")
        print()

    print(f"── Verdict ──────────────────────────────────────────────────\n")
    print(f"  Strength  : {color(data['strength'], sc)}")
    print(f"  Score     : {data['score']}/100")
    print(f"  Compliant : {color('YES' if data['compliant'] else 'NO', cc)}")
    print(f"\n{'═'*62}\n")

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Password Policy Auditor — pendatkill")
    grp = parser.add_mutually_exclusive_group(required=True)
    grp.add_argument("-p","--password", help="Single password to audit")
    grp.add_argument("-f","--file",     help="File with passwords (one per line)")
    parser.add_argument("--policy",     choices=list(POLICIES.keys()), default="owasp")
    parser.add_argument("--hibp",       action="store_true", help="Check against HaveIBeenPwned")
    parser.add_argument("--json",       action="store_true")
    parser.add_argument("-o","--output",help="Save JSON to file")
    args = parser.parse_args()

    if args.password:
        data = analyze_password(args.password, args.policy, args.hibp)
        if args.json or args.output:
            out = json.dumps(data, indent=2)
            if args.output:
                with open(args.output,"w") as f: f.write(out)
            if args.json: print(out)
        else:
            print_single_report(data)
    else:
        data = audit_file(args.file, args.policy)
        if args.json or args.output:
            out = json.dumps(data, indent=2)
            if args.output:
                with open(args.output,"w") as f: f.write(out)
            if args.json: print(out)
        else:
            print(f"\n  Audited {data['total']} passwords | Compliant: {data['compliant']}/{data['total']}")
            for s,c in data["by_strength"].items():
                sc = STRENGTH_COLOR.get(s,"INFO")
                print(f"  {color(s, sc)}: {c}")

if __name__ == "__main__":
    main()
