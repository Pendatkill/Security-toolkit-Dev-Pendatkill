#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║          HASH IDENTIFIER & ANALYZER                  ║
║          Developer: pendatkill                       ║
║          Purpose: Ethical security auditing          ║
╚══════════════════════════════════════════════════════╝

Identifies hash types by length/pattern and computes
hashes of values. Useful for audit evidence and identifying
weak hashing algorithms in discovered credentials.
"""

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime

__version__ = "1.0.0"
__author__  = "pendatkill"

SEVERITY_COLOR = {
    "CRITICAL": "\033[95m", "HIGH": "\033[91m",
    "MEDIUM":   "\033[93m", "LOW":  "\033[94m",
    "OK":       "\033[92m", "INFO": "\033[96m", "RESET": "\033[0m"
}
def color(text, lvl):
    return f"{SEVERITY_COLOR.get(lvl,'')}{text}{SEVERITY_COLOR['RESET']}"

# ── Hash signatures ───────────────────────────────────────────────────────────

HASH_SIGNATURES = [
    # (length, pattern, name, security, notes)
    (32,  r'^[a-fA-F0-9]{32}$',          "MD5",            "BROKEN",   "Cryptographically broken — collision attacks exist"),
    (40,  r'^[a-fA-F0-9]{40}$',          "SHA-1",          "WEAK",     "Deprecated — collision demonstrated (SHAttered)"),
    (56,  r'^[a-fA-F0-9]{56}$',          "SHA-224",        "WEAK",     "SHA-2 family but short output — prefer SHA-256+"),
    (64,  r'^[a-fA-F0-9]{64}$',          "SHA-256",        "STRONG",   "Widely used, currently secure"),
    (96,  r'^[a-fA-F0-9]{96}$',          "SHA-384",        "STRONG",   "SHA-2 family — strong"),
    (128, r'^[a-fA-F0-9]{128}$',         "SHA-512",        "STRONG",   "SHA-2 family — strong"),
    (64,  r'^[a-fA-F0-9]{64}$',          "SHA3-256",       "STRONG",   "SHA-3 family — strong (same len as SHA-256)"),
    (128, r'^[a-fA-F0-9]{128}$',         "SHA3-512",       "STRONG",   "SHA-3 family"),
    (32,  r'^[a-fA-F0-9]{32}$',          "NTLM",           "BROKEN",   "Windows NTLM — extremely fast to crack"),
    (32,  r'^[a-fA-F0-9]{32}$',          "LM",             "BROKEN",   "Legacy Windows LAN Manager — trivially cracked"),
    (32,  r'^[a-fA-F0-9]{32}$',          "MD4",            "BROKEN",   "Cryptographically broken"),
    (40,  r'^[a-fA-F0-9]{40}$',          "RIPEMD-160",     "WEAK",     "Not recommended for new systems"),
    (60,  r'^\$2[ayb]\$.{56}$',          "bcrypt",         "STRONG",   "Password hashing — work factor adjustable"),
    (None,r'^\$argon2(i|d|id)\$',        "Argon2",         "STRONG",   "State-of-the-art password hashing (OWASP rec.)"),
    (None,r'^\$scrypt\$',                "scrypt",         "STRONG",   "Memory-hard — good for passwords"),
    (None,r'^\$pbkdf2',                  "PBKDF2",         "STRONG",   "Key derivation — acceptable with high iterations"),
    (None,r'^\$1\$',                     "MD5-crypt",      "BROKEN",   "Old Unix crypt (MD5 based) — very fast to crack"),
    (None,r'^\$5\$',                     "SHA-256-crypt",  "MEDIUM",   "Unix SHA-256 crypt"),
    (None,r'^\$6\$',                     "SHA-512-crypt",  "MEDIUM",   "Unix SHA-512 crypt"),
    (None,r'^\$y\$',                     "yescrypt",       "STRONG",   "Memory-hard — modern Linux shadow"),
    (None,r'^sha256:[0-9]+:',            "Django PBKDF2",  "STRONG",   "Django password format"),
    (32,  r'^[a-fA-F0-9]{32}:[a-fA-F0-9]{32}$', "MD5-salted","WEAK", "MD5 with salt — still broken"),
    (None,r'^[A-Za-z0-9+/]{86}==$',     "SHA-512-b64",    "STRONG",   "SHA-512 in base64"),
    (None,r'^\{SHA\}',                   "SHA-1-LDAP",     "WEAK",     "LDAP SHA-1 prefix — weak"),
    (None,r'^\{SSHA\}',                  "Salted-SHA-1-LDAP","WEAK",   "LDAP salted SHA-1 — weak"),
    (None,r'^[A-Z0-9]{32}$',             "NTLM-upper",     "BROKEN",   "NTLM uppercase variant"),
    (None,r'^0x[a-fA-F0-9]+$',           "Hex-prefixed",   "UNKNOWN",  "Hex string with 0x prefix"),
]

SECURITY_COLOR = {
    "STRONG": "OK", "MEDIUM": "MEDIUM",
    "WEAK": "HIGH", "BROKEN": "CRITICAL", "UNKNOWN": "INFO"
}

# ── Identifier ────────────────────────────────────────────────────────────────

def identify(hash_str: str) -> list[dict]:
    """Return list of possible hash type matches."""
    h = hash_str.strip()
    matches = []
    seen = set()

    for length, pattern, name, security, notes in HASH_SIGNATURES:
        if length is not None and len(h) != length:
            continue
        if re.match(pattern, h, re.IGNORECASE):
            key = (name, security)
            if key not in seen:
                seen.add(key)
                matches.append({
                    "name":     name,
                    "security": security,
                    "notes":    notes,
                    "length":   len(h),
                    "color":    SECURITY_COLOR.get(security, "INFO"),
                })

    # Fallback: characterize by length
    if not matches:
        length_map = {
            32: "Likely MD5 / NTLM (unknown format)",
            40: "Likely SHA-1 / RIPEMD-160",
            56: "Likely SHA-224",
            64: "Likely SHA-256 / SHA3-256",
            96: "Likely SHA-384",
            128:"Likely SHA-512 / SHA3-512",
        }
        hint = length_map.get(len(h), f"Unknown — {len(h)} chars")
        matches.append({"name": hint, "security": "UNKNOWN", "notes": "No pattern match", "length": len(h), "color": "INFO"})

    return matches

# ── Hasher ────────────────────────────────────────────────────────────────────

SUPPORTED_ALGOS = {
    "md5":    hashlib.md5,
    "sha1":   hashlib.sha1,
    "sha224": hashlib.sha224,
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
    "sha3_256": lambda: hashlib.sha3_256(),
    "sha3_512": lambda: hashlib.sha3_512(),
    "blake2b":  lambda: hashlib.blake2b(),
    "blake2s":  lambda: hashlib.blake2s(),
}

def compute_hash(value: str, algo: str) -> str:
    algo_fn = SUPPORTED_ALGOS.get(algo.lower().replace("-","_"))
    if not algo_fn:
        raise ValueError(f"Unknown algorithm: {algo}. Supported: {', '.join(SUPPORTED_ALGOS)}")
    h = algo_fn()
    h.update(value.encode("utf-8"))
    return h.hexdigest()

def compute_all(value: str) -> dict:
    return {algo: compute_hash(value, algo) for algo in SUPPORTED_ALGOS}

# ── Entropy ───────────────────────────────────────────────────────────────────

def shannon_entropy(s: str) -> float:
    import math
    if not s: return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c,0) + 1
    e = 0.0
    for f in freq.values():
        p = f / len(s)
        e -= p * math.log2(p)
    return round(e, 4)

# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Hash Identifier & Analyzer — pendatkill",
        epilog="""Examples:
  python hash_identifier.py -i 5f4dcc3b5aa765d61d8327deb882cf99
  python hash_identifier.py --compute "password123" --algo sha256
  python hash_identifier.py --compute "password123" --all-algos"""
    )
    grp = parser.add_mutually_exclusive_group(required=True)
    grp.add_argument("-i","--identify",  help="Hash string to identify")
    grp.add_argument("--compute",        help="Value to hash")
    parser.add_argument("--algo",        default="sha256", help="Algorithm for --compute")
    parser.add_argument("--all-algos",   action="store_true", help="Compute all supported algorithms")
    parser.add_argument("--json",        action="store_true")
    parser.add_argument("-o","--output", help="Save JSON to file")

    args = parser.parse_args()

    if args.identify:
        h = args.identify.strip()
        matches = identify(h)
        entropy = shannon_entropy(h)

        if args.json or args.output:
            result = {"developer":__author__,"hash":h,"length":len(h),
                      "entropy":entropy,"matches":matches}
            out = json.dumps(result, indent=2)
            if args.output:
                with open(args.output,"w") as f: f.write(out)
                print(f"[✓] Saved to {args.output}")
            if args.json: print(out)
        else:
            print(f"""
{'═'*62}
  HASH IDENTIFIER — pendatkill
  Hash    : {h[:60]}{'...' if len(h)>60 else ''}
  Length  : {len(h)} chars
  Entropy : {entropy} bits/char
{'═'*62}
""")
            print("── Possible Types ───────────────────────────────────────────\n")
            for m in matches:
                sec_c = SECURITY_COLOR.get(m["security"],"INFO")
                print(f"  {color(m['security']+':', sec_c):<24} {m['name']}")
                print(f"  {'':14} {m['notes']}\n")
            print(f"{'═'*62}\n")

    else:
        val = args.compute
        if args.all_algos:
            results = compute_all(val)
            if args.json or args.output:
                out = json.dumps({"developer":__author__,"value":val,"hashes":results}, indent=2)
                if args.output:
                    with open(args.output,"w") as f: f.write(out)
                if args.json: print(out)
            else:
                print(f"\n{'═'*62}")
                print(f"  HASH COMPUTER — pendatkill  |  Input: {val[:40]}")
                print(f"{'═'*62}\n")
                for algo, digest in results.items():
                    sec = "OK" if algo not in ("md5","sha1") else "HIGH"
                    print(f"  {color(algo.upper()+':', sec):<20} {digest}")
                print(f"\n{'═'*62}\n")
        else:
            digest = compute_hash(val, args.algo)
            if args.json or args.output:
                out = json.dumps({"developer":__author__,"value":val,"algorithm":args.algo,"hash":digest}, indent=2)
                if args.output:
                    with open(args.output,"w") as f: f.write(out)
                if args.json: print(out)
            else:
                print(f"\n  {args.algo.upper()}: {digest}\n")

if __name__ == "__main__":
    main()
