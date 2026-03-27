# #️⃣ Hash Identifier & Analyzer

**Developer:** pendatkill | **Category:** Credential Audit / Forensics

Identifies hash types by length and pattern, rates their security, and computes hashes of arbitrary values. Useful for analyzing discovered credentials and evidence documentation.

## Usage

```bash
# Identify a hash
python hash_identifier.py -i 5f4dcc3b5aa765d61d8327deb882cf99

# Compute SHA-256
python hash_identifier.py --compute "password123" --algo sha256

# Compute all supported algorithms
python hash_identifier.py --compute "password123" --all-algos

# Save results
python hash_identifier.py -i <hash> --json -o result.json
```

## Supported Hash Types

MD5, SHA-1, SHA-224/256/384/512, SHA3-256/512, NTLM, LM, MD4, RIPEMD-160, bcrypt, Argon2, scrypt, PBKDF2, yescrypt, MD5-crypt, SHA-crypt, Django PBKDF2, LDAP SHA/SSHA, and more.

## Security Ratings

| Rating | Meaning |
|--------|---------|
| BROKEN | Cryptographically broken (MD5, NTLM, LM) |
| WEAK | Deprecated (SHA-1, RIPEMD-160) |
| MEDIUM | Acceptable but not ideal |
| STRONG | Currently secure (bcrypt, Argon2, SHA-256+) |

## Dependencies

Standard library only (`hashlib`).
