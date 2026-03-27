# Password Policy Auditor

**Developer:** pendatkill
**Category:** Auth
**Version:** 1.0.0

## Description

Audits individual passwords or password lists against configurable compliance policies (NIST SP 800-63B, OWASP ASVS 4.0, Strict Corporate, Basic). Performs entropy analysis, keyboard pattern detection, breach database checking via HaveIBeenPwned (k-anonymity), and generates compliance reports.

## Features

- 4 built-in policies: NIST, OWASP, Strict, Basic
- Entropy calculation (Shannon entropy in bits)
- Estimated crack time at 10^10 guesses/second (GPU cluster)
- 200+ common password detection
- Keyboard pattern detection (qwerty, 1234567890, asdfghjkl, etc.)
- Repeated character detection
- Sequential character detection
- Date/year pattern detection
- HaveIBeenPwned breach check (k-anonymity — password never sent to API)
- Bulk file audit mode
- JSON output for pipeline integration

## Usage

```bash
# Audit a single password
python password_auditor.py -p "MyPassword123"

# Check against HIBP breach database
python password_auditor.py -p "MyPassword123" --hibp

# Use a specific policy
python password_auditor.py -p "MyPassword123" --policy strict

# Audit a list of passwords from file
python password_auditor.py -f passwords.txt --policy owasp

# JSON output
python password_auditor.py -p "MyPassword123" --json -o result.json
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-p, --password` | Single password to audit | — |
| `-f, --file` | File with passwords (one per line) | — |
| `--policy` | Policy: `nist`, `owasp`, `strict`, `basic` | `owasp` |
| `--hibp` | Check HaveIBeenPwned breach database | false |
| `--json` | Output results as JSON | false |
| `-o, --output` | Save JSON to file | — |

## Policies

| Policy | Min Length | Max Length | Complexity Required | Breach Check |
|--------|-----------|-----------|---------------------|-------------|
| `nist` (NIST SP 800-63B) | 8 | 128 | No | Yes |
| `owasp` (OWASP ASVS 4.0) | 10 | 128 | Yes | Yes |
| `strict` (Corporate) | 14 | 128 | Yes | Yes |
| `basic` | 8 | 64 | Yes | No |

## Scoring

Passwords start at 100 points. Deductions:
- Too short (below minimum): -30
- Slightly short (< 12): -10
- Missing character types: -8 each
- Common password: -60
- Keyboard pattern: -20
- Repeated chars (4+): -15
- Sequential chars (123, abc): -10
- Very low entropy (< 30 bits): -20
- Moderate entropy (< 50 bits): -10
- In breach database: -50

| Score | Strength |
|-------|---------|
| 90-100 | STRONG |
| 70-89 | GOOD |
| 50-69 | FAIR |
| 30-49 | WEAK |
| 0-29 | VERY_WEAK |

## HaveIBeenPwned (k-anonymity)

The HIBP check uses k-anonymity: only the first 5 characters of the SHA-1 hash are sent to the API. The full password is **never transmitted**. The API returns all hashes starting with those 5 characters, and the comparison is done locally.

## Output Example

```
══════════════════════════════════════════════════════════════
  PASSWORD POLICY AUDITOR — pendatkill
  Policy  : OWASP ASVS 4.0
  Date    : 2024-01-15 14:30:22
══════════════════════════════════════════════════════════════

── Metrics ──────────────────────────────────────────────────
  Length      : 12 chars
  Entropy     : 71.45 bits  (charset 94)
  Crack Time  : Millions of years
  HIBP Breaches: 0

── Verdict ──────────────────────────────────────────────────
  Strength  : STRONG
  Score     : 92/100
  Compliant : YES
══════════════════════════════════════════════════════════════
```

## Ethical Use

Use this tool to audit password policies in your own systems or during authorized security assessments. Never use it to crack or guess passwords.
