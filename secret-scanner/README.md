# 🔐 Hardcoded Secrets Scanner

**Developer:** pendatkill | **Category:** Source Code Audit

Scans source code files and directories for hardcoded secrets: API keys, passwords, tokens, private keys, and connection strings. Supports 25+ pattern types across all major platforms.

## Usage

```bash
# Scan a file
python secret_scanner.py -t app.py

# Scan a directory
python secret_scanner.py -t ./myproject

# JSON output saved to file
python secret_scanner.py -t ./src --json -o findings.json

# Limit max file size (default 5MB)
python secret_scanner.py -t ./repo --max-size 10
```

## Detected Secret Types

- AWS Access Key ID / Secret
- GitHub Tokens (ghp_, github_pat_)
- Google API Keys
- Stripe Live Keys
- Slack Bot Tokens & Webhooks
- JWT Tokens
- RSA / DSA / EC Private Keys
- Database Connection Strings
- Hardcoded passwords in variables
- SendGrid, Mailgun, NPM, Cloudinary, Telegram tokens
- Generic API keys and secrets

## Severity Levels

| Level | Meaning |
|-------|---------|
| CRITICAL | Immediate risk — exposed credential |
| HIGH | High probability of valid secret |
| MEDIUM | Potential disclosure |
| LOW | Informational |

## Skipped Automatically

`node_modules`, `.git`, `__pycache__`, `venv`, `dist`, `build`, `vendor`

## Dependencies

No external dependencies — uses Python standard library only.
