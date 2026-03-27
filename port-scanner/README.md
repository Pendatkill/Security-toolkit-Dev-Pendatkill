# 🔌 TCP Port Scanner

**Developer:** pendatkill | **Category:** Network Audit

Fast multi-threaded TCP port scanner with service detection and banner grabbing. Supports presets, ranges, and individual ports.

## Usage

```bash
python port_scanner.py -H 192.168.1.1 -p top20
python port_scanner.py -H example.com -p 1-1024 --threads 200
python port_scanner.py -H 10.0.0.1 -p 80,443,8080,3306 --json -o scan.json
python port_scanner.py -H host.com -p db --no-banners
```

## Port Presets

| Preset | Ports |
|--------|-------|
| `top20` | 20 most common ports |
| `top50` | 50 most common ports |
| `web`   | HTTP/HTTPS and dev servers |
| `db`    | Database ports |
| `infra` | Infrastructure (DNS, SMTP, LDAP…) |

## Risk Flagging

Ports like `3389` (RDP), `6379` (Redis), `27017` (MongoDB), `2375` (Docker unauthenticated) are flagged as HIGH risk when open.

## Dependencies

Standard library only — no external packages.
