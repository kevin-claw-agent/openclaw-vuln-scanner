# OpenClaw Vulnerability Scanner

A white-hat security scanner for OpenClaw AI agent deployments. Identifies common misconfigurations, known CVEs, and exposed services that put amateur users at risk.

## ⚠️ Legal Notice

**This tool is for authorized security testing only.** Only scan systems you own or have explicit permission to test. Unauthorized scanning may violate laws.

## Features

- 🔍 **Network Discovery**: Scan for exposed OpenClaw instances on any IP/range
- 🚨 **CVE Detection**: Check for CVE-2026-25253 (1-click RCE) and other known vulnerabilities  
- ⚙️ **Config Audit**: Analyze local configuration security
- 🧩 **Skill Analysis**: Detect malicious or risky installed skills
- 📊 **Risk Scoring**: Prioritize findings by severity

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Scan a single target
python -m openclaw_scanner scan-network -t 192.168.1.100

# Scan a network range
python -m openclaw_scanner scan-network -t 192.168.1.0/24

# Check for specific CVE
python -m openclaw_scanner detect-cve-2026-25253 -t target.example.com

# Audit local configuration
python -m openclaw_scanner audit-config

# Analyze installed skills
python -m openclaw_scanner analyze-skills

# Full local security scan
python -m openclaw_scanner full-scan
```

## Remote Scanning

The scanner can detect exposed OpenClaw instances on remote networks:

```bash
# Scan specific IP
python -m openclaw_scanner scan-network -t 203.0.113.10 -p 18789 8080 3000

# Scan CIDR range
python -m openclaw_scanner scan-network -t 203.0.113.0/24 -o results.json

# Detect critical CVE on remote target
python -m openclaw_scanner detect-cve-2026-25253 -t 203.0.113.10 -p 8080
```

**Ports scanned by default:** 18789, 8080, 3000, 9000, 8000, 5000

## Detected Vulnerabilities

| CVE | Severity | Description | Affected Versions |
|-----|----------|-------------|-------------------|
| CVE-2026-25253 | Critical (8.8) | 1-click RCE via malicious link | < 2026.1.24-1 |
| CVE-2026-25593 | High | Local WebSocket config injection | < 2026.1.20 |
| CVE-2026-26320 | Medium | macOS URL scheme handling | All macOS versions |
| GHSA-g27f-9qjv-22pm | Low | Log poisoning | < 2026.2.13 |

## Architecture

```
openclaw_scanner/
├── scanners/
│   ├── network_scanner.py      # Remote discovery & fingerprinting
│   ├── cve_2026_25253.py       # Specific CVE detection
│   ├── config_auditor.py       # Local config audit
│   └── skill_analyzer.py       # Skill risk analysis
├── cli.py                      # Command-line interface
└── __init__.py
```

## How It Works

### Network Scanner
- Probes common OpenClaw ports (18789, 8080, 3000, etc.)
- Fingerprinting via HTTP endpoints and WebSocket behavior
- Version extraction from responses
- Risk assessment based on known vulnerable versions

### CVE-2026-25253 Detector
- Tests gatewayUrl parameter injection
- Checks Origin validation on WebSocket
- Analyzes CORS configuration
- Detects UI auto-connect behavior
- **Uses only benign techniques** - no actual exploitation

### Config Auditor
- Checks 8 critical security settings
- Detects disabled confirmations, exposed bindings, excessive permissions
- Generates safe configuration recommendations

### Skill Analyzer
- Scans for hidden Unicode characters (tool poisoning)
- Detects suspicious network operations
- Identifies shell execution capabilities
- Flags credential access patterns

## Example Output

```
$ python -m openclaw_scanner scan-network -t 192.168.1.0/24

    ╔═══════════════════════════════════════════════════════════╗
    ║           OpenClaw Vulnerability Scanner                  ║
    ║              White-Hat Security Tool                      ║
    ╚═══════════════════════════════════════════════════════════╝

Scanning target: 192.168.1.0/24
Ports: [18789, 8080, 3000, 9000, 8000]

  [OPENCLAW] 192.168.1.105:18789 - CRITICAL
           Version: 2026.1.11
           Endpoints: /health, /api/version

  [OPENCLAW] 192.168.1.110:8080 - HIGH
           Version: 2026.1.22
           Endpoints: /

Scan Complete
Total scanned: 1280
OpenClaw found: 2
Risk distribution: critical:1, high:1

⚠️  Exposed OpenClaw Instances:
  • 192.168.1.105:18789 - CRITICAL (v2026.1.11)
  • 192.168.1.110:8080 - HIGH (v2026.1.22)
```

## Safety & Ethics

- **Only scan systems you own or have written permission to test**
- All proof-of-concepts are **benign** - they detect vulnerabilities without exploiting them
- No data exfiltration, no persistent changes, no actual system compromise
- Designed for defensive security testing and hardening

## License

MIT - For educational and authorized security testing purposes.
