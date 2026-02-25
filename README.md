# OpenClaw Vulnerability Scanner

A white-hat security scanner for OpenClaw AI agent deployments. Identifies common misconfigurations, known CVEs, and exposed services that put amateur users at risk.

## ⚠️ Legal Notice

This tool is for **authorized security testing only**. Only scan systems you own or have explicit permission to test. Unauthorized scanning may violate laws.

## Features

- 🔍 **Network Discovery**: Scan for exposed OpenClaw instances
- 🚨 **CVE Detection**: Check for known vulnerabilities (CVE-2026-25253, etc.)
- ⚙️ **Config Audit**: Analyze local configuration security
- 🧩 **Skill Analysis**: Detect malicious or risky installed skills
- 📊 **Risk Scoring**: Prioritize findings by severity

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Scan local configuration
python -m openclaw_scanner audit-config

# Analyze installed skills
python -m openclaw_scanner analyze-skills

# Scan remote target (authorized only)
python -m openclaw_scanner scan-network -t 192.168.1.100

# Full local scan
python -m openclaw_scanner full-scan --local
```

## Detected Vulnerabilities

| CVE | Severity | Description |
|-----|----------|-------------|
| CVE-2026-25253 | Critical (8.8) | 1-click RCE via malicious link |
| CVE-2026-25593 | High | Local WebSocket config injection |
| CVE-2026-26320 | Medium | macOS URL scheme handling |
| GHSA-g27f-9qjv-22pm | Low | Log poisoning |

## Architecture

```
openclaw_scanner/
├── scanners/
│   ├── network_scanner.py      # Remote discovery
│   ├── cve_2026_25253.py       # Specific CVE checks
│   ├── config_auditor.py       # Local config audit
│   └── skill_analyzer.py       # Skill risk analysis
├── exploits/
│   └── benign_poc/             # Harmless proof-of-concepts
├── utils/
│   └── version_db.py           # Known vulnerable versions
└── cli.py                      # Command interface
```

## License

MIT - For educational and authorized security testing purposes.
