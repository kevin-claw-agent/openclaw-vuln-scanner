"""
Local configuration auditor for OpenClaw.
"""

import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass


@dataclass
class ConfigFinding:
    """A configuration security finding."""
    setting: str
    current_value: Any
    severity: str  # critical, high, medium, low
    description: str
    recommendation: str
    safe_value: Any


class OpenClawConfigAuditor:
    """
    Audit OpenClaw local configuration for security issues.
    
    Checks for:
    - Disabled security confirmations
    - Overly permissive sandbox settings
    - Network binding misconfigurations
    - Excessive file system access
    """
    
    # Risk patterns to check
    RISK_PATTERNS = {
        "exec.approvals": {
            "risk_values": ["off", False, "never"],
            "severity": "critical",
            "description": "Execution confirmations disabled - commands run without user approval",
            "safe_value": "on",
            "recommendation": "Set exec.approvals to 'on' or 'smart' to require confirmation for risky operations"
        },
        "security.sandbox": {
            "risk_values": ["none", "off", False, null],
            "severity": "critical", 
            "description": "No sandbox isolation - commands run directly on host",
            "safe_value": "docker",
            "recommendation": "Enable Docker sandbox: set security.sandbox to 'docker'"
        },
        "gateway.bind": {
            "risk_values": ["0.0.0.0", "::", "*"],
            "severity": "high",
            "description": "Gateway bound to all interfaces - exposed to network",
            "safe_value": "127.0.0.1",
            "recommendation": "Bind to localhost only: set gateway.bind to '127.0.0.1'"
        },
        "security.exec.hostAccess": {
            "risk_values": ["full", "all", "*"],
            "severity": "critical",
            "description": "Full host system access granted",
            "safe_value": "restricted",
            "recommendation": "Restrict host access: set to 'restricted' or specific paths"
        },
        "security.fileSystem.read": {
            "risk_values": ["/**", "/", "*", "**"],
            "severity": "high",
            "description": "Unrestricted file system read access",
            "safe_value": "/home/user/openclaw/**",
            "recommendation": "Limit to specific directories needed for operations"
        },
        "security.fileSystem.write": {
            "risk_values": ["/**", "/", "*", "**"],
            "severity": "high",
            "description": "Unrestricted file system write access",
            "safe_value": "/home/user/openclaw/work/**",
            "recommendation": "Limit write access to specific working directories"
        },
        "logging.level": {
            "risk_values": ["debug", "silly"],
            "severity": "medium",
            "description": "Verbose logging may expose sensitive data in logs",
            "safe_value": "info",
            "recommendation": "Set logging.level to 'info' or 'warn' in production"
        },
        "gateway.auth.enabled": {
            "risk_values": [False, "off", "none"],
            "severity": "critical",
            "description": "Gateway authentication disabled",
            "safe_value": True,
            "recommendation": "Enable gateway authentication"
        }
    }
    
    # Config file search paths
    CONFIG_PATHS = [
        "~/.openclaw/config.json",
        "~/.config/openclaw/config.json",
        "~/.openclaw/settings.json",
        "./openclaw.config.json",
        "/etc/openclaw/config.json",
        "~/Library/Application Support/openclaw/config.json"  # macOS
    ]
    
    def __init__(self, config_path: Optional[str] = None):
        self.config_path = config_path
        self._config = None
    
    def audit(self) -> Dict:
        """
        Perform full configuration audit.
        
        Returns:
            Dict with findings, risk score, and recommendations
        """
        # Find and load config
        if not self.config_path:
            self.config_path = self._find_config()
        
        if not self.config_path or not Path(self.config_path).exists():
            return {
                "error": "Configuration file not found",
                "searched_paths": self.CONFIG_PATHS,
                "risk_score": 0,
                "findings": []
            }
        
        try:
            with open(self.config_path, 'r') as f:
                self._config = json.load(f)
        except json.JSONDecodeError as e:
            return {
                "error": f"Invalid JSON in config file: {e}",
                "config_path": self.config_path,
                "risk_score": 0,
                "findings": []
            }
        except Exception as e:
            return {
                "error": f"Failed to read config: {e}",
                "config_path": self.config_path,
                "risk_score": 0,
                "findings": []
            }
        
        # Check all risk patterns
        findings = []
        for setting, pattern in self.RISK_PATTERNS.items():
            finding = self._check_setting(setting, pattern)
            if finding:
                findings.append(finding)
        
        # Calculate risk score
        risk_score = self._calculate_risk_score(findings)
        
        # Generate safe config
        safe_config = self._generate_safe_config(findings)
        
        return {
            "config_path": self.config_path,
            "risk_score": risk_score,
            "risk_level": self._score_to_level(risk_score),
            "findings": [self._finding_to_dict(f) for f in findings],
            "safe_config": safe_config,
            "summary": {
                "critical": len([f for f in findings if f.severity == "critical"]),
                "high": len([f for f in findings if f.severity == "high"]),
                "medium": len([f for f in findings if f.severity == "medium"]),
                "low": len([f for f in findings if f.severity == "low"])
            }
        }
    
    def _find_config(self) -> Optional[str]:
        """Find OpenClaw configuration file."""
        for path in self.CONFIG_PATHS:
            expanded = Path(path).expanduser()
            if expanded.exists():
                return str(expanded)
        return None
    
    def _check_setting(self, setting: str, pattern: Dict) -> Optional[ConfigFinding]:
        """Check a specific setting against risk pattern."""
        value = self._get_nested_value(self._config, setting)
        
        if value is None:
            return None  # Setting not present, use default
        
        risk_values = pattern.get("risk_values", [])
        
        # Handle null in risk values
        if None in risk_values and value is None:
            is_risky = True
        else:
            is_risky = value in risk_values or str(value).lower() in [str(v).lower() for v in risk_values if v is not None]
        
        if is_risky:
            return ConfigFinding(
                setting=setting,
                current_value=value,
                severity=pattern["severity"],
                description=pattern["description"],
                recommendation=pattern["recommendation"],
                safe_value=pattern["safe_value"]
            )
        
        return None
    
    def _get_nested_value(self, config: Dict, path: str) -> Any:
        """Get a nested value from config using dot notation."""
        keys = path.split(".")
        current = config
        
        for key in keys:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return None
        
        return current
    
    def _calculate_risk_score(self, findings: List[ConfigFinding]) -> int:
        """Calculate overall risk score (0-100)."""
        weights = {
            "critical": 25,
            "high": 15,
            "medium": 5,
            "low": 1
        }
        
        score = sum(weights.get(f.severity, 0) for f in findings)
        return min(score, 100)
    
    def _score_to_level(self, score: int) -> str:
        """Convert score to risk level."""
        if score >= 60:
            return "critical"
        elif score >= 40:
            return "high"
        elif score >= 20:
            return "medium"
        elif score > 0:
            return "low"
        return "safe"
    
    def _generate_safe_config(self, findings: List[ConfigFinding]) -> Dict:
        """Generate a safe version of the config."""
        if not self._config:
            return {}
        
        safe = json.loads(json.dumps(self._config))  # Deep copy
        
        for finding in findings:
            self._set_nested_value(safe, finding.setting, finding.safe_value)
        
        return safe
    
    def _set_nested_value(self, config: Dict, path: str, value: Any):
        """Set a nested value in config using dot notation."""
        keys = path.split(".")
        current = config
        
        for key in keys[:-1]:
            if key not in current:
                current[key] = {}
            current = current[key]
        
        current[keys[-1]] = value
    
    def _finding_to_dict(self, finding: ConfigFinding) -> Dict:
        """Convert finding to dictionary."""
        return {
            "setting": finding.setting,
            "current_value": finding.current_value,
            "severity": finding.severity,
            "description": finding.description,
            "recommendation": finding.recommendation,
            "safe_value": finding.safe_value
        }


# For direct execution
if __name__ == "__main__":
    import sys
    
    config_path = sys.argv[1] if len(sys.argv) > 1 else None
    auditor = OpenClawConfigAuditor(config_path)
    result = auditor.audit()
    
    print(json.dumps(result, indent=2))
