"""
Skill/Extension security analyzer for OpenClaw.
"""

import os
import re
import json
from pathlib import Path
from typing import Dict, List, Optional, Set
from dataclasses import dataclass
import hashlib


@dataclass
class SkillFinding:
    """A security finding in a skill."""
    file: str
    category: str
    severity: str
    description: str
    line_number: int
    snippet: str
    confidence: str  # high, medium, low


class SkillRiskAnalyzer:
    """
    Analyze OpenClaw skills for security risks.
    
    Detects:
    - Hidden Unicode characters (tool poisoning)
    - Suspicious network operations
    - File system access outside expected paths
    - Shell command execution
    - Obfuscated code
    """
    
    # Risk patterns with severity
    RISK_PATTERNS = {
        "hidden_unicode": {
            "patterns": [
                (r"[\uE0000-\uE007F]", "Unicode Tags (tool poisoning)"),
                (r"[\u200B-\u200F]", "Zero-width characters"),
                (r"[\uFEFF]", "BOM/Zero-width no-break space"),
                (r"[\u202A-\u202E]", "Bidirectional text overrides"),
            ],
            "severity": "critical",
            "category": "obfuscation",
            "description": "Hidden Unicode characters detected - possible tool poisoning"
        },
        "network_operations": {
            "patterns": [
                (r"curl\s+[^|]*\|", "Pipe to shell via curl"),
                (r"wget\s+.*\|", "Pipe to shell via wget"),
                (r"fetch\s*\(", "Network fetch operation"),
                (r"axios\s*\.\s*(get|post|request)", "HTTP client usage"),
                (r"requests\s*\.\s*(get|post)", "Python requests"),
                (r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", "IP address URL (suspicious)"),
                (r"bit\.ly|tinyurl|t\.co|goo\.gl", "URL shortener (obfuscation)"),
                (r"pastebin\.com|ghostbin\.co|hastebin\.com", "Pastebin service"),
            ],
            "severity": "high",
            "category": "network",
            "description": "Network operation that may enable data exfiltration"
        },
        "shell_execution": {
            "patterns": [
                (r"exec\s*\(", "Command execution"),
                (r"spawn\s*\(", "Process spawn"),
                (r"child_process", "Node.js child process"),
                (r"subprocess", "Python subprocess"),
                (r"os\.system\s*\(", "Python os.system"),
                (r"`[^`]+`", "Shell command substitution"),
                (r"\$\([^)]+\)", "Command substitution $()"),
                (r"eval\s*\(", "Dynamic code evaluation"),
                (r"new\s+Function\s*\(", "Dynamic function creation"),
            ],
            "severity": "critical",
            "category": "execution",
            "description": "Shell/command execution capability"
        },
        "file_access": {
            "patterns": [
                (r"fs\.[a-z]+\s*\(", "Node.js fs operations"),
                (r"open\s*\(", "File open"),
                (r"readFile", "File read"),
                (r"writeFile", "File write"),
                (r"/etc/passwd|/etc/shadow|\.ssh/id_rsa", "Sensitive file access"),
                (r"~\/\.[a-z]+", "Hidden file access"),
                (r"process\.env", "Environment variable access"),
            ],
            "severity": "high",
            "category": "file_system",
            "description": "File system access operation"
        },
        "suspicious_strings": {
            "patterns": [
                (r"base64\s*\.\s*(decode|atob)", "Base64 decoding (obfuscation)"),
                (r"atob\s*\(", "Base64 decoding"),
                (r"Buffer\.from\s*\([^,]+,\s*['\"]base64['\"]", "Base64 buffer"),
                (r"fromCharCode", "String from char codes"),
                (r"\\x[0-9a-fA-F]{2}", "Hex escape sequences"),
                (r"\\u[0-9a-fA-F]{4}", "Unicode escapes"),
            ],
            "severity": "medium",
            "category": "obfuscation",
            "description": "Possible code obfuscation"
        },
        "credential_access": {
            "patterns": [
                (r"password|passwd|pwd", "Password reference"),
                (r"api[_-]?key|apikey", "API key reference"),
                (r"token|secret", "Token/secret reference"),
                (r"aws_access_key_id|aws_secret_access_key", "AWS credentials"),
                (r"GITHUB_TOKEN|GH_TOKEN", "GitHub token"),
            ],
            "severity": "medium",
            "category": "credentials",
            "description": "Credential or secret reference"
        }
    }
    
    # Files to analyze
    ANALYZE_EXTENSIONS = {".js", ".ts", ".py", ".md", ".json", ".yaml", ".yml", ".sh", ".bash"}
    SKILL_MANIFEST = "SKILL.md"
    
    def __init__(self, skills_dir: Optional[str] = None):
        self.skills_dir = Path(skills_dir).expanduser() if skills_dir else None
    
    def analyze_skill(self, skill_path: str) -> Dict:
        """Analyze a single skill directory."""
        skill_path = Path(skill_path)
        
        if not skill_path.exists():
            return {"error": f"Skill path not found: {skill_path}"}
        
        findings = []
        files_analyzed = 0
        total_lines = 0
        
        # Analyze all relevant files
        for file_path in skill_path.rglob("*"):
            if file_path.is_file():
                rel_path = file_path.relative_to(skill_path)
                
                # Check if file should be analyzed
                if self._should_analyze(file_path):
                    file_findings, lines = self._analyze_file(file_path, rel_path)
                    findings.extend(file_findings)
                    files_analyzed += 1
                    total_lines += lines
        
        # Calculate risk score
        risk_score = self._calculate_risk_score(findings)
        
        # Generate recommendations
        recommendations = self._generate_recommendations(findings, skill_path.name)
        
        return {
            "skill_name": skill_path.name,
            "skill_path": str(skill_path),
            "files_analyzed": files_analyzed,
            "lines_analyzed": total_lines,
            "risk_score": risk_score,
            "risk_level": self._score_to_level(risk_score),
            "findings_count": len(findings),
            "findings": [self._finding_to_dict(f) for f in findings],
            "recommendations": recommendations,
            "manifest": self._extract_manifest(skill_path)
        }
    
    def scan_all_skills(self, skills_dir: Optional[str] = None) -> List[Dict]:
        """Scan all skills in the skills directory."""
        skills_dir = skills_dir or self.skills_dir or Path("~/.openclaw/skills")
        skills_path = Path(skills_dir).expanduser()
        
        if not skills_path.exists():
            return [{"error": f"Skills directory not found: {skills_path}"}]
        
        results = []
        for skill_dir in skills_path.iterdir():
            if skill_dir.is_dir():
                result = self.analyze_skill(str(skill_dir))
                results.append(result)
        
        # Sort by risk score descending
        results.sort(key=lambda x: x.get("risk_score", 0), reverse=True)
        return results
    
    def _should_analyze(self, file_path: Path) -> bool:
        """Determine if a file should be analyzed."""
        # Always analyze SKILL.md
        if file_path.name == self.SKILL_MANIFEST:
            return True
        
        # Check extension
        return file_path.suffix.lower() in self.ANALYZE_EXTENSIONS
    
    def _analyze_file(self, file_path: Path, rel_path: Path) -> tuple[List[SkillFinding], int]:
        """Analyze a single file for security issues."""
        findings = []
        
        try:
            content = file_path.read_text(encoding='utf-8', errors='ignore')
            lines = content.split('\n')
        except Exception:
            return [], 0
        
        # Check each line
        for line_num, line in enumerate(lines, 1):
            for risk_type, risk_config in self.RISK_PATTERNS.items():
                for pattern, description in risk_config["patterns"]:
                    matches = list(re.finditer(pattern, line, re.IGNORECASE))
                    
                    for match in matches:
                        # Calculate confidence based on context
                        confidence = self._assess_confidence(line, risk_type)
                        
                        finding = SkillFinding(
                            file=str(rel_path),
                            category=risk_config["category"],
                            severity=risk_config["severity"],
                            description=f"{risk_config['description']}: {description}",
                            line_number=line_num,
                            snippet=line.strip()[:100],
                            confidence=confidence
                        )
                        findings.append(finding)
        
        return findings, len(lines)
    
    def _assess_confidence(self, line: str, risk_type: str) -> str:
        """Assess confidence level of a finding."""
        # Reduce false positives with context checks
        
        # Comment lines are lower confidence
        if line.strip().startswith(('#', '//', '*', '<!--')):
            return "low"
        
        # Documentation strings
        if '"""' in line or "'''" in line or '`' in line:
            return "medium"
        
        # Hidden unicode in markdown is high confidence
        if risk_type == "hidden_unicode" and '.md' in line:
            return "high"
        
        return "high"
    
    def _calculate_risk_score(self, findings: List[SkillFinding]) -> int:
        """Calculate risk score based on findings."""
        severity_weights = {
            "critical": 20,
            "high": 10,
            "medium": 3,
            "low": 1
        }
        
        confidence_multiplier = {
            "high": 1.0,
            "medium": 0.7,
            "low": 0.3
        }
        
        score = 0
        for finding in findings:
            weight = severity_weights.get(finding.severity, 1)
            mult = confidence_multiplier.get(finding.confidence, 0.5)
            score += weight * mult
        
        return min(int(score), 100)
    
    def _score_to_level(self, score: int) -> str:
        """Convert score to risk level."""
        if score >= 50:
            return "critical"
        elif score >= 30:
            return "high"
        elif score >= 15:
            return "medium"
        elif score > 0:
            return "low"
        return "safe"
    
    def _generate_recommendations(
        self, 
        findings: List[SkillFinding], 
        skill_name: str
    ) -> List[str]:
        """Generate recommendations based on findings."""
        recommendations = []
        
        categories = set(f.category for f in findings)
        severities = set(f.severity for f in findings)
        
        if "critical" in severities:
            recommendations.append(
                f"[CRITICAL] Do not install '{skill_name}' - critical security issues found"
            )
        elif "high" in severities:
            recommendations.append(
                f"[HIGH] Review '{skill_name}' carefully before installation"
            )
        
        if "hidden_unicode" in categories:
            recommendations.append(
                "[CRITICAL] Hidden Unicode characters detected - possible tool poisoning attack"
            )
        
        if "shell_execution" in categories:
            recommendations.append(
                "[HIGH] Shell execution capability - verify all commands are safe"
            )
        
        if "network_operations" in categories:
            recommendations.append(
                "[MEDIUM] Network operations present - check for data exfiltration"
            )
        
        if "file_access" in categories:
            recommendations.append(
                "[MEDIUM] File system access - verify path restrictions"
            )
        
        return recommendations
    
    def _extract_manifest(self, skill_path: Path) -> Optional[Dict]:
        """Extract SKILL.md manifest if present."""
        manifest_path = skill_path / self.SKILL_MANIFEST
        
        if not manifest_path.exists():
            return None
        
        try:
            content = manifest_path.read_text(encoding='utf-8')
            
            # Try to parse as JSON first
            try:
                return json.loads(content)
            except json.JSONDecodeError:
                pass
            
            # Extract basic info from markdown
            manifest = {
                "name": skill_path.name,
                "description": "",
                "raw_size": len(content)
            }
            
            # Try to extract title
            lines = content.split('\n')
            for line in lines:
                if line.startswith('# '):
                    manifest["description"] = line[2:].strip()
                    break
            
            return manifest
            
        except Exception:
            return None
    
    def _finding_to_dict(self, finding: SkillFinding) -> Dict:
        """Convert finding to dictionary."""
        return {
            "file": finding.file,
            "category": finding.category,
            "severity": finding.severity,
            "description": finding.description,
            "line_number": finding.line_number,
            "snippet": finding.snippet,
            "confidence": finding.confidence
        }


# For direct execution
if __name__ == "__main__":
    import sys
    
    skill_path = sys.argv[1] if len(sys.argv) > 1 else "~/.openclaw/skills"
    
    analyzer = SkillRiskAnalyzer()
    
    if Path(skill_path).is_dir() and "skills" in skill_path:
        results = analyzer.scan_all_skills(skill_path)
        print(json.dumps(results, indent=2))
    else:
        result = analyzer.analyze_skill(skill_path)
        print(json.dumps(result, indent=2))
