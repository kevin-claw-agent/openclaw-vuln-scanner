"""
Additional CVE detection modules for OpenClaw.
Expanding coverage of known vulnerabilities.
"""

import asyncio
from typing import Dict, List, Optional
from dataclasses import dataclass
from datetime import datetime
import aiohttp
import websockets


@dataclass
class CVEDetectionResult:
    """Generic CVE detection result."""
    cve_id: str
    target: str
    port: int
    vulnerable: bool
    confidence: str  # high, medium, low
    details: Dict
    tested_at: str


class CVE202625593Detector:
    """
    Detector for CVE-2026-25593
    Local WebSocket config write to command injection
    
    Affected: OpenClaw < 2026.1.20
    CVSS: High
    """
    
    def __init__(self, target: str, port: int = 18789):
        self.target = target
        self.port = port
        self.ws_url = f"ws://{target}:{port}"
    
    async def detect(self) -> CVEDetectionResult:
        """Detect CVE-2026-25593."""
        checks = []
        
        # Check 1: Unauthenticated WebSocket access
        check1 = await self._check_unauthenticated_ws()
        checks.append(check1)
        
        # Check 2: Config write capability
        check2 = await self._check_config_write()
        checks.append(check2)
        
        # Check 3: cliPath injection possibility
        check3 = await self._check_clipath_injection()
        checks.append(check3)
        
        vulnerable = sum(1 for c in checks if c.get("vulnerable")) >= 2
        confidence = "high" if sum(1 for c in checks if c.get("vulnerable")) == 3 else "medium"
        
        return CVEDetectionResult(
            cve_id="CVE-2026-25593",
            target=self.target,
            port=self.port,
            vulnerable=vulnerable,
            confidence=confidence,
            details={"checks": checks},
            tested_at=datetime.utcnow().isoformat()
        )
    
    async def _check_unauthenticated_ws(self) -> Dict:
        """Check if WebSocket accepts connections without auth."""
        try:
            ws = await websockets.connect(
                f"{self.ws_url}/ws",
                timeout=5
            )
            await ws.close()
            return {
                "name": "unauthenticated_ws",
                "vulnerable": True,
                "details": "WebSocket accepts unauthenticated connections"
            }
        except Exception as e:
            return {
                "name": "unauthenticated_ws",
                "vulnerable": False,
                "details": f"Connection failed or requires auth: {e}"
            }
    
    async def _check_config_write(self) -> Dict:
        """Check if config.apply is accessible."""
        # This would require sending a test config write
        # For safety, we just check if the endpoint exists
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"http://{self.target}:{self.port}/api/config",
                    timeout=5
                ) as resp:
                    if resp.status in [200, 401, 403]:
                        return {
                            "name": "config_endpoint",
                            "vulnerable": resp.status != 403,
                            "details": f"Config endpoint accessible (status: {resp.status})"
                        }
        except Exception as e:
            pass
        
        return {
            "name": "config_endpoint",
            "vulnerable": False,
            "details": "Could not determine config endpoint status"
        }
    
    async def _check_clipath_injection(self) -> Dict:
        """Check for cliPath injection possibility."""
        # Check version if available
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"http://{self.target}:{self.port}/api/version",
                    timeout=5
                ) as resp:
                    if resp.status == 200:
                        body = await resp.text()
                        # Check if version is vulnerable
                        vulnerable_versions = ["2026.1.11", "2026.1.12", "2026.1.13", 
                                               "2026.1.14", "2026.1.15", "2026.1.16",
                                               "2026.1.17", "2026.1.18", "2026.1.19"]
                        is_vuln = any(v in body for v in vulnerable_versions)
                        return {
                            "name": "version_check",
                            "vulnerable": is_vuln,
                            "details": f"Version indicates {'vulnerable' if is_vuln else 'patched'}"
                        }
        except Exception:
            pass
        
        return {
            "name": "version_check",
            "vulnerable": False,
            "details": "Could not determine version"
        }


class CVE202626320Detector:
    """
    Detector for CVE-2026-26320
    macOS URL scheme handling vulnerability
    
    Affects: OpenClaw macOS desktop client
    """
    
    def __init__(self, target: str):
        self.target = target
    
    async def detect(self) -> CVEDetectionResult:
        """Detect CVE-2026-26320."""
        # This primarily affects macOS desktop clients
        # Network detection is limited
        
        checks = []
        
        # Check if target responds with macOS indicators
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"http://{self.target}:18789/",
                    timeout=5
                ) as resp:
                    body = await resp.text()
                    
                    # Look for macOS-specific indicators
                    macos_indicators = [
                        "darwin",
                        "macos",
                        "mac_os_x",
                        "openclaw://"
                    ]
                    
                    found = [i for i in macos_indicators if i.lower() in body.lower()]
                    
                    checks.append({
                        "name": "macos_indicator",
                        "vulnerable": len(found) > 0,
                        "details": f"Found indicators: {found}" if found else "No macOS indicators"
                    })
        except Exception as e:
            checks.append({
                "name": "macos_indicator",
                "vulnerable": False,
                "details": f"Check failed: {e}"
            })
        
        return CVEDetectionResult(
            cve_id="CVE-2026-26320",
            target=self.target,
            port=0,
            vulnerable=any(c.get("vulnerable") for c in checks),
            confidence="low",  # Hard to detect remotely
            details={"checks": checks},
            tested_at=datetime.utcnow().isoformat()
        )


class GHSA2026LogPoisoningDetector:
    """
    Detector for GHSA-g27f-9qjv-22pm
    Log poisoning via WebSocket headers
    
    Affected: OpenClaw < 2026.2.13
    """
    
    def __init__(self, target: str, port: int = 18789):
        self.target = target
        self.port = port
    
    async def detect(self) -> CVEDetectionResult:
        """Detect log poisoning vulnerability."""
        checks = []
        
        # Check 1: Header reflection in error responses
        check1 = await self._check_header_reflection()
        checks.append(check1)
        
        # Check 2: Version check
        check2 = await self._check_version()
        checks.append(check2)
        
        vulnerable = check2.get("vulnerable", False) or check1.get("vulnerable", False)
        
        return CVEDetectionResult(
            cve_id="GHSA-g27f-9qjv-22pm",
            target=self.target,
            port=self.port,
            vulnerable=vulnerable,
            confidence="medium" if vulnerable else "low",
            details={"checks": checks},
            tested_at=datetime.utcnow().isoformat()
        )
    
    async def _check_header_reflection(self) -> Dict:
        """Check if custom headers are reflected in responses."""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"http://{self.target}:{self.port}/",
                    headers={
                        "X-Test-Header": "PAYLOAD_TEST_12345",
                        "User-Agent": "TestAgent/1.0 PAYLOAD_UA"
                    },
                    timeout=5
                ) as resp:
                    body = await resp.text()
                    
                    # Check if our payload appears in response
                    reflected = "PAYLOAD_TEST_12345" in body or "PAYLOAD_UA" in body
                    
                    return {
                        "name": "header_reflection",
                        "vulnerable": reflected,
                        "details": "Headers reflected in response" if reflected else "No reflection detected"
                    }
        except Exception as e:
            return {
                "name": "header_reflection",
                "vulnerable": False,
                "details": f"Check failed: {e}"
            }
    
    async def _check_version(self) -> Dict:
        """Check if version is vulnerable."""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"http://{self.target}:{self.port}/api/version",
                    timeout=5
                ) as resp:
                    if resp.status == 200:
                        body = await resp.text()
                        
                        # Vulnerable versions
                        vuln_versions = [
                            "2026.1", "2026.2.1", "2026.2.2", "2026.2.10",
                            "2026.2.11", "2026.2.12"
                        ]
                        
                        is_vuln = any(v in body for v in vuln_versions)
                        
                        return {
                            "name": "version_check",
                            "vulnerable": is_vuln,
                            "details": f"Version check: {'vulnerable' if is_vuln else 'patched or unknown'}"
                        }
        except Exception:
            pass
        
        return {
            "name": "version_check",
            "vulnerable": False,
            "details": "Could not determine version"
        }


class OpenClawVulnerabilityScanner:
    """
    Comprehensive vulnerability scanner that runs all CVE checks.
    """
    
    def __init__(self, target: str, port: int = 18789):
        self.target = target
        self.port = port
        self.detectors = [
            ("CVE-2026-25253", CVE202625253Detector(target, port)),
            ("CVE-2026-25593", CVE202625593Detector(target, port)),
            ("GHSA-g27f-9qjv-22pm", GHSA2026LogPoisoningDetector(target, port)),
        ]
    
    async def scan_all(self) -> List[CVEDetectionResult]:
        """Run all vulnerability detectors."""
        results = []
        
        for cve_id, detector in self.detectors:
            try:
                result = await detector.detect()
                results.append(result)
            except Exception as e:
                results.append(CVEDetectionResult(
                    cve_id=cve_id,
                    target=self.target,
                    port=self.port,
                    vulnerable=False,
                    confidence="low",
                    details={"error": str(e)},
                    tested_at=datetime.utcnow().isoformat()
                ))
        
        return results


async def demo():
    """Demo all CVE detectors."""
    target = "127.0.0.1"
    port = 18789
    
    scanner = OpenClawVulnerabilityScanner(target, port)
    results = await scanner.scan_all()
    
    print(f"\nVulnerability Scan Results for {target}:{port}")
    print("=" * 60)
    
    for result in results:
        status = "❌ VULNERABLE" if result.vulnerable else "✅ Not Detected"
        confidence = f"({result.confidence} confidence)"
        print(f"\n{result.cve_id}: {status} {confidence}")
        print(f"  Details: {result.details}")


if __name__ == "__main__":
    asyncio.run(demo())
