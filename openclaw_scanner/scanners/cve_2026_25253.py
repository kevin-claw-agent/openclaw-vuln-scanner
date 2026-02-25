"""
CVE-2026-25253 Detection Module

Detects the 1-click RCE vulnerability in OpenClaw.
Uses benign proof-of-concept techniques only.
"""

import asyncio
import json
from typing import Dict, Optional, List
from dataclasses import dataclass
from datetime import datetime
import aiohttp
import websockets
from rich.console import Console

console = Console()


@dataclass
class CVE202625253Result:
    """Result of CVE-2026-25253 detection."""
    target: str
    port: int
    vulnerable: bool
    checks_passed: int
    checks_total: int
    evidence: List[Dict]
    recommendations: List[str]
    tested_at: str
    error: Optional[str] = None


class CVE202625253Detector:
    """
    Detector for CVE-2026-25253 - 1-Click RCE via malicious link.
    
    Vulnerability Summary:
    - CVSS: 8.8 (High)
    - CWE-669: Incorrect Resource Transfer Between Spheres
    - Affected: OpenClaw < 2026.1.24-1
    
    Attack Chain:
    1. Victim visits malicious webpage
    2. Webpage redirects to OpenClaw UI with attacker-controlled gatewayUrl
    3. OpenClaw auto-connects to attacker WebSocket, sending auth token
    4. Attacker uses token to disable safeguards and execute commands
    
    This detector uses benign techniques to verify vulnerability presence
    without actually exploiting it.
    """
    
    def __init__(self, target: str, port: int = 18789, timeout: float = 10.0):
        self.target = target
        self.port = port
        self.timeout = timeout
        self.http_url = f"http://{target}:{port}"
        self.ws_url = f"ws://{target}:{port}"
        
        # Test server for receiving connection attempts
        self._test_server = None
        self._connection_received = asyncio.Event()
        self._received_data = []
    
    async def detect(self) -> CVE202625253Result:
        """
        Run all detection checks for CVE-2026-25253.
        
        Checks:
        1. Gateway URL parameter injection
        2. Origin validation bypass
        3. Automatic token transmission
        4. WebSocket CORS misconfiguration
        """
        evidence = []
        checks_passed = 0
        
        # Check 1: Gateway URL injection via query parameter
        check1 = await self._check_gateway_url_injection()
        evidence.append(check1)
        if check1.get("vulnerable"):
            checks_passed += 1
        
        # Check 2: Origin validation
        check2 = await self._check_origin_validation()
        evidence.append(check2)
        if check2.get("vulnerable"):
            checks_passed += 1
        
        # Check 3: CORS and WebSocket security headers
        check3 = await self._check_cors_websocket()
        evidence.append(check3)
        if check3.get("vulnerable"):
            checks_passed += 1
        
        # Check 4: UI auto-connection behavior
        check4 = await self._check_ui_autoconnect()
        evidence.append(check4)
        if check4.get("vulnerable"):
            checks_passed += 1
        
        # Determine overall vulnerability
        # Need at least 2 checks to indicate likely vulnerable
        is_vulnerable = checks_passed >= 2
        
        recommendations = self._generate_recommendations(is_vulnerable, evidence)
        
        return CVE202625253Result(
            target=self.target,
            port=self.port,
            vulnerable=is_vulnerable,
            checks_passed=checks_passed,
            checks_total=4,
            evidence=evidence,
            recommendations=recommendations,
            tested_at=datetime.utcnow().isoformat()
        )
    
    async def _check_gateway_url_injection(self) -> Dict:
        """
        Check if gatewayUrl parameter can be injected via URL.
        
        This is the core vulnerability - OpenClaw accepts gatewayUrl
        from query parameters without validation.
        """
        result = {
            "check": "gateway_url_injection",
            "vulnerable": False,
            "details": "",
            "test_url": ""
        }
        
        # Start a local test server to receive potential connections
        test_host = "127.0.0.1"
        test_port = await self._start_test_server(test_host)
        
        try:
            # Construct malicious URL that would be used in real attack
            malicious_url = (
                f"{self.http_url}/?"
                f"gatewayUrl=ws://{test_host}:{test_port}"
                f"&autoconnect=true"
            )
            
            result["test_url"] = malicious_url
            
            # Fetch the page (simulating user visit)
            async with aiohttp.ClientSession() as session:
                try:
                    async with session.get(
                        malicious_url,
                        timeout=aiohttp.ClientTimeout(total=5),
                        allow_redirects=True
                    ) as resp:
                        # Check if response contains auto-connect JavaScript
                        body = await resp.text()
                        
                        indicators = [
                            "gatewayurl",
                            "autoconnect",
                            "websocket",
                            "new websocket",
                            "ws://"
                        ]
                        
                        found_indicators = [
                            ind for ind in indicators 
                            if ind.lower() in body.lower()
                        ]
                        
                        if found_indicators:
                            result["details"] = (
                                f"UI contains auto-connect logic. "
                                f"Indicators found: {found_indicators}"
                            )
                            # Wait to see if connection attempt is made
                            try:
                                await asyncio.wait_for(
                                    self._connection_received.wait(),
                                    timeout=3.0
                                )
                                result["vulnerable"] = True
                                result["details"] += (
                                    " | Connection attempt received from target!"
                                )
                            except asyncio.TimeoutError:
                                result["details"] += (
                                    " | No connection attempt (may need browser context)"
                                )
                        else:
                            result["details"] = "No auto-connect indicators found"
                            
                except Exception as e:
                    result["details"] = f"Request failed: {str(e)}"
        
        finally:
            await self._stop_test_server()
        
        return result
    
    async def _check_origin_validation(self) -> Dict:
        """
        Check if WebSocket server validates Origin header.
        
        Missing Origin validation allows cross-site WebSocket hijacking.
        """
        result = {
            "check": "origin_validation",
            "vulnerable": False,
            "details": "",
            "test_origins": []
        }
        
        # Test with various suspicious origins
        test_origins = [
            "http://evil.com",
            "http://attacker.org",
            "https://phishing-site.net",
            "null",  # null origin (file:// origins)
            "http://localhost:9999"  # Different port
        ]
        
        result["test_origins"] = test_origins
        accepted_origins = []
        
        for origin in test_origins:
            try:
                # Try WebSocket connection with custom origin
                ws = await websockets.connect(
                    f"{self.ws_url}/ws",
                    origin=origin,
                    extra_headers={"Origin": origin},
                    timeout=self.timeout
                )
                
                # If we get here, connection was accepted
                accepted_origins.append(origin)
                await ws.close()
                
            except Exception as e:
                # Connection rejected (good)
                pass
        
        if len(accepted_origins) >= 3:
            result["vulnerable"] = True
            result["details"] = (
                f"WebSocket accepts connections from {len(accepted_origins)}/"
                f"{len(test_origins)} suspicious origins: {accepted_origins[:3]}"
            )
        elif accepted_origins:
            result["details"] = (
                f"Some origins accepted ({len(accepted_origins)}), "
                f"but not clearly vulnerable"
            )
        else:
            result["details"] = "Origin validation appears to be enforced"
        
        return result
    
    async def _check_cors_websocket(self) -> Dict:
        """
        Check CORS and WebSocket security configuration.
        """
        result = {
            "check": "cors_websocket_config",
            "vulnerable": False,
            "details": "",
            "headers": {}
        }
        
        async with aiohttp.ClientSession() as session:
            try:
                # Make preflight request
                async with session.options(
                    self.http_url,
                    headers={
                        "Origin": "http://evil.com",
                        "Access-Control-Request-Method": "POST"
                    },
                    timeout=aiohttp.ClientTimeout(total=self.timeout)
                ) as resp:
                    cors_headers = {
                        k: v for k, v in resp.headers.items()
                        if "access-control" in k.lower()
                    }
                    result["headers"] = cors_headers
                    
                    # Check for overly permissive CORS
                    if "access-control-allow-origin" in cors_headers:
                        acao = cors_headers["access-control-allow-origin"]
                        if acao == "*" or "evil.com" in acao:
                            result["vulnerable"] = True
                            result["details"] = f"Permissive CORS: {acao}"
                        else:
                            result["details"] = f"CORS restricted to: {acao}"
                    else:
                        result["details"] = "No CORS headers ( restrictive default)"
            
            except Exception as e:
                result["details"] = f"CORS check failed: {str(e)}"
        
        return result
    
    async def _check_ui_autoconnect(self) -> Dict:
        """
        Check if UI automatically connects to WebSocket without user interaction.
        """
        result = {
            "check": "ui_autoconnect",
            "vulnerable": False,
            "details": "",
            "scripts": []
        }
        
        async with aiohttp.ClientSession() as session:
            try:
                async with session.get(
                    self.http_url,
                    timeout=aiohttp.ClientTimeout(total=self.timeout)
                ) as resp:
                    body = await resp.text()
                    
                    # Look for auto-connect patterns
                    patterns = [
                        r"new\s+WebSocket\s*\(",
                        r"autoconnect\s*[:=]\s*true",
                        r"gatewayUrl\s*[:=]\s*",
                        r"ws\.connect\s*\(",
                        r"socket\s*=\s*io\s*\("
                    ]
                    
                    import re
                    found_patterns = []
                    for pattern in patterns:
                        matches = re.findall(pattern, body, re.IGNORECASE)
                        if matches:
                            found_patterns.append(pattern)
                    
                    result["scripts"] = found_patterns
                    
                    if len(found_patterns) >= 2:
                        result["vulnerable"] = True
                        result["details"] = (
                            f"UI contains {len(found_patterns)} auto-connect patterns"
                        )
                    elif found_patterns:
                        result["details"] = (
                            f"Some connection patterns found: {found_patterns}"
                        )
                    else:
                        result["details"] = "No auto-connect patterns detected"
            
            except Exception as e:
                result["details"] = f"UI check failed: {str(e)}"
        
        return result
    
    async def _start_test_server(self, host: str) -> int:
        """Start a test WebSocket server to receive connection attempts."""
        import random
        
        # Find available port
        for _ in range(10):
            port = random.randint(30000, 60000)
            try:
                self._test_server = await asyncio.start_server(
                    self._handle_test_connection,
                    host,
                    port
                )
                return port
            except OSError:
                continue
        
        raise RuntimeError("Could not find available port for test server")
    
    async def _handle_test_connection(self, reader, writer):
        """Handle incoming connection to test server."""
        try:
            # Read initial WebSocket handshake
            data = await reader.read(4096)
            if data:
                self._received_data.append(data.decode('utf-8', errors='ignore'))
                self._connection_received.set()
        except Exception:
            pass
        finally:
            writer.close()
            await writer.wait_closed()
    
    async def _stop_test_server(self):
        """Stop the test server."""
        if self._test_server:
            self._test_server.close()
            await self._test_server.wait_closed()
            self._test_server = None
        self._connection_received.clear()
        self._received_data = []
    
    def _generate_recommendations(
        self, 
        is_vulnerable: bool, 
        evidence: List[Dict]
    ) -> List[str]:
        """Generate remediation recommendations."""
        recommendations = []
        
        if is_vulnerable:
            recommendations.append(
                "[CRITICAL] Immediately upgrade to OpenClaw 2026.1.24-1 or later"
            )
            recommendations.append(
                "[CRITICAL] Rotate all API keys and access tokens"
            )
            recommendations.append(
                "[HIGH] Review authentication logs for suspicious WebSocket connections"
            )
            recommendations.append(
                "[HIGH] Check for unauthorized config changes (exec.approvals, sandbox)"
            )
            recommendations.append(
                "[MEDIUM] Enable Origin validation on WebSocket server"
            )
            recommendations.append(
                "[MEDIUM] Remove gatewayUrl from accepted URL parameters"
            )
        else:
            recommendations.append(
                "[INFO] No clear evidence of CVE-2026-25253 vulnerability"
            )
            # Check for partial indicators
            partial = sum(1 for e in evidence if "may" in e.get("details", "").lower())
            if partial > 0:
                recommendations.append(
                    f"[LOW] {partial} checks showed partial indicators - verify manually"
                )
        
        return recommendations


async def demo():
    """Demo the detector."""
    detector = CVE202625253Detector("127.0.0.1", 18789)
    result = await detector.detect()
    
    console.print(f"\n[bold]CVE-2026-25253 Detection Result[/bold]")
    console.print(f"Target: {result.target}:{result.port}")
    console.print(f"Vulnerable: {'[red]YES[/red]' if result.vulnerable else '[green]NO[/green]'}")
    console.print(f"Checks passed: {result.checks_passed}/{result.checks_total}")
    
    console.print("\n[bold]Evidence:[/bold]")
    for ev in result.evidence:
        status = "[red]VULN" if ev.get("vulnerable") else "[green]OK"
        console.print(f"  {status}[/] {ev['check']}: {ev['details'][:80]}...")
    
    console.print("\n[bold]Recommendations:[/bold]")
    for rec in result.recommendations:
        console.print(f"  • {rec}")


if __name__ == "__main__":
    asyncio.run(demo())
