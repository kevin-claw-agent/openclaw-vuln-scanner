"""
Network scanner for discovering exposed OpenClaw instances.
Supports both single target and network range scanning.
"""

import asyncio
import ipaddress
from typing import List, Dict, Optional, AsyncGenerator
from dataclasses import dataclass
import aiohttp
import aiohttp.client_exceptions
from rich.console import Console
from rich.progress import Progress, TaskID

console = Console()


@dataclass
class ScanResult:
    """Result of scanning a single target."""
    ip: str
    port: int
    is_openclaw: bool
    version: Optional[str] = None
    endpoints: List[str] = None
    fingerprint: Dict = None
    risk_level: str = "unknown"
    response_time_ms: float = 0.0
    error: Optional[str] = None
    
    def __post_init__(self):
        if self.endpoints is None:
            self.endpoints = []
        if self.fingerprint is None:
            self.fingerprint = {}


class OpenClawNetworkScanner:
    """
    Scanner for discovering and fingerprinting OpenClaw instances.
    
    Detects:
    - OpenClaw Gateway API endpoints
    - WebSocket services
    - Version information disclosure
    - Common misconfigurations
    """
    
    # Common ports where OpenClaw might be exposed
    DEFAULT_PORTS = [18789, 8080, 3000, 9000, 8000, 5000, 3333, 3334]
    
    # OpenClaw-specific fingerprints
    FINGERPRINTS = {
        "gateway_v1": {
            "paths": ["/health", "/api/version", "/api/v1/health"],
            "indicators": ["openclaw", "gateway", "moltbot", "clawdbot"],
            "headers": ["x-openclaw-version", "x-gateway-version"]
        },
        "ui_v1": {
            "paths": ["/", "/ui", "/app"],
            "indicators": ["openclaw", "gatewayurl", "authtoken", "moltbot"],
            "js_files": ["/assets/index", "/static/js", "/bundle.js"]
        },
        "websocket": {
            "paths": ["/ws", "/websocket", "/socket"],
            "protocol": "websocket"
        }
    }
    
    # Known vulnerable versions
    VULNERABLE_VERSIONS = {
        "critical": ["2026.1.11", "2026.1.20", "2026.1.21", "2026.1.22", "2026.1.23", "2026.1.24"],
        "high": ["2026.1.25", "2026.1.26", "2026.1.27", "2026.1.28"],
        "medium": ["2026.2.1", "2026.2.2", "2026.2.10", "2026.2.11", "2026.2.12"]
    }
    
    def __init__(
        self,
        ports: Optional[List[int]] = None,
        timeout: float = 5.0,
        max_concurrent: int = 50,
        verify_ssl: bool = False
    ):
        self.ports = ports or self.DEFAULT_PORTS
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.verify_ssl = verify_ssl
        self._semaphore = asyncio.Semaphore(max_concurrent)
    
    async def scan_single(
        self,
        ip: str,
        port: int,
        progress: Optional[Progress] = None,
        task_id: Optional[TaskID] = None
    ) -> ScanResult:
        """Scan a single IP:port combination."""
        async with self._semaphore:
            start_time = asyncio.get_event_loop().time()
            
            result = ScanResult(ip=ip, port=port, is_openclaw=False)
            
            try:
                # Try HTTP endpoints first
                http_result = await self._probe_http(ip, port)
                
                if http_result.get("is_openclaw"):
                    result.is_openclaw = True
                    result.version = http_result.get("version")
                    result.endpoints = http_result.get("endpoints", [])
                    result.fingerprint = http_result.get("fingerprint", {})
                
                # Also try WebSocket if HTTP looks promising
                if result.is_openclaw or http_result.get("might_be_ws"):
                    ws_result = await self._probe_websocket(ip, port)
                    if ws_result.get("is_openclaw"):
                        result.is_openclaw = True
                        result.fingerprint["websocket"] = ws_result
                
                # Calculate risk level
                if result.is_openclaw:
                    result.risk_level = self._assess_risk(result)
                
            except asyncio.TimeoutError:
                result.error = "timeout"
            except Exception as e:
                result.error = str(e)
            
            result.response_time_ms = (asyncio.get_event_loop().time() - start_time) * 1000
            
            if progress and task_id:
                progress.advance(task_id)
            
            return result
    
    async def _probe_http(self, ip: str, port: int) -> Dict:
        """Probe HTTP endpoints for OpenClaw signatures."""
        result = {
            "is_openclaw": False,
            "version": None,
            "endpoints": [],
            "fingerprint": {},
            "might_be_ws": False
        }
        
        connector = aiohttp.TCPConnector(
            ssl=False,
            enable_cleanup_closed=True,
            force_close=True
        )
        
        timeout = aiohttp.ClientTimeout(total=self.timeout)
        
        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout
        ) as session:
            
            # Try all fingerprint paths
            for fp_type, fp_config in self.FINGERPRINTS.items():
                if fp_type == "websocket":
                    continue
                    
                for path in fp_config.get("paths", []):
                    try:
                        url = f"http://{ip}:{port}{path}"
                        async with session.get(url) as resp:
                            if resp.status in [200, 401, 403]:
                                body = await resp.text()
                                headers = dict(resp.headers)
                                
                                # Check indicators in body
                                body_lower = body.lower()
                                indicators = fp_config.get("indicators", [])
                                matched_indicators = [
                                    ind for ind in indicators 
                                    if ind.lower() in body_lower
                                ]
                                
                                # Check headers
                                header_indicators = fp_config.get("headers", [])
                                matched_headers = [
                                    h for h in header_indicators
                                    if any(h.lower() == k.lower() for k in headers.keys())
                                ]
                                
                                if matched_indicators or matched_headers:
                                    result["is_openclaw"] = True
                                    result["endpoints"].append(path)
                                    result["fingerprint"][fp_type] = {
                                        "path": path,
                                        "status": resp.status,
                                        "indicators": matched_indicators,
                                        "headers": matched_headers
                                    }
                                    
                                    # Try to extract version
                                    version = self._extract_version(body, headers)
                                    if version:
                                        result["version"] = version
                                    
                                    # Check for WebSocket upgrade header
                                    if "upgrade" in headers.get("connection", "").lower():
                                        result["might_be_ws"] = True
                                    
                    except aiohttp.client_exceptions.ClientError:
                        continue
                    except Exception:
                        continue
        
        return result
    
    async def _probe_websocket(self, ip: str, port: int) -> Dict:
        """Probe WebSocket endpoint."""
        result = {"is_openclaw": False, "accessible": False}
        
        ws_paths = ["/ws", "/websocket", "/socket", "/"]
        
        for path in ws_paths:
            try:
                import websockets
                uri = f"ws://{ip}:{port}{path}"
                
                # Try to connect with a simple handshake
                websocket = await asyncio.wait_for(
                    websockets.connect(uri),
                    timeout=self.timeout
                )
                
                result["accessible"] = True
                result["path"] = path
                
                # Try to send a ping or minimal message
                try:
                    await websocket.send('{"type": "ping"}')
                    response = await asyncio.wait_for(
                        websocket.recv(),
                        timeout=2.0
                    )
                    
                    # Check if response looks like OpenClaw
                    if any(x in response.lower() for x in ["openclaw", "gateway", "moltbot"]):
                        result["is_openclaw"] = True
                        result["response"] = response[:200]
                        
                except Exception:
                    pass
                
                await websocket.close()
                
                if result["is_openclaw"]:
                    break
                    
            except Exception:
                continue
        
        return result
    
    def _extract_version(self, body: str, headers: Dict) -> Optional[str]:
        """Extract version information from response."""
        import re
        
        # Check headers first
        for header, value in headers.items():
            if "version" in header.lower():
                # Extract version number
                match = re.search(r'(\d{4}\.\d+\.\d+[-\w]*)', value)
                if match:
                    return match.group(1)
        
        # Check body
        patterns = [
            r'"version"[:\s]*"(\d{4}\.\d+\.\d+[-\w]*)"',
            r'version[:\s]*(\d{4}\.\d+\.\d+[-\w]*)',
            r'OpenClaw[/\s]+v?(\d{4}\.\d+\.\d+[-\w]*)',
            r'gateway[/\s]+v?(\d{4}\.\d+\.\d+[-\w]*)',
        ]
        
        for pattern in patterns:
            match = re.search(pattern, body, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return None
    
    def _assess_risk(self, result: ScanResult) -> str:
        """Assess risk level based on findings."""
        if not result.version:
            return "high"  # Unknown version, assume risk
        
        version = result.version.lower()
        
        for sev, versions in self.VULNERABLE_VERSIONS.items():
            if any(v in version for v in versions):
                return sev
        
        # Check if it's a recent version
        if "2026.2" in version and int(version.split(".")[2]) >= 15:
            return "low"
        
        return "medium"
    
    async def scan_range(
        self,
        network: str,
        ports: Optional[List[int]] = None,
        progress_callback=None
    ) -> AsyncGenerator[ScanResult, None]:
        """
        Scan a network range (CIDR notation).
        
        Example: scanner.scan_range("192.168.1.0/24", [18789, 8080])
        """
        ports = ports or self.ports
        
        try:
            net = ipaddress.ip_network(network, strict=False)
            hosts = list(net.hosts())
        except ValueError:
            # Single IP
            hosts = [ipaddress.ip_address(network)]
        
        total_tasks = len(hosts) * len(ports)
        
        with Progress() as progress:
            task = progress.add_task(
                f"[cyan]Scanning {network}...",
                total=total_tasks
            )
            
            # Create all scan tasks
            tasks = []
            for host in hosts:
                for port in ports:
                    coro = self.scan_single(str(host), port, progress, task)
                    tasks.append(coro)
            
            # Run with limited concurrency
            for coro in asyncio.as_completed(tasks):
                result = await coro
                if result.is_openclaw or result.error is None:
                    yield result
    
    async def scan_list(
        self,
        targets: List[str],
        ports: Optional[List[int]] = None
    ) -> AsyncGenerator[ScanResult, None]:
        """
        Scan a list of targets (IPs or hostnames).
        """
        ports = ports or self.ports
        
        total_tasks = len(targets) * len(ports)
        
        with Progress() as progress:
            task = progress.add_task(
                "[cyan]Scanning targets...",
                total=total_tasks
            )
            
            for target in targets:
                for port in ports:
                    result = await self.scan_single(target, port, progress, task)
                    yield result


async def main():
    """Test the scanner."""
    scanner = OpenClawNetworkScanner()
    
    # Test single target
    result = await scanner.scan_single("127.0.0.1", 18789)
    console.print(result)


if __name__ == "__main__":
    asyncio.run(main())
