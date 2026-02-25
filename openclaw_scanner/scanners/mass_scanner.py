"""
Mass scanner for finding exposed OpenClaw instances across the internet.
Designed for authorized security research and bug bounty programs.
"""

import asyncio
import ipaddress
from typing import List, Dict, Set, Optional, Callable
from dataclasses import dataclass, field
from datetime import datetime
import json
import random

import aiohttp
from rich.console import Console
from rich.progress import Progress, TaskID, SpinnerColumn, TextColumn, BarColumn
from rich.table import Table

from .network_scanner import OpenClawNetworkScanner, ScanResult

console = Console()


@dataclass
class MassScanResult:
    """Result of mass scanning operation."""
    targets_scanned: int
    openclaw_found: int
    by_version: Dict[str, int] = field(default_factory=dict)
    by_risk_level: Dict[str, int] = field(default_factory=dict)
    vulnerable_instances: List[ScanResult] = field(default_factory=list)
    scan_duration_seconds: float = 0.0
    timestamp: str = ""


class OpenClawMassScanner:
    """
    High-performance mass scanner for OpenClaw instances.
    
    Features:
    - CIDR range scanning with intelligent rate limiting
    - Shodan/Censys-style internet-wide scanning (authorized targets only)
    - Vulnerability correlation
    - Export to multiple formats (JSON, CSV, HTML report)
    """
    
    def __init__(
        self,
        ports: Optional[List[int]] = None,
        timeout: float = 5.0,
        max_concurrent: int = 100,
        rate_limit_per_second: int = 50
    ):
        self.ports = ports or [18789, 8080, 3000, 9000, 8000, 5000]
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.rate_limit = rate_limit_per_second
        self.scanner = OpenClawNetworkScanner(
            ports=self.ports,
            timeout=self.timeout,
            max_concurrent=self.max_concurrent
        )
        self._stop_event = asyncio.Event()
    
    async def scan_cidr_list(
        self,
        cidrs: List[str],
        progress_callback: Optional[Callable] = None
    ) -> MassScanResult:
        """
        Scan multiple CIDR ranges.
        
        Args:
            cidrs: List of CIDR notation strings (e.g., ["192.168.1.0/24", "10.0.0.0/16"])
            progress_callback: Optional callback for progress updates
        """
        start_time = datetime.utcnow()
        
        # Expand all CIDRs to target list
        all_targets = []
        for cidr in cidrs:
            try:
                network = ipaddress.ip_network(cidr, strict=False)
                all_targets.extend([str(h) for h in network.hosts()])
            except ValueError as e:
                console.print(f"[yellow]Warning: Invalid CIDR {cidr}: {e}[/yellow]")
        
        console.print(f"[bold]Total targets to scan: {len(all_targets)}[/bold]")
        console.print(f"Ports: {self.ports}")
        console.print(f"Estimated requests: {len(all_targets) * len(self.ports)}")
        console.print()
        
        # Run mass scan
        results = await self._mass_scan(all_targets)
        
        # Compile statistics
        duration = (datetime.utcnow() - start_time).total_seconds()
        
        openclaw_results = [r for r in results if r.is_openclaw]
        
        by_version = {}
        by_risk = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
        vulnerable = []
        
        for r in openclaw_results:
            # Version stats
            ver = r.version or "unknown"
            by_version[ver] = by_version.get(ver, 0) + 1
            
            # Risk stats
            by_risk[r.risk_level] = by_risk.get(r.risk_level, 0) + 1
            
            # Collect vulnerable instances
            if r.risk_level in ["critical", "high"]:
                vulnerable.append(r)
        
        return MassScanResult(
            targets_scanned=len(all_targets) * len(self.ports),
            openclaw_found=len(openclaw_results),
            by_version=by_version,
            by_risk_level=by_risk,
            vulnerable_instances=vulnerable,
            scan_duration_seconds=duration,
            timestamp=datetime.utcnow().isoformat()
        )
    
    async def _mass_scan(self, targets: List[str]) -> List[ScanResult]:
        """Execute mass scan with rate limiting."""
        results = []
        semaphore = asyncio.Semaphore(self.max_concurrent)
        
        # Rate limiter
        min_interval = 1.0 / self.rate_limit if self.rate_limit > 0 else 0
        last_request_time = 0
        
        async def rate_limited_scan(ip: str, port: int) -> ScanResult:
            nonlocal last_request_time
            
            async with semaphore:
                # Rate limiting
                if min_interval > 0:
                    elapsed = asyncio.get_event_loop().time() - last_request_time
                    if elapsed < min_interval:
                        await asyncio.sleep(min_interval - elapsed)
                    last_request_time = asyncio.get_event_loop().time()
                
                return await self.scanner.scan_single(ip, port)
        
        # Create all scan tasks
        tasks = []
        for target in targets:
            for port in self.ports:
                if self._stop_event.is_set():
                    break
                tasks.append(rate_limited_scan(target, port))
        
        # Run with progress bar
        total_tasks = len(tasks)
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TextColumn("({task.completed}/{task.total})"),
            console=console
        ) as progress:
            
            task = progress.add_task(
                f"[cyan]Scanning {len(targets)} hosts...",
                total=total_tasks
            )
            
            # Process results as they complete
            for coro in asyncio.as_completed(tasks):
                result = await coro
                results.append(result)
                completed += 1
                progress.advance(task)
                
                # Real-time reporting for OpenClaw findings
                if result.is_openclaw:
                    color = "red" if result.risk_level == "critical" else "yellow"
                    progress.console.print(
                        f"  [{color}][FOUND][/] {result.ip}:{result.port} - "
                        f"{result.risk_level.upper()} (v{result.version or '?'})"
                    )
        
        return results
    
    def stop(self):
        """Signal the scanner to stop."""
        self._stop_event.set()
    
    def generate_report(
        self,
        result: MassScanResult,
        format: str = "html",
        output_file: Optional[str] = None
    ) -> str:
        """Generate scan report in specified format."""
        
        if format == "json":
            return self._generate_json_report(result, output_file)
        elif format == "csv":
            return self._generate_csv_report(result, output_file)
        elif format == "html":
            return self._generate_html_report(result, output_file)
        else:
            raise ValueError(f"Unknown format: {format}")
    
    def _generate_json_report(
        self,
        result: MassScanResult,
        output_file: Optional[str]
    ) -> str:
        """Generate JSON report."""
        data = {
            "scan_info": {
                "timestamp": result.timestamp,
                "duration_seconds": result.scan_duration_seconds,
                "ports_scanned": self.ports
            },
            "statistics": {
                "targets_scanned": result.targets_scanned,
                "openclaw_found": result.openclaw_found,
                "by_version": result.by_version,
                "by_risk_level": result.by_risk_level
            },
            "vulnerable_instances": [
                {
                    "ip": r.ip,
                    "port": r.port,
                    "version": r.version,
                    "risk_level": r.risk_level,
                    "endpoints": r.endpoints
                }
                for r in result.vulnerable_instances
            ]
        }
        
        json_str = json.dumps(data, indent=2)
        
        if output_file:
            with open(output_file, 'w') as f:
                f.write(json_str)
        
        return json_str
    
    def _generate_csv_report(
        self,
        result: MassScanResult,
        output_file: Optional[str]
    ) -> str:
        """Generate CSV report."""
        import csv
        import io
        
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Header
        writer.writerow([
            "IP", "Port", "Version", "Risk Level", 
            "Endpoints", "Response Time (ms)"
        ])
        
        # Data
        for instance in result.vulnerable_instances:
            writer.writerow([
                instance.ip,
                instance.port,
                instance.version or "unknown",
                instance.risk_level,
                ";".join(instance.endpoints),
                f"{instance.response_time_ms:.2f}"
            ])
        
        csv_str = output.getvalue()
        
        if output_file:
            with open(output_file, 'w') as f:
                f.write(csv_str)
        
        return csv_str
    
    def _generate_html_report(
        self,
        result: MassScanResult,
        output_file: Optional[str]
    ) -> str:
        """Generate HTML report with visualizations."""
        
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>OpenClaw Mass Scan Report</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 40px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        h1 {{ color: #333; border-bottom: 2px solid #e74c3c; padding-bottom: 10px; }}
        h2 {{ color: #555; margin-top: 30px; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 20px 0; }}
        .stat-card {{ background: #f8f9fa; padding: 20px; border-radius: 6px; text-align: center; }}
        .stat-value {{ font-size: 2em; font-weight: bold; color: #e74c3c; }}
        .stat-label {{ color: #666; margin-top: 5px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
        th {{ background: #34495e; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 10px; border-bottom: 1px solid #ddd; }}
        tr:hover {{ background: #f5f5f5; }}
        .risk-critical {{ color: #e74c3c; font-weight: bold; }}
        .risk-high {{ color: #e67e22; font-weight: bold; }}
        .risk-medium {{ color: #f39c12; }}
        .risk-low {{ color: #27ae60; }}
        .timestamp {{ color: #999; font-size: 0.9em; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🛡️ OpenClaw Mass Scan Report</h1>
        <p class="timestamp">Generated: {result.timestamp}</p>
        <p class="timestamp">Duration: {result.scan_duration_seconds:.1f} seconds</p>
        
        <h2>Statistics</h2>
        <div class="stats">
            <div class="stat-card">
                <div class="stat-value">{result.targets_scanned:,}</div>
                <div class="stat-label">Targets Scanned</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{result.openclaw_found}</div>
                <div class="stat-label">OpenClaw Found</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{len(result.vulnerable_instances)}</div>
                <div class="stat-label">Vulnerable</div>
            </div>
        </div>
        
        <h2>Risk Distribution</h2>
        <table>
            <tr><th>Risk Level</th><th>Count</th></tr>
            <tr><td class="risk-critical">Critical</td><td>{result.by_risk_level.get('critical', 0)}</td></tr>
            <tr><td class="risk-high">High</td><td>{result.by_risk_level.get('high', 0)}</td></tr>
            <tr><td class="risk-medium">Medium</td><td>{result.by_risk_level.get('medium', 0)}</td></tr>
            <tr><td class="risk-low">Low</td><td>{result.by_risk_level.get('low', 0)}</td></tr>
        </table>
        
        <h2>Vulnerable Instances</h2>
        <table>
            <tr>
                <th>IP</th>
                <th>Port</th>
                <th>Version</th>
                <th>Risk Level</th>
                <th>Endpoints</th>
            </tr>
"""
        
        for instance in result.vulnerable_instances:
            risk_class = f"risk-{instance.risk_level}"
            html += f"""
            <tr>
                <td>{instance.ip}</td>
                <td>{instance.port}</td>
                <td>{instance.version or 'unknown'}</td>
                <td class="{risk_class}">{instance.risk_level.upper()}</td>
                <td>{', '.join(instance.endpoints)}</td>
            </tr>
"""
        
        html += """
        </table>
    </div>
</body>
</html>
"""
        
        if output_file:
            with open(output_file, 'w') as f:
                f.write(html)
        
        return html


# CLI entry point for mass scanning
async def mass_scan_cli():
    """Command-line interface for mass scanning."""
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: mass_scan.py <CIDR1> [<CIDR2> ...]")
        print("Example: mass_scan.py 192.168.1.0/24 10.0.0.0/16")
        sys.exit(1)
    
    cidrs = sys.argv[1:]
    
    scanner = OpenClawMassScanner(
        max_concurrent=50,
        rate_limit_per_second=30
    )
    
    try:
        result = await scanner.scan_cidr_list(cidrs)
        
        # Print summary
        console.print("\n" + "="*60)
        console.print("[bold]MASS SCAN COMPLETE[/bold]")
        console.print("="*60)
        console.print(f"Targets scanned: {result.targets_scanned:,}")
        console.print(f"OpenClaw found: {result.openclaw_found}")
        console.print(f"Duration: {result.scan_duration_seconds:.1f}s")
        console.print()
        
        # Risk summary
        table = Table(title="Risk Distribution")
        table.add_column("Risk Level", style="bold")
        table.add_column("Count")
        
        for level, count in result.by_risk_level.items():
            color = "red" if level == "critical" else "yellow" if level == "high" else "white"
            table.add_row(f"[{color}]{level.upper()}[/{color}]", str(count))
        
        console.print(table)
        
        # Generate reports
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        
        scanner.generate_report(result, "json", f"scan_report_{timestamp}.json")
        scanner.generate_report(result, "html", f"scan_report_{timestamp}.html")
        
        console.print(f"\n[green]Reports saved:[/green]")
        console.print(f"  - scan_report_{timestamp}.json")
        console.print(f"  - scan_report_{timestamp}.html")
        
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted[/yellow]")
        scanner.stop()


if __name__ == "__main__":
    asyncio.run(mass_scan_cli())
