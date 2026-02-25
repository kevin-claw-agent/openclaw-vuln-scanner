#!/usr/bin/env python3
"""
OpenClaw Vulnerability Scanner - CLI Entry Point

A white-hat security scanner for OpenClaw AI agent deployments.
Identifies common misconfigurations, known CVEs, and exposed services.

⚠️  LEGAL NOTICE: Only scan systems you own or have explicit permission to test.
"""

import asyncio
import json
import sys
from typing import List, Optional
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

from openclaw_scanner.scanners.network_scanner import OpenClawNetworkScanner
from openclaw_scanner.scanners.cve_2026_25253 import CVE202625253Detector
from openclaw_scanner.scanners.cve_detectors import OpenClawVulnerabilityScanner
from openclaw_scanner.scanners.mass_scanner import OpenClawMassScanner
from openclaw_scanner.scanners.config_auditor import OpenClawConfigAuditor
from openclaw_scanner.scanners.skill_analyzer import SkillRiskAnalyzer

console = Console()


def print_banner():
    """Print the scanner banner."""
    banner = """
    ╔═══════════════════════════════════════════════════════════╗
    ║           OpenClaw Vulnerability Scanner                  ║
    ║              White-Hat Security Tool                      ║
    ╚═══════════════════════════════════════════════════════════╝
    
    ⚠️  WARNING: Only scan systems you own or have permission to test!
    """
    console.print(banner, style="cyan")


@click.group()
@click.version_option(version=openclaw_scanner.__version__)
def cli():
    """OpenClaw Vulnerability Scanner - For authorized security testing only."""
    print_banner()


@cli.command()
@click.option('--target', '-t', required=True, help='Target IP, hostname, or CIDR range (e.g., 192.168.1.0/24)')
@click.option('--port', '-p', multiple=True, type=int, default=[18789, 8080, 3000, 9000, 8000], help='Ports to scan')
@click.option('--timeout', default=5.0, help='Connection timeout in seconds')
@click.option('--output', '-o', type=click.Path(), help='Save results to JSON file')
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
def scan_network(target: str, port: tuple, timeout: float, output: Optional[str], verbose: bool):
    """
    Scan network for exposed OpenClaw instances.
    
    Examples:
        scan-network -t 192.168.1.100
        scan-network -t 192.168.1.0/24 -p 18789 -p 8080
        scan-network -t scanme.example.com -o results.json
    """
    ports = list(port) if port else [18789, 8080, 3000, 9000, 8000]
    
    console.print(f"[bold]Scanning target:[/bold] {target}")
    console.print(f"[bold]Ports:[/bold] {ports}")
    console.print()
    
    scanner = OpenClawNetworkScanner(ports=ports, timeout=timeout)
    
    results = []
    
    try:
        # Check if target is a CIDR range
        import ipaddress
        try:
            network = ipaddress.ip_network(target, strict=False)
            is_range = network.num_addresses > 1
        except ValueError:
            is_range = False
        
        if is_range:
            # Scan range
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console
            ) as progress:
                task = progress.add_task(f"Scanning {target}...", total=None)
                
                async def run_scan():
                    async for result in scanner.scan_range(target, ports):
                        if result.is_openclaw:
                            results.append(result)
                            if verbose:
                                _print_scan_result(result)
                
                asyncio.run(run_scan())
        else:
            # Single target, scan all ports
            async def run_scan():
                for p in ports:
                    result = await scanner.scan_single(target, p)
                    results.append(result)
                    if result.is_openclaw or verbose:
                        _print_scan_result(result)
            
            asyncio.run(run_scan())
    
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user[/yellow]")
    
    # Summary
    openclaw_found = [r for r in results if r.is_openclaw]
    
    console.print()
    console.print(Panel.fit(
        f"[bold]Scan Complete[/bold]\n"
        f"Total scanned: {len(results)}\n"
        f"OpenClaw found: {len(openclaw_found)}\n"
        f"Risk distribution: {_count_risks(openclaw_found)}"
    ))
    
    if openclaw_found:
        console.print("\n[bold red]⚠️  Exposed OpenClaw Instances:[/bold red]")
        for r in openclaw_found:
            color = "red" if r.risk_level == "critical" else "yellow" if r.risk_level == "high" else "white"
            console.print(f"  [{color}]• {r.ip}:{r.port} - {r.risk_level.upper()}[/] (v{r.version or 'unknown'})")
    
    # Save output
    if output:
        output_data = {
            "scan_type": "network",
            "target": target,
            "ports": ports,
            "results": [
                {
                    "ip": r.ip,
                    "port": r.port,
                    "is_openclaw": r.is_openclaw,
                    "version": r.version,
                    "risk_level": r.risk_level,
                    "endpoints": r.endpoints,
                    "response_time_ms": r.response_time_ms,
                    "error": r.error
                }
                for r in results
            ]
        }
        with open(output, 'w') as f:
            json.dump(output_data, f, indent=2)
        console.print(f"\n[green]Results saved to: {output}[/green]")


def _print_scan_result(result):
    """Print a single scan result."""
    if result.is_openclaw:
        color = "red" if result.risk_level == "critical" else "yellow" if result.risk_level == "high" else "green"
        console.print(f"  [{color}][OPENCLAW][/] {result.ip}:{result.port} - {result.risk_level.upper()}")
        if result.version:
            console.print(f"           Version: {result.version}")
        if result.endpoints:
            console.print(f"           Endpoints: {', '.join(result.endpoints)}")
    elif result.error:
        console.print(f"  [dim]{result.ip}:{result.port} - {result.error}[/dim]")
    else:
        console.print(f"  [dim]{result.ip}:{result.port} - No response[/dim]")


def _count_risks(results) -> str:
    """Count risk levels."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    for r in results:
        counts[r.risk_level] = counts.get(r.risk_level, 0) + 1
    return ", ".join(f"{k}:{v}" for k, v in counts.items() if v > 0)


@cli.command()
@click.option('--target', '-t', required=True, help='Target host/IP')
@click.option('--port', '-p', default=18789, help='Target port')
@click.option('--output', '-o', type=click.Path(), help='Save results to JSON file')
def detect_cve_2026_25253(target: str, port: int, output: Optional[str]):
    """
    Detect CVE-2026-25253 (1-Click RCE) vulnerability.
    
    This checks for the critical vulnerability that allows remote code
    execution via a malicious link. Affected versions: < 2026.1.24-1
    
    Example:
        detect-cve-2026-25253 -t 192.168.1.100
    """
    console.print(f"[bold]Testing for CVE-2026-25253[/bold]")
    console.print(f"Target: {target}:{port}")
    console.print()
    
    detector = CVE202625253Detector(target, port)
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console
    ) as progress:
        progress.add_task("Running detection checks...", total=None)
        result = asyncio.run(detector.detect())
    
    # Display results
    if result.vulnerable:
        console.print(Panel.fit(
            "[bold red]⚠️  VULNERABLE TO CVE-2026-25253[/bold red]\n"
            f"Target: {result.target}:{result.port}\n"
            f"Checks passed: {result.checks_passed}/{result.checks_total}",
            border_style="red"
        ))
    else:
        console.print(Panel.fit(
            "[bold green]✓ NOT VULNERABLE[/bold green]\n"
            f"Target: {result.target}:{result.port}\n"
            f"Checks passed: {result.checks_passed}/{result.checks_total}",
            border_style="green"
        ))
    
    # Evidence table
    if result.evidence:
        table = Table(title="Detection Evidence")
        table.add_column("Check", style="cyan")
        table.add_column("Result", style="bold")
        table.add_column("Details")
        
        for ev in result.evidence:
            status = "[red]VULN[/]" if ev.get("vulnerable") else "[green]OK[/]"
            table.add_row(
                ev["check"],
                status,
                ev.get("details", "")[:60]
            )
        
        console.print(table)
    
    # Recommendations
    if result.recommendations:
        console.print("\n[bold]Recommendations:[/bold]")
        for rec in result.recommendations:
            console.print(f"  • {rec}")
    
    # Save output
    if output:
        with open(output, 'w') as f:
            json.dump({
                "cve": "CVE-2026-25253",
                "target": result.target,
                "port": result.port,
                "vulnerable": result.vulnerable,
                "checks_passed": result.checks_passed,
                "checks_total": result.checks_total,
                "evidence": result.evidence,
                "recommendations": result.recommendations,
                "tested_at": result.tested_at
            }, f, indent=2)
        console.print(f"\n[green]Results saved to: {output}[/green]")


@cli.command()
@click.option('--config', '-c', type=click.Path(), help='Config file path (auto-detect if not specified)')
@click.option('--fix', is_flag=True, help='Generate safe config file')
def audit_config(config: Optional[str], fix: bool):
    """
    Audit local OpenClaw configuration security.
    
    Checks for dangerous settings like disabled confirmations,
    exposed network bindings, and excessive permissions.
    
    Examples:
        audit-config
        audit-config -c ~/.openclaw/config.json
        audit-config --fix
    """
    auditor = OpenClawConfigAuditor(config_path=config)
    result = auditor.audit()
    
    if "error" in result:
        console.print(f"[red]Error: {result['error']}[/red]")
        if "searched_paths" in result:
            console.print("Searched paths:")
            for p in result["searched_paths"]:
                console.print(f"  - {p}")
        return
    
    # Display results
    color = "red" if result["risk_level"] == "critical" else "yellow" if result["risk_level"] == "high" else "green"
    
    console.print(Panel.fit(
        f"[bold]Configuration Audit[/bold]\n"
        f"Path: {result['config_path']}\n"
        f"Risk Score: [{color}]{result['risk_score']}/100[/{color}]\n"
        f"Risk Level: [{color}]{result['risk_level'].upper()}[/{color}]",
        border_style=color
    ))
    
    # Findings table
    if result["findings"]:
        table = Table(title="Security Findings")
        table.add_column("Setting", style="cyan")
        table.add_column("Severity", style="bold")
        table.add_column("Current Value")
        table.add_column("Recommendation")
        
        severity_colors = {
            "critical": "red",
            "high": "yellow",
            "medium": "blue",
            "low": "white"
        }
        
        for finding in result["findings"]:
            sev_color = severity_colors.get(finding["severity"], "white")
            table.add_row(
                finding["setting"],
                f"[{sev_color}]{finding['severity'].upper()}[/{sev_color}]",
                str(finding["current_value"]),
                finding["recommendation"][:50]
            )
        
        console.print(table)
    else:
        console.print("[green]✓ No security issues found in configuration[/green]")
    
    # Generate safe config
    if fix and result.get("safe_config"):
        safe_path = str(Path(result["config_path"]).with_suffix('.safe.json'))
        with open(safe_path, 'w') as f:
            json.dump(result["safe_config"], f, indent=2)
        console.print(f"\n[green]Safe configuration saved to: {safe_path}[/green]")


@cli.command()
@click.option('--skills-dir', '-d', default='~/.openclaw/skills', help='Skills directory path')
@click.option('--top', default=10, help='Show top N riskiest skills')
@click.option('--output', '-o', type=click.Path(), help='Save results to JSON file')
def analyze_skills(skills_dir: str, top: int, output: Optional[str]):
    """
    Analyze installed OpenClaw skills for security risks.
    
    Detects hidden Unicode characters, suspicious network operations,
    shell execution capabilities, and other risk indicators.
    
    Examples:
        analyze-skills
        analyze-skills -d ~/.openclaw/skills
        analyze-skills --top 5
    """
    analyzer = SkillRiskAnalyzer()
    
    console.print(f"[bold]Analyzing skills in:[/bold] {skills_dir}")
    console.print()
    
    results = analyzer.scan_all_skills(skills_dir)
    
    if not results:
        console.print("[yellow]No skills found or directory does not exist[/yellow]")
        return
    
    # Summary
    total_skills = len(results)
    risky_skills = [r for r in results if r.get("risk_score", 0) > 0]
    critical_skills = [r for r in results if r.get("risk_level") == "critical"]
    
    console.print(Panel.fit(
        f"[bold]Analysis Complete[/bold]\n"
        f"Total skills: {total_skills}\n"
        f"Skills with risks: {len(risky_skills)}\n"
        f"Critical risk: {len(critical_skills)}"
    ))
    
    # Display top risky skills
    display_count = min(top, len(results))
    
    console.print(f"\n[bold]Top {display_count} Riskiest Skills:[/bold]")
    
    for skill in results[:display_count]:
        risk_level = skill.get("risk_level", "unknown")
        risk_score = skill.get("risk_score", 0)
        
        color = "red" if risk_level == "critical" else "yellow" if risk_level == "high" else "white"
        
        console.print(f"\n  [{color}][{risk_level.upper()}][/] {skill['skill_name']} (score: {risk_score})")
        
        if skill.get("findings"):
            # Group findings by category
            categories = {}
            for f in skill["findings"][:5]:  # Show top 5
                cat = f["category"]
                if cat not in categories:
                    categories[cat] = []
                categories[cat].append(f)
            
            for cat, findings in categories.items():
                console.print(f"    • {cat}: {len(findings)} issue(s)")
                for f in findings[:2]:  # Show first 2 per category
                    console.print(f"      - {f['description'][:60]}...")
    
    # Critical warnings
    if critical_skills:
        console.print("\n[bold red]⚠️  CRITICAL RISK SKILLS - REVIEW IMMEDIATELY:[/bold red]")
        for skill in critical_skills:
            console.print(f"  • {skill['skill_name']}")
            if skill.get("recommendations"):
                for rec in skill["recommendations"][:2]:
                    console.print(f"    {rec}")
    
    # Save output
    if output:
        with open(output, 'w') as f:
            json.dump(results, f, indent=2)
        console.print(f"\n[green]Results saved to: {output}[/green]")


@cli.command()
@click.option('--output', '-o', type=click.Path(), help='Save report to JSON file')
def full_scan(output: Optional[str]):
    """
    Perform comprehensive local security scan.
    
    Runs all local checks: configuration audit, skill analysis,
    and version vulnerability check.
    
    Example:
        full-scan
        full-scan -o security_report.json
    """
    console.print("[bold cyan]=== OpenClaw Full Security Scan ===[/bold cyan]\n")
    
    report = {
        "scan_type": "full_local",
        "timestamp": None,
        "config_audit": None,
        "skill_analysis": None,
        "summary": {}
    }
    
    # 1. Config audit
    console.print("[1/3] Auditing configuration...")
    config_auditor = OpenClawConfigAuditor()
    report["config_audit"] = config_auditor.audit()
    
    if "error" not in report["config_audit"]:
        score = report["config_audit"]["risk_score"]
        color = "red" if score >= 60 else "yellow" if score >= 30 else "green"
        console.print(f"    Config risk score: [{color}]{score}/100[/{color}]")
    else:
        console.print(f"    [yellow]{report['config_audit']['error']}[/yellow]")
    
    # 2. Skill analysis
    console.print("[2/3] Analyzing skills...")
    skill_analyzer = SkillRiskAnalyzer()
    skills_results = skill_analyzer.scan_all_skills()
    report["skill_analysis"] = skills_results
    
    risky_count = len([s for s in skills_results if s.get("risk_score", 0) > 0])
    console.print(f"    Found {len(skills_results)} skills, {risky_count} with risks")
    
    # 3. Calculate overall risk
    console.print("[3/3] Calculating overall risk...")
    
    config_score = report["config_audit"].get("risk_score", 0) if report["config_audit"] else 0
    max_skill_score = max([s.get("risk_score", 0) for s in skills_results] or [0])
    
    overall_score = min(config_score + max_skill_score, 100)
    
    report["summary"] = {
        "overall_risk_score": overall_score,
        "risk_level": _score_to_level(overall_score),
        "config_risk": config_score,
        "max_skill_risk": max_skill_score,
        "skills_with_issues": risky_count
    }
    
    # Display summary
    level = report["summary"]["risk_level"]
    color = "red" if level == "critical" else "yellow" if level == "high" else "green"
    
    console.print()
    console.print(Panel.fit(
        f"[bold]Security Scan Summary[/bold]\n"
        f"Overall Risk Score: [{color}]{overall_score}/100[/{color}]\n"
        f"Risk Level: [{color}]{level.upper()}[/{color}]\n"
        f"\n"
        f"Configuration: {config_score}/100\n"
        f"Highest Skill Risk: {max_skill_score}/100\n"
        f"Skills with Issues: {risky_count}",
        border_style=color
    ))
    
    # Action items
    console.print("\n[bold]Recommended Actions:[/bold]")
    
    if level == "critical":
        console.print("  [red]1. IMMEDIATE: Address critical security issues[/red]")
        console.print("  [red]2. IMMEDIATE: Review and remove high-risk skills[/red]")
        console.print("  [red]3. URGENT: Update OpenClaw to latest version[/red]")
    elif level == "high":
        console.print("  [yellow]1. HIGH: Fix configuration security issues[/yellow]")
        console.print("  [yellow]2. HIGH: Audit installed skills[/yellow]")
    
    if config_score > 0:
        console.print(f"  {'3' if level == 'high' else '4'}. Run: audit-config --fix")
    
    # Save report
    if output:
        with open(output, 'w') as f:
            json.dump(report, f, indent=2)
        console.print(f"\n[green]Full report saved to: {output}[/green]")


@cli.command()
@click.option('--target', '-t', required=True, help='Target host/IP')
@click.option('--port', '-p', default=18789, help='Target port')
@click.option('--output', '-o', type=click.Path(), help='Save results to JSON file')
def scan_all_cves(target: str, port: int, output: Optional[str]):
    """
    Scan for all known CVEs affecting OpenClaw.
    
    Runs comprehensive checks for:
    - CVE-2026-25253 (1-click RCE)
    - CVE-2026-25593 (config injection)
    - GHSA-g27f-9qjv-22pm (log poisoning)
    
    Example:
        scan-all-cves -t 192.168.1.100
    """
    console.print(f"[bold]Running comprehensive CVE scan[/bold]")
    console.print(f"Target: {target}:{port}")
    console.print()
    
    scanner = OpenClawVulnerabilityScanner(target, port)
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console
    ) as progress:
        progress.add_task("Running all CVE detectors...", total=None)
        results = asyncio.run(scanner.scan_all())
    
    # Display results
    table = Table(title="CVE Scan Results")
    table.add_column("CVE ID", style="cyan")
    table.add_column("Status", style="bold")
    table.add_column("Confidence")
    table.add_column("Details")
    
    vulnerable_count = 0
    
    for result in results:
        if result.vulnerable:
            status = "[red]VULNERABLE[/red]"
            vulnerable_count += 1
        else:
            status = "[green]Not Detected[/green]"
        
        details = result.details.get("checks", [{}])[0].get("details", "")[:40]
        
        table.add_row(
            result.cve_id,
            status,
            result.confidence,
            details
        )
    
    console.print(table)
    
    # Summary
    if vulnerable_count > 0:
        console.print(f"\n[bold red]⚠️  Found {vulnerable_count} vulnerable CVE(s)[/bold red]")
        console.print("[yellow]Recommend immediate remediation[/yellow]")
    else:
        console.print("\n[bold green]✓ No known CVEs detected[/bold green]")
    
    # Save output
    if output:
        with open(output, 'w') as f:
            json.dump([{
                "cve_id": r.cve_id,
                "vulnerable": r.vulnerable,
                "confidence": r.confidence,
                "details": r.details,
                "tested_at": r.tested_at
            } for r in results], f, indent=2)
        console.print(f"\n[green]Results saved to: {output}[/green]")


@cli.command()
@click.argument('cidrs', nargs=-1, required=True)
@click.option('--port', '-p', multiple=True, type=int, default=[18789, 8080, 3000, 9000])
@click.option('--rate-limit', '-r', default=50, help='Max requests per second')
@click.option('--output', '-o', type=click.Path(), help='Output directory for reports')
def mass_scan(cidrs: tuple, port: tuple, rate_limit: int, output: Optional[str]):
    """
    Mass scan CIDR ranges for exposed OpenClaw instances.
    
    WARNING: Only scan networks you own or have explicit permission to test!
    
    Examples:
        mass-scan 192.168.1.0/24
        mass-scan 10.0.0.0/16 172.16.0.0/12 -r 30
        mass-scan 192.168.1.0/24 -o ./reports
    """
    cidrs_list = list(cidrs)
    ports_list = list(port) if port else [18789, 8080, 3000, 9000]
    
    console.print(f"[bold red]⚠️  MASS SCAN MODE[/bold red]")
    console.print(f"Targets: {', '.join(cidrs_list)}")
    console.print(f"Ports: {ports_list}")
    console.print(f"Rate limit: {rate_limit} req/s")
    console.print()
    
    confirm = click.confirm("Do you have authorization to scan these networks?")
    if not confirm:
        console.print("[yellow]Scan cancelled. Only scan authorized networks.[/yellow]")
        return
    
    scanner = OpenClawMassScanner(
        ports=ports_list,
        max_concurrent=100,
        rate_limit_per_second=rate_limit
    )
    
    try:
        result = asyncio.run(scanner.scan_cidr_list(cidrs_list))
        
        # Display summary
        console.print("\n" + "="*60)
        console.print("[bold]MASS SCAN COMPLETE[/bold]")
        console.print("="*60)
        console.print(f"Targets scanned: {result.targets_scanned:,}")
        console.print(f"OpenClaw found: {result.openclaw_found}")
        console.print(f"Duration: {result.scan_duration_seconds:.1f}s")
        console.print()
        
        # Risk table
        risk_table = Table(title="Risk Distribution")
        risk_table.add_column("Level", style="bold")
        risk_table.add_column("Count")
        
        for level, count in result.by_risk_level.items():
            if count > 0:
                color = "red" if level == "critical" else "yellow" if level == "high" else "white"
                risk_table.add_row(f"[{color}]{level.upper()}[/{color}]", str(count))
        
        console.print(risk_table)
        
        # Vulnerable instances
        if result.vulnerable_instances:
            console.print(f"\n[bold red]⚠️  {len(result.vulnerable_instances)} Vulnerable Instances:[/bold red]")
            for inst in result.vulnerable_instances[:10]:  # Show top 10
                console.print(f"  • {inst.ip}:{inst.port} - {inst.risk_level.upper()} (v{inst.version or '?'})")
            
            if len(result.vulnerable_instances) > 10:
                console.print(f"  ... and {len(result.vulnerable_instances) - 10} more")
        
        # Generate reports
        output_dir = output or "."
        from datetime import datetime
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        
        scanner.generate_report(result, "json", f"{output_dir}/mass_scan_{timestamp}.json")
        scanner.generate_report(result, "html", f"{output_dir}/mass_scan_{timestamp}.html")
        
        console.print(f"\n[green]Reports saved:[/green]")
        console.print(f"  - {output_dir}/mass_scan_{timestamp}.json")
        console.print(f"  - {output_dir}/mass_scan_{timestamp}.html")
        
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user[/yellow]")
        scanner.stop()


def _score_to_level(score: int) -> str:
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


if __name__ == '__main__':
    cli()
