"""Interactive CLI for the vulnerability scanner."""

import asyncio
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.tree import Tree
from rich.syntax import Syntax
from rich.markdown import Markdown
from rich.prompt import Prompt, Confirm

from vuln_scanner.models import ScanTarget, Severity, Finding
from vuln_scanner.scanner import scan_target, VulnerabilityScanner


console = Console()


def print_banner():
    """Print scanner banner."""
    banner = """
╔══════════════════════════════════════════════════════════════╗
║                    VULN SCANNER v0.1.0                       ║
║         Web Application Vulnerability Scanner                ║
║       with Remediation Recommendations                       ║
╚══════════════════════════════════════════════════════════════╝
"""
    console.print(banner, style="bold cyan")


def print_target_info(target: ScanTarget):
    """Print target information."""
    table = Table(show_header=False, box=None)
    table.add_column("Field", style="bold cyan")
    table.add_column("Value")
    table.add_row("Target URL", str(target.url))
    table.add_row("Timeout", f"{target.timeout}s")
    table.add_row("Follow Redirects", str(target.follow_redirects))
    table.add_row("Max Depth", str(target.max_depth))
    console.print(Panel(table, title="[bold]Scan Target[/bold]", border_style="cyan"))


def print_technologies(technologies: list):
    """Print detected technologies."""
    if not technologies:
        console.print("[yellow]No technologies detected[/yellow]")
        return

    table = Table(title="Detected Technologies", show_header=True, header_style="bold magenta")
    table.add_column("#", style="dim", width=3)
    table.add_column("Name", style="bold")
    table.add_column("Type")
    table.add_column("Version")
    table.add_column("Confidence", justify="right")
    table.add_column("Method")
    table.add_column("Evidence")

    for i, tech in enumerate(technologies, 1):
        conf_color = "green" if tech.confidence >= 0.8 else "yellow" if tech.confidence >= 0.5 else "red"
        table.add_row(
            str(i),
            tech.name,
            tech.type.value,
            tech.version or "unknown",
            f"[{conf_color}]{tech.confidence:.0%}[/{conf_color}]",
            tech.detection_method.value,
            tech.evidence[:80] + ("..." if len(tech.evidence) > 80 else ""),
        )
    console.print(table)


def print_findings_summary(findings: list[Finding]):
    """Print findings summary by severity."""
    if not findings:
        console.print(Panel("[green]No vulnerabilities found![/green]", title="Summary", border_style="green"))
        return

    counts = {s: 0 for s in Severity}
    for f in findings:
        counts[f.vulnerability.severity] += 1

    table = Table(title="Vulnerability Summary", show_header=True, header_style="bold red")
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")
    table.add_column("Status")

    severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.NONE, Severity.UNKNOWN]
    severity_colors = {
        Severity.CRITICAL: "bold red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "blue",
        Severity.NONE: "green",
        Severity.UNKNOWN: "dim",
    }

    for sev in severity_order:
        if counts[sev] > 0:
            color = severity_colors.get(sev, "white")
            status = "🔴 EXPLOITED" if any(f.vulnerability.exploited_in_wild and f.vulnerability.severity == sev for f in findings) else ""
            status += " ⚡ EXPLOIT" if any(f.vulnerability.exploit_available and f.vulnerability.severity == sev for f in findings) else ""
            table.add_row(f"[{color}]{sev.value}[/{color}]", str(counts[sev]), status)

    console.print(table)


def print_finding_detail(finding: Finding, index: int, total: int):
    """Print detailed finding information."""
    vuln = finding.vulnerability
    tech = finding.technology
    rem = finding.remediation

    # Severity color
    severity_colors = {
        Severity.CRITICAL: "bold red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "blue",
        Severity.NONE: "green",
        Severity.UNKNOWN: "dim",
    }
    sev_color = severity_colors.get(vuln.severity, "white")

    # Header
    header = Text()
    header.append(f"[{index}/{total}] ", style="dim")
    header.append(f"{vuln.cve_id} ", style="bold")
    header.append(f"({vuln.severity.value})", style=sev_color)
    if vuln.exploited_in_wild:
        header.append(" 🔴 EXPLOITED IN WILD", style="bold red blink")
    if vuln.exploit_available:
        header.append(" ⚡ EXPLOIT AVAILABLE", style="bold yellow")

    console.print(Panel(header, border_style=sev_color))

    # Details table
    table = Table(show_header=False, box=None)
    table.add_column("Field", style="bold cyan", width=20)
    table.add_column("Value")

    table.add_row("Technology", f"{tech.name} {tech.version or ''}")
    table.add_column("Type", tech.type.value)
    table.add_row("CVSS Score", f"{vuln.cvss_score}" if vuln.cvss_score else "N/A")
    table.add_row("CVSS Vector", vuln.cvss_vector or "N/A")
    table.add_row("Published", vuln.published_date.strftime("%Y-%m-%d"))
    table.add_row("Source", vuln.source)
    table.add_row("Confidence", f"{finding.confidence:.0%}")

    if vuln.description:
        table.add_row("Description", vuln.description[:300] + ("..." if len(vuln.description) > 300 else ""))

    console.print(table)

    # Remediation
    if rem:
        steps_md = "\n".join(f"{i+1}. {step}" for i, step in enumerate(rem.steps))
    workaround_md = f"\n### Workaround\n{rem.workaround}" if rem.workaround else ""
    upgrade_md = f"\n### Upgrade Path\n{rem.upgrade_path}" if rem.upgrade_path else ""
    config_md = f"\n### Configuration Changes\n" + "\n".join(f"- {c}" for c in rem.config_changes) if rem.config_changes else ""
    
    console.print(Panel(
            Markdown(f"""
## 🛡️ Remediation: {rem.summary}

**Priority:** [{sev_color}]{rem.priority.value}[/{sev_color}]
**Effort:** {rem.estimated_effort}

### Description
{rem.description}

### Steps to Fix
{steps_md}
{workaround_md}
{upgrade_md}
{config_md}
            """),
            title="Remediation",
            border_style="green",
        ))

    # References
    if vuln.references:
        ref_text = "\n".join(f"• {ref}" for ref in vuln.references[:10])
        if len(vuln.references) > 10:
            ref_text += f"\n• ... and {len(vuln.references) - 10} more"
        console.print(Panel(ref_text, title="References", border_style="blue"))


async def interactive_mode(result):
    """Interactive exploration of findings."""
    findings = result.findings
    if not findings:
        return

    console.print("\n[bold]Interactive Mode[/bold] - Enter finding number to view details, 'q' to quit, 's' for summary\n")

    while True:
        try:
            choice = Prompt.ask("Finding #", default="s")
            if choice.lower() in ('q', 'quit', 'exit'):
                break
            if choice.lower() in ('s', 'summary'):
                print_findings_summary(findings)
                continue
            
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(findings):
                    console.clear()
                    print_finding_detail(findings[idx], idx + 1, len(findings))
                else:
                    console.print(f"[red]Invalid number. Range: 1-{len(findings)}[/red]")
            except ValueError:
                console.print("[red]Enter a number, 's' for summary, or 'q' to quit[/red]")
        except (KeyboardInterrupt, EOFError):
            break


def export_report(result, format: str, output: str):
    """Export scan results to file."""
    import json
    from vuln_scanner.models import ScanResult
    
    if format == "json":
        data = result.model_dump(mode="json")
        Path(output).write_text(json.dumps(data, indent=2, default=str))
        console.print(f"[green]JSON report saved to {output}[/green]")
    elif format == "html":
        html = generate_html_report(result)
        Path(output).write_text(html)
        console.print(f"[green]HTML report saved to {output}[/green]")


def generate_html_report(result) -> str:
    """Generate HTML report."""
    from vuln_scanner.models import Finding
    
    findings = result.findings
    
    html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Vulnerability Scan Report - {result.target.url}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 40px; line-height: 1.6; }}
        h1 {{ color: #1a1a2e; border-bottom: 3px solid #e94560; padding-bottom: 10px; }}
        h2 {{ color: #16213e; border-bottom: 1px solid #eaeaea; padding-bottom: 5px; }}
        .summary {{ display: flex; gap: 20px; margin: 20px 0; flex-wrap: wrap; }}
        .stat {{ background: #f5f5f5; padding: 15px 25px; border-radius: 8px; min-width: 120px; text-align: center; }}
        .stat.critical {{ background: #fee; border-left: 4px solid #e94560; }}
        .stat.high {{ background: #fee; border-left: 4px solid #ff6b6b; }}
        .stat.medium {{ background: #ffd; border-left: 4px solid #ffa500; }}
        .stat.low {{ background: #efe; border-left: 4px solid #4caf50; }}
        .stat-value {{ font-size: 2em; font-weight: bold; }}
        .stat-label {{ color: #666; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #eaeaea; }}
        th {{ background: #f5f5f5; font-weight: 600; }}
        .finding {{ margin: 30px 0; padding: 20px; border: 1px solid #eaeaea; border-radius: 8px; }}
        .finding.critical {{ border-left: 4px solid #e94560; }}
        .finding.high {{ border-left: 4px solid #ff6b6b; }}
        .finding.medium {{ border-left: 4px solid #ffa500; }}
        .finding.low {{ border-left: 4px solid #4caf50; }}
        .badge {{ display: inline-block; padding: 4px 10px; border-radius: 4px; font-size: 0.85em; font-weight: bold; }}
        .badge-critical {{ background: #e94560; color: white; }}
        .badge-high {{ background: #ff6b6b; color: white; }}
        .badge-medium {{ background: #ffa500; color: white; }}
        .badge-low {{ background: #4caf50; color: white; }}
        .remediation {{ background: #f0f8ff; padding: 15px; border-radius: 8px; margin-top: 15px; }}
        .references {{ font-size: 0.9em; color: #666; }}
        .tech {{ background: #e8f5e9; padding: 10px; border-radius: 5px; margin: 10px 0; }}
    </style>
</head>
<body>
    <h1>Vulnerability Scan Report</h1>
    <p><strong>Target:</strong> {result.target.url}</p>
    <p><strong>Scan Date:</strong> {result.started_at.strftime('%Y-%m-%d %H:%M:%S')}</p>
    <p><strong>Duration:</strong> {result.duration_seconds:.1f}s</p>
    
    <h2>Summary</h2>
    <div class="summary">
        <div class="stat critical"><div class="stat-value">{result.critical_count}</div><div class="stat-label">Critical</div></div>
        <div class="stat high"><div class="stat-value">{result.high_count}</div><div class="stat-label">High</div></div>
        <div class="stat medium"><div class="stat-value">{result.medium_count}</div><div class="stat-label">Medium</div></div>
        <div class="stat low"><div class="stat-value">{result.low_count}</div><div class="stat-label">Low</div></div>
    </div>
    
    <h2>Detected Technologies ({len(result.technologies)})</h2>
"""
    
    for tech in result.technologies:
        html += f"""
    <div class="tech">
        <strong>{tech.name}</strong> ({tech.type.value}) - Version: {tech.version or 'Unknown'} - Confidence: {tech.confidence:.0%}
        <br><small>Method: {tech.detection_method.value} - {tech.evidence}</small>
    </div>
"""
    
    html += "<h2>Findings</h2>"
    
    for i, finding in enumerate(findings, 1):
        vuln = finding.vulnerability
        tech = finding.technology
        rem = finding.remediation
        sev_class = vuln.severity.value.lower()
        
        html += f"""
    <div class="finding {sev_class}">
        <h3>#{i} {vuln.cve_id} <span class="badge badge-{sev_class}">{vuln.severity.value}</span></h3>
        <p><strong>Technology:</strong> {tech.name} {tech.version or ''}</p>
        <p><strong>CVSS:</strong> {vuln.cvss_score or 'N/A'} ({vuln.cvss_vector or 'N/A'})</p>
        <p><strong>Published:</strong> {vuln.published_date.strftime('%Y-%m-%d')}</p>
        <p><strong>Source:</strong> {vuln.source}</p>
        {"<p><strong>⚠️ EXPLOITED IN WILD</strong></p>" if vuln.exploited_in_wild else ""}
        {"<p><strong>⚡ EXPLOIT AVAILABLE</strong></p>" if vuln.exploit_available else ""}
        <p>{vuln.description[:500]}{'...' if len(vuln.description) > 500 else ''}</p>
"""
        if rem:
            html += f"""
        <div class="remediation">
            <h4>🛡️ Remediation: {rem.summary}</h4>
            <p><strong>Priority:</strong> {rem.priority.value} | <strong>Effort:</strong> {rem.estimated_effort}</p>
            <p>{rem.description}</p>
            <h5>Steps:</h5>
            <ol>
"""
            for step in rem.steps:
                html += f"<li>{step}</li>"
            html += "</ol>"
            if rem.workaround:
                html += f"<p><strong>Workaround:</strong> {rem.workaround}</p>"
            if rem.upgrade_path:
                html += f"<p><strong>Upgrade Path:</strong> {rem.upgrade_path}</p>"
            if rem.config_changes:
                html += "<h5>Configuration Changes:</h5><ul>"
                for c in rem.config_changes:
                    html += f"<li>{c}</li>"
                html += "</ul>"
            html += "</div>"
        
        if vuln.references:
            html += "<div class='references'><strong>References:</strong><ul>"
            for ref in vuln.references[:10]:
                html += f"<li><a href='{ref}' target='_blank'>{ref}</a></li>"
            html += "</ul></div>"
        
        html += "</div>"
    
    html += """
</body>
</html>
"""
    return html


@click.command()
@click.argument("url", required=False)
@click.option("--cache-dir", default="cache", help="Cache directory for vulnerability database")
@click.option("--timeout", default=30, help="Request timeout in seconds")
@click.option("--max-depth", default=3, help="Maximum crawl depth")
@click.option("--no-redirects", is_flag=True, help="Don't follow redirects")
@click.option("--output", "-o", help="Output report file (json or html)")
@click.option("--format", "-f", type=click.Choice(["json", "html"]), default="html", help="Report format")
@click.option("--non-interactive", is_flag=True, help="Run without interactive mode")
@click.option("--refresh-db", is_flag=True, help="Force refresh vulnerability database")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
def main(
    url: Optional[str],
    cache_dir: str,
    timeout: int,
    max_depth: int,
    no_redirects: bool,
    output: Optional[str],
    format: str,
    non_interactive: bool,
    refresh_db: bool,
    verbose: bool,
):
    """Vulnerability Scanner - Scan web applications for known vulnerabilities."""
    
    print_banner()
    
    if not url:
        url = Prompt.ask("Enter target URL (e.g., https://example.com)")
    
    # Validate URL
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    
    target = ScanTarget(
        url=url,
        timeout=timeout,
        max_depth=max_depth,
        follow_redirects=not no_redirects,
    )
    
    print_target_info(target)
    
    # Run scan
    console.print("\n[bold]Starting scan...[/bold]\n")
    
    async def run_scan():
        scanner = VulnerabilityScanner(cache_dir=cache_dir, timeout=timeout)
        if refresh_db:
            await scanner.vuln_db.load(force_refresh=True)
        return await scanner.scan(target)
    
    result = asyncio.run(run_scan())
    
    # Print results
    console.print("\n")
    print_technologies(result.technologies)
    console.print("\n")
    print_findings_summary(result.findings)
    
    # Export if requested
    if output:
        export_report(result, format, output)
    
    # Interactive mode
    if not non_interactive and result.findings:
        console.print("\n")
        asyncio.run(interactive_mode(result))
    
    # Final summary
    console.print(f"\n[bold]Scan completed in {result.duration_seconds:.1f}s[/bold]")
    console.print(f"Technologies: {len(result.technologies)} | Vulnerabilities: {len(result.findings)}")
    
    if result.errors:
        console.print(f"[yellow]Errors: {len(result.errors)}[/yellow]")
        for err in result.errors:
            console.print(f"  - {err}")


if __name__ == "__main__":
    main()