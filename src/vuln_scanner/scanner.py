"""Main vulnerability scanner orchestration."""

import asyncio
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

import httpx
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from vuln_scanner.models import (
    Finding,
    ScanResult,
    ScanTarget,
    Severity,
    Technology,
)
from vuln_scanner.fingerprint import Fingerprinter
from vuln_scanner.vulndb import VulnerabilityDatabase
from vuln_scanner.remediation import generate_remediation


class VulnerabilityScanner:
    """Main scanner class coordinating fingerprinting and vulnerability matching."""

    def __init__(
        self,
        cache_dir: str = "cache",
        max_concurrent: int = 10,
        timeout: int = 30,
    ):
        self.cache_dir = cache_dir
        self.max_concurrent = max_concurrent
        self.timeout = timeout
        self.vuln_db = VulnerabilityDatabase(cache_dir)
        self.console = Console()

    async def scan(self, target: ScanTarget) -> ScanResult:
        """Run complete scan on target."""
        result = ScanResult(
            target=target,
            started_at=datetime.now(),
        )

        # Initialize HTTP client
        limits = httpx.Limits(max_connections=self.max_concurrent, max_keepalive_connections=5)
        headers = {
            "User-Agent": "Mozilla/5.0 (compatible; VulnScanner/0.1; +https://github.com/vuln-scanner)",
            **target.headers,
        }
        cookies = target.cookies

        async with httpx.AsyncClient(
            limits=limits,
            timeout=target.timeout,
            follow_redirects=target.follow_redirects,
            headers=headers,
            cookies=cookies,
        ) as client:
            # Step 1: Fingerprint technologies
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console,
            ) as progress:
                task = progress.add_task("Fingerprinting technologies...", total=None)
                fingerprinter = Fingerprinter(client, target)
                technologies = await fingerprinter.fingerprint()
                result.technologies = technologies
                progress.update(task, description=f"Found {len(technologies)} technologies")

            # Step 2: Load vulnerability database
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console,
            ) as progress:
                task = progress.add_task("Loading vulnerability database...", total=None)
                await self.vuln_db.load()
                stats = self.vuln_db.stats()
                progress.update(task, description=f"Loaded {stats['total']} vulnerabilities")

            # Step 3: Match vulnerabilities
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                console=self.console,
            ) as progress:
                task = progress.add_task("Matching vulnerabilities...", total=len(technologies))
                findings = []
                for tech in technologies:
                    tech_findings = await self._match_vulnerabilities(tech, target.url)
                    findings.extend(tech_findings)
                    progress.advance(task)
                result.findings = findings

        # Step 4: Generate remediations
        for finding in result.findings:
            finding.remediation = generate_remediation(finding)

        # Sort findings by severity
        result.findings.sort(key=lambda f: f.get_severity_order())

        # Finalize
        result.completed_at = datetime.now()
        result.stats = {
            "technologies_found": len(result.technologies),
            "vulnerabilities_found": len(result.findings),
            "critical": result.critical_count,
            "high": result.high_count,
            "medium": result.medium_count,
            "low": result.low_count,
            "duration_seconds": result.duration_seconds or 0,
        }

        return result

    async def _match_vulnerabilities(self, tech: Technology, target_url: str) -> list[Finding]:
        """Match vulnerabilities for a detected technology."""
        findings = []
        
        # Get candidate vulnerabilities from database
        candidates = self.vuln_db.get_vulnerabilities_for_technology(tech.name, tech.version)
        
        # Also check all vulnerabilities for CPE match
        all_vulns = self.vuln_db.get_all()
        for vuln in all_vulns:
            if vuln.matches_technology(tech):
                if vuln not in candidates:
                    candidates.append(vuln)

        # Deduplicate by CVE ID
        seen = set()
        unique_candidates = []
        for vuln in candidates:
            if vuln.cve_id not in seen:
                seen.add(vuln.cve_id)
                unique_candidates.append(vuln)

        # Create findings
        for vuln in unique_candidates:
            finding = Finding(
                vulnerability=vuln,
                technology=tech,
                target_url=target_url,
                confidence=tech.confidence * 0.9,  # Slightly reduce confidence for vuln match
                evidence=f"Detected {tech.name} {tech.version or 'unknown version'} via {tech.detection_method.value}",
            )
            findings.append(finding)

        return findings


async def scan_target(
    url: str,
    cache_dir: str = "cache",
    timeout: int = 30,
    max_depth: int = 3,
    follow_redirects: bool = True,
) -> ScanResult:
    """Convenience function to scan a single target."""
    target = ScanTarget(
        url=url,
        timeout=timeout,
        max_depth=max_depth,
        follow_redirects=follow_redirects,
    )
    scanner = VulnerabilityScanner(cache_dir=cache_dir, timeout=timeout)
    return await scanner.scan(target)