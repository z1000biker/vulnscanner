"""Vulnerability database integration (NVD, CISA KEV, GitHub Advisories)."""

import asyncio
import gzip
import json
import os
import shutil
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import httpx
import orjson
from tenacity import retry, stop_after_attempt, wait_exponential

from vuln_scanner.models import Severity, Vulnerability


class VulnerabilityDatabase:
    """Manages vulnerability data from multiple sources."""

    NVD_BASE_URL = "https://nvd.nist.gov/feeds/json/cve/1.1/"
    NVD_RECENT_URL = "https://nvd.nist.gov/feeds/json/cve/1.1/nvdcve-1.1-recent.json.gz"
    NVD_MODIFIED_URL = "https://nvd.nist.gov/feeds/json/cve/1.1/nvdcve-1.1-modified.json.gz"
    CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    GITHUB_ADVISORIES_URL = "https://raw.githubusercontent.com/github/advisory-database/main/advisories/github-reviewed/"

    def __init__(self, cache_dir: Path, max_age_days: int = 7):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.max_age = timedelta(days=max_age_days)
        self.vulnerabilities: dict[str, Vulnerability] = {}
        self._loaded = False

    async def load(self, force_refresh: bool = False) -> None:
        """Load vulnerabilities from cache or fetch from sources."""
        if self._loaded and not force_refresh:
            return

        cache_file = self.cache_dir / "vulnerabilities.json"
        
        # Try loading from cache
        if not force_refresh and cache_file.exists():
            try:
                mtime = datetime.fromtimestamp(cache_file.stat().st_mtime)
                if datetime.now() - mtime < self.max_age:
                    await self._load_from_cache(cache_file)
                    self._loaded = True
                    return
            except Exception:
                pass

        # Fetch from sources
        await self._fetch_all()
        await self._save_to_cache(cache_file)
        self._loaded = True

    async def _load_from_cache(self, cache_file: Path) -> None:
        """Load vulnerabilities from local cache."""
        data = orjson.loads(cache_file.read_bytes())
        self.vulnerabilities = {
            cve_id: Vulnerability(**vuln) for cve_id, vuln in data.items()
        }

    async def _save_to_cache(self, cache_file: Path) -> None:
        """Save vulnerabilities to local cache."""
        data = {cve_id: vuln.model_dump() for cve_id, vuln in self.vulnerabilities.items()}
        cache_file.write_bytes(orjson.dumps(data, option=orjson.OPT_INDENT_2))

    @retry(wait=wait_exponential(multiplier=1, min=2, max=30), stop=stop_after_attempt(3))
    async def _fetch_with_retry(self, client: httpx.AsyncClient, url: str) -> httpx.Response:
        """Fetch URL with retry logic."""
        return await client.get(url, timeout=60.0, follow_redirects=True)

    async def _fetch_all(self) -> None:
        """Fetch vulnerabilities from all sources."""
        async with httpx.AsyncClient(timeout=120.0) as client:
            # Fetch NVD recent and modified
            await asyncio.gather(
                self._fetch_nvd_feed(client, self.NVD_RECENT_URL, "recent"),
                self._fetch_nvd_feed(client, self.NVD_MODIFIED_URL, "modified"),
                self._fetch_cisa_kev(client),
                self._fetch_github_advisories(client),
            )

    async def _fetch_nvd_feed(self, client: httpx.AsyncClient, url: str, feed_name: str) -> None:
        """Fetch and parse NVD JSON feed."""
        try:
            cache_gz = self.cache_dir / f"nvd_{feed_name}.json.gz"
            
            # Download
            response = await self._fetch_with_retry(client, url)
            if response.status_code != 200:
                return
            
            cache_gz.write_bytes(response.content)
            
            # Decompress and parse
            with gzip.open(cache_gz, "rt", encoding="utf-8") as f:
                data = json.load(f)
            
            self._parse_nvd_data(data)
        except Exception as e:
            print(f"Error fetching NVD {feed_name}: {e}")

    def _parse_nvd_data(self, data: dict) -> None:
        """Parse NVD JSON data into Vulnerability objects."""
        for item in data.get("CVE_Items", []):
            try:
                cve_id = item["cve"]["CVE_data_meta"]["ID"]
                
                # Description
                desc_data = item["cve"]["description"]["description_data"]
                description = desc_data[0]["value"] if desc_data else ""
                
                # CVSS v3
                cvss_score = None
                cvss_vector = None
                severity = Severity.UNKNOWN
                impact = item.get("impact", {})
                base_metric_v3 = impact.get("baseMetricV3", {})
                cvss_v3 = base_metric_v3.get("cvssV3", {})
                if cvss_v3:
                    cvss_score = cvss_v3.get("baseScore")
                    cvss_vector = cvss_v3.get("vectorString")
                    severity = Severity(cvss_v3.get("baseSeverity", "UNKNOWN").upper())
                else:
                    # Fallback to CVSS v2
                    base_metric_v2 = impact.get("baseMetricV2", {})
                    cvss_v2 = base_metric_v2.get("cvssV2", {})
                    if cvss_v2:
                        cvss_score = cvss_v2.get("baseScore")
                        cvss_vector = cvss_v2.get("vectorString")
                        severity = Severity(base_metric_v2.get("severity", "UNKNOWN").upper())

                # Dates
                published = datetime.fromisoformat(item["publishedDate"].replace("Z", "+00:00"))
                modified = datetime.fromisoformat(item["lastModifiedDate"].replace("Z", "+00:00"))

                # Affected CPEs
                affected_cpes = []
                configurations = item.get("configurations", {})
                for node in configurations.get("nodes", []):
                    for cpe_match in node.get("cpe_match", []):
                        if cpe_match.get("vulnerable", False):
                            cpe_uri = cpe_match.get("cpe23Uri", "")
                            if cpe_uri:
                                affected_cpes.append(cpe_uri)
                            # Version info
                            version_start = cpe_match.get("versionStartIncluding")
                            version_end = cpe_match.get("versionEndExcluding")
                            # Could parse these for version ranges

                # References
                references = []
                for ref in item["cve"]["references"]["reference_data"]:
                    references.append(ref["url"])

                vuln = Vulnerability(
                    cve_id=cve_id,
                    title=cve_id,
                    description=description,
                    severity=severity,
                    cvss_score=cvss_score,
                    cvss_vector=cvss_vector,
                    published_date=published,
                    modified_date=modified,
                    affected_cpes=affected_cpes,
                    references=references,
                    source="NVD",
                )
                
                # Merge with existing if present
                if cve_id in self.vulnerabilities:
                    existing = self.vulnerabilities[cve_id]
                    # Keep highest severity
                    if vuln.cvss_score and (not existing.cvss_score or vuln.cvss_score > existing.cvss_score):
                        existing.cvss_score = vuln.cvss_score
                        existing.severity = vuln.severity
                    existing.affected_cpes.extend(vuln.affected_cpes)
                    existing.references.extend(vuln.references)
                else:
                    self.vulnerabilities[cve_id] = vuln

            except Exception:
                continue

    async def _fetch_cisa_kev(self, client: httpx.AsyncClient) -> None:
        """Fetch CISA Known Exploited Vulnerabilities catalog."""
        try:
            cache_file = self.cache_dir / "cisa_kev.json"
            response = await self._fetch_with_retry(client, self.CISA_KEV_URL)
            if response.status_code != 200:
                return
            
            cache_file.write_bytes(response.content)
            data = response.json()
            
            for vuln in data.get("vulnerabilities", []):
                cve_id = vuln.get("cveID", "")
                if not cve_id:
                    continue
                
                # Update existing or create new
                if cve_id in self.vulnerabilities:
                    existing = self.vulnerabilities[cve_id]
                    existing.exploited_in_wild = True
                    existing.exploit_available = True
                    # Upgrade severity if exploited
                    if existing.severity in (Severity.MEDIUM, Severity.LOW):
                        existing.severity = Severity.HIGH
                    if existing.severity == Severity.HIGH:
                        existing.severity = Severity.CRITICAL
                else:
                    # Create minimal entry
                    self.vulnerabilities[cve_id] = Vulnerability(
                        cve_id=cve_id,
                        title=cve_id,
                        description=vuln.get("shortDescription", ""),
                        severity=Severity.CRITICAL,  # KEV are critical by default
                        cvss_score=10.0,
                        published_date=datetime.fromisoformat(vuln.get("dateAdded", "").replace("Z", "+00:00")),
                        exploited_in_wild=True,
                        exploit_available=True,
                        source="CISA_KEV",
                        tags=["kev", "exploited_in_wild"],
                    )
        except Exception as e:
            print(f"Error fetching CISA KEV: {e}")

    async def _fetch_github_advisories(self, client: httpx.AsyncClient) -> None:
        """Fetch GitHub Security Advisories (sample of recent)."""
        try:
            # GitHub advisories are in a git repo, we'll fetch a curated list
            # For now, use the GitHub API for recent advisories
            url = "https://api.github.com/advisories?per_page=100&sort=published&direction=desc"
            response = await self._fetch_with_retry(client, url)
            if response.status_code != 200:
                return
            
            advisories = response.json()
            for adv in advisories:
                cve_id = adv.get("cve_id") or adv.get("ghsa_id", "")
                if not cve_id:
                    continue
                
                severity_map = {
                    "critical": Severity.CRITICAL,
                    "high": Severity.HIGH,
                    "moderate": Severity.MEDIUM,
                    "low": Severity.LOW,
                }
                severity = severity_map.get(adv.get("severity", "").lower(), Severity.UNKNOWN)
                
                published = datetime.fromisoformat(adv.get("published_at", "").replace("Z", "+00:00"))
                modified = datetime.fromisoformat(adv.get("updated_at", "").replace("Z", "+00:00")) if adv.get("updated_at") else None
                
                vuln = Vulnerability(
                    cve_id=cve_id,
                    title=adv.get("summary", cve_id),
                    description=adv.get("description", ""),
                    severity=severity,
                    cvss_score=None,
                    published_date=published,
                    modified_date=modified,
                    references=[adv.get("html_url", "")],
                    source="GITHUB_ADVISORY",
                    tags=["github", "advisory"],
                )
                
                if cve_id in self.vulnerabilities:
                    existing = self.vulnerabilities[cve_id]
                    existing.references.append(adv.get("html_url", ""))
                    existing.tags.extend(["github", "advisory"])
                else:
                    self.vulnerabilities[cve_id] = vuln
                    
        except Exception as e:
            print(f"Error fetching GitHub advisories: {e}")

    def get_vulnerabilities_for_technology(self, tech_name: str, tech_version: str = None) -> list[Vulnerability]:
        """Get vulnerabilities matching a technology."""
        results = []
        tech_lower = tech_name.lower()
        
        for vuln in self.vulnerabilities.values():
            # Quick filter by tags or description
            if tech_lower in vuln.description.lower() or tech_lower in " ".join(vuln.tags).lower():
                # Create a mock technology for matching
                from vuln_scanner.models import Technology, TechnologyType
                mock_tech = Technology(
                    name=tech_name,
                    type=TechnologyType.LIBRARY,
                    version=tech_version,
                )
                if vuln.matches_technology(mock_tech):
                    results.append(vuln)
        
        return results

    def get_all(self) -> list[Vulnerability]:
        """Get all loaded vulnerabilities."""
        return list(self.vulnerabilities.values())

    def get_by_cve(self, cve_id: str) -> Vulnerability | None:
        """Get vulnerability by CVE ID."""
        return self.vulnerabilities.get(cve_id.upper())

    def stats(self) -> dict[str, int]:
        """Get database statistics."""
        stats = {
            "total": len(self.vulnerabilities),
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "kev": 0,
            "github": 0,
        }
        for vuln in self.vulnerabilities.values():
            if vuln.severity == Severity.CRITICAL:
                stats["critical"] += 1
            elif vuln.severity == Severity.HIGH:
                stats["high"] += 1
            elif vuln.severity == Severity.MEDIUM:
                stats["medium"] += 1
            elif vuln.severity == Severity.LOW:
                stats["low"] += 1
            if vuln.exploited_in_wild:
                stats["kev"] += 1
            if vuln.source == "GITHUB_ADVISORY":
                stats["github"] += 1
        return stats