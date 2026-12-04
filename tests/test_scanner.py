"""Tests for main scanner."""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime

import httpx

from vuln_scanner.models import ScanTarget, Technology, TechnologyType, Vulnerability, Severity, Finding
from vuln_scanner.scanner import VulnerabilityScanner, scan_target
from vuln_scanner.vulndb import VulnerabilityDatabase


@pytest.fixture
def mock_vuln_db():
    db = MagicMock(spec=VulnerabilityDatabase)
    db.load = AsyncMock()
    db.stats = MagicMock(return_value={"total": 100, "critical": 10, "high": 20, "medium": 30, "low": 40, "kev": 5, "github": 10})
    return db


@pytest.fixture
def sample_technologies():
    return [
        Technology(name="Nginx", type=TechnologyType.WEB_SERVER, version="1.20.0", cpe="cpe:2.3:a:nginx:nginx:1.20.0"),
        Technology(name="PHP", type=TechnologyType.LANGUAGE, version="7.4.0", cpe="cpe:2.3:a:php:php:7.4.0"),
    ]


@pytest.fixture
def sample_vulnerabilities():
    return [
        Vulnerability(
            cve_id="CVE-2021-1234",
            title="Nginx Vuln",
            description="Test",
            severity=Severity.HIGH,
            cvss_score=7.5,
            published_date=datetime(2021, 6, 1),
            affected_cpes=["cpe:2.3:a:nginx:nginx:1.20.0"],
        ),
        Vulnerability(
            cve_id="CVE-2021-5678",
            title="PHP Vuln",
            description="Test",
            severity=Severity.CRITICAL,
            cvss_score=9.8,
            published_date=datetime(2021, 8, 1),
            affected_cpes=["cpe:2.3:a:php:php:7.4.0"],
            exploited_in_wild=True,
        ),
    ]


class TestVulnerabilityScanner:
    @pytest.mark.asyncio
    async def test_scan_creates_result(self, mock_vuln_db, sample_technologies, sample_vulnerabilities):
        scanner = VulnerabilityScanner()
        scanner.vuln_db = mock_vuln_db
        
        # Mock fingerprinter
        with patch("vuln_scanner.scanner.Fingerprinter") as mock_fingerprinter_class:
            mock_fingerprinter = AsyncMock()
            mock_fingerprinter.fingerprint = AsyncMock(return_value=sample_technologies)
            mock_fingerprinter_class.return_value = mock_fingerprinter
            
            # Mock vuln matching
            mock_vuln_db.get_vulnerabilities_for_technology = MagicMock(return_value=[])
            mock_vuln_db.get_all = MagicMock(return_value=sample_vulnerabilities)
            
            target = ScanTarget(url="https://example.com")
            result = await scanner.scan(target)
            
            assert result is not None
            assert len(result.technologies) == 2
            assert len(result.findings) >= 2  # At least one per tech
            assert result.completed_at is not None
            assert result.duration_seconds is not None

    @pytest.mark.asyncio
    async def test_scan_target_convenience_function(self):
        with patch("vuln_scanner.scanner.VulnerabilityScanner") as mock_scanner_class:
            mock_scanner = AsyncMock()
            mock_scanner.scan = AsyncMock(return_value=MagicMock())
            mock_scanner_class.return_value = mock_scanner
            
            result = await scan_target("https://example.com")
            
            mock_scanner_class.assert_called_once()
            mock_scanner.scan.assert_called_once()


class TestVulnerabilityMatching:
    def test_cpe_matching(self):
        vuln = Vulnerability(
            cve_id="CVE-TEST",
            title="Test",
            description="Test",
            severity=Severity.HIGH,
            published_date=datetime.now(),
            affected_cpes=["cpe:2.3:a:nginx:nginx:1.20.0"],
        )
        
        tech = Technology(
            name="Nginx",
            type=TechnologyType.WEB_SERVER,
            version="1.20.0",
            cpe="cpe:2.3:a:nginx:nginx:1.20.0",
        )
        
        assert vuln.matches_technology(tech) is True

    def test_cpe_mismatch(self):
        vuln = Vulnerability(
            cve_id="CVE-TEST",
            title="Test",
            description="Test",
            severity=Severity.HIGH,
            published_date=datetime.now(),
            affected_cpes=["cpe:2.3:a:apache:http_server:2.4.0"],
        )
        
        tech = Technology(
            name="Nginx",
            type=TechnologyType.WEB_SERVER,
            version="1.20.0",
            cpe="cpe:2.3:a:nginx:nginx:1.20.0",
        )
        
        assert vuln.matches_technology(tech) is False

    def test_version_range_matching(self):
        vuln = Vulnerability(
            cve_id="CVE-TEST",
            title="Test",
            description="Test",
            severity=Severity.HIGH,
            published_date=datetime.now(),
            affected_cpes=["cpe:2.3:a:test:test:1.1.0"],
            affected_versions=["1.0.0", "1.1.0", "1.2.0"],
            fixed_versions=["2.0.0"],
        )
        
        # Vulnerable version
        tech_vuln = Technology(name="Test", type=TechnologyType.LIBRARY, version="1.1.0", cpe="cpe:2.3:a:test:test:1.1.0")
        assert vuln.matches_technology(tech_vuln) is True
        
        # Fixed version
        tech_fixed = Technology(name="Test", type=TechnologyType.LIBRARY, version="2.0.0", cpe="cpe:2.3:a:test:test:2.0.0")
        assert vuln.matches_technology(tech_fixed) is False
        
        # Newer than fixed
        tech_newer = Technology(name="Test", type=TechnologyType.LIBRARY, version="2.1.0", cpe="cpe:2.3:a:test:test:2.1.0")
        assert vuln.matches_technology(tech_newer) is False


class TestScanResultStats:
    def test_severity_counts(self):
        vulns = [
            Vulnerability(cve_id="CVE-1", title="T", description="D", severity=Severity.CRITICAL, published_date=datetime.now()),
            Vulnerability(cve_id="CVE-2", title="T", description="D", severity=Severity.HIGH, published_date=datetime.now()),
            Vulnerability(cve_id="CVE-3", title="T", description="D", severity=Severity.HIGH, published_date=datetime.now()),
            Vulnerability(cve_id="CVE-4", title="T", description="D", severity=Severity.MEDIUM, published_date=datetime.now()),
            Vulnerability(cve_id="CVE-5", title="T", description="D", severity=Severity.LOW, published_date=datetime.now()),
        ]
        
        from vuln_scanner.models import ScanResult, ScanTarget, Finding, Technology, TechnologyType
        
        result = ScanResult(
            target=ScanTarget(url="https://example.com"),
            started_at=datetime.now(),
            findings=[
                Finding(vulnerability=v, technology=Technology(name="T", type=TechnologyType.LIBRARY), target_url="https://example.com")
                for v in vulns
            ],
        )
        
        assert result.critical_count == 1
        assert result.high_count == 2
        assert result.medium_count == 1
        assert result.low_count == 1