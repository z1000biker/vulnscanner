"""Tests for data models."""

import pytest
from datetime import datetime
from packaging.version import Version

from vuln_scanner.models import (
    Severity,
    TechnologyType,
    DetectionMethod,
    Technology,
    Vulnerability,
    Finding,
    Remediation,
    ScanTarget,
    ScanResult,
)


class TestTechnology:
    def test_technology_creation(self):
        tech = Technology(
            name="nginx",
            type=TechnologyType.WEB_SERVER,
            version="1.24.0",
            confidence=0.9,
            detection_method=DetectionMethod.HTTP_HEADER,
            evidence="Server: nginx/1.24.0",
            cpe="cpe:2.3:a:nginx:nginx:1.24.0",
        )
        assert tech.name == "nginx"
        assert tech.type == TechnologyType.WEB_SERVER
        assert tech.version == "1.24.0"
        assert tech.get_version_obj() == Version("1.24.0")

    def test_technology_invalid_version(self):
        tech = Technology(
            name="test",
            type=TechnologyType.LIBRARY,
            version="not-a-version",
        )
        assert tech.get_version_obj() is None


class TestVulnerability:
    def test_vulnerability_creation(self):
        vuln = Vulnerability(
            cve_id="CVE-2021-44228",
            title="Log4Shell",
            description="RCE in Log4j",
            severity=Severity.CRITICAL,
            cvss_score=10.0,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            published_date=datetime(2021, 12, 10),
            affected_cpes=["cpe:2.3:a:apache:log4j:2.14.1"],
            affected_versions=["2.14.1"],
            fixed_versions=["2.17.1"],
            exploited_in_wild=True,
            exploit_available=True,
        )
        assert vuln.cve_id == "CVE-2021-44228"
        assert vuln.severity == Severity.CRITICAL
        assert vuln.exploited_in_wild is True

    def test_vulnerability_matches_technology_cpe(self):
        vuln = Vulnerability(
            cve_id="CVE-2021-44228",
            title="Log4Shell",
            description="RCE in Log4j",
            severity=Severity.CRITICAL,
            published_date=datetime(2021, 12, 10),
            affected_cpes=["cpe:2.3:a:apache:log4j:2.14.1"],
        )
        tech = Technology(
            name="Log4j",
            type=TechnologyType.LIBRARY,
            version="2.14.1",
            cpe="cpe:2.3:a:apache:log4j:2.14.1",
        )
        assert vuln.matches_technology(tech) is True

    def test_vulnerability_version_check(self):
        vuln = Vulnerability(
            cve_id="CVE-TEST",
            title="Test",
            description="Test",
            severity=Severity.HIGH,
            published_date=datetime.now(),
            affected_cpes=["cpe:2.3:a:test:test:1.0.0"],
            affected_versions=["1.0.0", "1.1.0"],
            fixed_versions=["2.0.0"],
        )
        # Vulnerable version
        tech_vuln = Technology(name="Test", type=TechnologyType.LIBRARY, version="1.0.0", cpe="cpe:2.3:a:test:test:1.0.0")
        assert vuln.matches_technology(tech_vuln) is True
        
        # Fixed version
        tech_fixed = Technology(name="Test", type=TechnologyType.LIBRARY, version="2.0.0", cpe="cpe:2.3:a:test:test:2.0.0")
        assert vuln.matches_technology(tech_fixed) is False
        
        # Newer than fixed
        tech_newer = Technology(name="Test", type=TechnologyType.LIBRARY, version="2.1.0", cpe="cpe:2.3:a:test:test:2.1.0")
        assert vuln.matches_technology(tech_newer) is False


class TestFinding:
    def test_finding_severity_order(self):
        finding = Finding(
            vulnerability=Vulnerability(
                cve_id="CVE-TEST",
                title="Test",
                description="Test",
                severity=Severity.CRITICAL,
                published_date=datetime.now(),
            ),
            technology=Technology(name="Test", type=TechnologyType.LIBRARY),
            target_url="https://example.com",
        )
        assert finding.get_severity_order() == 0  # Critical first


class TestScanResult:
    def test_scan_result_stats(self):
        vuln_critical = Vulnerability(
            cve_id="CVE-CRIT",
            title="Critical",
            description="Test",
            severity=Severity.CRITICAL,
            published_date=datetime.now(),
        )
        vuln_high = Vulnerability(
            cve_id="CVE-HIGH",
            title="High",
            description="Test",
            severity=Severity.HIGH,
            published_date=datetime.now(),
        )
        
        result = ScanResult(
            target=ScanTarget(url="https://example.com"),
            started_at=datetime.now(),
            findings=[
                Finding(vulnerability=vuln_critical, technology=Technology(name="T", type=TechnologyType.LIBRARY), target_url="https://example.com"),
                Finding(vulnerability=vuln_high, technology=Technology(name="T", type=TechnologyType.LIBRARY), target_url="https://example.com"),
            ],
        )
        assert result.critical_count == 1
        assert result.high_count == 1
        assert result.medium_count == 0
        assert result.low_count == 0


class TestRemediation:
    def test_remediation_creation(self):
        rem = Remediation(
            summary="Update to latest version",
            description="Detailed description",
            priority=Severity.HIGH,
            steps=["Step 1", "Step 2"],
            workaround="Temporary fix",
            upgrade_path="apt upgrade package",
            config_changes=["Change 1", "Change 2"],
            estimated_effort="Medium",
        )
        assert rem.summary == "Update to latest version"
        assert len(rem.steps) == 2