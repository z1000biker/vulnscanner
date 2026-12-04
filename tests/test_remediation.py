"""Tests for remediation engine."""

import pytest
from vuln_scanner.models import (
    Finding,
    Remediation,
    Severity,
    Technology,
    TechnologyType,
    Vulnerability,
)
from vuln_scanner.remediation import RemediationEngine, generate_remediation
from datetime import datetime


@pytest.fixture
def sample_vulnerability():
    return Vulnerability(
        cve_id="CVE-2021-44228",
        title="Log4Shell",
        description="Apache Log4j2 JNDI features do not protect against attacker controlled LDAP and other JNDI related endpoints",
        severity=Severity.CRITICAL,
        cvss_score=10.0,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        published_date=datetime(2021, 12, 10),
        affected_cpes=["cpe:2.3:a:apache:log4j:2.14.1"],
        affected_versions=["2.14.1"],
        fixed_versions=["2.17.1"],
        exploited_in_wild=True,
        exploit_available=True,
        references=["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
    )


@pytest.fixture
def sample_technology():
    return Technology(
        name="Log4j",
        type=TechnologyType.LIBRARY,
        version="2.14.1",
        cpe="cpe:2.3:a:apache:log4j:2.14.1",
    )


@pytest.fixture
def sample_finding(sample_vulnerability, sample_technology):
    return Finding(
        vulnerability=sample_vulnerability,
        technology=sample_technology,
        target_url="https://example.com",
        confidence=0.9,
    )


class TestRemediationEngine:
    def test_cve_specific_remediation_log4shell(self, sample_finding):
        rem = generate_remediation(sample_finding)
        
        assert "Log4j" in rem.summary
        assert rem.priority == Severity.CRITICAL
        assert len(rem.steps) > 0
        assert "2.17.1" in " ".join(rem.steps)
        assert rem.workaround is not None
        assert "formatMsgNoLookups" in rem.workaround

    def test_cve_specific_remediation_spring4shell(self):
        vuln = Vulnerability(
            cve_id="CVE-2022-22965",
            title="Spring4Shell",
            description="RCE in Spring Framework",
            severity=Severity.CRITICAL,
            published_date=datetime(2022, 3, 31),
            exploited_in_wild=True,
        )
        tech = Technology(name="Spring Framework", type=TechnologyType.FRAMEWORK, version="5.3.17")
        finding = Finding(vulnerability=vuln, technology=tech, target_url="https://example.com")
        
        rem = generate_remediation(finding)
        
        assert "Spring" in rem.summary
        assert "5.3.18" in " ".join(rem.steps)

    def test_generic_web_server_remediation(self):
        vuln = Vulnerability(
            cve_id="CVE-GENERIC",
            title="Generic Web Server Vuln",
            description="Test",
            severity=Severity.HIGH,
            published_date=datetime.now(),
        )
        tech = Technology(name="Nginx", type=TechnologyType.WEB_SERVER, version="1.20.0")
        finding = Finding(vulnerability=vuln, technology=tech, target_url="https://example.com")
        
        rem = generate_remediation(finding)
        
        assert "nginx" in rem.summary.lower() or "web server" in rem.summary.lower()
        assert "upgrade" in " ".join(rem.steps).lower()
        assert rem.upgrade_path is not None

    def test_cms_remediation_wordpress(self):
        vuln = Vulnerability(
            cve_id="CVE-WP-TEST",
            title="WordPress Vulnerability",
            description="Test",
            severity=Severity.HIGH,
            published_date=datetime.now(),
        )
        tech = Technology(name="WordPress", type=TechnologyType.CMS, version="6.0.0")
        finding = Finding(vulnerability=vuln, technology=tech, target_url="https://example.com")
        
        rem = generate_remediation(finding)
        
        assert "wordpress" in rem.summary.lower()
        assert "wp core update" in " ".join(rem.steps).lower() or "wp-cli" in " ".join(rem.steps).lower()
        assert len(rem.config_changes) > 0

    def test_language_remediation_php(self):
        vuln = Vulnerability(
            cve_id="CVE-PHP-TEST",
            title="PHP Vulnerability",
            description="Test",
            severity=Severity.HIGH,
            published_date=datetime.now(),
        )
        tech = Technology(name="PHP", type=TechnologyType.LANGUAGE, version="7.4.0")
        finding = Finding(vulnerability=vuln, technology=tech, target_url="https://example.com")
        
        rem = generate_remediation(finding)
        
        assert "php" in rem.summary.lower()
        assert "disable_functions" in " ".join(rem.config_changes).lower()
        assert "expose_php" in " ".join(rem.config_changes).lower()

    def test_javascript_library_remediation(self):
        vuln = Vulnerability(
            cve_id="CVE-JQ-TEST",
            title="jQuery XSS",
            description="Test",
            severity=Severity.MEDIUM,
            published_date=datetime.now(),
        )
        tech = Technology(name="jQuery", type=TechnologyType.JAVASCRIPT_LIB, version="2.2.4")
        finding = Finding(vulnerability=vuln, technology=tech, target_url="https://example.com")
        
        rem = generate_remediation(finding)
        
        assert "jquery" in rem.summary.lower()
        assert rem.estimated_effort == "Low"

    def test_exploited_in_wild_priority(self):
        vuln = Vulnerability(
            cve_id="CVE-TEST",
            title="Test",
            description="Test",
            severity=Severity.MEDIUM,
            published_date=datetime.now(),
            exploited_in_wild=True,
        )
        tech = Technology(name="TestLib", type=TechnologyType.LIBRARY, version="1.0")
        finding = Finding(vulnerability=vuln, technology=tech, target_url="https://example.com")
        
        rem = generate_remediation(finding)
        
        # Should have warning about exploited in wild
        steps_text = " ".join(rem.steps)
        assert "EXPLOITED" in steps_text

    def test_exploit_available_warning(self):
        vuln = Vulnerability(
            cve_id="CVE-TEST",
            title="Test",
            description="Test",
            severity=Severity.MEDIUM,
            published_date=datetime.now(),
            exploit_available=True,
        )
        tech = Technology(name="TestLib", type=TechnologyType.LIBRARY, version="1.0")
        finding = Finding(vulnerability=vuln, technology=tech, target_url="https://example.com")
        
        rem = generate_remediation(finding)
        
        steps_text = " ".join(rem.steps)
        assert "EXPLOIT" in steps_text

    def test_version_in_steps(self):
        vuln = Vulnerability(
            cve_id="CVE-TEST",
            title="Test",
            description="Test",
            severity=Severity.HIGH,
            published_date=datetime.now(),
            fixed_versions=["2.0.0", "2.1.0"],
        )
        tech = Technology(name="TestLib", type=TechnologyType.LIBRARY, version="1.5.0")
        finding = Finding(vulnerability=vuln, technology=tech, target_url="https://example.com")
        
        rem = generate_remediation(finding)
        
        steps_text = " ".join(rem.steps)
        assert "2.0.0" in steps_text
        assert "1.5.0" in steps_text
        assert "vulnerable" in steps_text.lower()