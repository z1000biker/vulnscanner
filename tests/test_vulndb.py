"""Tests for vulnerability database."""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime, timedelta
import gzip
import json
import orjson

from vuln_scanner.vulndb import VulnerabilityDatabase
from vuln_scanner.models import Vulnerability, Severity


@pytest.fixture
def temp_cache_dir(tmp_path):
    return tmp_path / "cache"


@pytest.fixture
def vuln_db(temp_cache_dir):
    return VulnerabilityDatabase(temp_cache_dir, max_age_days=7)


class TestVulnerabilityDatabase:
    @pytest.mark.asyncio
    async def test_load_from_cache(self, vuln_db, temp_cache_dir):
        # Create cache file
        cache_file = temp_cache_dir / "vulnerabilities.json"
        test_vuln = {
            "CVE-TEST": {
                "cve_id": "CVE-TEST",
                "title": "Test",
                "description": "Test vulnerability",
                "severity": "HIGH",
                "cvss_score": 7.5,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "published_date": "2023-01-01T00:00:00+00:00",
                "modified_date": "2023-01-02T00:00:00+00:00",
                "affected_cpes": ["cpe:2.3:a:test:test:1.0"],
                "affected_versions": ["1.0"],
                "fixed_versions": ["2.0"],
                "references": ["https://example.com"],
                "exploit_available": False,
                "exploited_in_wild": False,
                "tags": [],
                "source": "NVD",
            }
        }
        cache_file.write_bytes(orjson.dumps(test_vuln))
        
        # Set mtime to recent
        import os
        os.utime(cache_file, (datetime.now().timestamp(), datetime.now().timestamp()))
        
        await vuln_db.load()
        
        assert "CVE-TEST" in vuln_db.vulnerabilities
        assert vuln_db.vulnerabilities["CVE-TEST"].severity == Severity.HIGH

    @pytest.mark.asyncio
    async def test_cache_expiry(self, vuln_db, temp_cache_dir):
        # Create old cache file
        cache_file = temp_cache_dir / "vulnerabilities.json"
        test_vuln = {"CVE-OLD": {"cve_id": "CVE-OLD", "title": "Old", "description": "Old", "severity": "LOW", "published_date": "2020-01-01T00:00:00+00:00", "affected_cpes": [], "references": [], "source": "NVD"}}
        cache_file.write_bytes(orjson.dumps(test_vuln))
        
        # Set mtime to old
        import os
        old_time = (datetime.now() - timedelta(days=10)).timestamp()
        os.utime(cache_file, (old_time, old_time))
        
        # Should not load from cache (will try to fetch, but we mock that)
        with patch.object(vuln_db, '_fetch_all', new=AsyncMock()) as mock_fetch:
            await vuln_db.load()
            mock_fetch.assert_called_once()

    def test_stats(self, vuln_db):
        vuln_db.vulnerabilities = {
            "CVE-1": Vulnerability(cve_id="CVE-1", title="T", description="D", severity=Severity.CRITICAL, published_date=datetime.now(), exploited_in_wild=True),
            "CVE-2": Vulnerability(cve_id="CVE-2", title="T", description="D", severity=Severity.HIGH, published_date=datetime.now()),
            "CVE-3": Vulnerability(cve_id="CVE-3", title="T", description="D", severity=Severity.MEDIUM, published_date=datetime.now(), source="GITHUB_ADVISORY"),
            "CVE-4": Vulnerability(cve_id="CVE-4", title="T", description="D", severity=Severity.LOW, published_date=datetime.now()),
        }
        
        stats = vuln_db.stats()
        
        assert stats["total"] == 4
        assert stats["critical"] == 1
        assert stats["high"] == 1
        assert stats["medium"] == 1
        assert stats["low"] == 1
        assert stats["kev"] == 1
        assert stats["github"] == 1

    def test_get_by_cve(self, vuln_db):
        vuln = Vulnerability(cve_id="CVE-2021-44228", title="Log4Shell", description="D", severity=Severity.CRITICAL, published_date=datetime.now())
        vuln_db.vulnerabilities["CVE-2021-44228"] = vuln
        
        result = vuln_db.get_by_cve("cve-2021-44228")
        assert result is not None
        assert result.cve_id == "CVE-2021-44228"
        
        result = vuln_db.get_by_cve("CVE-NOTEXIST")
        assert result is None

    def test_get_all(self, vuln_db):
        vuln_db.vulnerabilities = {
            "CVE-1": Vulnerability(cve_id="CVE-1", title="T", description="D", severity=Severity.HIGH, published_date=datetime.now()),
            "CVE-2": Vulnerability(cve_id="CVE-2", title="T", description="D", severity=Severity.MEDIUM, published_date=datetime.now()),
        }
        
        all_vulns = vuln_db.get_all()
        assert len(all_vulns) == 2


class TestNVDParsing:
    def test_parse_nvd_item(self, vuln_db):
        nvd_item = {
            "cve": {
                "CVE_data_meta": {"ID": "CVE-2021-44228"},
                "description": {"description_data": [{"value": "Log4j RCE"}]},
                "references": {"reference_data": [{"url": "https://example.com"}]},
            },
            "impact": {
                "baseMetricV3": {
                    "cvssV3": {
                        "baseScore": 10.0,
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                        "baseSeverity": "CRITICAL",
                    }
                }
            },
            "publishedDate": "2021-12-10T00:00:00Z",
            "lastModifiedDate": "2021-12-15T00:00:00Z",
            "configurations": {
                "nodes": [{
                    "cpe_match": [{
                        "vulnerable": True,
                        "cpe23Uri": "cpe:2.3:a:apache:log4j:2.14.1",
                        "versionStartIncluding": "2.0",
                        "versionEndExcluding": "2.15.0",
                    }]
                }]
            },
        }
        
        vuln_db._parse_nvd_data({"CVE_Items": [nvd_item]})
        
        assert "CVE-2021-44228" in vuln_db.vulnerabilities
        vuln = vuln_db.vulnerabilities["CVE-2021-44228"]
        assert vuln.cvss_score == 10.0
        assert vuln.severity == Severity.CRITICAL
        assert "cpe:2.3:a:apache:log4j:2.14.1" in vuln.affected_cpes
        assert vuln.source == "NVD"

    def test_parse_nvd_v2_fallback(self, vuln_db):
        nvd_item = {
            "cve": {
                "CVE_data_meta": {"ID": "CVE-OLD"},
                "description": {"description_data": [{"value": "Old vuln"}]},
                "references": {"reference_data": []},
            },
            "impact": {
                "baseMetricV2": {
                    "cvssV2": {
                        "baseScore": 7.5,
                        "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
                    },
                    "severity": "HIGH",
                }
            },
            "publishedDate": "2015-01-01T00:00:00Z",
            "lastModifiedDate": "2015-01-02T00:00:00Z",
            "configurations": {"nodes": []},
        }
        
        vuln_db._parse_nvd_data({"CVE_Items": [nvd_item]})
        
        vuln = vuln_db.vulnerabilities["CVE-OLD"]
        assert vuln.cvss_score == 7.5
        assert vuln.severity == Severity.HIGH


class TestCISAKEV:
    @pytest.mark.asyncio
    async def test_kev_updates_existing(self, vuln_db):
        # Pre-existing vulnerability
        existing = Vulnerability(
            cve_id="CVE-2021-44228",
            title="Log4Shell",
            description="D",
            severity=Severity.HIGH,
            published_date=datetime(2021, 12, 10),
        )
        vuln_db.vulnerabilities["CVE-2021-44228"] = existing
        
        # Mock KEV response
        kev_data = {
            "vulnerabilities": [{
                "cveID": "CVE-2021-44228",
                "shortDescription": "Log4j RCE",
                "dateAdded": "2021-12-13T00:00:00Z",
            }]
        }
        
        # Create a mock client
        mock_client = AsyncMock()
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = kev_data
        mock_response.content = b'{"vulnerabilities": [{"cveID": "CVE-2021-44228", "shortDescription": "Log4j RCE", "dateAdded": "2021-12-13T00:00:00Z"}]}'
        mock_client.get.return_value = mock_response
        
        await vuln_db._fetch_cisa_kev(mock_client)
        
        vuln = vuln_db.vulnerabilities["CVE-2021-44228"]
        assert vuln.exploited_in_wild is True
        assert vuln.exploit_available is True
        assert vuln.severity == Severity.CRITICAL  # Upgraded from HIGH


class TestGitHubAdvisories:
    @pytest.mark.asyncio
    async def test_github_advisory_parsing(self, vuln_db):
        gh_data = [{
            "cve_id": "CVE-2023-12345",
            "ghsa_id": "GHSA-xxxx-xxxx-xxxx",
            "summary": "Test advisory",
            "description": "Detailed description",
            "severity": "high",
            "published_at": "2023-06-01T00:00:00Z",
            "updated_at": "2023-06-02T00:00:00Z",
            "html_url": "https://github.com/advisories/GHSA-xxxx",
        }]
        
        # Create a mock client
        mock_client = AsyncMock()
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = gh_data
        mock_client.get.return_value = mock_response
        
        await vuln_db._fetch_github_advisories(mock_client)
        
        assert "CVE-2023-12345" in vuln_db.vulnerabilities
        vuln = vuln_db.vulnerabilities["CVE-2023-12345"]
        assert vuln.severity == Severity.HIGH
        assert vuln.source == "GITHUB_ADVISORY"
        assert "github" in vuln.tags