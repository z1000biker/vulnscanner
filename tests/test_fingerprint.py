"""Tests for fingerprinting engine."""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from bs4 import BeautifulSoup

from vuln_scanner.fingerprint import Fingerprinter, TECHNOLOGY_SIGNATURES
from vuln_scanner.models import ScanTarget, TechnologyType, DetectionMethod


@pytest.fixture
def mock_client():
    client = AsyncMock(spec=httpx.AsyncClient)
    return client


@pytest.fixture
def scan_target():
    return ScanTarget(url="https://example.com")


@pytest.fixture
def fingerprinter(mock_client, scan_target):
    return Fingerprinter(mock_client, scan_target)


class TestFingerprinter:
    @pytest.mark.asyncio
    async def test_nginx_detection(self, fingerprinter, mock_client):
        # Mock response with nginx server header
        response = MagicMock(spec=httpx.Response)
        response.headers = {"server": "nginx/1.24.0"}
        response.text = "<html><body>Welcome to nginx!</body></html>"
        response.cookies = {}
        mock_client.get.return_value = response
        mock_client.head.return_value = MagicMock(status_code=404)

        techs = await fingerprinter.fingerprint()
        
        nginx_techs = [t for t in techs if t.name.lower() == "nginx"]
        assert len(nginx_techs) == 1
        assert nginx_techs[0].version == "1.24.0"
        assert nginx_techs[0].type == TechnologyType.WEB_SERVER
        assert nginx_techs[0].detection_method == DetectionMethod.HTTP_HEADER

    @pytest.mark.asyncio
    async def test_php_detection(self, fingerprinter, mock_client):
        response = MagicMock(spec=httpx.Response)
        response.headers = {"x-powered-by": "PHP/8.2.10", "set-cookie": "PHPSESSID=abc123"}
        response.text = "<html><body>PHP Page</body></html>"
        response.cookies = {"PHPSESSID": "abc123"}
        mock_client.get.return_value = response
        mock_client.head.return_value = MagicMock(status_code=404)

        techs = await fingerprinter.fingerprint()
        
        php_techs = [t for t in techs if t.name.lower() == "php"]
        assert len(php_techs) == 1
        assert php_techs[0].version == "8.2.10"

    @pytest.mark.asyncio
    async def test_wordpress_detection(self, fingerprinter, mock_client):
        response = MagicMock(spec=httpx.Response)
        response.headers = {}
        response.text = '<html><head><meta name="generator" content="WordPress 6.4.2"></head><body></body></html>'
        response.cookies = {}
        mock_client.get.return_value = response
        mock_client.head.return_value = MagicMock(status_code=404)

        techs = await fingerprinter.fingerprint()
        
        wp_techs = [t for t in techs if t.name.lower() == "wordpress"]
        assert len(wp_techs) == 1
        assert wp_techs[0].version == "6.4.2"
        assert wp_techs[0].type == TechnologyType.CMS

    @pytest.mark.asyncio
    async def test_django_detection(self, fingerprinter, mock_client):
        response = MagicMock(spec=httpx.Response)
        response.headers = {"x-powered-by": "Django/4.2.7"}
        response.text = "<html><body>Django App</body></html>"
        response.cookies = {"sessionid": "abc123"}
        mock_client.get.return_value = response
        mock_client.head.return_value = MagicMock(status_code=404)

        techs = await fingerprinter.fingerprint()
        
        django_techs = [t for t in techs if t.name.lower() == "django"]
        assert len(django_techs) == 1
        assert django_techs[0].version == "4.2.7"

    @pytest.mark.asyncio
    async def test_spring_boot_detection(self, fingerprinter, mock_client):
        response = MagicMock(spec=httpx.Response)
        response.headers = {"server": "Spring/3.2.0"}
        response.text = '<html><head><meta name="generator" content="Spring Boot 3.2.0"></head><body></body></html>'
        response.cookies = {}
        mock_client.get.return_value = response
        mock_client.head.return_value = MagicMock(status_code=404)

        techs = await fingerprinter.fingerprint()
        
        spring_techs = [t for t in techs if "spring" in t.name.lower()]
        assert len(spring_techs) >= 1

    @pytest.mark.asyncio
    async def test_jquery_detection(self, fingerprinter, mock_client):
        response = MagicMock(spec=httpx.Response)
        response.headers = {}
        response.text = '<html><head><script src="/jquery-3.7.1.min.js"></script></head><body></body></html>'
        response.cookies = {}
        mock_client.get.return_value = response
        mock_client.head.return_value = MagicMock(status_code=404)

        techs = await fingerprinter.fingerprint()
        
        jquery_techs = [t for t in techs if t.name.lower() == "jquery"]
        assert len(jquery_techs) == 1
        assert jquery_techs[0].version == "3.7.1"
        assert jquery_techs[0].type == TechnologyType.JAVASCRIPT_LIB

    @pytest.mark.asyncio
    async def test_cloudflare_detection(self, fingerprinter, mock_client):
        response = MagicMock(spec=httpx.Response)
        response.headers = {"server": "cloudflare", "cf-ray": "123456789"}
        response.text = "<html><body>Protected by Cloudflare</body></html>"
        response.cookies = {}
        mock_client.get.return_value = response
        mock_client.head.return_value = MagicMock(status_code=404)

        techs = await fingerprinter.fingerprint()
        
        cf_techs = [t for t in techs if t.name.lower() == "cloudflare"]
        assert len(cf_techs) == 1
        assert cf_techs[0].type == TechnologyType.CDN

    @pytest.mark.asyncio
    async def test_multiple_technologies(self, fingerprinter, mock_client):
        response = MagicMock(spec=httpx.Response)
        response.headers = {
            "server": "nginx/1.24.0",
            "x-powered-by": "PHP/8.2.10",
        }
        response.text = '<html><head><meta name="generator" content="WordPress 6.4.2"></head><body></body></html>'
        response.cookies = {"PHPSESSID": "abc"}
        mock_client.get.return_value = response
        mock_client.head.return_value = MagicMock(status_code=404)

        techs = await fingerprinter.fingerprint()
        
        names = {t.name.lower() for t in techs}
        assert "nginx" in names
        assert "php" in names
        assert "wordpress" in names


class TestTechnologySignatures:
    def test_signatures_exist_for_key_technologies(self):
        required = [
            "nginx", "apache", "php", "java", "spring_boot",
            "nodejs", "express", "python", "django", "flask",
            "wordpress", "drupal", "joomla", "jquery", "react",
            "vue", "angular", "bootstrap", "cloudflare", "mysql",
            "postgresql", "cloudflare_waf", "akamai", "imperva",
        ]
        for tech in required:
            assert tech in TECHNOLOGY_SIGNATURES, f"Missing signature for {tech}"

    def test_signature_structure(self):
        for name, sig in TECHNOLOGY_SIGNATURES.items():
            assert "type" in sig, f"{name}: missing type"
            assert "cpe_prefix" in sig, f"{name}: missing cpe_prefix"
            assert sig["type"] in TechnologyType, f"{name}: invalid type"