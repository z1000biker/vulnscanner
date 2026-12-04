"""HTTP fingerprinting engine for technology detection."""

import re
from typing import Optional
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup

from vuln_scanner.models import (
    DetectionMethod,
    Technology,
    TechnologyType,
    ScanTarget,
)


# Technology signatures for fingerprinting
TECHNOLOGY_SIGNATURES = {
    # Web Servers
    "nginx": {
        "type": TechnologyType.WEB_SERVER,
        "headers": {"server": r"nginx[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:nginx:nginx",
    },
    "apache": {
        "type": TechnologyType.WEB_SERVER,
        "headers": {"server": r"apache[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:apache:http_server",
    },
    "apache_tomcat": {
        "type": TechnologyType.APPLICATION_SERVER,
        "headers": {"server": r"apache[-\s]tomcat[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:apache:tomcat",
    },
    "iis": {
        "type": TechnologyType.WEB_SERVER,
        "headers": {"server": r"microsoft-iis[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:microsoft:iis",
    },
    "lighttpd": {
        "type": TechnologyType.WEB_SERVER,
        "headers": {"server": r"lighttpd[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:lighttpd:lighttpd",
    },
    "openresty": {
        "type": TechnologyType.WEB_SERVER,
        "headers": {"server": r"openresty[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:openresty:openresty",
    },
    "cloudflare": {
        "type": TechnologyType.CDN,
        "headers": {"server": r"cloudflare", "cf-ray": r".+"},
        "cpe_prefix": "cpe:2.3:a:cloudflare:cloudflare",
    },

    # PHP
    "php": {
        "type": TechnologyType.LANGUAGE,
        "headers": {
            "x-powered-by": r"php[/\s]([\d.]+)",
            "set-cookie": r"phpsessid",
        },
        "html_meta": {"generator": r"php[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:php:php",
    },

    # Java
    "java": {
        "type": TechnologyType.LANGUAGE,
        "headers": {"server": r"jetty[/\s]([\d.]+)|undertow[/\s]([\d.]+)|wildfly[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:oracle:jdk",
    },
    "spring_boot": {
        "type": TechnologyType.FRAMEWORK,
        "headers": {"server": r"spring[/\s]([\d.]+)"},
        "html_meta": {"generator": r"spring boot[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:vmware:spring_boot",
    },
    "spring_framework": {
        "type": TechnologyType.FRAMEWORK,
        "headers": {"x-powered-by": r"spring[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:vmware:spring_framework",
    },

    # Node.js
    "nodejs": {
        "type": TechnologyType.LANGUAGE,
        "headers": {"x-powered-by": r"express[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:nodejs:node.js",
    },
    "express": {
        "type": TechnologyType.FRAMEWORK,
        "headers": {"x-powered-by": r"express[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:expressjs:express",
    },
    "nextjs": {
        "type": TechnologyType.FRAMEWORK,
        "headers": {"x-powered-by": r"next\.js[/\s]([\d.]+)"},
        "html_meta": {"generator": r"next\.js[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:vercel:next.js",
    },

    # Python
    "python": {
        "type": TechnologyType.LANGUAGE,
        "headers": {"server": r"python[/\s]([\d.]+)|werkzeug[/\s]([\d.]+)|gunicorn[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:python:python",
    },
    "django": {
        "type": TechnologyType.FRAMEWORK,
        "headers": {"x-powered-by": r"django[/\s]([\d.]+)"},
        "cookies": {"sessionid": r".+"},
        "cpe_prefix": "cpe:2.3:a:djangoproject:django",
    },
    "flask": {
        "type": TechnologyType.FRAMEWORK,
        "headers": {"server": r"werkzeug[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:pallets:flask",
    },
    "fastapi": {
        "type": TechnologyType.FRAMEWORK,
        "headers": {"server": r"uvicorn[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:tiangolo:fastapi",
    },

    # CMS
    "wordpress": {
        "type": TechnologyType.CMS,
        "headers": {"x-powered-by": r"wordpress[/\s]([\d.]+)"},
        "html_meta": {"generator": r"wordpress[/\s]([\d.]+)"},
        "known_paths": ["/wp-login.php", "/wp-admin/", "/wp-includes/", "/xmlrpc.php"],
        "version_paths": ["/wp-includes/version.php", "/readme.html"],
        "cpe_prefix": "cpe:2.3:a:wordpress:wordpress",
    },
    "drupal": {
        "type": TechnologyType.CMS,
        "headers": {"x-generator": r"drupal[/\s]([\d.]+)", "x-drupal-cache": r".+"},
        "html_meta": {"generator": r"drupal[/\s]([\d.]+)"},
        "known_paths": ["/user/login", "/admin", "/core/", "/sites/default/"],
        "version_paths": ["/core/lib/Drupal.php", "/CHANGELOG.txt"],
        "cpe_prefix": "cpe:2.3:a:drupal:drupal",
    },
    "joomla": {
        "type": TechnologyType.CMS,
        "headers": {"x-content-encoded-by": r"joomla"},
        "html_meta": {"generator": r"joomla![/\s]([\d.]+)"},
        "known_paths": ["/administrator/", "/components/", "/modules/", "/templates/"],
        "version_paths": ["/libraries/joomla/version.php", "/language/en-GB/en-GB.xml"],
        "cpe_prefix": "cpe:2.3:a:joomla:joomla!",
    },
    "magento": {
        "type": TechnologyType.CMS,
        "headers": {"x-magento-vary": r".+"},
        "html_comments": [r"magento[/\s]([\d.]+)"],
        "known_paths": ["/admin/", "/downloader/", "/api/"],
        "cpe_prefix": "cpe:2.3:a:magento:magento",
    },
    "typo3": {
        "type": TechnologyType.CMS,
        "headers": {"x-typo3": r".+"},
        "html_meta": {"generator": r"typo3[/\s]([\d.]+)"},
        "known_paths": ["/typo3/", "/typo3conf/", "/fileadmin/"],
        "cpe_prefix": "cpe:2.3:a:typo3:typo3",
    },

    # Databases (via error pages)
    "mysql": {
        "type": TechnologyType.DATABASE,
        "error_patterns": [r"mysql", r"mysqld", r"sql syntax.*mysql"],
        "cpe_prefix": "cpe:2.3:a:oracle:mysql",
    },
    "postgresql": {
        "type": TechnologyType.DATABASE,
        "error_patterns": [r"postgresql", r"pg_", r"syntax error at or near"],
        "cpe_prefix": "cpe:2.3:a:postgresql:postgresql",
    },
    "mssql": {
        "type": TechnologyType.DATABASE,
        "error_patterns": [r"sql server", r"microsoft.*odbc", r"unclosed quotation mark"],
        "cpe_prefix": "cpe:2.3:a:microsoft:sql_server",
    },
    "oracle_db": {
        "type": TechnologyType.DATABASE,
        "error_patterns": [r"ora-\d{5}", r"oracle error", r"oracle.*driver"],
        "cpe_prefix": "cpe:2.3:a:oracle:database",
    },

    # WAF
    "cloudflare_waf": {
        "type": TechnologyType.WAF,
        "headers": {"server": r"cloudflare", "cf-ray": r".+"},
        "cpe_prefix": "cpe:2.3:a:cloudflare:waf",
    },
    "akamai": {
        "type": TechnologyType.WAF,
        "headers": {"server": r"akamai", "x-akamai": r".+"},
        "cpe_prefix": "cpe:2.3:a:akamai:kona_site_defender",
    },
    "imperva": {
        "type": TechnologyType.WAF,
        "headers": {"x-iinfo": r".+", "x-cdn": r"imperva"},
        "cpe_prefix": "cpe:2.3:a:imperva:secure_sphere",
    },
    "f5_bigip": {
        "type": TechnologyType.WAF,
        "headers": {"server": r"bigip", "x-f5": r".+"},
        "cookies": {"bigipserver": r".+"},
        "cpe_prefix": "cpe:2.3:a:f5:big-ip",
    },

    # JavaScript Libraries (client-side)
    "jquery": {
        "type": TechnologyType.JAVASCRIPT_LIB,
        "script_src": [r"jquery[.-]([\d.]+)(?:\.min)?\.js", r"jquery\.min\.js"],
        "html_comments": [r"jquery v([\d.]+)"],
        "cpe_prefix": "cpe:2.3:a:jquery:jquery",
    },
    "react": {
        "type": TechnologyType.JAVASCRIPT_LIB,
        "script_src": [r"react[.-]([\d.]+)\.js", r"react\.production\.min\.js"],
        "javascript_vars": ["React", "ReactDOM"],
        "cpe_prefix": "cpe:2.3:a:facebook:react",
    },
    "vue": {
        "type": TechnologyType.JAVASCRIPT_LIB,
        "script_src": [r"vue[.-]([\d.]+)\.js", r"vue\.global\.prod\.js"],
        "javascript_vars": ["Vue"],
        "cpe_prefix": "cpe:2.3:a:vuejs:vue.js",
    },
    "angular": {
        "type": TechnologyType.JAVASCRIPT_LIB,
        "script_src": [r"angular[.-]([\d.]+)\.js", r"angular\.min\.js"],
        "javascript_vars": ["angular"],
        "cpe_prefix": "cpe:2.3:a:google:angular",
    },
    "bootstrap": {
        "type": TechnologyType.JAVASCRIPT_LIB,
        "script_src": [r"bootstrap[.-]([\d.]+)\.js", r"bootstrap\.min\.js"],
        "html_meta": {"generator": r"bootstrap[/\s]([\d.]+)"},
        "cpe_prefix": "cpe:2.3:a:twbs:bootstrap",
    },
}


class Fingerprinter:
    """HTTP-based technology fingerprinting."""

    def __init__(self, client: httpx.AsyncClient, target: ScanTarget):
        self.client = client
        self.target = target
        self.technologies: list[Technology] = []

    async def fingerprint(self) -> list[Technology]:
        """Run all fingerprinting checks."""
        # Initial request to get headers and body
        try:
            response = await self.client.get(
                str(self.target.url),
                follow_redirects=self.target.follow_redirects,
                timeout=self.target.timeout,
            )
            self._analyze_response(response)
        except Exception as e:
            # Try HTTP if HTTPS fails
            if self.target.url.scheme == "https":
                try:
                    http_url = self.target.url.copy_with(scheme="http")
                    response = await self.client.get(
                        str(http_url),
                        follow_redirects=self.target.follow_redirects,
                        timeout=self.target.timeout,
                    )
                    self._analyze_response(response)
                except Exception:
                    pass

        # Check known paths for CMS detection
        await self._check_known_paths()

        # Check version-specific paths
        await self._check_version_paths()

        # Check robots.txt and sitemap
        await self._check_robots_and_sitemap()

        return self.technologies

    def _analyze_response(self, response: httpx.Response) -> None:
        """Analyze HTTP response for technology fingerprints."""
        headers = {k.lower(): v for k, v in response.headers.items()}
        body = response.text
        soup = BeautifulSoup(body, "lxml") if body else None

        for tech_name, sig in TECHNOLOGY_SIGNATURES.items():
            self._check_signature(tech_name, sig, headers, body, soup, response)

    def _check_signature(
        self,
        tech_name: str,
        sig: dict,
        headers: dict,
        body: str,
        soup: Optional[BeautifulSoup],
        response: httpx.Response,
    ) -> None:
        """Check a single technology signature against response."""
        version = None
        evidence_parts = []
        confidence = 0.0
        methods = []

        # Check headers
        if "headers" in sig:
            for header_name, pattern in sig["headers"].items():
                header_value = headers.get(header_name.lower(), "")
                match = re.search(pattern, header_value, re.IGNORECASE)
                if match:
                    confidence = max(confidence, 0.9)
                    methods.append(DetectionMethod.HTTP_HEADER)
                    evidence_parts.append(f"{header_name}: {header_value[:100]}")
                    if match.groups():
                        version = match.group(1)

        # Check HTML meta tags
        if soup and "html_meta" in sig:
            for meta_name, pattern in sig["html_meta"].items():
                meta = soup.find("meta", attrs={"name": meta_name}) or soup.find(
                    "meta", attrs={"property": meta_name}
                )
                if meta and meta.get("content"):
                    match = re.search(pattern, meta["content"], re.IGNORECASE)
                    if match:
                        confidence = max(confidence, 0.8)
                        methods.append(DetectionMethod.HTML_META)
                        evidence_parts.append(f"meta {meta_name}: {meta['content'][:100]}")
                        if match.groups():
                            version = match.group(1)

        # Check HTML comments
        if "html_comments" in sig:
            comments = soup.find_all(string=lambda text: isinstance(text, str) and "<!--" in text) if soup else []
            for comment in comments:
                for pattern in sig["html_comments"]:
                    match = re.search(pattern, comment, re.IGNORECASE)
                    if match:
                        confidence = max(confidence, 0.7)
                        methods.append(DetectionMethod.HTML_COMMENT)
                        evidence_parts.append(f"comment: {comment[:100]}")
                        if match.groups():
                            version = match.group(1)

        # Check script sources
        if soup and "script_src" in sig:
            scripts = soup.find_all("script", src=True)
            for script in scripts:
                src = script["src"]
                for pattern in sig["script_src"]:
                    match = re.search(pattern, src, re.IGNORECASE)
                    if match:
                        confidence = max(confidence, 0.8)
                        methods.append(DetectionMethod.SCRIPT_SRC)
                        evidence_parts.append(f"script src: {src[:100]}")
                        if match.groups():
                            version = match.group(1)

        # Check cookies
        if "cookies" in sig:
            for cookie_name, pattern in sig["cookies"].items():
                cookie_value = response.cookies.get(cookie_name, "")
                if cookie_value or header_name.lower() in str(response.headers.get("set-cookie", "")).lower():
                    match = re.search(pattern, cookie_value or "", re.IGNORECASE)
                    if match or not pattern:  # Pattern might be just presence check
                        confidence = max(confidence, 0.6)
                        methods.append(DetectionMethod.COOKIE)
                        evidence_parts.append(f"cookie {cookie_name}: present")

        # Check JavaScript variables
        if soup and "javascript_vars" in sig:
            scripts = soup.find_all("script", src=False)
            for script in scripts:
                if script.string:
                    for var in sig["javascript_vars"]:
                        if var in script.string:
                            confidence = max(confidence, 0.7)
                            methods.append(DetectionMethod.JAVASCRIPT_VAR)
                            evidence_parts.append(f"JS var: {var}")
                            break

        # Check error patterns (for databases)
        if "error_patterns" in sig:
            for pattern in sig["error_patterns"]:
                if re.search(pattern, body, re.IGNORECASE):
                    confidence = max(confidence, 0.5)
                    methods.append(DetectionMethod.ERROR_PAGE)
                    evidence_parts.append(f"error pattern: {pattern}")
                    break

        if confidence > 0:
            # Build CPE
            cpe = None
            if "cpe_prefix" in sig and version:
                cpe = f"{sig['cpe_prefix']}:{version}"

            tech = Technology(
                name=tech_name.replace("_", " ").title(),
                type=sig["type"],
                version=version,
                confidence=confidence,
                detection_method=methods[0] if methods else DetectionMethod.HTTP_HEADER,
                evidence="; ".join(evidence_parts),
                cpe=cpe,
            )
            self._add_technology(tech)

    def _add_technology(self, tech: Technology) -> None:
        """Add technology if not already detected with higher confidence."""
        for i, existing in enumerate(self.technologies):
            if existing.name.lower() == tech.name.lower():
                if tech.confidence > existing.confidence:
                    self.technologies[i] = tech
                return
        self.technologies.append(tech)

    async def _check_known_paths(self) -> None:
        """Check known paths for CMS/framework detection."""
        for tech_name, sig in TECHNOLOGY_SIGNATURES.items():
            if "known_paths" not in sig:
                continue

            # Only check if we haven't detected this tech yet
            if any(t.name.lower() == tech_name.replace("_", " ").title().lower() for t in self.technologies):
                continue

            for path in sig["known_paths"]:
                try:
                    url = urljoin(str(self.target.url), path)
                    response = await self.client.head(url, timeout=10, follow_redirects=True)
                    if response.status_code in (200, 301, 302, 403, 401):
                        tech = Technology(
                            name=tech_name.replace("_", " ").title(),
                            type=sig["type"],
                            confidence=0.7,
                            detection_method=DetectionMethod.KNOWN_PATH,
                            evidence=f"Path {path} returned {response.status_code}",
                            cpe=sig.get("cpe_prefix"),
                        )
                        self._add_technology(tech)
                        break
                except Exception:
                    continue

    async def _check_version_paths(self) -> None:
        """Check version-specific paths to get exact versions."""
        for tech in self.technologies:
            if tech.version:
                continue  # Already have version

            # Find signature for this tech
            sig = None
            for name, s in TECHNOLOGY_SIGNATURES.items():
                if name.replace("_", " ").title().lower() == tech.name.lower():
                    sig = s
                    break

            if not sig or "version_paths" not in sig:
                continue

            for path in sig["version_paths"]:
                try:
                    url = urljoin(str(self.target.url), path)
                    response = await self.client.get(url, timeout=10, follow_redirects=True)
                    if response.status_code == 200:
                        version = self._extract_version_from_response(response, sig)
                        if version:
                            tech.version = version
                            tech.detection_method = DetectionMethod.VERSION_PATH
                            tech.evidence += f"; Version from {path}: {version}"
                            if tech.cpe and ":" in tech.cpe:
                                parts = tech.cpe.split(":")
                                if len(parts) >= 6:
                                    parts[5] = version
                                    tech.cpe = ":".join(parts)
                            break
                except Exception:
                    continue

    def _extract_version_from_response(self, response: httpx.Response, sig: dict) -> Optional[str]:
        """Extract version from version path response."""
        body = response.text
        # Try common version patterns
        patterns = [
            r"version\s*[=:]\s*[\"']?([\d.]+)",
            r"version\s*[=:]\s*([\d.]+)",
            r"VERSION\s*[=:]\s*[\"']?([\d.]+)",
            r"['\"]([\d]+\.[\d]+\.[\d]+)['\"]",
            r"@version\s+([\d.]+)",
        ]
        for pattern in patterns:
            match = re.search(pattern, body, re.IGNORECASE)
            if match:
                return match.group(1)
        return None

    async def _check_robots_and_sitemap(self) -> None:
        """Check robots.txt and sitemap for technology hints."""
        for path in ["/robots.txt", "/sitemap.xml", "/sitemap_index.xml"]:
            try:
                url = urljoin(str(self.target.url), path)
                response = await self.client.get(url, timeout=10, follow_redirects=True)
                if response.status_code == 200:
                    body = response.text.lower()
                    # Check for CMS indicators in robots.txt
                    if "wp-admin" in body or "wp-includes" in body:
                        self._add_technology(Technology(
                            name="WordPress",
                            type=TechnologyType.CMS,
                            confidence=0.6,
                            detection_method=DetectionMethod.ROBOTS_TXT,
                            evidence=f"Found in {path}",
                            cpe="cpe:2.3:a:wordpress:wordpress",
                        ))
                    if "drupal" in body:
                        self._add_technology(Technology(
                            name="Drupal",
                            type=TechnologyType.CMS,
                            confidence=0.6,
                            detection_method=DetectionMethod.ROBOTS_TXT,
                            evidence=f"Found in {path}",
                            cpe="cpe:2.3:a:drupal:drupal",
                        ))
            except Exception:
                continue