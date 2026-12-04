"""Core data models for the vulnerability scanner."""

from datetime import datetime
from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field, HttpUrl
from packaging.version import Version, InvalidVersion


class Severity(str, Enum):
    """CVSS severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    NONE = "NONE"
    UNKNOWN = "UNKNOWN"


class TechnologyType(str, Enum):
    """Types of technologies we can detect."""
    WEB_SERVER = "web_server"
    APPLICATION_SERVER = "application_server"
    CMS = "cms"
    FRAMEWORK = "framework"
    LANGUAGE = "language"
    DATABASE = "database"
    OS = "os"
    LIBRARY = "library"
    WAF = "waf"
    CDN = "cdn"
    JAVASCRIPT_LIB = "javascript_library"


class DetectionMethod(str, Enum):
    """How a technology was detected."""
    HTTP_HEADER = "http_header"
    HTML_META = "html_meta"
    HTML_COMMENT = "html_comment"
    SCRIPT_SRC = "script_src"
    COOKIE = "cookie"
    DNS = "dns"
    SSL_CERT = "ssl_cert"
    ROBOTS_TXT = "robots_txt"
    SITEMAP = "sitemap"
    KNOWN_PATH = "known_path"
    VERSION_PATH = "version_path"
    ERROR_PAGE = "error_page"
    JAVASCRIPT_VAR = "javascript_variable"


class Technology(BaseModel):
    """Detected technology with version info."""
    name: str
    type: TechnologyType
    version: Optional[str] = None
    confidence: float = Field(ge=0.0, le=1.0, default=1.0)
    detection_method: DetectionMethod = DetectionMethod.HTTP_HEADER
    evidence: str = ""
    cpe: Optional[str] = None  # Common Platform Enumeration

    def get_version_obj(self) -> Optional[Version]:
        """Parse version string to Version object for comparison."""
        if not self.version:
            return None
        try:
            return Version(self.version)
        except InvalidVersion:
            return None


class Vulnerability(BaseModel):
    """Vulnerability entry from databases."""
    cve_id: str
    title: str
    description: str
    severity: Severity
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    published_date: datetime
    modified_date: Optional[datetime] = None
    affected_cpes: list[str] = Field(default_factory=list)
    affected_versions: list[str] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    exploit_available: bool = False
    exploited_in_wild: bool = False  # CISA KEV
    tags: list[str] = Field(default_factory=list)
    source: str = "NVD"  # NVD, CISA_KEV, GITHUB_ADVISORY

    def matches_technology(self, tech: Technology) -> bool:
        """Check if vulnerability matches a detected technology."""
        if not tech.cpe:
            # Fallback to name/version matching
            return self._match_by_name_version(tech)
        
        tech_cpe = tech.cpe.lower()
        for vuln_cpe in self.affected_cpes:
            if self._cpe_match(tech_cpe, vuln_cpe.lower()):
                # Check version constraints
                return self._check_version(tech)
        return False

    def _cpe_match(self, tech_cpe: str, vuln_cpe: str) -> bool:
        """Simple CPE matching (part/vendor/product)."""
        # CPE format: cpe:2.3:part:vendor:product:version:...
        tech_parts = tech_cpe.split(":")
        vuln_parts = vuln_cpe.split(":")
        if len(tech_parts) < 5 or len(vuln_parts) < 5:
            return False
        # Match part, vendor, product
        return tech_parts[2] == vuln_parts[2] and tech_parts[3] == vuln_parts[3] and tech_parts[4] == vuln_parts[4]

    def _check_version(self, tech: Technology) -> bool:
        """Check if technology version is in affected range."""
        if not tech.version:
            return True  # No version info, assume vulnerable
        
        tech_ver = tech.get_version_obj()
        if not tech_ver:
            return True
        
        # If we have fixed_versions, check if version is fixed (>= fixed version)
        if self.fixed_versions:
            for fv in self.fixed_versions:
                try:
                    if tech_ver >= Version(fv):
                        return False  # Fixed version or newer
                except InvalidVersion:
                    continue
        
        # If we have affected_versions, check if version is in the list
        if self.affected_versions:
            for av in self.affected_versions:
                try:
                    if tech_ver == Version(av):
                        return True
                except InvalidVersion:
                    continue
            # If affected_versions specified but version not in list, not vulnerable
            return False
        
        # If no version constraints specified, assume vulnerable
        return True

    def _match_by_name_version(self, tech: Technology) -> bool:
        """Fallback matching by name and version."""
        tech_name_lower = tech.name.lower()
        for cpe in self.affected_cpes:
            cpe_lower = cpe.lower()
            # Extract product name from CPE
            parts = cpe_lower.split(":")
            if len(parts) >= 5:
                product = parts[4]
                if product in tech_name_lower or tech_name_lower in product:
                    return self._check_version(tech)
        return False


class Finding(BaseModel):
    """A vulnerability finding on a target."""
    vulnerability: Vulnerability
    technology: Technology
    target_url: HttpUrl
    matched: bool = True
    confidence: float = Field(ge=0.0, le=1.0, default=1.0)
    remediation: Optional["Remediation"] = None
    evidence: str = ""

    def get_severity_order(self) -> int:
        """Get numeric order for sorting by severity."""
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.NONE: 4,
            Severity.UNKNOWN: 5,
        }
        return order.get(self.vulnerability.severity, 5)


class Remediation(BaseModel):
    """Remediation recommendation for a finding."""
    summary: str
    description: str
    priority: Severity
    steps: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    workaround: Optional[str] = None
    upgrade_path: Optional[str] = None
    config_changes: list[str] = Field(default_factory=list)
    estimated_effort: str = "Unknown"  # Low, Medium, High


class ScanTarget(BaseModel):
    """Target to scan."""
    url: HttpUrl
    follow_redirects: bool = True
    max_depth: int = 3
    timeout: int = 30
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    authenticate: bool = False
    auth_config: dict[str, Any] = Field(default_factory=dict)


class ScanResult(BaseModel):
    """Complete scan results."""
    target: ScanTarget
    started_at: datetime
    completed_at: Optional[datetime] = None
    technologies: list[Technology] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    stats: dict[str, int] = Field(default_factory=dict)

    @property
    def duration_seconds(self) -> Optional[float]:
        if self.completed_at and self.started_at:
            return (self.completed_at - self.started_at).total_seconds()
        return None

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.vulnerability.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.vulnerability.severity == Severity.HIGH)

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.vulnerability.severity == Severity.MEDIUM)

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.vulnerability.severity == Severity.LOW)