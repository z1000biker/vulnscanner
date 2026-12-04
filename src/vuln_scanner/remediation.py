"""Remediation recommendation engine."""

from typing import Any
from vuln_scanner.models import Finding, Remediation, Severity, Technology, TechnologyType, Vulnerability


class RemediationEngine:
    """Generates remediation recommendations for findings."""

    # Remediation templates by technology type and vulnerability patterns
    REMEDIATION_TEMPLATES = {
        TechnologyType.WEB_SERVER: {
            "default": {
                "summary": "Update web server to latest stable version",
                "description": "The detected web server version has known vulnerabilities. Upgrade to the latest stable release.",
                "steps": [
                    "Check current version and latest stable release",
                    "Review release notes for breaking changes",
                    "Test upgrade in staging environment",
                    "Schedule maintenance window",
                    "Upgrade production server",
                    "Verify functionality post-upgrade",
                ],
                "upgrade_path": "Use package manager (apt/yum/brew) or download from official site",
                "config_changes": [
                    "Review deprecated configuration directives",
                    "Update SSL/TLS configuration to modern standards",
                    "Enable security headers (HSTS, CSP, X-Frame-Options)",
                ],
                "estimated_effort": "Medium",
            },
            "nginx": {
                "summary": "Upgrade Nginx to latest mainline or stable version",
                "upgrade_path": "apt upgrade nginx / yum update nginx / brew upgrade nginx",
            },
            "apache": {
                "summary": "Upgrade Apache HTTP Server to latest version",
                "upgrade_path": "apt upgrade apache2 / yum update httpd / brew upgrade httpd",
            },
        },
        TechnologyType.APPLICATION_SERVER: {
            "default": {
                "summary": "Update application server to patched version",
                "description": "The application server has known vulnerabilities that could allow remote code execution or denial of service.",
                "steps": [
                    "Identify exact version and check vendor security advisories",
                    "Download patched version from official source",
                    "Test application compatibility",
                    "Deploy during maintenance window",
                ],
                "estimated_effort": "High",
            },
            "apache_tomcat": {
                "summary": "Upgrade Apache Tomcat to latest version",
                "upgrade_path": "Download from tomcat.apache.org",
            },
        },
        TechnologyType.CMS: {
            "default": {
                "summary": "Update CMS core, themes, and plugins",
                "description": "Content Management Systems are frequent targets. Keep core and all extensions updated.",
                "steps": [
                    "Backup database and files",
                    "Update CMS core to latest version",
                    "Update all plugins/themes to latest compatible versions",
                    "Remove unused plugins/themes",
                    "Run security scanner after update",
                    "Monitor for suspicious activity",
                ],
                "config_changes": [
                    "Disable file editing in admin panel",
                    "Enable two-factor authentication for admin users",
                    "Limit login attempts",
                    "Use strong passwords and password manager",
                ],
                "workaround": "If immediate update not possible, use WAF rules to block known exploit patterns",
                "estimated_effort": "Medium",
            },
            "wordpress": {
                "summary": "Update WordPress core, plugins, and themes immediately",
                "steps": [
                    "Backup database and files",
                    "Run WP-CLI: wp core update && wp plugin update --all && wp theme update --all",
                    "Or use Dashboard > Updates",
                    "Remove unused plugins/themes",
                    "Run security scanner after update",
                ],
                "upgrade_path": "Dashboard > Updates or WP-CLI: wp core update && wp plugin update --all && wp theme update --all",
                "config_changes": [
                    "Add define('DISALLOW_FILE_EDIT', true); to wp-config.php",
                    "Install security plugin (Wordfence, Sucuri)",
                    "Change default 'admin' username",
                    "Limit XML-RPC access if not needed",
                ],
            },
            "drupal": {
                "summary": "Apply Drupal security updates",
                "upgrade_path": "composer update drupal/core --with-dependencies",
            },
            "joomla": {
                "summary": "Update Joomla to latest version",
                "upgrade_path": "Extensions > Manage > Update",
            },
        },
        TechnologyType.FRAMEWORK: {
            "default": {
                "summary": "Upgrade framework to latest patched version",
                "description": "Web frameworks regularly release security patches. Stay current to avoid known vulnerabilities.",
                "steps": [
                    "Check framework security advisory for affected versions",
                    "Update dependency in package manager",
                    "Run test suite to catch breaking changes",
                    "Deploy and monitor",
                ],
                "estimated_effort": "Medium",
            },
            "spring_boot": {
                "summary": "Upgrade Spring Boot to latest patch version",
                "upgrade_path": "Update parent pom.xml or build.gradle Spring Boot version",
            },
            "django": {
                "summary": "Upgrade Django to latest security release",
                "upgrade_path": "pip install --upgrade Django",
            },
            "laravel": {
                "summary": "Upgrade Laravel to latest version",
                "upgrade_path": "composer update laravel/framework",
            },
        },
        TechnologyType.LANGUAGE: {
            "default": {
                "summary": "Update language runtime to latest supported version",
                "description": "Language runtimes receive security fixes. End-of-life versions no longer receive patches.",
                "steps": [
                    "Check current version EOL status",
                    "Test application on newer version",
                    "Update dependencies for compatibility",
                    "Deploy with new runtime",
                ],
                "config_changes": [
                    "Enable security-related compiler/interpreter flags",
                    "Disable dangerous functions (exec, eval, etc.)",
                ],
                "workaround": "Apply runtime-specific hardening if upgrade delayed",
                "estimated_effort": "High",
            },
            "php": {
                "summary": "Upgrade PHP to actively supported version",
                "upgrade_path": "apt upgrade php / yum update php / brew upgrade php",
                "config_changes": [
                    "Set expose_php = Off in php.ini",
                    "Disable dangerous functions: disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source",
                    "Set session.cookie_httponly = 1, session.cookie_secure = 1",
                    "Enable opcache for performance",
                ],
            },
            "java": {
                "summary": "Upgrade JDK to latest LTS or security release",
                "upgrade_path": "Download from adoptium.net or vendor site",
            },
            "nodejs": {
                "summary": "Upgrade Node.js to active LTS version",
                "upgrade_path": "nvm install --lts / fnm install --lts / volta install node@lts",
            },
            "python": {
                "summary": "Upgrade Python to latest security release",
                "upgrade_path": "apt upgrade python3 / brew upgrade python / pyenv install latest",
            },
        },
        TechnologyType.DATABASE: {
            "default": {
                "summary": "Update database server and review configuration",
                "description": "Database vulnerabilities can lead to data breach. Keep patched and properly configured.",
                "steps": [
                    "Apply latest security patches",
                    "Review user permissions and remove excess privileges",
                    "Enable audit logging",
                    "Encrypt data at rest and in transit",
                ],
                "config_changes": [
                    "Disable remote root/admin access",
                    "Use strong authentication (not default)",
                    "Enable SSL/TLS for connections",
                ],
                "estimated_effort": "High",
            },
        },
        TechnologyType.JAVASCRIPT_LIB: {
            "default": {
                "summary": "Update JavaScript library to latest version",
                "description": "Client-side libraries with known vulnerabilities can enable XSS and other attacks.",
                "steps": [
                    "Update package.json / bower.json / CDN link",
                    "Test for breaking changes",
                    "Consider migrating to maintained fork if library abandoned",
                ],
                "estimated_effort": "Low",
            },
            "jquery": {
                "summary": "Upgrade jQuery to 3.7.0+ (or migrate to modern alternative)",
                "upgrade_path": "npm install jquery@latest or update CDN link",
            },
        },
        TechnologyType.WAF: {
            "default": {
                "summary": "Review WAF configuration and update rules",
                "description": "Web Application Firewall detected. Ensure rules are current and properly configured.",
                "steps": [
                    "Update WAF rule sets (OWASP CRS, vendor rules)",
                    "Review and tune rule exclusions",
                    "Enable blocking mode for critical rules",
                    "Monitor WAF logs for bypass attempts",
                ],
                "estimated_effort": "Medium",
            },
        },
    }

    # Specific CVE remediation overrides
    CVE_SPECIFIC_REMEDIATIONS = {
        "CVE-2021-44228": {  # Log4Shell
            "summary": "URGENT: Upgrade Log4j to 2.17.1+ immediately",
            "description": "Critical RCE vulnerability in Log4j. Exploited actively in the wild.",
            "steps": [
                "Identify all applications using Log4j",
                "Upgrade to 2.17.1+ (Java 8+) or 2.12.4 (Java 7)",
                "If upgrade impossible: set log4j2.formatMsgNoLookups=true",
                "Remove JndiLookup class from classpath",
                "Scan for exploitation indicators",
            ],
            "priority": Severity.CRITICAL,
            "workaround": "Set JVM flag: -Dlog4j2.formatMsgNoLookups=true",
        },
        "CVE-2022-22965": {  # Spring4Shell
            "summary": "Upgrade Spring Framework to 5.3.18+ / 5.2.20+",
            "description": "RCE via data binding on JDK 9+",
            "steps": [
                "Upgrade Spring Framework to 5.3.18+ / 5.2.20+",
                "Set disallowedFields on DataBinder",
                "Upgrade to Spring Boot 2.6.6+ / 2.5.12+",
            ],
            "priority": Severity.CRITICAL,
        },
        "CVE-2023-46604": {  # ActiveMQ
            "summary": "Upgrade Apache ActiveMQ to 5.18.3+",
            "description": "RCE via OpenWire protocol",
            "steps": [
                "Upgrade ActiveMQ immediately",
                "Block port 61616 if not needed",
            ],
            "priority": Severity.CRITICAL,
        },
    }

    def __init__(self):
        pass

    def get_remediation(self, finding: Finding) -> Remediation:
        """Generate remediation for a finding."""
        vuln = finding.vulnerability
        tech = finding.technology

        # Check for CVE-specific remediation
        cve_remediation = self.CVE_SPECIFIC_REMEDIATIONS.get(vuln.cve_id.upper())
        if cve_remediation:
            return Remediation(
                summary=cve_remediation["summary"],
                description=cve_remediation["description"],
                priority=cve_remediation.get("priority", vuln.severity),
                steps=cve_remediation.get("steps", []),
                workaround=cve_remediation.get("workaround"),
                references=vuln.references,
                estimated_effort="High" if vuln.severity in (Severity.CRITICAL, Severity.HIGH) else "Medium",
            )

        # Get template for technology type
        template = self.REMEDIATION_TEMPLATES.get(tech.type, {}).get("default", {})
        tech_specific = self.REMEDIATION_TEMPLATES.get(tech.type, {}).get(tech.name.lower().replace(" ", "_"), {})

        # Merge templates
        merged = {**template, **tech_specific}

        # Customize based on vulnerability
        steps = list(merged.get("steps", []))
        if vuln.exploited_in_wild:
            steps.insert(0, "⚠️ THIS VULNERABILITY IS ACTIVELY EXPLOITED - PRIORITIZE IMMEDIATELY")
        if vuln.exploit_available:
            steps.insert(0 if not vuln.exploited_in_wild else 1, "⚠️ EXPLOIT AVAILABLE: Public exploit code exists - high risk")

        # Add version-specific guidance
        if tech.version and vuln.fixed_versions:
            steps.append(f"Fixed in version(s): {', '.join(vuln.fixed_versions)}")
            if tech.version not in vuln.fixed_versions:
                steps.append(f"Current version {tech.version} is vulnerable - upgrade required")

        return Remediation(
            summary=merged.get("summary", f"Update {tech.name} to address {vuln.cve_id}"),
            description=merged.get("description", vuln.description[:500]),
            priority=vuln.severity,
            steps=steps,
            references=vuln.references,
            workaround=merged.get("workaround"),
            upgrade_path=merged.get("upgrade_path"),
            config_changes=merged.get("config_changes", []),
            estimated_effort=merged.get("estimated_effort", "Medium"),
        )


# Convenience function
def generate_remediation(finding: Finding) -> Remediation:
    """Generate remediation for a finding."""
    engine = RemediationEngine()
    return engine.get_remediation(finding)