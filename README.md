<div align="center">

# 🛡️ VulnScanner

[![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-42%20passing-brightgreen.svg)](tests/)
[![Version](https://img.shields.io/badge/Version-0.1.0-orange.svg)]()

**Web Application Vulnerability Scanner with Remediation Recommendations**

*Detects technologies, matches against NVD/CISA KEV/GitHub advisories, and provides actionable fix guidance.*

[Features](#-features) • [Installation](#-installation) • [Usage](#-usage) • [Output](#-output) • [Architecture](#-architecture) • [Contributing](#-contributing)

</div>

---

## 🎯 Features

| Feature | Description |
|---------|-------------|
| 🔍 **Technology Fingerprinting** | Detects 40+ tech types: web servers, frameworks, CMS, languages, JS libs, WAFs, databases |
| 📊 **Multi-Source Vuln DB** | NVD (recent + modified), CISA KEV (exploited in wild), GitHub Security Advisories |
| 🎯 **Smart CPE Matching** | Common Platform Enumeration matching with version range support |
| ⚡ **Exploit Intelligence** | Flags actively exploited (CISA KEV) and exploit-available vulnerabilities |
| 🛠️ **Remediation Engine** | Specific fix steps, workarounds, upgrade paths, config hardening per technology |
| 🖥️ **Interactive CLI** | Rich terminal UI with drill-down findings exploration |
| 📄 **Export Reports** | HTML (human-readable) and JSON (CI/CD integration) |
| ⚡ **Fast & Cached** | 7-day local cache, incremental updates, offline-capable |

---

## 🏗️ Supported Technologies

<details>
<summary><b>Web Servers & App Servers</b> (click to expand)</summary>

| Technology | Type | Detection Methods |
|------------|------|-------------------|
| Nginx | Web Server | Server header, known paths |
| Apache HTTP Server | Web Server | Server header |
| IIS | Web Server | Server header |
| Lighttpd | Web Server | Server header |
| OpenResty | Web Server | Server header |
| Cloudflare | CDN/WAF | Server header, CF-Ray |
| Apache Tomcat | App Server | Server header |
| Jetty / WildFly / Undertow | App Server | Server header |

</details>

<details>
<summary><b>Languages & Frameworks</b></summary>

| Technology | Type | Detection Methods |
|------------|------|-------------------|
| PHP | Language | X-Powered-By, cookies, meta tags |
| Java / Spring Boot / Spring Framework | Language/Framework | Server header, meta tags |
| Node.js / Express / Next.js | Language/Framework | X-Powered-By, meta tags |
| Python / Django / Flask / FastAPI | Language/Framework | Server header, cookies |
| Go / Ruby / .NET | Language | Server header |

</details>

<details>
<summary><b>CMS & Databases</b></summary>

| Technology | Type | Detection Methods |
|------------|------|-------------------|
| WordPress / Drupal / Joomla / Magento / TYPO3 | CMS | Meta tags, known paths, version files |
| MySQL / PostgreSQL / SQL Server / Oracle | Database | Error page patterns |

</details>

<details>
<summary><b>Client-Side & Security</b></summary>

| Technology | Type | Detection Methods |
|------------|------|-------------------|
| jQuery / React / Vue / Angular / Bootstrap | JS Library | Script src, JS variables, comments |
| Cloudflare WAF / Akamai / Imperva / F5 BIG-IP | WAF | Headers, cookies |

</details>

---

## 📦 Installation

```bash
# Clone repository
git clone https://github.com/z1000biker/vulnscanner.git
cd vulnscanner

# Install in development mode
pip install -e .

# Or with development dependencies (pytest, ruff, mypy)
pip install -e ".[dev]"
```

**Requirements:** Python 3.10+, internet access for initial vulnerability database download

---

## 🚀 Usage

### Quick Start

```bash
# Interactive scan (default)
vuln-scanner https://example.com

# Or run as module
python -m vuln_scanner https://example.com
```

### CI/CD / Automation

```bash
# Non-interactive with HTML report
vuln-scanner https://example.com --non-interactive --output report.html --format html

# JSON output for parsing
vuln-scanner https://example.com --non-interactive --output report.json --format json

# Force vulnerability database refresh
vuln-scanner https://example.com --refresh-db
```

### All Options

```bash
vuln-scanner [OPTIONS] URL

Options:
  --cache-dir DIR       Cache directory (default: ./cache)
  --timeout SEC         Request timeout (default: 30)
  --max-depth INT       Crawl depth (default: 3)
  --no-redirects        Don't follow redirects
  -o, --output FILE     Output report file
  -f, --format FORMAT   Report format: html, json (default: html)
  --non-interactive     Disable interactive mode
  --refresh-db          Force vulnerability database update
  -v, --verbose         Verbose output
  --help                Show help message
```

---

## 📊 Output Examples

### Interactive Terminal UI

```
╔══════════════════════════════════════════════════════════════╗
║                    VULN SCANNER v0.1.0                       ║
║         Web Application Vulnerability Scanner                ║
╚══════════════════════════════════════════════════════════════╝

┌───────────────────── Scan Target ──────────────────────┐
│ Target URL     https://example.com/                    │
│ Timeout        30s                                     │
└────────────────────────────────────────────────────────┘

Starting scan...
⠦ Found 3 technologies
⠸ Loaded 2,847 vulnerabilities
  Matching vulnerabilities... ████████████ 100%

┌────────────────── Detected Technologies ──────────────────┐
│ # │ Name        │ Type           │ Version │ Confidence │
├───┼─────────────┼────────────────┼─────────┼────────────┤
│ 1 │ Nginx       │ web_server     │ 1.24.0  │ 90%        │
│ 2 │ PHP         │ language       │ 8.2.10  │ 85%        │
│ 3 │ WordPress   │ cms            │ 6.4.2   │ 95%        │
└──────────────────────────────────────────────────────────┘

┌─────────────────── Vulnerability Summary ───────────────────┐
│ Severity   │ Count │ Status                               │
├────────────┼───────┼──────────────────────────────────────┤
│ 🔴 CRITICAL │ 2    │ 🔴 EXPLOITED IN WILD  ⚡ EXPLOIT     │
│ 🟠 HIGH     │ 5    │ ⚡ EXPLOIT AVAILABLE                 │
│ 🟡 MEDIUM   │ 3    │                                      │
│ 🔵 LOW      │ 1    │                                      │
└────────────┴───────┴──────────────────────────────────────┘
```

### Finding Detail (Interactive Mode)

```
┌─────────────────────────────────────────────────────────────┐
│ [1/11] CVE-2021-44228 (CRITICAL) 🔴 EXPLOITED IN WILD ⚡    │
├─────────────────────────────────────────────────────────────┤
│ Technology:     Log4j 2.14.1                                │
│ CVSS Score:     10.0                                        │
│ CVSS Vector:    CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H│
│ Published:      2021-12-10                                  │
│ Source:         NVD + CISA KEV                              │
│ Confidence:     90%                                         │
│                                                            │
│ Description: Apache Log4j2 JNDI features do not protect    │
│ against attacker controlled LDAP and other JNDI related    │
│ endpoints...                                               │
├─────────────────────────────────────────────────────────────┤
│ 🛡️ REMEDIATION: URGENT: Upgrade Log4j to 2.17.1+           │
│                                                            │
│ Priority: CRITICAL | Effort: High                          │
│                                                            │
│ Steps to Fix:                                              │
│ 1. ⚠️ THIS VULNERABILITY IS ACTIVELY EXPLOITED            │
│ 2. Identify all applications using Log4j                   │
│ 3. Upgrade to 2.17.1+ (Java 8+) or 2.12.4 (Java 7)        │
│ 4. If upgrade impossible: set log4j2.formatMsgNoLookups=   │
│ 5. Remove JndiLookup class from classpath                  │
│ 6. Scan for exploitation indicators                        │
│                                                            │
│ Workaround: Set JVM flag: -Dlog4j2.formatMsgNoLookups=true │
│ Fixed in: 2.17.1, 2.12.4                                   │
└─────────────────────────────────────────────────────────────┘
```

### HTML Report

Clean, professional HTML report with:
- Summary statistics cards
- Technology inventory
- Detailed findings with severity badges
- Embedded remediation guidance
- Clickable references

### JSON Report (CI/CD)

```json
{
  "target": {"url": "https://example.com/"},
  "started_at": "2024-01-15T10:30:00",
  "completed_at": "2024-01-15T10:30:05",
  "technologies": [...],
  "findings": [
    {
      "vulnerability": {
        "cve_id": "CVE-2021-44228",
        "severity": "CRITICAL",
        "cvss_score": 10.0,
        "exploited_in_wild": true,
        "exploit_available": true
      },
      "technology": {"name": "Log4j", "version": "2.14.1"},
      "remediation": {
        "summary": "URGENT: Upgrade Log4j to 2.17.1+",
        "steps": [...],
        "workaround": "...",
        "upgrade_path": "..."
      }
    }
  ],
  "stats": {"critical": 2, "high": 5, "medium": 3, "low": 1}
}
```

---

## 🏛️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        vuln-scanner                          │
├─────────────────────────────────────────────────────────────┤
│  cli.py          │  Interactive CLI, report generation      │
│  scanner.py      │  Orchestration, scan workflow            │
│  fingerprint.py  │  HTTP fingerprinting (40+ signatures)    │
│  vulndb.py       │  Vulnerability DB (NVD, CISA KEV, GHSA)  │
│  remediation.py  │  Fix recommendation engine               │
│  models.py       │  Pydantic data models                    │
└─────────────────────────────────────────────────────────────┘
```

### Data Flow

```
Target URL
    │
    ▼
┌─────────────────┐     ┌──────────────────┐
│ Fingerprinter   │────▶│ Detected Tech    │
│ (HTTP headers,  │     │ [Technology, ...]│
│  HTML, scripts, │     └────────┬─────────┘
│  cookies, paths)│              │
└─────────────────┘              ▼
                          ┌──────────────────┐
                          │ VulnDB Matcher   │
                          │ (CPE + version)  │
                          └────────┬─────────┘
                                   ▼
                          ┌──────────────────┐
                          │ Remediation      │
                          │ Engine           │
                          └────────┬─────────┘
                                   ▼
                          ┌──────────────────┐
                          │ Findings + Fixes │
                          └──────────────────┘
```

### Vulnerability Sources

| Source | Feed | Update | Key Feature |
|--------|------|--------|-------------|
| **NVD Recent** | `nvdcve-1.1-recent.json.gz` | Daily | New CVEs |
| **NVD Modified** | `nvdcve-1.1-modified.json.gz` | Daily | Updated CVEs |
| **CISA KEV** | `known_exploited_vulnerabilities.json` | Daily | Exploited in wild |
| **GitHub Advisories** | GitHub API | Daily | Curated OSS advisories |

---

## 🧪 Testing

```bash
# Run all tests
pytest tests/ -v

# Run with coverage
pytest tests/ --cov=vuln_scanner --cov-report=html

# Run specific test file
pytest tests/test_fingerprint.py -v
```

**Current Status:** 42 tests passing ✅

---

## 📁 Project Structure

```
vulnscanner/
├── src/vuln_scanner/
│   ├── __init__.py
│   ├── __main__.py          # Entry point
│   ├── cli.py               # Interactive CLI (Rich)
│   ├── models.py            # Pydantic models
│   ├── fingerprint.py       # Technology detection
│   ├── vulndb.py            # Vulnerability database
│   ├── remediation.py       # Fix recommendations
│   └── scanner.py           # Main orchestrator
├── tests/
│   ├── test_models.py
│   ├── test_fingerprint.py
│   ├── test_remediation.py
│   ├── test_scanner.py
│   └── test_vulndb.py
├── cache/                   # Vuln DB cache (gitignored)
├── .gitignore
├── pyproject.toml
├── LICENSE
└── README.md
```

---

## 🔧 Configuration

### Environment Variables

```bash
# Optional: Custom cache directory
export VULN_SCANNER_CACHE_DIR=/path/to/cache

# Optional: Request timeout
export VULN_SCANNER_TIMEOUT=60
```

### Vulnerability Database Cache

- Default location: `./cache/`
- TTL: 7 days (configurable)
- Force refresh: `--refresh-db` flag
- Offline mode: Works with cached data

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/amazing-feature`
3. Make your changes with tests
4. Run tests: `pytest tests/ -v`
5. Format code: `ruff check . && ruff format .`
6. Type check: `mypy src/`
7. Submit a Pull Request

### Adding New Technology Signatures

Edit `src/vuln_scanner/fingerprint.py` → `TECHNOLOGY_SIGNATURES` dict:

```python
"new_tech": {
    "type": TechnologyType.FRAMEWORK,
    "headers": {"x-powered-by": r"newtech[/\s]([\d.]+)"},
    "html_meta": {"generator": r"newtech[/\s]([\d.]+)"},
    "known_paths": ["/newtech/"],
    "cpe_prefix": "cpe:2.3:a:vendor:newtech",
},
```

### Adding CVE-Specific Remediation

Edit `src/vuln_scanner/remediation.py` → `CVE_SPECIFIC_REMEDIATIONS`:

```python
"CVE-2024-XXXX": {
    "summary": "Urgent fix description",
    "description": "Detailed explanation",
    "steps": ["Step 1", "Step 2", "Step 3"],
    "priority": Severity.CRITICAL,
    "workaround": "Temporary mitigation",
    "upgrade_path": "Specific upgrade command",
},
```

---

## 📜 License

MIT License - see [LICENSE](LICENSE) for details.

---

## ⚠️ Disclaimer

> **This tool is for authorized security testing only.**
> 
> Only scan targets you own or have explicit permission to test. Unauthorized vulnerability scanning may violate laws and terms of service. The authors assume no liability for misuse.

---

## 🙏 Acknowledgments

- [NVD](https://nvd.nist.gov/) - National Vulnerability Database
- [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) - Known Exploited Vulnerabilities
- [GitHub Security Advisories](https://github.com/advisories) - Curated OSS advisories
- [Rich](https://github.com/Textualize/rich) - Beautiful terminal formatting
- [httpx](https://www.python-httpx.org/) - Modern HTTP client

---

<div align="center">

**Made with ❤️ for the security community**

[⭐ Star this repo](https://github.com/z1000biker/vulnscanner) • [🐛 Report Bug](https://github.com/z1000biker/vulnscanner/issues) • [💡 Request Feature](https://github.com/z1000biker/vulnscanner/issues)

</div>