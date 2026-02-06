#!/usr/bin/env python3
"""
slopsquatcheck - AI Hallucination Squatting Detector for Python Dependencies

Detects suspicious packages in requirements.txt/pyproject.toml that may be:
- AI hallucination squat targets (packages that LLMs commonly invent)
- Typosquatting popular packages
- Suspiciously new packages targeting known names
- Packages with low reputation signals

Zero dependencies - uses only Python stdlib.
"""

import argparse
import json
import re
import sys
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

__version__ = "0.1.0"

# Known popular packages that are common typosquatting targets
POPULAR_PACKAGES = {
    "requests", "numpy", "pandas", "flask", "django", "tensorflow",
    "pytorch", "torch", "scikit-learn", "sklearn", "boto3", "pillow",
    "matplotlib", "scipy", "beautifulsoup4", "selenium", "fastapi",
    "sqlalchemy", "celery", "redis", "psycopg2", "pymongo", "cryptography",
    "pyyaml", "pydantic", "httpx", "aiohttp", "pytest", "black", "mypy",
    "ruff", "openai", "anthropic", "langchain", "transformers", "huggingface",
    "gradio", "streamlit", "uvicorn", "gunicorn", "click", "typer", "rich",
    "python-dotenv", "pyjwt", "passlib", "bcrypt", "argon2-cffi",
}

# Known AI hallucination targets - packages that LLMs commonly invent
# This list is based on documented hallucination squat attacks
KNOWN_HALLUCINATIONS = {
    # Documented cases
    "huggingface-cli",  # Bar Lanyado research - 30K downloads
    "aws-storage-connector",
    "google-storage-connector", 
    "azure-storage-client",
    "openai-helper",
    "anthropic-client",
    "langchain-helper",
    "pytorch-utils",
    "tensorflow-helpers",
    "ml-utils",
    "data-utils",
    "api-connector",
    "db-connector",
    "auth-helper",
    "crypto-utils",
    "json-helper",
    "xml-parser",
    "csv-helper",
    "file-utils",
    "string-utils",
    "date-utils",
    "time-utils",
    "math-utils",
    "log-helper",
    "config-helper",
    "env-loader",
    "dotenv-loader",
    "yaml-loader",
    "toml-loader",
    "ini-loader",
    # Plausible AI hallucination patterns
    "gpt-helper",
    "llm-utils",
    "ai-utils",
    "ml-helper",
    "deep-learning-utils",
    "neural-network-utils",
    "chatgpt-helper",
    "claude-helper",
    "gemini-helper",
    "copilot-helper",
}

# Minimum thresholds for suspicion
MIN_PACKAGE_AGE_DAYS = 30  # Flag packages newer than this
MIN_DOWNLOADS_PER_MONTH = 100  # Flag packages with fewer downloads
MAX_LEVENSHTEIN_DISTANCE = 2  # For typosquatting detection


@dataclass
class Finding:
    """A security finding for a package."""
    package: str
    rule: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    message: str
    details: dict = field(default_factory=dict)


@dataclass
class PackageInfo:
    """Information about a PyPI package."""
    name: str
    version: Optional[str] = None
    summary: Optional[str] = None
    author: Optional[str] = None
    author_email: Optional[str] = None
    home_page: Optional[str] = None
    project_url: Optional[str] = None
    release_date: Optional[datetime] = None
    first_release_date: Optional[datetime] = None
    downloads_last_month: Optional[int] = None
    requires_python: Optional[str] = None
    license: Optional[str] = None
    exists: bool = True
    error: Optional[str] = None


def levenshtein_distance(s1: str, s2: str) -> int:
    """Calculate Levenshtein distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    
    return previous_row[-1]


def normalize_package_name(name: str) -> str:
    """Normalize package name for comparison (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def fetch_pypi_info(package_name: str, timeout: int = 10) -> PackageInfo:
    """Fetch package information from PyPI JSON API."""
    normalized = normalize_package_name(package_name)
    url = f"https://pypi.org/pypi/{normalized}/json"
    
    try:
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "slopsquatcheck/0.1.0"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
            
            info = data.get("info", {})
            releases = data.get("releases", {})
            
            # Find first and latest release dates
            first_release_date = None
            latest_release_date = None
            
            for version, release_files in releases.items():
                if release_files:
                    upload_time = release_files[0].get("upload_time_iso_8601")
                    if upload_time:
                        try:
                            release_dt = datetime.fromisoformat(upload_time.replace("Z", "+00:00"))
                            if first_release_date is None or release_dt < first_release_date:
                                first_release_date = release_dt
                            if latest_release_date is None or release_dt > latest_release_date:
                                latest_release_date = release_dt
                        except (ValueError, TypeError):
                            pass
            
            return PackageInfo(
                name=info.get("name", package_name),
                version=info.get("version"),
                summary=info.get("summary"),
                author=info.get("author"),
                author_email=info.get("author_email"),
                home_page=info.get("home_page"),
                project_url=info.get("project_url"),
                release_date=latest_release_date,
                first_release_date=first_release_date,
                requires_python=info.get("requires_python"),
                license=info.get("license"),
                exists=True,
            )
            
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return PackageInfo(name=package_name, exists=False, error="Package not found on PyPI")
        return PackageInfo(name=package_name, exists=True, error=f"HTTP error: {e.code}")
    except urllib.error.URLError as e:
        return PackageInfo(name=package_name, exists=True, error=f"Network error: {e.reason}")
    except (json.JSONDecodeError, KeyError) as e:
        return PackageInfo(name=package_name, exists=True, error=f"Parse error: {e}")


def fetch_download_stats(package_name: str, timeout: int = 10) -> Optional[int]:
    """Fetch download stats from PyPI Stats API (pypistats.org)."""
    normalized = normalize_package_name(package_name)
    url = f"https://pypistats.org/api/packages/{normalized}/recent"
    
    try:
        req = urllib.request.Request(
            url,
            headers={"Accept": "application/json", "User-Agent": "slopsquatcheck/0.1.0"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
            return data.get("data", {}).get("last_month")
    except Exception:
        return None


def parse_requirements(content: str) -> list[str]:
    """Parse package names from requirements.txt format."""
    packages = []
    for line in content.splitlines():
        line = line.strip()
        # Skip comments, empty lines, and flags
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Handle git URLs
        if line.startswith("git+") or "://" in line:
            continue
        # Handle editable installs
        if line.startswith("-e "):
            continue
        # Extract package name (before version specifiers)
        match = re.match(r"^([a-zA-Z0-9][-a-zA-Z0-9._]*)", line)
        if match:
            packages.append(match.group(1))
    return packages


def parse_pyproject(content: str) -> list[str]:
    """Parse package names from pyproject.toml dependencies."""
    packages = []
    in_dependencies = False
    in_optional_deps = False
    
    for line in content.splitlines():
        line = line.strip()
        
        # Track sections
        if line.startswith("[project.dependencies]") or line == "dependencies = [":
            in_dependencies = True
            continue
        if line.startswith("[project.optional-dependencies"):
            in_optional_deps = True
            continue
        if line.startswith("[") and not line.startswith("[project"):
            in_dependencies = False
            in_optional_deps = False
            continue
        
        # Parse inline dependencies array
        # Look for lines like: dependencies = ["pkg1", "pkg2[extras]>=1.0"]
        if "dependencies" in line and "=" in line:
            # Find all quoted strings in the line
            for dep in re.findall(r'"([^"]+)"', line):
                # Extract package name before version specifiers or extras
                # Handle: "requests", "requests>=2.0", "requests[security]", "requests[a,b]>=2.0"
                pkg_match = re.match(r"^([a-zA-Z0-9][-a-zA-Z0-9._]*)(?:\[|[<>=!~]|$)", dep)
                if pkg_match:
                    packages.append(pkg_match.group(1))
        
        # Parse array items (multiline format)
        if (in_dependencies or in_optional_deps) and line.startswith('"'):
            match = re.match(r'"([a-zA-Z0-9][-a-zA-Z0-9._]*)(?:\[|[<>=!~]|")', line)
            if match:
                packages.append(match.group(1))
    
    return packages


def check_package(package_name: str, fetch_stats: bool = True) -> list[Finding]:
    """Check a package for hallucination squat indicators."""
    findings = []
    normalized = normalize_package_name(package_name)
    
    # Rule SS01: Known hallucination target
    if normalized in {normalize_package_name(h) for h in KNOWN_HALLUCINATIONS}:
        findings.append(Finding(
            package=package_name,
            rule="SS01",
            severity="CRITICAL",
            message="Package is a known AI hallucination target",
            details={"reason": "This package name is commonly 'invented' by LLMs and may be registered by attackers"}
        ))
    
    # Fetch package info
    info = fetch_pypi_info(package_name)
    
    # Rule SS02: Package doesn't exist
    if not info.exists:
        findings.append(Finding(
            package=package_name,
            rule="SS02",
            severity="CRITICAL",
            message="Package does not exist on PyPI",
            details={"reason": "This may be an AI hallucination - the package was never published"}
        ))
        return findings  # Can't check further if package doesn't exist
    
    if info.error:
        findings.append(Finding(
            package=package_name,
            rule="SS00",
            severity="INFO",
            message=f"Could not fully verify package: {info.error}",
            details={}
        ))
    
    # Rule SS03: Very new package
    if info.first_release_date:
        now = datetime.now(timezone.utc)
        age_days = (now - info.first_release_date).days
        if age_days < MIN_PACKAGE_AGE_DAYS:
            findings.append(Finding(
                package=package_name,
                rule="SS03",
                severity="HIGH",
                message=f"Package is very new (created {age_days} days ago)",
                details={
                    "first_release": info.first_release_date.isoformat(),
                    "age_days": age_days,
                    "threshold": MIN_PACKAGE_AGE_DAYS
                }
            ))
    
    # Rule SS04: Typosquatting popular package
    for popular in POPULAR_PACKAGES:
        if normalized == normalize_package_name(popular):
            continue  # It IS the popular package
        distance = levenshtein_distance(normalized, normalize_package_name(popular))
        if 0 < distance <= MAX_LEVENSHTEIN_DISTANCE:
            findings.append(Finding(
                package=package_name,
                rule="SS04",
                severity="HIGH",
                message=f"Package name is suspiciously similar to '{popular}'",
                details={
                    "similar_to": popular,
                    "levenshtein_distance": distance,
                    "reason": "May be typosquatting or hallucination squat"
                }
            ))
            break  # Only report closest match
    
    # Rule SS05: Missing or empty description
    if not info.summary or len(info.summary.strip()) < 10:
        findings.append(Finding(
            package=package_name,
            rule="SS05",
            severity="MEDIUM",
            message="Package has missing or minimal description",
            details={"summary": info.summary or "(empty)"}
        ))
    
    # Rule SS06: No author information
    if not info.author and not info.author_email:
        findings.append(Finding(
            package=package_name,
            rule="SS06",
            severity="MEDIUM",
            message="Package has no author information",
            details={}
        ))
    
    # Rule SS07: No homepage or repository
    if not info.home_page and not info.project_url:
        findings.append(Finding(
            package=package_name,
            rule="SS07",
            severity="LOW",
            message="Package has no homepage or repository URL",
            details={"reason": "Legitimate packages typically link to source code"}
        ))
    
    # Rule SS08: Low download count
    if fetch_stats:
        downloads = fetch_download_stats(package_name)
        if downloads is not None and downloads < MIN_DOWNLOADS_PER_MONTH:
            # Check if it's also a new package - double red flag
            severity = "HIGH" if info.first_release_date and (datetime.now(timezone.utc) - info.first_release_date).days < 90 else "MEDIUM"
            findings.append(Finding(
                package=package_name,
                rule="SS08",
                severity=severity,
                message=f"Package has very low downloads ({downloads}/month)",
                details={
                    "downloads_last_month": downloads,
                    "threshold": MIN_DOWNLOADS_PER_MONTH
                }
            ))
    
    # Rule SS09: Generic/suspicious name pattern
    suspicious_patterns = [
        r"^(api|db|auth|crypto|file|string|date|time|math|log|config|env|yaml|json|xml|csv)-?(utils?|helper|loader|connector|client)$",
        r"^(gpt|llm|ai|ml|chatgpt|claude|gemini|copilot)-?(helper|utils?|client)$",
        r"^[a-z]+-(helper|utils|tools|lib)$",
    ]
    for pattern in suspicious_patterns:
        if re.match(pattern, normalized):
            findings.append(Finding(
                package=package_name,
                rule="SS09",
                severity="MEDIUM",
                message="Package name matches common AI hallucination pattern",
                details={"pattern": pattern, "reason": "Names like 'x-utils' or 'x-helper' are frequently hallucinated by LLMs"}
            ))
            break
    
    return findings


def calculate_score(findings: list[Finding]) -> int:
    """Calculate risk score (0-100, higher is riskier)."""
    severity_weights = {
        "CRITICAL": 40,
        "HIGH": 20,
        "MEDIUM": 10,
        "LOW": 5,
        "INFO": 0,
    }
    
    total = sum(severity_weights.get(f.severity, 0) for f in findings)
    return min(100, total)


def grade_from_score(score: int) -> str:
    """Convert risk score to letter grade (A=safe, F=dangerous)."""
    if score == 0:
        return "A"
    elif score <= 10:
        return "B"
    elif score <= 25:
        return "C"
    elif score <= 50:
        return "D"
    else:
        return "F"


def format_summary(all_findings: dict[str, list[Finding]], output_format: str) -> str:
    """Format the scan results."""
    total_findings = sum(len(f) for f in all_findings.values())
    
    if output_format == "json":
        result = {
            "packages_scanned": len(all_findings),
            "total_findings": total_findings,
            "findings_by_severity": {
                "CRITICAL": sum(1 for findings in all_findings.values() for f in findings if f.severity == "CRITICAL"),
                "HIGH": sum(1 for findings in all_findings.values() for f in findings if f.severity == "HIGH"),
                "MEDIUM": sum(1 for findings in all_findings.values() for f in findings if f.severity == "MEDIUM"),
                "LOW": sum(1 for findings in all_findings.values() for f in findings if f.severity == "LOW"),
                "INFO": sum(1 for findings in all_findings.values() for f in findings if f.severity == "INFO"),
            },
            "packages": {
                pkg: {
                    "score": calculate_score(findings),
                    "grade": grade_from_score(calculate_score(findings)),
                    "findings": [
                        {
                            "rule": f.rule,
                            "severity": f.severity,
                            "message": f.message,
                            "details": f.details,
                        }
                        for f in findings
                    ]
                }
                for pkg, findings in all_findings.items()
            }
        }
        return json.dumps(result, indent=2)
    
    # Default: human-readable summary
    lines = []
    lines.append("=" * 60)
    lines.append("slopsquatcheck - AI Hallucination Squat Detector")
    lines.append("=" * 60)
    lines.append(f"Packages scanned: {len(all_findings)}")
    lines.append(f"Total findings: {total_findings}")
    lines.append("")
    
    severity_counts = {
        "CRITICAL": sum(1 for findings in all_findings.values() for f in findings if f.severity == "CRITICAL"),
        "HIGH": sum(1 for findings in all_findings.values() for f in findings if f.severity == "HIGH"),
        "MEDIUM": sum(1 for findings in all_findings.values() for f in findings if f.severity == "MEDIUM"),
        "LOW": sum(1 for findings in all_findings.values() for f in findings if f.severity == "LOW"),
        "INFO": sum(1 for findings in all_findings.values() for f in findings if f.severity == "INFO"),
    }
    
    lines.append("Findings by severity:")
    for sev, count in severity_counts.items():
        if count > 0:
            lines.append(f"  {sev}: {count}")
    lines.append("")
    
    # Sort packages by risk score
    sorted_packages = sorted(
        all_findings.items(),
        key=lambda x: calculate_score(x[1]),
        reverse=True
    )
    
    for pkg, findings in sorted_packages:
        if not findings:
            continue
        
        score = calculate_score(findings)
        grade = grade_from_score(score)
        
        lines.append("-" * 60)
        lines.append(f"📦 {pkg} (Risk: {score}/100, Grade: {grade})")
        lines.append("")
        
        for f in sorted(findings, key=lambda x: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].index(x.severity)):
            icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}.get(f.severity, "⚪")
            lines.append(f"  {icon} [{f.rule}] {f.severity}: {f.message}")
            if f.details:
                for key, value in f.details.items():
                    lines.append(f"      {key}: {value}")
        lines.append("")
    
    # Overall grade
    all_scores = [calculate_score(f) for f in all_findings.values()]
    max_score = max(all_scores) if all_scores else 0
    overall_grade = grade_from_score(max_score)
    
    lines.append("=" * 60)
    lines.append(f"Overall Risk Grade: {overall_grade} (max score: {max_score}/100)")
    
    if overall_grade in ("D", "F"):
        lines.append("")
        lines.append("⚠️  HIGH RISK: Review flagged packages carefully before installing!")
    
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Detect AI hallucination squat packages in Python dependencies",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  slopsquatcheck requirements.txt
  slopsquatcheck pyproject.toml
  slopsquatcheck --package some-suspicious-lib
  slopsquatcheck requirements.txt --format json
  slopsquatcheck requirements.txt --check --min-score 50
        """,
    )
    parser.add_argument("file", nargs="?", help="requirements.txt or pyproject.toml to scan")
    parser.add_argument("--package", "-p", help="Check a single package name")
    parser.add_argument("--format", "-f", choices=["text", "json"], default="text", help="Output format")
    parser.add_argument("--check", action="store_true", help="Exit with code 1 if high-risk packages found")
    parser.add_argument("--min-score", type=int, default=40, help="Minimum risk score to fail (with --check)")
    parser.add_argument("--no-stats", action="store_true", help="Skip download statistics check (faster)")
    parser.add_argument("--version", "-V", action="version", version=f"slopsquatcheck {__version__}")
    
    args = parser.parse_args()
    
    if not args.file and not args.package:
        parser.error("Either FILE or --package is required")
    
    packages = []
    
    if args.package:
        packages = [args.package]
    else:
        path = Path(args.file)
        if not path.exists():
            print(f"Error: File not found: {args.file}", file=sys.stderr)
            sys.exit(1)
        
        content = path.read_text(encoding="utf-8")
        
        if path.name == "pyproject.toml" or path.suffix == ".toml":
            packages = parse_pyproject(content)
        else:
            packages = parse_requirements(content)
    
    if not packages:
        print("No packages found to scan.", file=sys.stderr)
        sys.exit(0)
    
    # Scan packages
    all_findings: dict[str, list[Finding]] = {}
    
    for pkg in packages:
        print(f"Checking {pkg}...", file=sys.stderr)
        findings = check_package(pkg, fetch_stats=not args.no_stats)
        all_findings[pkg] = findings
    
    # Output results
    print(format_summary(all_findings, args.format))
    
    # Check mode
    if args.check:
        max_score = max(calculate_score(f) for f in all_findings.values()) if all_findings else 0
        if max_score >= args.min_score:
            sys.exit(1)


if __name__ == "__main__":
    main()
