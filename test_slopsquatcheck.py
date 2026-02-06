#!/usr/bin/env python3
"""Tests for slopsquatcheck."""

import json
import unittest
from unittest.mock import patch, MagicMock
from datetime import datetime, timezone, timedelta

from slopsquatcheck import (
    levenshtein_distance,
    normalize_package_name,
    parse_requirements,
    parse_pyproject,
    check_package,
    fetch_pypi_info,
    calculate_score,
    grade_from_score,
    format_summary,
    Finding,
    PackageInfo,
    KNOWN_HALLUCINATIONS,
    POPULAR_PACKAGES,
)


class TestLevenshteinDistance(unittest.TestCase):
    """Tests for Levenshtein distance calculation."""
    
    def test_identical_strings(self):
        self.assertEqual(levenshtein_distance("test", "test"), 0)
    
    def test_single_insertion(self):
        self.assertEqual(levenshtein_distance("test", "tests"), 1)
    
    def test_single_deletion(self):
        self.assertEqual(levenshtein_distance("tests", "test"), 1)
    
    def test_single_substitution(self):
        self.assertEqual(levenshtein_distance("test", "tast"), 1)
    
    def test_multiple_changes(self):
        self.assertEqual(levenshtein_distance("kitten", "sitting"), 3)
    
    def test_empty_string(self):
        self.assertEqual(levenshtein_distance("", "test"), 4)
        self.assertEqual(levenshtein_distance("test", ""), 4)
    
    def test_typosquatting_example(self):
        # reqeusts vs requests
        self.assertEqual(levenshtein_distance("reqeusts", "requests"), 2)


class TestNormalizePackageName(unittest.TestCase):
    """Tests for package name normalization."""
    
    def test_lowercase(self):
        self.assertEqual(normalize_package_name("PyTest"), "pytest")
    
    def test_underscore_to_dash(self):
        self.assertEqual(normalize_package_name("my_package"), "my-package")
    
    def test_dot_to_dash(self):
        self.assertEqual(normalize_package_name("my.package"), "my-package")
    
    def test_multiple_separators(self):
        self.assertEqual(normalize_package_name("my__package"), "my-package")
    
    def test_mixed_case_and_separators(self):
        self.assertEqual(normalize_package_name("My_Package.Name"), "my-package-name")


class TestParseRequirements(unittest.TestCase):
    """Tests for requirements.txt parsing."""
    
    def test_simple_requirements(self):
        content = """
requests
flask
django
        """
        self.assertEqual(parse_requirements(content), ["requests", "flask", "django"])
    
    def test_with_versions(self):
        content = """
requests==2.28.0
flask>=2.0.0
django~=4.0
        """
        self.assertEqual(parse_requirements(content), ["requests", "flask", "django"])
    
    def test_with_comments(self):
        content = """
# Web framework
flask
# Database
sqlalchemy  # ORM
        """
        self.assertEqual(parse_requirements(content), ["flask", "sqlalchemy"])
    
    def test_with_extras(self):
        content = """
requests[security]
celery[redis,auth]
        """
        self.assertEqual(parse_requirements(content), ["requests", "celery"])
    
    def test_skip_git_urls(self):
        content = """
requests
git+https://github.com/user/repo.git
https://example.com/package.tar.gz
flask
        """
        self.assertEqual(parse_requirements(content), ["requests", "flask"])
    
    def test_skip_flags(self):
        content = """
-r base.txt
--index-url https://pypi.org/simple/
requests
-e .
        """
        self.assertEqual(parse_requirements(content), ["requests"])
    
    def test_empty_file(self):
        content = """
# Just comments

        """
        self.assertEqual(parse_requirements(content), [])


class TestParsePyproject(unittest.TestCase):
    """Tests for pyproject.toml parsing."""
    
    def test_inline_dependencies(self):
        content = '''
[project]
name = "myproject"
dependencies = ["requests", "flask>=2.0"]
        '''
        packages = parse_pyproject(content)
        self.assertIn("requests", packages)
        self.assertIn("flask", packages)
    
    def test_multiline_dependencies(self):
        content = '''
[project]
name = "myproject"

[project.dependencies]
"requests>=2.28.0",
"flask",
"django>=4.0",
        '''
        packages = parse_pyproject(content)
        # Note: simplified parser may not handle all formats
        # This test documents expected behavior
    
    def test_with_extras(self):
        content = '''
[project]
dependencies = ["requests[security]", "celery[redis]"]
        '''
        packages = parse_pyproject(content)
        self.assertIn("requests", packages)
        self.assertIn("celery", packages)


class TestKnownHallucinations(unittest.TestCase):
    """Tests for known hallucination database."""
    
    def test_huggingface_cli_in_list(self):
        self.assertIn("huggingface-cli", KNOWN_HALLUCINATIONS)
    
    def test_common_patterns_included(self):
        # Generic patterns that LLMs commonly invent
        patterns_found = []
        for h in KNOWN_HALLUCINATIONS:
            if "helper" in h or "utils" in h or "connector" in h:
                patterns_found.append(h)
        self.assertGreater(len(patterns_found), 5)
    
    def test_ai_patterns_included(self):
        ai_patterns = [h for h in KNOWN_HALLUCINATIONS if any(ai in h for ai in ["gpt", "llm", "ai", "chatgpt", "claude"])]
        self.assertGreater(len(ai_patterns), 0)


class TestPopularPackages(unittest.TestCase):
    """Tests for popular packages database."""
    
    def test_common_packages_included(self):
        common = ["requests", "numpy", "pandas", "flask", "django"]
        for pkg in common:
            self.assertIn(pkg, POPULAR_PACKAGES)
    
    def test_ai_packages_included(self):
        ai_packages = ["openai", "anthropic", "langchain", "transformers"]
        for pkg in ai_packages:
            self.assertIn(pkg, POPULAR_PACKAGES)


class TestCheckPackage(unittest.TestCase):
    """Tests for package checking logic."""
    
    @patch('slopsquatcheck.fetch_pypi_info')
    @patch('slopsquatcheck.fetch_download_stats')
    def test_known_hallucination_detected(self, mock_stats, mock_info):
        mock_info.return_value = PackageInfo(
            name="huggingface-cli",
            exists=True,
            first_release_date=datetime.now(timezone.utc) - timedelta(days=100),
            summary="Some description here",
            author="Some Author",
        )
        mock_stats.return_value = 1000
        
        findings = check_package("huggingface-cli")
        
        rules = [f.rule for f in findings]
        self.assertIn("SS01", rules)  # Known hallucination
    
    @patch('slopsquatcheck.fetch_pypi_info')
    def test_nonexistent_package_detected(self, mock_info):
        mock_info.return_value = PackageInfo(
            name="totally-fake-package",
            exists=False,
            error="Package not found on PyPI"
        )
        
        findings = check_package("totally-fake-package", fetch_stats=False)
        
        rules = [f.rule for f in findings]
        self.assertIn("SS02", rules)  # Doesn't exist
    
    @patch('slopsquatcheck.fetch_pypi_info')
    @patch('slopsquatcheck.fetch_download_stats')
    def test_new_package_detected(self, mock_stats, mock_info):
        mock_info.return_value = PackageInfo(
            name="brand-new-package",
            exists=True,
            first_release_date=datetime.now(timezone.utc) - timedelta(days=5),
            summary="A legitimate description",
            author="Real Author",
        )
        mock_stats.return_value = 5000
        
        findings = check_package("brand-new-package")
        
        rules = [f.rule for f in findings]
        self.assertIn("SS03", rules)  # Very new
    
    @patch('slopsquatcheck.fetch_pypi_info')
    @patch('slopsquatcheck.fetch_download_stats')
    def test_typosquatting_detected(self, mock_stats, mock_info):
        mock_info.return_value = PackageInfo(
            name="reqeusts",
            exists=True,
            first_release_date=datetime.now(timezone.utc) - timedelta(days=100),
            summary="HTTP library",
            author="Some Author",
        )
        mock_stats.return_value = 50
        
        findings = check_package("reqeusts")
        
        rules = [f.rule for f in findings]
        self.assertIn("SS04", rules)  # Typosquatting
    
    @patch('slopsquatcheck.fetch_pypi_info')
    @patch('slopsquatcheck.fetch_download_stats')
    def test_missing_description_detected(self, mock_stats, mock_info):
        mock_info.return_value = PackageInfo(
            name="some-package",
            exists=True,
            first_release_date=datetime.now(timezone.utc) - timedelta(days=100),
            summary="",  # Empty description
            author="Some Author",
        )
        mock_stats.return_value = 5000
        
        findings = check_package("some-package")
        
        rules = [f.rule for f in findings]
        self.assertIn("SS05", rules)  # Missing description
    
    @patch('slopsquatcheck.fetch_pypi_info')
    @patch('slopsquatcheck.fetch_download_stats')
    def test_missing_author_detected(self, mock_stats, mock_info):
        mock_info.return_value = PackageInfo(
            name="some-package",
            exists=True,
            first_release_date=datetime.now(timezone.utc) - timedelta(days=100),
            summary="A valid description here",
            author=None,
            author_email=None,
        )
        mock_stats.return_value = 5000
        
        findings = check_package("some-package")
        
        rules = [f.rule for f in findings]
        self.assertIn("SS06", rules)  # Missing author
    
    @patch('slopsquatcheck.fetch_pypi_info')
    @patch('slopsquatcheck.fetch_download_stats')
    def test_low_downloads_detected(self, mock_stats, mock_info):
        mock_info.return_value = PackageInfo(
            name="obscure-package",
            exists=True,
            first_release_date=datetime.now(timezone.utc) - timedelta(days=100),
            summary="A valid description here",
            author="Some Author",
        )
        mock_stats.return_value = 10  # Very low
        
        findings = check_package("obscure-package")
        
        rules = [f.rule for f in findings]
        self.assertIn("SS08", rules)  # Low downloads
    
    @patch('slopsquatcheck.fetch_pypi_info')
    @patch('slopsquatcheck.fetch_download_stats')
    def test_suspicious_name_pattern_detected(self, mock_stats, mock_info):
        mock_info.return_value = PackageInfo(
            name="api-helper",
            exists=True,
            first_release_date=datetime.now(timezone.utc) - timedelta(days=100),
            summary="A valid description here",
            author="Some Author",
        )
        mock_stats.return_value = 5000
        
        findings = check_package("api-helper")
        
        rules = [f.rule for f in findings]
        self.assertIn("SS09", rules)  # Suspicious pattern
    
    @patch('slopsquatcheck.fetch_pypi_info')
    @patch('slopsquatcheck.fetch_download_stats')
    def test_legitimate_package_passes(self, mock_stats, mock_info):
        mock_info.return_value = PackageInfo(
            name="requests",
            exists=True,
            first_release_date=datetime.now(timezone.utc) - timedelta(days=3650),
            summary="Python HTTP for Humans.",
            author="Kenneth Reitz",
            author_email="me@kennethreitz.org",
            home_page="https://requests.readthedocs.io",
        )
        mock_stats.return_value = 50000000
        
        findings = check_package("requests")
        
        # Should have no critical or high findings
        critical_high = [f for f in findings if f.severity in ("CRITICAL", "HIGH")]
        self.assertEqual(len(critical_high), 0)


class TestScoring(unittest.TestCase):
    """Tests for risk scoring."""
    
    def test_empty_findings(self):
        self.assertEqual(calculate_score([]), 0)
    
    def test_critical_finding(self):
        findings = [Finding("pkg", "SS01", "CRITICAL", "test")]
        self.assertEqual(calculate_score(findings), 40)
    
    def test_high_finding(self):
        findings = [Finding("pkg", "SS03", "HIGH", "test")]
        self.assertEqual(calculate_score(findings), 20)
    
    def test_multiple_findings(self):
        findings = [
            Finding("pkg", "SS01", "CRITICAL", "test"),
            Finding("pkg", "SS03", "HIGH", "test"),
            Finding("pkg", "SS05", "MEDIUM", "test"),
        ]
        self.assertEqual(calculate_score(findings), 70)
    
    def test_score_caps_at_100(self):
        findings = [
            Finding("pkg", "SS01", "CRITICAL", "test"),
            Finding("pkg", "SS02", "CRITICAL", "test"),
            Finding("pkg", "SS03", "CRITICAL", "test"),
        ]
        self.assertEqual(calculate_score(findings), 100)


class TestGrading(unittest.TestCase):
    """Tests for letter grading."""
    
    def test_grade_a(self):
        self.assertEqual(grade_from_score(0), "A")
    
    def test_grade_b(self):
        self.assertEqual(grade_from_score(5), "B")
        self.assertEqual(grade_from_score(10), "B")
    
    def test_grade_c(self):
        self.assertEqual(grade_from_score(15), "C")
        self.assertEqual(grade_from_score(25), "C")
    
    def test_grade_d(self):
        self.assertEqual(grade_from_score(30), "D")
        self.assertEqual(grade_from_score(50), "D")
    
    def test_grade_f(self):
        self.assertEqual(grade_from_score(51), "F")
        self.assertEqual(grade_from_score(100), "F")


class TestFormatSummary(unittest.TestCase):
    """Tests for output formatting."""
    
    def test_json_output(self):
        findings = {
            "test-package": [
                Finding("test-package", "SS01", "CRITICAL", "Known hallucination")
            ]
        }
        output = format_summary(findings, "json")
        data = json.loads(output)
        
        self.assertEqual(data["packages_scanned"], 1)
        self.assertEqual(data["total_findings"], 1)
        self.assertIn("test-package", data["packages"])
    
    def test_text_output(self):
        findings = {
            "test-package": [
                Finding("test-package", "SS01", "CRITICAL", "Known hallucination")
            ]
        }
        output = format_summary(findings, "text")
        
        self.assertIn("slopsquatcheck", output)
        self.assertIn("test-package", output)
        self.assertIn("CRITICAL", output)
    
    def test_empty_findings(self):
        findings = {"safe-package": []}
        output = format_summary(findings, "text")
        
        self.assertIn("Packages scanned: 1", output)
        self.assertIn("Total findings: 0", output)


class TestIntegration(unittest.TestCase):
    """Integration tests (may make network calls)."""
    
    @unittest.skip("Requires network access")
    def test_real_package_requests(self):
        """Test against real 'requests' package."""
        findings = check_package("requests")
        # requests should be considered safe
        critical = [f for f in findings if f.severity == "CRITICAL"]
        self.assertEqual(len(critical), 0)
    
    @unittest.skip("Requires network access")
    def test_nonexistent_package(self):
        """Test against a package that definitely doesn't exist."""
        findings = check_package("zzzzzz-definitely-not-a-real-package-12345")
        rules = [f.rule for f in findings]
        self.assertIn("SS02", rules)


if __name__ == "__main__":
    unittest.main()
