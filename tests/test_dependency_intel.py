import os
import tempfile
import unittest
from unittest.mock import patch

from llm_vuln_hunter import dependency_intel


class DependencyIntelTests(unittest.TestCase):
    def test_poetry_dependencies_keep_exact_versions(self):
        with tempfile.TemporaryDirectory() as project:
            path = os.path.join(project, "pyproject.toml")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(
                    "[tool.poetry.dependencies]\n"
                    'python = "^3.11"\n'
                    'flask = "2.2.0"\n'
                    'requests = ">=2.0"\n'
                )

            dependencies = dependency_intel._parse_pyproject(path)

            versions = {item["name"]: item["version"] for item in dependencies}
            self.assertEqual(versions["flask"], "2.2.0")
            self.assertIsNone(versions["requests"])

    def test_matches_exact_dependency_version_with_source_evidence(self):
        with tempfile.TemporaryDirectory() as project:
            requirements = os.path.join(project, "requirements.txt")
            source = os.path.join(project, "app.py")
            with open(requirements, "w", encoding="utf-8") as handle:
                handle.write("flask==2.2.0\nrequests>=2.0\n")
            with open(source, "w", encoding="utf-8") as handle:
                handle.write("from flask import Flask\n")

            osv_record = {
                "id": "GHSA-demo",
                "source": "OSV",
                "aliases": ["CVE-2099-0001"],
                "published": "2099-01-01T00:00:00Z",
                "last_modified": "2099-01-02T00:00:00Z",
                "summary": "Demo dependency issue",
                "description": "Demo details",
                "severity": "HIGH",
                "cwe": ["CWE-79"],
                "fixed_versions": ["2.2.1"],
                "affected_versions": ["2.2.0"],
                "references": ["https://example.invalid/advisory"],
            }
            with patch(
                "llm_vuln_hunter.dependency_intel.intel.query_osv",
                return_value=[osv_record],
            ) as query_osv, patch(
                "llm_vuln_hunter.dependency_intel.intel.fetch_kev_index",
                return_value={"CVE-2099-0001": {
                    "cveID": "CVE-2099-0001",
                    "dateAdded": "2099-01-03",
                    "requiredAction": "Upgrade the package",
                }},
            ):
                findings, stats = dependency_intel.scan_target(
                    project, timeout=5, log=lambda _message: None)

            query_osv.assert_called_once_with(
                "flask", "PyPI", version="2.2.0", timeout=5)
            self.assertEqual(stats["dependency_packages"], 2)
            self.assertEqual(stats["dependency_queried"], 1)
            self.assertEqual(stats["dependency_unresolved_versions"], 1)
            self.assertEqual(stats["dependency_vulnerabilities"], 1)
            result = next(iter(next(iter(findings.values()))))
            self.assertEqual(result["intel_id"], "CVE-2099-0001")
            self.assertEqual(result["installed_version"], "2.2.0")
            self.assertEqual(result["confidence"], "High")
            self.assertTrue(result["known_exploited"])
            self.assertTrue(result["usage_files"])

    def test_unobserved_transitive_dependency_is_skipped_by_default(self):
        with tempfile.TemporaryDirectory() as project:
            lockfile = os.path.join(project, "package-lock.json")
            with open(lockfile, "w", encoding="utf-8") as handle:
                handle.write(
                    '{"packages":{"node_modules/demo":{"version":"1.0.0"},'
                    '"node_modules/unused":{"version":"2.0.0"}}}'
                )
            source = os.path.join(project, "app.js")
            with open(source, "w", encoding="utf-8") as handle:
                handle.write("const demo = require('demo');\n")

            with patch(
                "llm_vuln_hunter.dependency_intel.intel.query_osv",
                return_value=[],
            ) as query_osv:
                _findings, stats = dependency_intel.scan_target(
                    project, include_kev=False, log=lambda _message: None)

            self.assertEqual(stats["dependency_queried"], 1)
            self.assertEqual(stats["dependency_skipped_unobserved"], 1)
            query_osv.assert_called_once_with(
                "demo", "npm", version="1.0.0", timeout=20)


if __name__ == "__main__":
    unittest.main()
