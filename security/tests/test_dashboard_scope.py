#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2026 THALES
#
# SPDX-License-Identifier: MIT

"""Regression tests for the dashboard's analysis-coverage indicator."""
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import generate_dashboard as dashboard  # noqa: E402


class DashboardScopeTest(unittest.TestCase):
    def test_sbom_scope_and_coverage_are_embedded_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "project" / "20261203-120000"
            report = {
                "failed": False,
                "blocking": 0,
                "would_block": 0,
                "existing": 0,
                "by_severity": {},
                "by_category": {},
                "licenses": {},
                "license_components": [
                    {"name": "allowed", "version": "1", "licenses": ["MIT"], "verdict": "allow"},
                ],
                "findings": [],
                "analysis_input": "sbom",
                "coverage_gaps": [
                    {"tool": "grype", "reason": "<scanner unavailable>"},
                    {"tool": "semgrep", "reason": "<source unavailable>"},
                ],
            }
            html = dashboard.build_html(
                [{"dir": run_dir, "name": "project", "timestamp": datetime(2026, 12, 3, 12),
                  "data": report}], Path(tmp), "project")
        self.assertIn("Analysis coverage", html)
        self.assertIn("Dependency manifests (OSV-Scanner)", html)
        self.assertIn("The supplied CycloneDX SBOM was accepted as the analysis input.", html)
        self.assertIn("coverage-na", html)
        self.assertIn("coverage-failed", html)
        self.assertIn('if (c.verdict === "allow") return "allow";', html)
        self.assertIn('allow: "Allowed"', html)
        self.assertIn("not applicable: an existing SBOM has no source manifests to scan.", html)
        self.assertIn("\\u003cscanner unavailable>", html)
        self.assertIn("\\u003csource unavailable>", html)
        self.assertIn('id="coverage-steps"', html)
        self.assertLess(html.index('id="kpi-row"'), html.index('id="analysis-coverage"'))
        self.assertIn("chart-empty-text", html)
        self.assertNotIn("svgEl.outerHTML", html)
        self.assertIn('currentTab = "all";\n    clearFilter();', html)


if __name__ == "__main__":
    unittest.main()
