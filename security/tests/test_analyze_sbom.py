#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2026 THALES
#
# SPDX-License-Identifier: MIT

"""Input validation and Docker configuration tests for analyze-sbom.sh."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "security" / "scripts" / "analyze-sbom.sh"


class AnalyzeSbomTest(unittest.TestCase):
    def test_rejects_invalid_json_before_creating_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sbom = tmp_path / "invalid.cdx.json"
            reports = tmp_path / "reports"
            sbom.write_text("{not json", encoding="utf-8")
            result = subprocess.run(["bash", str(SCRIPT), str(sbom), str(reports)],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Invalid JSON SBOM", result.stderr)
            self.assertFalse(reports.exists())

    def test_rejects_non_cyclonedx_json_before_creating_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sbom = tmp_path / "not-cyclonedx.json"
            reports = tmp_path / "reports"
            sbom.write_text("{}", encoding="utf-8")
            result = subprocess.run(["bash", str(SCRIPT), str(sbom), str(reports)],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("must be a CycloneDX", result.stderr)
            self.assertFalse(reports.exists())

    def test_rejects_an_oversized_input_before_parsing(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sbom = tmp_path / "large.cdx.json"
            reports = tmp_path / "reports"
            # Sparse files keep this validation test small while exercising wc.
            with sbom.open("wb") as stream:
                stream.truncate(209715201)
            result = subprocess.run(["bash", str(SCRIPT), str(sbom), str(reports)],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2)
            self.assertIn("200 MiB", result.stderr)
            self.assertFalse(reports.exists())

    def test_mounts_optional_grype_database_configuration_in_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sbom = tmp_path / "sample.cdx.json"
            certificate = tmp_path / "ca.pem"
            cache_dir = tmp_path / "grype-db"
            docker_dir = tmp_path / "bin"
            docker_args = tmp_path / "docker-args.txt"
            sbom.write_text('{"bomFormat": "CycloneDX", "specVersion": "1.6"}', encoding="utf-8")
            certificate.write_text("test certificate", encoding="utf-8")
            docker_dir.mkdir()
            docker = docker_dir / "docker"
            python = docker_dir / "python3"
            docker.write_text(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$DOCKER_ARGS\"\nkill -TERM \"$PPID\"\n",
                encoding="utf-8",
            )
            docker.chmod(0o755)
            # CI runners can keep Python outside /usr/bin. Keep it reachable
            # without exposing a native Grype binary from the runner's PATH.
            python.symlink_to(sys.executable)
            environment = os.environ | {
                "DOCKER_ARGS": str(docker_args),
                "GRYPE_DB_CA_CERT": str(certificate),
                "GRYPE_DB_CACHE_DIR": str(cache_dir),
                "GRYPE_CHECK_FOR_APP_UPDATE": "false",
                "PATH": f"{docker_dir}:/usr/bin:/bin",
            }
            subprocess.run(["bash", str(SCRIPT), "--no-dashboard", str(sbom), str(tmp_path / "reports")],
                           env=environment, capture_output=True, text=True, check=False)
            self.assertTrue(docker_args.is_file())
            args = docker_args.read_text(encoding="utf-8")
            self.assertIn(f"{certificate}:/grype-ca/ca.pem:ro", args)
            self.assertIn("GRYPE_DB_CA_CERT=/grype-ca/ca.pem", args)
            self.assertTrue(cache_dir.is_dir())
            self.assertIn(f"{cache_dir}:/grype-db", args)
            self.assertIn("GRYPE_DB_CACHE_DIR=/grype-db", args)
            self.assertIn("GRYPE_CHECK_FOR_APP_UPDATE=false", args)


if __name__ == "__main__":
    unittest.main()
