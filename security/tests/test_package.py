#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2026 THALES
#
# SPDX-License-Identifier: MIT

"""The `oss-analyzer` command (pyproject.toml, oss_analyzer/cli.py): the
package metadata kept in step with the rest of the repository, and the
command's dispatch to the scripts. The installs themselves (uvx, pipx run)
are the CI's test:package job."""
import io
import re
import sys
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from oss_analyzer import cli  # noqa: E402

PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


class PackageMetadataTest(unittest.TestCase):
    def test_version_is_the_latest_released_one(self):
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        latest = re.search(r"^## (\d+\.\d+\.\d+)\s*$", changelog, re.M).group(1)
        self.assertEqual(PYPROJECT["project"]["version"], latest,
                         "bump pyproject.toml's version with the CHANGELOG heading")

    def test_dependencies_match_the_scripts_requirements(self):
        requirements = (ROOT / "security" / "scripts" / "requirements.txt").read_text(encoding="utf-8")
        for dependency in PYPROJECT["project"]["dependencies"]:
            self.assertIn(dependency, requirements.splitlines())

    def test_wheel_ships_the_default_settings_of_the_image(self):
        # The Dockerfile's defaults are the settings the scripts read.
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        image = set(re.findall(r"\bsecurity/(policy-[\w.-]+)", dockerfile))
        included = PYPROJECT["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
        wheel = {Path(src).name for src in included if Path(src).name.startswith("policy-")}
        self.assertTrue(image)
        self.assertEqual(wheel, image)
        for src, dest in included.items():
            self.assertTrue((ROOT / src).exists(), src)
            self.assertEqual(dest, f"oss_analyzer/{src}")

    def test_entry_point(self):
        self.assertEqual(PYPROJECT["project"]["scripts"], {"oss-analyzer": "oss_analyzer.cli:main"})


class CliTest(unittest.TestCase):
    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_security_dir_from_a_clone(self):
        self.assertEqual(cli.security_dir(), ROOT / "security")

    def test_help_and_errors(self):
        code, out, _ = self.run_main("--help")
        self.assertEqual(code, 0)
        self.assertIn("archive", out)
        self.assertIn("sbom", out)
        self.assertEqual(self.run_main()[0], 2)
        code, _, err = self.run_main("scan")
        self.assertEqual(code, 2)
        self.assertIn("unknown command", err)
        self.assertEqual(self.run_main("--version")[0], 0)

    def test_dispatches_to_the_script(self):
        with mock.patch.object(cli, "find_bash", return_value="bash"), \
             mock.patch.object(cli.subprocess, "run") as run, \
             mock.patch.dict(cli.os.environ, {}, clear=True):
            run.return_value.returncode = 1
            code = cli.main(["archive", "--no-dashboard", "project.zip"])
        self.assertEqual(code, 1)
        argv, env = run.call_args.args[0], run.call_args.kwargs["env"]
        self.assertEqual(argv[0], "bash")
        self.assertEqual(argv[1], (ROOT / "security" / "scripts" / "analyze-archive.sh").as_posix())
        self.assertEqual(argv[2:], ["--no-dashboard", "project.zip"])
        self.assertEqual(env["OSA_REPORTS_ROOT"], str(Path.cwd() / "security-reports"))
        self.assertEqual(env["OSA_PYTHON"], Path(sys.executable).as_posix())
        self.assertEqual(env["OSA_PROG"], "oss-analyzer archive")

    def test_keeps_the_callers_settings(self):
        env = cli.build_env({"OSA_REPORTS_ROOT": "/reports", "OSA_PYTHON": "/py"}, "sbom")
        self.assertEqual((env["OSA_REPORTS_ROOT"], env["OSA_PYTHON"]), ("/reports", "/py"))

    def test_command_help_is_a_success(self):
        with mock.patch.object(cli, "find_bash", return_value="bash"), \
             mock.patch.object(cli.subprocess, "run") as run:
            run.return_value.returncode = 2   # the script's usage exit
            code = cli.main(["sbom", "--help"])
        self.assertEqual(code, 0)
        self.assertEqual(run.call_args.args[0][2:], [])

    def test_missing_bash(self):
        with mock.patch.object(cli, "find_bash", side_effect=FileNotFoundError("bash is required")):
            code, _, err = self.run_main("sbom", "x.json")
        self.assertEqual(code, 1)
        self.assertIn("bash is required", err)


if __name__ == "__main__":
    unittest.main()
