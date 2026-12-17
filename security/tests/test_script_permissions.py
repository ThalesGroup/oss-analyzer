#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2026 THALES
#
# SPDX-License-Identifier: MIT

"""The shell scripts are run directly (`security/scripts/analyze-archive.sh
...`, as the README shows): they must be committed with the executable bit,
which a checkout on Linux or macOS restores. Windows has no such bit."""
import os
import unittest
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parents[2] / "security" / "scripts"


@unittest.skipIf(os.name == "nt", "no executable bit on Windows")
class ScriptPermissionsTest(unittest.TestCase):
    def test_shell_scripts_are_executable(self):
        scripts = sorted(SCRIPTS.glob("*.sh"))
        self.assertTrue(scripts, f"no shell script found in {SCRIPTS}")
        not_executable = [s.name for s in scripts if not os.access(s, os.X_OK)]
        self.assertEqual(not_executable, [],
                         "commit them with `git update-index --chmod=+x <file>`")


if __name__ == "__main__":
    unittest.main()
