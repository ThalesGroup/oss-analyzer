# SPDX-FileCopyrightText: 2026 THALES
#
# SPDX-License-Identifier: MIT

"""`oss-analyzer`: runs the local analysis scripts of security/scripts/.

Installed by `uvx`, `pipx run` or `pip install` (pyproject.toml), the
package carries a copy of security/ (scripts and default settings) under
oss_analyzer/security/; run from a clone, the command uses the clone's own
security/ folder. Either way it runs the same scripts as
`security/scripts/analyze-*.sh`, with two differences:

- reports go to ./security-reports in the current folder (OSA_REPORTS_ROOT),
  not next to the scripts, which may sit in a temporary environment;
- the scripts use this command's Python interpreter (OSA_PYTHON), the one
  that has PyYAML.

The scripts are bash: on Windows, Git Bash is required (WSL's bash.exe
can't read Windows paths).
"""
import os
import shutil
import subprocess
import sys
from importlib import metadata
from pathlib import Path

COMMANDS = {
    "archive": ("analyze-archive.sh", "analyze a project archive (.zip, .tar.gz) or folder"),
    "sbom": ("analyze-sbom.sh", "analyze an existing CycloneDX JSON SBOM"),
}

USAGE = """\
usage: oss-analyzer <command> [options] <input> [reports-root-folder]

Open Source code analysis (vulnerabilities, secrets, licenses), outside CI.

commands:
{commands}

  oss-analyzer <command> --help   the command's options
  oss-analyzer --version          the installed version

Reports go to ./security-reports unless reports-root-folder or
OSA_REPORTS_ROOT says otherwise. Needs bash, and Docker for the scanners
that aren't installed natively.
"""


def security_dir() -> Path:
    """The packaged copy of security/ when installed, else the clone's."""
    here = Path(__file__).resolve().parent
    for candidate in (here / "security", here.parent / "security"):
        if (candidate / "scripts" / "analyze-archive.sh").is_file():
            return candidate
    raise FileNotFoundError(f"security/scripts not found next to {here}")


def find_bash() -> str:
    """bash on Linux and macOS; Git Bash on Windows, never WSL's launcher."""
    if os.name != "nt":
        bash = shutil.which("bash")
        if not bash:
            raise FileNotFoundError("bash is required")
        return bash
    git = shutil.which("git")
    if git:
        # <Git>\cmd\git.exe or <Git>\bin\git.exe -> <Git>\bin\bash.exe
        candidate = Path(git).resolve().parent.parent / "bin" / "bash.exe"
        if candidate.is_file():
            return str(candidate)
    bash = shutil.which("bash")
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    if bash and Path(bash).resolve().parent != system32.resolve():
        return bash
    raise FileNotFoundError("Git Bash is required on Windows (https://git-scm.com/)")


def version() -> str:
    try:
        return metadata.version("oss-analyzer")
    except metadata.PackageNotFoundError:
        return "unknown (not installed)"


def build_env(base: dict, command: str) -> dict:
    env = dict(base)
    env.setdefault("OSA_REPORTS_ROOT", str(Path.cwd() / "security-reports"))
    # Forward slashes: Git Bash runs C:/.../python.exe, not C:\...\python.exe.
    env.setdefault("OSA_PYTHON", Path(sys.executable).as_posix())
    # The name the scripts' usage line shows, instead of their own path.
    env["OSA_PROG"] = f"oss-analyzer {command}"
    return env


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        width = max(map(len, COMMANDS))
        lines = "\n".join(f"  {name:<{width}}  {desc}" for name, (_, desc) in COMMANDS.items())
        print(USAGE.format(commands=lines))
        return 0 if args else 2
    if args[0] in ("-V", "--version"):
        print(f"oss-analyzer {version()}")
        return 0
    if args[0] not in COMMANDS:
        print(f"oss-analyzer: unknown command {args[0]!r} (archive, sbom, --help)", file=sys.stderr)
        return 2

    command, rest = args[0], args[1:]
    script = security_dir() / "scripts" / COMMANDS[command][0]
    # The scripts print their usage line, and exit 2, when called without input.
    wants_help = bool(rest) and rest[0] in ("-h", "--help")
    if wants_help:
        rest = []
    try:
        bash = find_bash()
    except FileNotFoundError as exc:
        print(f"oss-analyzer: {exc}", file=sys.stderr)
        return 1
    try:
        code = subprocess.run([bash, script.as_posix(), *rest],
                              env=build_env(os.environ, command)).returncode
    except KeyboardInterrupt:
        return 130
    return 0 if wants_help and code == 2 else code


if __name__ == "__main__":
    sys.exit(main())
