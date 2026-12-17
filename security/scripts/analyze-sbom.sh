#!/usr/bin/env bash

# SPDX-FileCopyrightText: 2026 THALES
#
# SPDX-License-Identifier: MIT

# Analyzes an existing CycloneDX JSON SBOM. Source-based controls are recorded
# as out of scope; Grype and the license policy remain required.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECURITY_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$SECURITY_DIR/.." && pwd)"

GRYPE_IMAGE="${GRYPE_IMAGE:-anchore/grype:v0.119.0}"
# Optional CA bundle used by Grype when downloading its vulnerability database.
# For Docker fallback, the host file is mounted at a stable in-container path.
GRYPE_DB_CA_CERT="${GRYPE_DB_CA_CERT:-}"
# Optional persistent Grype database cache. Docker needs an explicit mount.
GRYPE_DB_CACHE_DIR="${GRYPE_DB_CACHE_DIR:-}"
# Docker does not inherit host environment variables without an explicit -e.
GRYPE_CHECK_FOR_APP_UPDATE="${GRYPE_CHECK_FOR_APP_UPDATE:-true}"

GENERATE_DASHBOARD=1
GENERATE_PROJECT_DASHBOARD=1
while true; do
  case "${1:-}" in
    --no-dashboard) GENERATE_DASHBOARD=0; shift ;;
    --no-project-dashboard) GENERATE_PROJECT_DASHBOARD=0; shift ;;
    *) break ;;
  esac
done

INPUT="${1:-}"
# OSA_REPORTS_ROOT: set by the `oss-analyzer` command (see analyze-archive.sh).
REPORTS_ROOT="${2:-${OSA_REPORTS_ROOT:-$REPO_ROOT/security-reports}}"
if [ -z "$INPUT" ]; then
  echo "Usage: ${OSA_PROG:-$0} [--no-dashboard] [--no-project-dashboard] <sbom.cdx.json> [reports-root-folder]" >&2
  exit 2
fi
if [ ! -f "$INPUT" ] || [ ! -r "$INPUT" ]; then
  echo "SBOM must be a readable regular file: $INPUT" >&2
  exit 2
fi
GRYPE_DOCKER_CERT_ARGS=()
if [ -n "$GRYPE_DB_CA_CERT" ]; then
  if [ ! -f "$GRYPE_DB_CA_CERT" ] || [ ! -r "$GRYPE_DB_CA_CERT" ]; then
    echo "GRYPE_DB_CA_CERT must be a readable regular file: $GRYPE_DB_CA_CERT" >&2
    exit 2
  fi
  GRYPE_DB_CA_CERT="$(cd "$(dirname "$GRYPE_DB_CA_CERT")" && pwd)/$(basename "$GRYPE_DB_CA_CERT")"
  GRYPE_DOCKER_CERT_PATH="/grype-ca/$(basename "$GRYPE_DB_CA_CERT")"
  GRYPE_DOCKER_CERT_ARGS=(-v "$GRYPE_DB_CA_CERT:$GRYPE_DOCKER_CERT_PATH:ro" -e "GRYPE_DB_CA_CERT=$GRYPE_DOCKER_CERT_PATH")
fi
GRYPE_DOCKER_CACHE_ARGS=()
if [ -n "$GRYPE_DB_CACHE_DIR" ]; then
  if [ -e "$GRYPE_DB_CACHE_DIR" ] && [ ! -d "$GRYPE_DB_CACHE_DIR" ]; then
    echo "GRYPE_DB_CACHE_DIR must be a directory: $GRYPE_DB_CACHE_DIR" >&2
    exit 2
  fi
  mkdir -p "$GRYPE_DB_CACHE_DIR"
  GRYPE_DB_CACHE_DIR="$(cd "$GRYPE_DB_CACHE_DIR" && pwd)"
  GRYPE_DOCKER_CACHE_ARGS=(-v "$GRYPE_DB_CACHE_DIR:/grype-db" -e "GRYPE_DB_CACHE_DIR=/grype-db")
fi
# Keep JSON parsing and scanner input bounded when this command receives an
# SBOM from an external delivery.
if [ "$(wc -c < "$INPUT")" -gt 209715200 ]; then
  echo "SBOM exceeds the 200 MiB input limit: $INPUT" >&2
  exit 2
fi

# OSA_PYTHON: set by the `oss-analyzer` command (see analyze-archive.sh).
PY="${OSA_PYTHON:-}"
if [ -n "$PY" ]; then
  :
elif command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then
  PY=python3
elif command -v python >/dev/null 2>&1 && python --version >/dev/null 2>&1; then
  PY=python
else
  echo "Python is required for SBOM validation and the policy gate." >&2
  exit 1
fi

SBOM="$(cd "$(dirname "$INPUT")" && pwd)/$(basename "$INPUT")"
"$PY" - "$SBOM" <<'PY'
import json
import sys
from pathlib import Path

try:
    document = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
    print(f"Invalid JSON SBOM: {exc}", file=sys.stderr)
    raise SystemExit(2)
if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX" or not document.get("specVersion"):
    print("SBOM must be a CycloneDX JSON object with bomFormat and specVersion.", file=sys.stderr)
    raise SystemExit(2)
PY

project_name="$(basename "$SBOM")"
project_name="${project_name%.cdx.json}"
project_name="${project_name%.json}"
project_name="$(printf '%s' "$project_name" | sed 's/[^A-Za-z0-9_.-]/_/g')"
[ -n "$project_name" ] || project_name="sbom"
run_id="$(date +%Y%m%d-%H%M%S)"
OUTPUT_DIR="$REPORTS_ROOT/$project_name/$run_id"
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"

note_gap() {
  COVERAGE_GAPS+=("$1"$'\t'"$2")
}
check_output() {
  [ -s "$2" ] || note_gap "$1" "no $(basename "$2") produced (tool skipped or failed) - its findings are absent from this report."
}

COVERAGE_GAPS=()
echo "==> Reports for this run archived in: $OUTPUT_DIR"
echo "==> Analyzing CycloneDX SBOM: $SBOM"
echo "==> [1/3] SCA - Grype"
if command -v grype >/dev/null 2>&1; then
  grype "sbom:$SBOM" -o json --file "$OUTPUT_DIR/grype.json" || true
  grype "sbom:$SBOM" -o table || true
elif command -v docker >/dev/null 2>&1; then
  SBOM_DIR="$(dirname "$SBOM")"
  SBOM_FILE="$(basename "$SBOM")"
  docker run --rm -v "$SBOM_DIR:/sbom:ro" -v "$OUTPUT_DIR:/out" "${GRYPE_DOCKER_CERT_ARGS[@]}" "${GRYPE_DOCKER_CACHE_ARGS[@]}" \
    -e "GRYPE_CHECK_FOR_APP_UPDATE=$GRYPE_CHECK_FOR_APP_UPDATE" "$GRYPE_IMAGE" \
    "sbom:/sbom/$SBOM_FILE" -o json --file /out/grype.json || true
else
  note_gap "grype" "Grype unavailable (install it or Docker) - dependency vulnerabilities were not scanned."
fi
check_output "grype" "$OUTPUT_DIR/grype.json"

echo "==> [2/3] Policy - licenses"
"$PY" -c "import yaml" 2>/dev/null || "$PY" -m pip install --quiet pyyaml
"$PY" "$SECURITY_DIR/scripts/license_gate.py" \
  --sbom "$SBOM" --policy "$SECURITY_DIR/policy-global.yml" --output-dir "$OUTPUT_DIR" || true
check_output "licenses" "$OUTPUT_DIR/licenses.json"

# These scans require sources, manifests, repository history, or an image.
note_gap "osv-scanner" "not applicable: an existing SBOM has no source manifests to scan."
note_gap "semgrep" "not applicable: source code was not provided."
note_gap "gitleaks" "not applicable: source code and Git history were not provided."
note_gap "trivy-iac" "not applicable: infrastructure source files were not provided."
note_gap "trivy-image" "not applicable: no container image was provided."
note_gap "reuse" "not applicable: source files were not provided."

"$PY" -c 'import json, pathlib, sys
gaps = [dict(zip(("tool", "reason"), g.split("\t", 1))) for g in sys.argv[2:]]
pathlib.Path(sys.argv[1]).write_text(json.dumps(gaps, indent=2, ensure_ascii=False), encoding="utf-8")' \
  "$OUTPUT_DIR/coverage.json" "${COVERAGE_GAPS[@]}"

echo "==> [3/3] Policy - aggregation"
set +e
"$PY" "$SECURITY_DIR/scripts/aggregate_report.py" \
  --input-dir "$OUTPUT_DIR" --policy "$SECURITY_DIR/policy-global.yml" --output-dir "$OUTPUT_DIR" \
  --expect grype,licenses --analysis-input sbom
GATE_EXIT=$?
set -e

PROJECT_REPORTS="$REPORTS_ROOT/$project_name"
if [ "$GENERATE_DASHBOARD" -eq 1 ]; then
  if [ "$GENERATE_PROJECT_DASHBOARD" -eq 1 ]; then
    "$PY" "$SECURITY_DIR/scripts/generate_dashboard.py" \
      --reports-root "$PROJECT_REPORTS" --output "$PROJECT_REPORTS/dashboard-$project_name.html" || true
  fi
  "$PY" "$SECURITY_DIR/scripts/generate_dashboard.py" \
    --reports-root "$REPORTS_ROOT" --project "$project_name" || true
fi

echo "==> Reports written to: $OUTPUT_DIR"
exit "$GATE_EXIT"
