<!--
SPDX-FileCopyrightText: 2026 THALES

SPDX-License-Identifier: MIT
-->

# Notice

oss-analyzer, Copyright (c) 2026 THALES, is licensed under the
[MIT License](LICENSE).

It relies on the Open Source components below, each under its own
license. Their exact versions are pinned where they're used:
`security/scripts/requirements.txt` for the Python packages, the
`Dockerfile` for the base image, the component inputs of
`templates/analyze.yml` for the scanner images.

## Shipped in the oss-analyzer image

The image built from the `Dockerfile` holds the report scripts of
`security/scripts/` and these components:

| Component | License | Use |
|---|---|---|
| [Python](https://www.python.org/) (official `python:3.12-slim` image, on [Debian](https://www.debian.org/)) | PSF-2.0 (Debian packages: their own licenses) | Base image, runtime of the scripts |
| [PyYAML](https://github.com/yaml/pyyaml) | MIT | Reads the policy files |
| [jsonschema](https://github.com/python-jsonschema/jsonschema) | MIT | Tests only: validates the [GitLab](https://gitlab.com/gitlab-org/gitlab) reports against their schemas |
| [jsonschema-specifications](https://github.com/python-jsonschema/jsonschema-specifications) | MIT | Dependency of jsonschema |
| [referencing](https://github.com/python-jsonschema/referencing) | MIT | Dependency of jsonschema |
| [rpds-py](https://github.com/crate-py/rpds) | MIT | Dependency of referencing |
| [attrs](https://github.com/python-attrs/attrs) | MIT | Dependency of jsonschema |

## Run from their own images

The scanners aren't part of oss-analyzer: the CI/CD component, the GitHub
workflow and the local scripts run each one from its own unmodified
container image, as a separate program. oss-analyzer only reads their
reports.

| Component | License | Use |
|---|---|---|
| [Syft](https://github.com/anchore/syft) | Apache-2.0 | SBOM |
| [Grype](https://github.com/anchore/grype) | Apache-2.0 | Dependency vulnerabilities |
| [cdxgen](https://github.com/CycloneDX/cdxgen) | Apache-2.0 | Resolved dependency graph of Maven and Gradle projects |
| [CycloneDX CLI](https://github.com/CycloneDX/cyclonedx-cli) | Apache-2.0 | SBOM merge |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Apache-2.0 | Dependency vulnerabilities, second opinion |
| [Semgrep](https://github.com/semgrep/semgrep) (Community Edition) | LGPL-2.1 | Static analysis; its registry rules, downloaded at run time, are under the Semgrep Rules License |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | MIT | Secrets |
| [Trivy](https://github.com/aquasecurity/trivy) | Apache-2.0 | Dockerfiles, IaC, container images |
| [REUSE](https://github.com/fsfe/reuse-tool) | GPL-3.0-or-later | SPDX headers |
| [curl](https://github.com/curl/curl) | curl | Optional: uploads the SBOM to Dependency-Track |
| [Dependency-Track](https://github.com/DependencyTrack/dependency-track) | Apache-2.0 | Optional: receives the SBOM, when enabled |

## Build

| Component | License | Use |
|---|---|---|
| [Hatchling](https://github.com/pypa/hatch) | MIT | Builds the `oss-analyzer` command's package (`pyproject.toml`), not shipped |

## Data

| Component | License | Use |
|---|---|---|
| [GitLab security report schemas](https://gitlab.com/gitlab-org/security-products/security-report-schemas) | MIT | Copied in `security/tests/schemas/`, for the tests |
| [SPDX License List](https://github.com/spdx/license-list-data) | CC-BY-3.0 | Downloaded by the license catalog script, not shipped |
| [ScanCode LicenseDB](https://github.com/aboutcode-org/scancode-licensedb) | CC-BY-4.0 | Downloaded by the license catalog script, not shipped |

The text of the licenses of the files in this repository is in
`LICENSES/`.
