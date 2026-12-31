<h1 align="center">Customer delivery guide</h1>

This is a research design and isolated software prototype, **not a production
5G security product**, a 3GPP implementation, or evidence of compliance.
Assessments are advisory and require human review. The packet simulation is
not an RF, waveform, or live-network test. Do not use real subscriber data,
credentials, private keys, or sensitive network telemetry with the examples.
See `docs/guides/ai-agents.md` for the integration and safety boundaries.

## Contents

- `packages/`: Python wheel and source distribution.
- `bpf/`: socket filter for on-device agents and XDP filter between network functions, with their Linux tests.
- `native/`: source of the NRF, the UDM, and the proxy in C++. The package holds no compiled program; `native/README.md` explains the build. The tests and the benchmark are in the source distribution and the repository.
- `deploy/`: installer and container recipe; see `docs/guides/deployment.md`.
- `examples/`: synthetic input and the Hub, agents, AI domain, satellite handover, zero-trust, and device clearance demos.
- `external-models/`: the SGP4, ProVerif, and ns-3 checks of the satellite rules. The ns-3 program is licensed under GPL-2.0-only.
- `docs/` and `README.md`: design and usage documentation. Start with `docs/README.md`; `docs/project/scope.md` lists what is built and what is missing.
- `CHANGELOG.md`: changes in each version, including moved files.
- `BUILD_INFO.json`: package version and source commit.
- `SECURITY.md`: how to report a vulnerability.
- `LICENSE`: GNU GPL version 3, copyright © 2026 Rajib Dash; `SHA256SUMS`: checksums of the other files.

Third-party reference PDFs are not included. Links to `references/` in the
documentation therefore do not resolve within the ZIP; consult the
[repository](https://github.com/rajibdash/5G-CN-Security-Hub)
and obtain reference publications from their respective owners. Check rights
before redistributing any third-party materials.

## Install and run

Extract the ZIP and open a terminal in its root. Python 3.10 or later is
required. On Linux or macOS, `sh deploy/install.sh` verifies, installs, and
tests the package in one step. The [deployment guide](docs/guides/deployment.md)
also covers containers, upgrades, and removal.

To install by hand instead, use the commands below. They use a POSIX
shell; on Windows activate with `.venv\Scripts\activate` instead.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install packages/*.whl
security-hub-train-baseline examples/data/normal_telemetry.jsonl baseline-model.json
security-hub-score-telemetry baseline-model.json examples/data/mixed_telemetry.jsonl
python examples/demos/run_hub_demo.py
security-hub-run-ota examples/data/ota_packet_scenario.json --demo-context --no-pacing
```

The simulation writes local artifacts under `artifacts/ota`. The model
inside the wheel and the fixed demo keys are for the synthetic packet model only. The wheel
has no mandatory third-party runtime dependencies. The separate experimental
device agent and gateway modules require the optional `clearance` extra, and
the services between network functions the optional `sba` extra. Both need
network access to install their dependencies; they are not production security
controls.

On systems with `sha256sum`, verify the package files from the extracted root
with `sha256sum -c SHA256SUMS`. Checksums detect corruption but do not
authenticate the publisher.

## Rebuild

From a repository checkout, install the `build` package and run:

```sh
python -m pip install build
python scripts/release/build_delivery.py
```

The result is `dist/security-hub-delivery.zip`. CI builds and tests the ZIP
for every change.

## Release a version

1. Set the version in `pyproject.toml`, `deploy/Dockerfile`, `README.md`, and
   `docs/guides/deployment.md`.
2. Give the version a dated section in `CHANGELOG.md`, and merge to `main`.
3. Tag that commit and push the tag, for example
   `git tag -a v0.2.3 -m "Version 0.2.3"` and `git push origin v0.2.3`.

The release workflow then tests and builds that commit. It stops if the tag, the
package version, and the changelog do not agree. It publishes the packages on the
[releases page](https://github.com/rajibdash/5G-CN-Security-Hub/releases)
first. It then builds and tests the image on Intel/AMD and ARM machines, and publishes
both under one name in the GitHub container registry. If only the image jobs
fail, the release stays valid and those jobs can be run again alone.

The same applies to the job that uploads the Python package to PyPI. It is off
until the owner of the PyPI project has added this trusted publisher there:

| Field | Value |
| --- | --- |
| PyPI project name | `security-hub-ai` |
| Owner | `rajibdash` |
| Repository name | `5G-CN-Security-Hub` |
| Workflow name | `release.yml` |
| Environment name | `pypi` |

PyPI answers `invalid-publisher` if this entry is missing or a value differs. After
adding it, open the Release workflow on the Actions page, choose
**Run workflow**, and enter the version tag, for example `v0.2.3`. This uploads the
published files without building them again. To upload every later release by itself,
set the repository variable `PUBLISH_TO_PYPI` to `true` (Settings, Secrets and
variables, Actions, Variables).

A version on PyPI cannot be replaced. To correct one, release a new version.
