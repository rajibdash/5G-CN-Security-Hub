# AGENTS.md

Instructions for AI tools that work on this repository. People can start with the [README](README.md).

This is a research prototype of a Security Hub for 5G core networks. It is not a product, not compliant with 3GPP, and was never connected to a real core or radio. **Never write that it is.**

"Agents" in the [AI agents guide](docs/guides/ai-agents.md) are something else: the agents inside the project, and those that it controls.

## Where things are

| Path | Content |
| --- | --- |
| `src/security_hub/` | The Python package: `hub`, `agents`, `clearance`, `ml`, `simulation` |
| `native/` | The network functions and the gate in C++20. [native/README.md](native/README.md) maps each Python file to its C++ file |
| `bpf/` | Filters for the Linux kernel, in C |
| `tests/` | Tests, in the same folders as the package. `tests/native/` checks the C++ programs |
| `examples/` | `demos/` to run, and the `data/` they use |
| `external-models/` | Models for ProVerif, ns-3, and SGP4 |
| `docs/` | `project/` (scope, status), `design/`, `guides/`, `evidence/` (claims, measurements, plots), and `poster/` |
| `docs/design/security-hub-design.md` | The main design: interfaces H1 to H11, layers, messages, agents |
| `docs/project/status.md` | What is done, partly done, and missing, each with an ID |
| `validators.toml` | Each claim with the check that proves it |

## Commands

```sh
python -m pip install -e '.[clearance,sba]'
python -m unittest discover -s tests          # All tests. Without an extra, its tests are skipped
python scripts/check.py                       # Everything below and above, side by side, with a list of skipped tests
python scripts/data/validate_claims.py        # Every claim, offline, in seconds (Python 3.11 or later)
security-hub-verify-repo                      # Secrets, unsafe calls, links, author lines
ruff check . && pyright                       # Style and types
```

`native/README.md` explains the C++ build. Without the built program, the tests of the C++ version are skipped, so read the number of skipped tests before you call a run complete.

## Rules

1. **Refuse when in doubt.** A missing answer, an unknown state, or a failed audit record means no access. The only exception is an emergency call.
2. **Record first, then act.** A decision goes to the audit log before anyone learns of it.
3. **AI advises, a person decides.** No result of an agent of the Hub may be executable.
4. **The Hub sends no command to the RAN.** It acts through the core.
5. **No invented facts.** Name the clause of a 3GPP or IETF document only after reading it. Interfaces of this project are called that.
6. **No real data.** Use synthetic subscribers, keys, and telemetry only.
7. The base package has no dependencies. New ones belong in an extra. Only the modules listed in `src/security_hub/agents/repository.py` may use the network.

## When you change something

- Add a test that fails without the change, and tests for wrong input.
- Each code file starts with its author and a description. Each function in `src/` has a docstring.
- A new file needs a line in the README tree. A new document also needs one in `docs/README.md`, and a new Python file of the Hub one in `native/README.md`.
- After a change in `docs/diagrams/`, run `scripts/release/render_diagrams.py`.
- A new number in `docs/evidence/measurements.md` needs an entry in `validators.toml`.
- Write documents in short, plain sentences, and add a line to `CHANGELOG.md`.
- Report a vulnerability as described in [SECURITY.md](SECURITY.md), not in an issue.
