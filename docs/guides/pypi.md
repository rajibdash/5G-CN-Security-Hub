# Security Hub for 5G Core networks

Defensive, human-reviewed AI agents, anomaly detection, and an isolated packet simulation for a proposed 5G Security Hub.

> **Research prototype.** Do not use it to protect a live network. It does not connect to a live 5G Core, and its example data is synthetic.

## Install

Python 3.10 or later is required. The base package has no other dependencies.

```sh
python -m pip install security-hub-ai
```

The device clearance and Hub service modules need two more packages:

```sh
python -m pip install 'security-hub-ai[clearance]'
```

The services between network functions (HTTP/2, tokens, and a watching proxy) need the `sba` extra:

```sh
python -m pip install 'security-hub-ai[sba]'
```

## Commands

| Command | What it does |
| --- | --- |
| `security-hub-run-ota` | Runs a simulated attack on radio packets and reports what the receiver accepted |
| `security-hub-train-baseline` | Learns normal behavior from telemetry |
| `security-hub-score-telemetry` | Scores telemetry against that baseline |
| `security-hub-train-ota-baseline` | Trains the simulation's anomaly model again |
| `security-hub-verify-repo` | Checks a copy of the project's repository |

Add `--help` to any command to see its options. Example input files are in the [examples folder](https://github.com/rajibdash/5G-CN-Security-Hub/tree/main/examples).

## Learn more

- [Project overview](https://github.com/rajibdash/5G-CN-Security-Hub#readme)
- [Poster: the design on one page](https://github.com/rajibdash/5G-CN-Security-Hub/blob/main/docs/poster/poster.md)
- [AI agent and model guide](https://github.com/rajibdash/5G-CN-Security-Hub/blob/main/docs/guides/ai-agents.md)
- [Deployment guide](https://github.com/rajibdash/5G-CN-Security-Hub/blob/main/docs/guides/deployment.md)
- [What the design covers, and who can use it](https://github.com/rajibdash/5G-CN-Security-Hub/blob/main/docs/project/scope.md)
- [What is done and what is not yet](https://github.com/rajibdash/5G-CN-Security-Hub/blob/main/docs/project/status.md)
- [Changelog](https://github.com/rajibdash/5G-CN-Security-Hub/blob/main/CHANGELOG.md)
- [Report a security problem](https://github.com/rajibdash/5G-CN-Security-Hub/blob/main/SECURITY.md)

Author: Rajib Dash. License: [GPL-3.0-only](https://github.com/rajibdash/5G-CN-Security-Hub/blob/main/LICENSE).
