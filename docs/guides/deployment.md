<h1 align="center">Deployment guide</h1>

This guide covers installing, checking, and removing the Security Hub prototype from the delivery package.

> **In short:** the lab package can be built and installed. It is not ready for a live 5G network, and it needs no GPU.
>
> **Deploy in a lab only.** The [scope page](../project/scope.md) lists what is missing for a real deployment. The package contains command-line tools that work on synthetic data. It installs no background service and does not connect to a 5G Core. One demo starts a Hub service that only this computer can reach. Do not use it to admit, block, or quarantine real devices.

## What gets deployed

| Component | Runs as | Needs network access |
| --- | --- | --- |
| Telemetry baseline training | `security-hub-train-baseline` | No |
| Telemetry scoring | `security-hub-score-telemetry` | No |
| Bit-flip packet simulation | `security-hub-run-ota` | No |
| Simulation model training | `security-hub-train-ota-baseline` | No |
| Repository verification (needs a git checkout) | `security-hub-verify-repo` | No |
| Hub demo: quarantine and on-device agents | `examples/demos/run_hub_demo.py` | No |
| Hub service demo (optional) | `examples/demos/run_hub_service_demo.py` | Only during installation |
| Satellite handover demo | `examples/demos/run_ntn_demo.py` | No |
| Zero trust between network functions demo | `examples/demos/run_zero_trust_sba_demo.py` | No |
| AI domain demo: agents that want to change the network | `examples/demos/run_ai_domain_demo.py` | No |
| Voice demo: calls, attacks, and an emergency call | `examples/demos/run_voice_demo.py` | No |
| Whole Hub demo: calls, agents, incidents, and an emergency call without the Hub (optional) | `examples/demos/run_whole_hub_demo.py` | Only during installation |
| NRF, UDM, and proxy in C++ (optional, [built by you](../../native/README.md)) | `sba-native` | Yes, it accepts connections; by default only from this computer |
| Signaling demo: every message between Hub, RAN, and core (optional, `sba` extra) | `examples/demos/run_signaling_demo.py` | Only during installation |
| Agents demo: from telemetry to a decision by a person | `examples/demos/run_agents_demo.py` | No |
| Device clearance demo (optional) | `examples/demos/run_clearance_demo.py` | Only during installation |

## Is it ready?

| Question | Answer |
| --- | --- |
| Can the package be built? | Yes: a Python wheel, a source archive, a ZIP with checksums, and a container image. CI builds and tests them. |
| Can the C++ programs be built? | Yes, from source with CMake. They are not part of the wheel or the image, and there is no ready-made package. |
| Can it run in a lab? | Yes, on one computer with Linux or macOS |
| Can it protect a live 5G network? | No. The [scope page](../project/scope.md#are-the-interfaces-telco-grade) lists the gaps. |
| Does it run on a GPU? | No. No part uses one, and none needs one. |

**Why no GPU?** The models are medians and sums, not neural networks. One processor core judges about 76,000 telemetry events in a second, and training on 120,960 events takes 2 seconds ([measurements](../evidence/measurements.md#training)). The checks of requests spend their time on signatures and network connections. A GPU becomes useful only if a later version uses a large neural network or a language model.

## Requirements

- **Direct install:** Linux or macOS with Python 3.10 or later, including the `venv` module. For Windows, follow the manual steps in the [delivery guide](../../DELIVERY.md).
- **Container install:** Docker or a compatible tool, with access to the `python:3.15-slim` base image.

## Option A: direct install

Extract the ZIP, open a terminal in its root, and run:

```sh
sh deploy/install.sh
. .venv/bin/activate
```

The script verifies the checksums, creates `.venv`, installs the package without using the network, and runs smoke tests. It stops at the first failure.

| To do this | Run |
| --- | --- |
| Install somewhere else | `sh deploy/install.sh /path/to/environment` |
| Choose a Python version | `PYTHON=python3.12 sh deploy/install.sh` |
| Add the device clearance and Hub service demos | `sh deploy/install.sh --with-clearance-demo` |

These demos download `cryptography`, `river`, and their dependencies from the configured Python package index.

## Option B: container

To use the published image, replace `security-hub:0.2.3` below with `ghcr.io/rajibdash/security-hub:0.2.3` and skip the build. It supports Intel/AMD (`amd64`) and 64-bit ARM (`arm64`), and Docker picks the right one. Version 0.2.0 supports Intel/AMD only.

To build it yourself, work from the root of the extracted package. The image needs the `packages/` folder, which a repository checkout does not have.

```sh
docker build -f deploy/Dockerfile -t security-hub:0.2.3 .
docker run --rm --network none --read-only --cap-drop ALL \
  -v security-hub-data:/data security-hub:0.2.3
```

The container runs as an unprivileged user. Reports are kept in the `security-hub-data` volume. To run another tool, add its command after the image name. The image does not include the clearance demo's extra packages.

## Check the deployment

The simulation prints one JSON result. With the included scenario, expect:

| Field | Expected value |
| --- | --- |
| `state` | `COMPLETED` |
| `metrics.submitted_packets` | `100` |
| `metrics.accepted_modified_packets` | `49` |
| `advisory_assessment.anomaly` | `true`, because the receiver accepted altered packets |
| `advisory_assessment.executable` | `false` |

### Exit status

| Status | Meaning |
| --- | --- |
| `0` | The command finished |
| `1` | The simulation failed or its event export failed, or the verification found a problem |
| `2` | The input or an argument was not usable; the reason is on one line |
| `130` | The simulation was stopped with Ctrl+C; its record is saved as `CANCELLED` |

## Operate it safely

- **Output:** a direct run writes reports to `artifacts/ota` in the current directory. Nothing deletes old reports, so set your own retention period.
- **Run names:** a run never replaces an existing report. Choose a new `--run-id` or leave it out.
- **Keys:** `--demo-context` uses fixed, public keys. For other lab runs, pass lab-only keys with `--context-file` and restrict who can read that file.
- **Data:** do not load subscriber data, credentials, or live network telemetry.
- **Hub service:** the Hub must run for devices to keep their access. Without it, a cleared device's socket filter locks within about five seconds. Do not use this for emergency communication.
- **Slice watchdog:** run a `SliceWatchdog` behind its own `HubServer` on a host that the Hub's administrators do not control, with a certificate for the role `watchdog`. Give the Hub `QuarantineController(slices=RemoteSlices(HubClient(..., server_role="watchdog", timeout_s=2)))`. It then withdraws every slice about 15 seconds after the Hub stops renewing it. The core adapter behind it must accept calls from several threads. `scripts/measure/measure_outage.py` shows an example. Call its `close` when the server has stopped.
- **Second watchdog:** to survive the loss of one watchdog host, run two on different hosts and pass `slices=SeveralWatchdogs([RemoteSlices(...), RemoteSlices(...)])`. Give both the same core adapter. A watchdog that loses its connection to the Hub withdraws all slices, even if the other still hears the Hub.
- **Changing devices:** call `HubService.enroll(allowed_slices, agent_devices)` to replace the lists while the Hub runs. Pass the complete lists each time. Cleared devices that the change affects return to quarantine.
- **Server roles:** a `HubClient` accepts only a server whose certificate states the role `hub`. For a witness or a watchdog, pass `server_role="witness"` or `"watchdog"`.
- **A frozen Hub:** a Hub that hangs keeps its lock, so the standby cannot take over. Let a supervisor kill a Hub that stops answering. Access ends in the meantime all the same.
- **Signaling with the core:** build a `CoreSignaling` with the Hub's own certificate, the operator's list of gNBs, and one connection to each AMF, SMF, and NWDAF. Give `ConnectedHub(hub, signaling)` to the `HubServer`. The NSSAAF needs the address and port of the Hub's RADIUS server, and a certificate for the role `NSSAAF`. An operator sees under `/v1/signaling` which functions do not answer.
- **Standby:** let your start-up code take an `ActiveLock` before it opens the audit log and the device states. A second Hub on the same host then waits until the first one stops. Give clients its address with `HubClient(standby=...)`. After a takeover, monitors and the network have to report again, and devices have to show fresh evidence. `scripts/measure/measure_hub.py` shows an example. The lock is released when the process ends, or by calling `release`.
- **Several Hubs:** to survive the loss of a Hub host, run three `LogKeeper` programs and at least two `ClusterHub` programs, each on its own host. The [design page](../design/several-hubs.md#6-how-to-run-it) has the steps, and says how to replace a keeper. Use this instead of the standby and its lock. It has only been tested on one computer.
- **Stolen device key:** start the Hub with a revocation list, even an empty one, because it cannot load one later otherwise. When a key is stolen, revoke the certificate, copy the new revocation list to the Hub, call `load_revocations`, and block the device as an operator (`/v1/block`). Renew the list before it expires, after 24 hours by default; an expired list makes the Hub refuse everyone. The separate clearance gateway does not read the list; call its `revoke_device`.
- **Origin:** checksums detect damaged files but do not prove who made the package. Get the ZIP from a trusted source. `BUILD_INFO.json` records the version and source commit.

## Upgrade, roll back, and remove

- **Upgrade:** extract the new package into a new folder and install it there. Keep the old folder until the checks pass.
- **Roll back:** activate the environment in the old folder.
- **Remove:** save any reports you need, then delete the extracted folder. For containers, run `docker image rm security-hub:0.2.3` and `docker volume rm security-hub-data`. Removing the volume deletes its reports.

## Before any production use

A production deployment needs work that this package does not include: supported integration with network functions, managed keys and identities, high availability, monitoring, validation on representative data, and an independent security review. The [conclusion](../project/conclusion.md#recommended-next-steps) lists the recommended order.
