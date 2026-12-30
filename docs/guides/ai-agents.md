<h1 align="center">Security Hub AI agents and ML baseline</h1>

This package is a runnable, defensive reference implementation of the AI-infusion design in [`docs/design/6g-core-ai-infusion.md`](../design/6g-core-ai-infusion.md). It maps intent handling, placement, local inference, cross-NF analysis, governance, and translation to explicit Python components. It is a prototype, not a 3GPP implementation or production-ready control plane.

## Safety and integration boundary

- Agents produce anomaly assessments, placement decisions, and plans for operator review. `AgentPlan.executable` is always false; no module connects to a live 5G Core or applies a network change.
- The translator accepts only registered read-only telemetry query shapes. Integrations must enforce authorization again at the resource-owning gateway/NF.
- Governance consumes an already verified identity assertion. It does not check credentials itself. `GrantAuthority` signs, checks, and revokes lab grants; for key custody and workload identity, supply those through a trusted identity adapter.
- Do not use this package to process subscriber secrets, authentication vectors, private keys, raw prompts, or unrestricted subscriber identifiers.
- The included telemetry is synthetic. Train against authorized, representative, labeled-as-benign baseline windows, validate false-positive/negative behavior, and use operator-approved thresholds before operational evaluation.

## Layout

```text
src/security_hub/
  agents/       governance, grants, intent planning, placement, local inference, analysis,
                translation, simulation report assessment, repository verification
  clearance/    device agent, behavioral baseline, and core gateway (clearance extra)
  hub/          the Hub service, and one folder for each task:
    access/             attestation, policy, quarantine, and slices
    device/             on-device agents and the socket filter
    satellite/          checks of ground and satellite paths
    network_functions/  zero trust between network functions (sba extra for the services)
    audit/              audit log and its witness
  ml/           fixed telemetry features, robust baseline detectors, training and
                scoring CLIs, and the pretrained simulation model
  simulation/   isolated OTA packet-model simulation and its CLI
tests/          unit and safety-boundary tests
examples/       synthetic inputs and five demos
native/         the proxy and the token check in C++
```

## Train and use a baseline

Requires Python 3.10 or later. The baseline and OTA tools require no runtime third-party packages. The experimental `security_hub.clearance` modules require the optional `clearance` extra (`python -m pip install '.[clearance]'`).

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
security-hub-train-baseline examples/normal_telemetry.jsonl baseline-model.json
security-hub-score-telemetry baseline-model.json examples/mixed_telemetry.jsonl
```

The second command prints one result per event. `mixed_telemetry.jsonl` holds four normal events and four simulated attacks that were not used for training. `scripts/data/generate_telemetry.py` recreates both files.

Training needs at least 20 events. Each line holds one event with all six finite, non-negative metrics:

```json
{"event_id":"event-1","metrics":{"request_rate_per_s":110,"error_rate":0.008,"latency_ms":34,"auth_failures_per_min":0,"resource_utilization":0.42,"unique_peers_per_min":8}}
```

The detector uses per-feature medians and median absolute deviations, with a minimum spread for each metric, so that one failed login does not raise an alert. Its score is the largest robust z-score; the default alert threshold is 3.5. This is a transparent baseline, not a calibrated threat classifier. Evaluate it against representative benign and labeled anomalous data before relying on alerts. Model files are JSON rather than executable pickle artifacts.

Run tests with `python -m unittest discover -s tests`. Tests that need the `clearance` extra are skipped when it is not installed.

## Device clearance demo

With the `clearance` extra installed, run `python examples/run_clearance_demo.py`. It shows a trained edge agent obtaining clearance with a signed token, the gateway rejecting a tampered token, the agent refusing to sign for anomalous telemetry, and the gateway rejecting a validly signed token when the network observes an attack. An agent with fewer than 20 benign training samples never requests clearance.

The gateway limits each device to the slices it was registered for. It also requires the network's own trust score, because a compromised device can sign any score about itself; the lower of the two scores decides. In the demo, both scores use the same synthetic samples. A real deployment must measure the network score independently.

The first 20 training samples set a fixed reference, and later samples far from it are refused. Collect those first samples under controlled conditions.

## Hub demo: on-device agents and the PS domain

Run `python examples/run_hub_demo.py`. It needs no extra packages and shows how an agent on a device reaches the packet-switched (PS) domain:

1. The device starts in quarantine. The bootstrap agent keeps every other on-device agent locked.
2. The device presents good evidence and moves to production.
3. An approved agent with unchanged code and its own grant reaches the network named in that grant.
4. The gateway in front of the PS domain checks the device state and the grant again, because a compromised device could skip its own checks.
5. When the device loses trust, its agents lose access at the next connection attempt.

This demo models the decisions only and opens no sockets. The kernel side is a separate [eBPF filter](../../bpf/ps_domain_filter.bpf.c), which blocks an agent until the device is cleared and the network has allowed a connection of that agent. It stops connections that are already open when the clearance or the agent's grant ends. `BootstrapAgent` controls it through `bpftool`. Its `run` method asks the Hub every second and renews the filter. Without a renewal, the filter locks by itself after five seconds.

To test the filter, use a Linux computer with cgroup v2, `clang`, `bpftool`, and the `libbpf` headers. The test needs root and removes everything it adds:

```sh
sudo python3 bpf/test_filter.py
```

## Hub service demo

With the `clearance` extra installed, run `python examples/run_hub_service_demo.py`. It starts the Hub on your computer and uses mutual TLS, so each client proves its name and role with a certificate:

| Role | May do |
| --- | --- |
| `device` | Ask for admission, send evidence, and request a connection, for itself only |
| `monitor` | Report the trust and risk scores of a device |
| `network` | Report how a device is connected, for example after a handover to a satellite |
| `operator` | Block a device, or release a blocked device back to quarantine |
| `simulation` | Send simulation events |
| `issuer` | Revoke a grant |
| `service` | Ask whether a grant is revoked |

The Hub reads its limits from [`access_policy.json`](../../examples/access_policy.json). It checks signed attestation results and Ed25519 grants with public keys, so it cannot create either. If the audit log cannot be written, it refuses every request that needs a decision.

## Repository verification agents

From a repository checkout, run:

```sh
security-hub-verify-repo
```

Six read-only agents inspect the repository, print a JSON report, and exit with status 1 if they find a problem. CI runs them on every push.

| Agent | What it checks |
| --- | --- |
| `secret-scan` | Private keys and access tokens in tracked files |
| `code-safety` | Code that runs input as code, uses a shell, or reaches a network outside the Hub service and the HTTP/2 module |
| `purpose` | Agent output stays advisory, unverified devices are denied, and each protection mode behaves as documented |
| `model-integrity` | The packaged model loads and gives the right result on new simulator runs |
| `supply-chain` | Workflow permissions, pinned actions, container user, and runtime dependencies |
| `documentation` | Broken links and missing author lines |

These agents follow fixed rules, so the same input always gives the same result. For reviews that need judgment, `.claude/agents/` defines three AI reviewers for Claude Code: `security-reviewer`, `purpose-verifier`, and `model-reviewer`. They can only read files. A person starts them and decides what to do with their findings; CI does not run them.

## Are these AI agents?

Mostly not in the sense of a language model. The [scope page](../scope.md#the-ai-part) lists what each part may do.

- **Statistical models:** `RobustBaselineDetector`, `OtaSimulationDetector`, and `BehavioralBaseline` learn from data.
- **Fixed rules:** authorization, grants, placement, quarantine, and the verification agents. These decisions must be predictable, so they do not use a model.
- **Language models:** only the three reviewers in `.claude/agents/`. The Python package never calls one.

## Component map

This map covers the current components. The [status tracker](../status.md) lists what is partly built or missing.

| Agent Component | Purpose |
| --- | --- |
| `IntentCoordinatorAgent` | Authorize intent and create a non-executable plan. |
| `PlacementPolicy` | Select NF-local versus separate-subsystem processing from deadline, scope, context, and compute properties. |
| `LocalInferenceAgent` | Score one NF telemetry event using the trained baseline. |
| `NetworkAnalysisAgent` | Correlate local assessments across distinct NFs as advisory signals. |
| `GovernanceAgent` | Enforce a deterministic allowlist over verified identity, issuer, capability, and target inputs. |
| `AccessPathMonitor` | Check how a device is connected after a handover between ground and satellite networks. |
| `GrantAuthority` | Issue, narrow, verify, and revoke short-lived agent grants. |
| `BootstrapAgent` | Keep other on-device agents locked until the device is cleared and the network has allowed their connection. |
| `PsDomainGateway` | Decide again, on the network side, whether an on-device agent may reach the PS domain. |
| `AccessPolicy`, `QuarantineController` | Decide whether a device is allowed, held, or refused, and track its state. |
| `AttestationPolicy` | Verify that a signed attestation result is for this device, request, and software. |
| `HubService` | Run these decisions as a lab service over mutual TLS. |
| `LabNrf`, `LabProducer`, `LabScp` | Give a network function a token, check each request, and forward requests while counting them. |
| `NfTrustController` | Decide when a network function is isolated, within the operator's limits. |
| `AgentRegistry` | Find agents by the capabilities that their grant proves. |
| `TrustMonitor` | Turn telemetry measured by the network into trust and risk scores. |
| `AuditLog` | Record decisions so that later changes can be detected. |
| `AuditWitness` | Keep the newest audit hash on another host, so that the Hub's host cannot rewrite its history. |
| `SliceControl`, `LabCore` | Define how a decision changes the allowed slice, with a lab model of the core. |
| `CapabilityTranslatorAgent` | Map approved read-only monitoring capabilities to fixed request schemas. |
| `RobustBaselineDetector` | Train, persist, load, and score the ML baseline without unsafe pickle loading. |
| `OtaSimulationAnalysisAgent` | Assess a completed simulation report with the validated model. |
| `BehavioralBaseline` (clearance extra) | Learn normal device telemetry, refuse corrupt, incomplete, or drifting samples, and score trust. |
| `RANSecurityAIAgent` (clearance extra) | Sign a clearance token only when the device's own trust score is high enough. |
| `FiveGCoreAIDomainGateway` (clearance extra) | Check clearance tokens, allowed slices, and both trust scores. |

Use the model lifecycle and NF authority rules in the design note: an inference result is only an input for the responsible NF/operator, which retains decision and execution authority.

## OTA packet-model simulation

The OTA implementation is an isolated, socket-free `packet_model` that follows
[`docs/design/ota-bit-flip-simulation-design.md`](../design/ota-bit-flip-simulation-design.md).
It validates the 40-byte packet fixture, protects an arithmetic PDU, applies a
predefined post-protection mask, records a single final disposition, and exports
only sanitized aggregate evidence. `nr_loopback`, OAI, and RF/waveform claims
are explicitly unsupported.

Run the synthetic scenario and write only lab artifacts under `artifacts/`:

```sh
security-hub-run-ota examples/ota_packet_scenario.json --demo-context --no-pacing
```

The command uses the model that ships inside the package, so it works from any
folder. Pass `--model` to use another one. To reproduce the committed model from
a repository checkout, run:

```sh
python -m security_hub.ml.ota_train src/security_hub/ml/pretrained/ota-simulation-anomaly-v2.json
```

This takes a few minutes of processor time, spread over several cores, and
recreates the file exactly.

The model learns from 320 simulator runs in which authentication blocked the
attack. It is then tested on runs of 5,000 packets with other seeds and keys:

| Validation runs | Flagged | Used as a pass limit |
| --- | --- | --- |
| 60 with working authentication | 0 | Yes |
| 30 with encryption only | 30 | Yes |
| 30 with bit shuffling | 21 | No, reported only |

In the nine shuffling runs that were not flagged, no altered packet was
accepted, so the rates that the model uses were the same as in protected runs.
A separate fixed rule finds them: it names every run in which no integrity check
rejected a packet.

`OtaSimulationAnalysisAgent` requires a passed artifact, rejects no-injection
reports, always requires human review, and sets `executable` to false. The
command-line tool still completes runs without injected packets and reports them
as not assessed. Model output is not evidence for production
admission, quarantine, or protection-policy changes.
