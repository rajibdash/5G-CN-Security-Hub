<h1 align="center">Project status</h1>

This page tracks what the repository has built, what is missing, and what is blocked on a design decision. It compares the design documents with the code.

**Last checked:** 29 December 2026

**In the code:** every open item has a `TODO:` comment with its ID in the source file and the test file where the work belongs. To list them, run `git grep "TODO:"`. A test checks that the comments and this page match.

**To update it:** when work changes an item, move the item to its new section in the same commit and keep its ID. Update the date above only after checking the whole page against the code.

| Section | Meaning |
| --- | --- |
| [Done](#done) | Works in the prototype and is tested or checked |
| [Partially done](#partially-done) | Some of it works; the missing part is listed |
| [Not done](#not-done) | Described in the design, with no code |
| [Needs more design information](#needs-more-design-information) | Cannot be built properly until a question is answered |
| [Limitations](#limitations) | True of the current work, even where an item is done |

"Done" means done for a research prototype on synthetic data. It does not mean ready for production.

## Done

| ID | Item | Where |
| --- | --- | --- |
| D1 | Signed clearance tokens, with checks for registration, replay, age, signature, allowed slice, and trust. Registered devices can be removed. | [core_gateway.py](../src/security_hub/clearance/core_gateway.py) |
| D2 | Behavioral baseline that refuses corrupt, incomplete, and drifting samples | [behavior.py](../src/security_hub/clearance/behavior.py) |
| D3 | Deny-by-default authorization with an allowlist | [governance.py](../src/security_hub/agents/governance.py) |
| D4 | Advisory plans and placement choices that can never be executed | [intent.py](../src/security_hub/agents/intent.py), [placement.py](../src/security_hub/agents/placement.py) |
| D5 | Read-only telemetry request shapes | [translator.py](../src/security_hub/agents/translator.py) |
| D6 | Anomaly scoring for one network function and comparison across several | [local_inference.py](../src/security_hub/agents/local_inference.py), [network_analysis.py](../src/security_hub/agents/network_analysis.py) |
| D7 | Bit-flip packet simulation with four protection modes | [simulation/ota/](../src/security_hub/simulation/ota/) |
| D8 | Anomaly model trained and validated on simulator runs; it tells blocked attacks from successful ones | [ota_train.py](../src/security_hub/ml/ota_train.py) |
| D9 | Delivery ZIP, offline installer, and container image, all tested in CI | [Deployment guide](guides/deployment.md) |
| D10 | Design documents, poster, and PDF edition | [Documentation index](README.md) |
| D11 | Security policy, dependency updates, and code scanning configured in the repository | [SECURITY.md](../SECURITY.md) |
| D12 | Six agents that verify the repository, and three AI reviewer definitions | [AI agents guide](guides/ai-agents.md#repository-verification-agents) |
| P4 | Commands to train a telemetry baseline and score new telemetry | [train.py](../src/security_hub/ml/train.py), [score.py](../src/security_hub/ml/score.py) |
| P5 | Records for completed, failed, and cancelled simulation runs, each with a code hash | [runner.py](../src/security_hub/simulation/ota/runner.py) |
| P7 | Results from five independent runs of 5,000 packets per scenario | [Simulation results](results.md) |
| N9 | Application-level authentication mode (`cipher_app_auth`) | [packets.py](../src/security_hub/simulation/ota/packets.py) |

## Partially done

The lab versions below use default limits that this project chose. The open questions still need an answer before the values mean anything for a real network.

| ID | Item | Works today | Still missing |
| --- | --- | --- | --- |
| P1 | Device identity | Each device signs with its own P-256 key and can be removed | Hardware-protected keys and certificates (Q3) |
| P2 | Network-side trust score | The gateway requires one and uses the lower score | An independent source; the demo feeds both sides the same samples |
| P3 | Agent identity | A verified grant produces the identity that authorization uses | Managed identities; a caller that builds its own `Principal` object still sets `verified` itself (Q7) |
| P6 | Simulation event export | Cleaned events go to a local file, without duplicates | Authenticated transport to a Hub |
| N2 | [Policy engine](../src/security_hub/hub/policy.py) | Combines identity, posture, trust, risk, evidence age, and slice | Agreed limits and an operator policy format (Q2) |
| N3 | [Audit log](../src/security_hub/hub/audit.py) | Detects changed, reordered, or inserted records | Protected storage, retention, and SIEM export (Q6). Records cut from the end are noticed only by comparing with a saved copy of the last hash. |
| N5 | [Quarantine flow](../src/security_hub/hub/quarantine.py) | Holds, clears, returns, blocks, and releases devices | The 3GPP procedure that changes the slice (Q4), and real attestation (Q3) |
| N6 | [On-device agent access to the PS domain](../src/security_hub/hub/on_device.py) | A bootstrap agent keeps other agents locked until the device is cleared, and the network checks again | The real socket filter: an eBPF program written in C, tested on a target device (Q3) |
| N7 | [Agent grants](../src/security_hub/agents/grants.py) | Short-lived grants that can only be narrowed when delegated, at most four times | Asymmetric keys and managed issuers (Q7) |
| N8 | Agent revocation | Revoking a grant also stops everything delegated from it | Discovery, sessions across protocols, and shared revocation (Q7) |

## Not done

These items need something that does not exist in this repository, such as a network, a radio, hardware, or a finished standard. They are left open instead of being imitated.

| ID | Item | Design | Waiting for |
| --- | --- | --- | --- |
| N1 | Running Hub service | [Design notes](design/design-notes.md#runtime-components) | Q1, Q2, Q5 |
| N4 | Connections to AMF, SMF, PCF, NRF, and NEF | [Design notes](design/design-notes.md#nf-integration-and-enforcement) | Q1 |
| N10 | Real 5G stack and radio waveform tests | [Simulation design](design/ota-bit-flip-simulation-design.md#12-implementation-sequence-and-deliverables) | Q9 |
| N11 | 6G AI domain integration | [Poster](poster.md#where-the-ai-domain-fits) | Q8 |
| N12 | 6G radio security features | [6G access security](design/6g-access-stratum-security.md) | 3GPP decisions |
| N13 | Post-quantum migration | [Overview](../README.md#pqc-migration) | Q10 |

## Needs more design information

These questions cannot be settled inside this repository. Until someone answers them, the code uses the assumption shown.

| ID | Question | The lab version assumes | Information needed | Who can answer |
| --- | --- | --- | --- | --- |
| Q1 | How does the Hub connect to each network function? | No connection. All input is synthetic. | Supported events, interfaces, versions, and latency limits | Network operator and vendors |
| Q2 | How is an access decision calculated? | All checks must pass; scores are not weighted. A device signs at 0.70, the gateway accepts at 0.72, and quarantine ends at 0.90 with risk of at most 0.30. | Inputs, their weight, and agreed trust limits | Project owner and operator |
| Q3 | What proves that a device is genuine and healthy? | The caller states whether attestation passed. Nothing verifies it. | Attestation format, hardware root of trust, and who verifies it | Device vendors and operator |
| Q4 | How does a device leave quarantine? | Three failed attempts or 300 seconds block the device. An operator releases it back to quarantine. | Slice and data network names, time limits, retry rules, and the 3GPP procedure that changes the allowed slices. The design shows `Npcf_PolicyAuthorization` for this step, which needs checking against the specifications. | Operator and 3GPP specifications |
| Q5 | What happens when the Hub is down? | No access without the Hub: a failed audit write or an unknown state means refusal. This suits a lab, not emergency calls. | Which access continues, for how long, and who can override it | Mission-critical service owner |
| Q6 | What must be logged, and for how long? | Time, event, subject, target, outcome, reason, and policy version. Nothing is deleted. | Event fields, retention, access rules, and SIEM format | Operator security and privacy teams |
| Q7 | Which agent credentials are used? | Grants signed with a shared key, valid for at most 300 seconds. Revocation applies at the next check. | Credential format, issuer, lifetime, and how fast revocation must take effect | Project owner and operator |
| Q8 | How would the Hub admit traffic to the AI domain? | The Hub has no role in the AI domain. | The final AI1 and AI2 interfaces, and an agreed role for the Hub at the AI gateway | 3GPP study results |
| Q9 | Which 5G test stack is used? | A packet model without a radio or 5G stack. | Pinned software version, radio setup, and permission to test | Lab owner |
| Q10 | What has to move to post-quantum algorithms first? | ECDSA P-256 for devices, HMAC-SHA-256 for grants and the audit log. | An inventory of the algorithms in use, data lifetimes, and target algorithms | Operator and vendors |
| Q11 | Which data can train the models? | Generated telemetry and simulator runs. | Authorized, representative telemetry with labeled anomalies | Operator |

## Limitations

- **L1. Synthetic data only.** No model is calibrated for real traffic, and none may drive a production decision.
- **L2. No live network.** Nothing connects to a 5G Core, a radio, or a real device.
- **L3. Stand-in cryptography in the simulation.** It imitates encryption and integrity protection and does not implement the 3GPP algorithms.
- **L4. The first training samples must be trusted.** If the first 20 are bad, the baseline is bad.
- **L5. Replay protection is in memory.** A gateway restart forgets used tokens, so one could be replayed until it expires, about 30 seconds after it was issued. Several gateways would not share the list.
- **L6. The simulation model sees only what a run shows.** It flagged all 30 encryption-only validation runs, but 21 of 30 shuffling runs. In the other nine, no altered packet got through, so they looked like protected runs.
- **L7. The 6G material may change.** It follows vendor proposals and unfinished 3GPP studies.
- **L8. No compliance claim.** Alignment with 3GPP, GSMA, ETSI, NIST, and ISO/IEC standards is a design aim.
- **L9. Application authentication does not cover packet headers.** Random flips that cancel out inside the header can pass while the data stays correct.
- **L10. State is kept in memory.** Devices in quarantine and revoked grants are forgotten when the process ends.
- **L11. Grants use a shared key.** Anyone who can check a grant can also create one.

## Suggested order

1. Agree on the trust limits and the policy format (Q2).
2. Settle the quarantine procedure (Q4) and the attestation format (Q3).
3. Choose agent credentials (Q7), then replace the shared grant key.
4. Write and test the eBPF socket filter on a target device (N6).
5. Work with an operator on Q1, Q5, and Q6 before starting N1 and N4.
