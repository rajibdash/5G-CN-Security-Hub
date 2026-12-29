<h1 align="center">Project status</h1>

This page tracks what the repository has built, what is missing, and what is blocked on a design decision. It compares the design documents with the code.

**Last checked:** 29 December 2026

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
| D1 | Signed clearance tokens, with checks for registration, replay, age, signature, allowed slice, and trust | [core_gateway.py](../src/security_hub/clearance/core_gateway.py) |
| D2 | Behavioral baseline that refuses corrupt and drifting samples | [behavior.py](../src/security_hub/clearance/behavior.py) |
| D3 | Deny-by-default authorization with an allowlist | [governance.py](../src/security_hub/agents/governance.py) |
| D4 | Advisory plans and placement choices that can never be executed | [intent.py](../src/security_hub/agents/intent.py), [placement.py](../src/security_hub/agents/placement.py) |
| D5 | Read-only telemetry request shapes | [translator.py](../src/security_hub/agents/translator.py) |
| D6 | Anomaly scoring for one network function and comparison across several | [local_inference.py](../src/security_hub/agents/local_inference.py), [network_analysis.py](../src/security_hub/agents/network_analysis.py) |
| D7 | Bit-flip packet simulation with three protection modes | [simulation/ota/](../src/security_hub/simulation/ota/) |
| D9 | Delivery ZIP, offline installer, and container image, all tested in CI | [Deployment guide](guides/deployment.md) |
| D10 | Design documents, poster, and PDF edition | [Design document](design/security-hub-design.md), [poster](poster.md) |
| D11 | Security policy, dependency updates, and code scanning configured in the repository | [SECURITY.md](../SECURITY.md) |

## Partially done

| ID | Item | Works today | Still missing |
| --- | --- | --- | --- |
| P1 | Device identity | Each demo device signs with its own key | Hardware-protected keys, certificates, and a way to remove a registered device |
| P2 | Network-side trust score | The gateway requires one and uses the lower score | An independent source; the demo feeds both sides the same samples |
| P3 | Agent identity checks | Issuer, capability, and target are checked | Proof of identity; the caller sets the `verified` flag |
| P4 | Telemetry detection | A command trains the baseline | A command to score telemetry, and enough realistic data. The example has five rows, and a baseline trained on them flags its own third row, because one login failure is enough to raise an alert. |
| P5 | Simulation run records | Completed runs are saved | Saved reports for failed runs, a cancelled state, and a build hash |
| P6 | Simulation event export | Cleaned events go to a local file, without duplicates | Authenticated transport to a Hub |
| P7 | Simulation evidence | Results for 100 packets per mode are published | Several independent runs of at least 5,000 packets, as the design requires |
| D8 | [Anomaly model](../src/security_hub/ml/pretrained/ota-simulation-anomaly-v1.json) for simulation reports | Training is repeatable, and the model separates its generated test rows without errors | Training on simulator runs. The current rows come from hand-written random ranges that the simulator does not produce, so the model flags every attacked run and cannot tell a blocked attack from a successful one. |

## Not done

| ID | Item | Design | Waiting for |
| --- | --- | --- | --- |
| N1 | Running Hub service | [Design notes](design/design-notes.md#runtime-components) | Q1, Q2 |
| N2 | Policy engine that combines identity, posture, risk, and slice | [Design notes](design/design-notes.md#runtime-components) | Q2 |
| N3 | Protected audit store and SIEM export | [Design notes](design/design-notes.md#runtime-components) | Q6 |
| N4 | Connections to AMF, SMF, PCF, NRF, and NEF | [Design notes](design/design-notes.md#nf-integration-and-enforcement) | Q1 |
| N5 | Quarantine-slice simulation | [Design notes](design/design-notes.md) | Q4 |
| N6 | On-device socket control with eBPF, and attestation | [Design notes](design/design-notes.md) | Q3 |
| N7 | Agent credentials, short-lived grants, and delegation | [Agent identity](design/agentic-ai-identity-framework.md#7-runtime-authorization-and-delegation) | Q7 |
| N8 | Agent discovery, sessions, and revocation | [Agent identity](design/agentic-ai-identity-framework.md#8-cross-protocol-sessions-revocation-and-failure-behavior) | Q7 |
| N9 | Application-level authentication mode (`cipher_app_auth`) | [Simulation design](design/ota-bit-flip-simulation-design.md#62-protection-modes) | Nothing; ready to build |
| N10 | Real 5G stack and radio waveform tests | [Simulation design](design/ota-bit-flip-simulation-design.md#12-implementation-sequence-and-deliverables) | Q9 |
| N11 | 6G AI domain integration | [Poster](poster.md#where-the-ai-domain-fits) | Q8 |
| N12 | 6G radio security features | [6G access security](design/6g-access-stratum-security.md) | 3GPP decisions |
| N13 | Post-quantum migration | [Overview](../README.md#pqc-migration) | Q10 |

## Needs more design information

| ID | Open question | Information needed | Likely source |
| --- | --- | --- | --- |
| Q1 | How does the Hub connect to each network function? | Supported events, interfaces, versions, and latency limits | Network operator and vendors |
| Q2 | How is an access decision calculated? | Inputs, their weight, and one agreed trust threshold. The documents and code now use 0.70, 0.72, and 0.90 in different places. | Project owner and operator |
| Q3 | What proves that a device is genuine and healthy? | Attestation format, hardware root of trust, and who verifies it | Device vendors and operator |
| Q4 | How does a device leave quarantine? | Slice and data network names, time limits, retry rules, and the 3GPP procedure that changes the allowed slices. The design shows `Npcf_PolicyAuthorization` for this step, which needs checking against the specifications. | Operator and 3GPP specifications |
| Q5 | What happens when the Hub is down? | Which access continues, for how long, and who can override it | Mission-critical service owner |
| Q6 | What must be logged, and for how long? | Event fields, retention, access rules, and SIEM format | Operator security and privacy teams |
| Q7 | Which agent credentials are used? | Credential format, issuer, lifetime, and how fast revocation must take effect | Project owner and operator |
| Q8 | How would the Hub admit traffic to the AI domain? | The final AI1 and AI2 interfaces, and an agreed role for the Hub at the AI gateway | 3GPP study results |
| Q9 | Which 5G test stack is used? | Pinned software version, radio setup, and permission to test | Lab owner |
| Q10 | What has to move to post-quantum algorithms first? | An inventory of the algorithms in use, data lifetimes, and target algorithms | Operator and vendors |
| Q11 | Which data can train the models? | Authorized, representative telemetry with labeled anomalies | Operator |

## Limitations

- **L1. Synthetic data only.** No model is calibrated for real traffic, and none may drive a production decision.
- **L2. No live network.** Nothing connects to a 5G Core, a radio, or a real device.
- **L3. Stand-in cryptography in the simulation.** It imitates encryption and integrity protection and does not implement the 3GPP algorithms.
- **L4. The first training samples must be trusted.** If the first 20 are bad, the baseline is bad.
- **L5. Replay protection is in memory.** A gateway restart forgets used tokens, so one could be replayed until it expires, about 30 seconds after it was issued. Several gateways would not share the list.
- **L6. The simulation model flags every attacked run.** It raises an alert even when integrity protection rejects every altered packet, so an alert does not mean the attack succeeded.
- **L7. The 6G material may change.** It follows vendor proposals and unfinished 3GPP studies.
- **L8. No compliance claim.** Alignment with 3GPP, GSMA, ETSI, NIST, and ISO/IEC standards is a design aim.

## Suggested order

1. Build the items that need no outside answer: D8, P4, P5, P7, and N9.
2. Agree on one trust threshold and a first policy format (Q2), then build N2 with a basic audit log.
3. Settle the quarantine flow (Q4), then build N5.
4. Choose agent credentials (Q7), then build N7, N8, and the missing part of P3.
5. Work with an operator on Q1, Q3, Q5, and Q6 before starting N1 and N4.
