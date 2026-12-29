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
| N2 | Policy engine that combines identity, posture, trust, risk, evidence age, and slice, with limits from an operator's [policy file](../examples/access_policy.json). The values are examples until Q2 is answered. | [policy.py](../src/security_hub/hub/policy.py) |
| P6 | Simulation events sent to the Hub over mutual TLS; a sender without the right certificate is refused | [service.py](../src/security_hub/hub/service.py) |

## Partially done

The lab versions below use default limits that this project chose. The open questions still need an answer before the values mean anything for a real network.

| ID | Item | Works today | Still missing |
| --- | --- | --- | --- |
| P1 | Device identity | Each device signs with its own P-256 key. A lab authority can issue a certificate, which stops working when it expires. | Keys held in device hardware (Q3) |
| P2 | Network-side trust score | The gateway requires one and uses the lower score. The Hub service accepts scores only from a separate monitor, never from the device. | A real monitor that measures the scores (Q2) |
| P3 | Agent identity | A verified grant produces the identity that authorization uses | Managed identities; a caller that builds its own `Principal` object still sets `verified` itself (Q7) |
| N1 | [Running Hub service](../src/security_hub/hub/service.py) | A lab service joins quarantine, attestation, trust scores, and PS access over mutual TLS. It listens on the local computer unless told otherwise. | Saved state, more than one instance, and rules for an outage (Q1, Q5) |
| N3 | [Audit log](../src/security_hub/hub/audit.py) | Detects changed, reordered, or inserted records, and exports verified records as RFC 5424 syslog lines | Protected storage, retention, and the fields a real SIEM needs (Q6). Records cut from the end are noticed only by comparing with a saved copy of the last hash. |
| N5 | [Quarantine flow](../src/security_hub/hub/quarantine.py) | Holds, clears, returns, blocks, and releases devices. A [signed attestation result](../src/security_hub/hub/attestation.py) for the right device, request, and software is verified. | The 3GPP procedure that changes the slice (Q4), and evidence from device hardware behind the signed result (Q3) |
| N6 | On-device agent access to the PS domain | An [eBPF filter in C](../bpf/ps_domain_filter.bpf.c) blocks agents until the device is cleared and stops open connections when clearance is lost. CI tests it in a Linux kernel. A [bootstrap agent model](../src/security_hub/hub/on_device.py) and the network check each agent. | A bootstrap agent that controls the filter, and a test on a target device (Q3) |
| N7 | [Agent grants](../src/security_hub/agents/grants.py) | Short-lived Ed25519 grants that can only be narrowed when delegated, at most four times. A service with the public key can check grants but not create them. | A managed issuer and key rotation (Q7) |
| N8 | [Agent revocation](../src/security_hub/agents/revocations.py) | Revoking a grant also stops everything delegated from it, in every process that shares the revocation file | Discovery, sessions across protocols, and revocation across hosts (Q7) |
| N13 | Post-quantum migration | Clearance requests can carry an [ML-DSA-65 signature](../src/security_hub/clearance/post_quantum.py) next to ECDSA. Once a device is enrolled with both, both are required. | Certificates, grants, attestation, and TLS, after an inventory (Q10) |

## Not done

These items need something that does not exist in this repository, such as a network, a radio, hardware, or a finished standard. They are left open instead of being imitated.

| ID | Item | Design | Waiting for |
| --- | --- | --- | --- |
| N4 | Connections to AMF, SMF, PCF, NRF, and NEF | [Design notes](design/design-notes.md#nf-integration-and-enforcement) | Q1 |
| N10 | Real 5G stack and radio waveform tests | [Simulation design](design/ota-bit-flip-simulation-design.md#12-implementation-sequence-and-deliverables) | Q9 |
| N11 | 6G AI domain integration | [Poster](poster.md#where-the-ai-domain-fits) | Q8 |
| N12 | 6G radio security features | [6G access security](design/6g-access-stratum-security.md) | 3GPP decisions |

## Needs more design information

These questions cannot be settled inside this repository. Until someone answers them, the code uses the assumption shown.

| ID | Question | The lab version assumes | Information needed | Who can answer |
| --- | --- | --- | --- | --- |
| Q1 | How does the Hub connect to each network function? | No connection. All input is synthetic. | Supported events, interfaces, versions, and latency limits | Network operator and vendors |
| Q2 | How is an access decision calculated? | All checks must pass; scores are not weighted. The limits are in a policy file: quarantine ends at a trust of 0.90 with risk of at most 0.30. In the separate clearance demo, a device signs at 0.70 and the gateway accepts at 0.72. | Inputs, their weight, and agreed trust limits | Project owner and operator |
| Q3 | What proves that a device is genuine and healthy? | A lab verifier signs a result that names the device, the request, and its software. It does not check any hardware evidence first. | Attestation format, hardware root of trust, and who verifies it | Device vendors and operator |
| Q4 | How does a device leave quarantine? | Three failed attempts or 300 seconds block the device. An operator releases it back to quarantine. | Slice and data network names, time limits, retry rules, and the 3GPP procedure that changes the allowed slices. The design shows `Npcf_PolicyAuthorization` for this step, which needs checking against the specifications. | Operator and 3GPP specifications |
| Q5 | What happens when the Hub is down? | No access without the Hub: a failed audit write or an unknown state means refusal. This suits a lab, not emergency calls. | Which access continues, for how long, and who can override it | Mission-critical service owner |
| Q6 | What must be logged, and for how long? | Time, event, subject, target, outcome, reason, and policy version. Nothing is deleted. | Event fields, retention, access rules, and SIEM format | Operator security and privacy teams |
| Q7 | Which agent credentials are used? | Grants signed with Ed25519, or with a shared key in the small demo, valid for at most 300 seconds. Revocation applies at the next check. | Credential format, issuer, lifetime, and how fast revocation must take effect | Project owner and operator |
| Q8 | How would the Hub admit traffic to the AI domain? | The Hub has no role in the AI domain. | The final AI1 and AI2 interfaces, and an agreed role for the Hub at the AI gateway | 3GPP study results |
| Q9 | Which 5G test stack is used? | A packet model without a radio or 5G stack. | Pinned software version, radio setup, and permission to test | Lab owner |
| Q10 | What has to move to post-quantum algorithms first? | Only the clearance request has an optional ML-DSA-65 signature. ECDSA P-256 is used for certificates, Ed25519 for grants and attestation, and HMAC-SHA-256 for the audit log. | An inventory of the algorithms in use, data lifetimes, and target algorithms | Operator and vendors |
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
- **L10. Most state is kept in memory.** Device states and trust scores are forgotten when the Hub stops, so devices have to be admitted again. Revoked grants are kept only when the shared file is used.
- **L11. A shared grant key is still possible.** With it, anyone who can check a grant can also create one. Use an Ed25519 key pair instead, as the Hub service demo does.
- **L12. The Hub service is for a lab.** Its certificates come from a throwaway authority, and there is no certificate revocation. It has had no load test and no independent security review.
- **L13. The eBPF filter trusts root.** A process with root rights on the device can change it, and it was tested only over the loopback interface.

## Suggested order

Everything that could be built without an outside answer is built. Each remaining step starts with a decision or a device:

1. Agree on the trust limits (Q2) and put them in the policy file.
2. Settle the attestation format (Q3) and the quarantine procedure (Q4), then finish P1 and N5.
3. Choose the agent credentials and their issuer (Q7), then finish P3, N7, and N8.
4. Pick a target device, and connect the bootstrap agent to the eBPF filter on it (N6).
5. Work with an operator on Q1, Q5, and Q6 before finishing N1 and N3 and starting N4.
