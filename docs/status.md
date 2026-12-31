<h1 align="center">Project status</h1>

This page tracks what the repository has built, what is missing, and what is blocked on a design decision. It compares the design documents with the code. The [scope page](scope.md) gives the same picture for each function of a Security Hub, and says who can use the project.

**Last checked:** 30 December 2026

**In the code:** every open item has a `TODO:` comment with its ID in the source file and the test file where the work belongs. To list them, run `git grep "TODO:"`. A test checks that the comments and this page match.

**To update it:** when work changes an item, move the item to its new section in the same commit and keep its ID. Update the date above only after checking the whole page against the code.

| Section | Meaning |
| --- | --- |
| [Done](#done) | Works in the prototype and is tested or checked |
| [Partially done](#partially-done) | Some of it works; the missing part is listed |
| [Not done](#not-done) | Described in the design, with no code |
| [Needs more design information](#needs-more-design-information) | Cannot be built properly until a question is answered |
| [Needs investigation](#needs-investigation) | Technical questions that a test or a study can answer |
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
| D9 | Delivery ZIP, offline installer, and container image, all tested in CI and published for each version tag | [Deployment guide](guides/deployment.md) |
| D10 | Design documents, poster, and PDF edition | [Documentation index](README.md) |
| D11 | Security policy, dependency updates, and code scanning configured in the repository | [SECURITY.md](../SECURITY.md) |
| D12 | Six agents that verify the repository, and three AI reviewer definitions | [AI agents guide](guides/ai-agents.md#repository-verification-agents) |
| D13 | The 5G algorithms 128-NEA2 and 128-NIA2 in the packet simulation, checked against published 3GPP test vectors | [nr_aes.py](../src/security_hub/simulation/ota/nr_aes.py) |
| D14 | Inventory and description of every security algorithm, with measured costs | [Security algorithms](design/security-algorithms.md) |
| D15 | The 3GPP procedure for changing a device's allowed slice: slice-specific authentication through the NSSAAF (TS 23.502 clause 4.2.9), not `Npcf_PolicyAuthorization`. This was question I1. | [Security algorithms](design/security-algorithms.md#6-how-a-hub-decision-changes-the-slice) |
| D16 | Simulation runs without integrity protection are noticed even when no altered packet gets through, also with bit shuffling. A fixed rule names every run in which no integrity check rejected a packet; [a test](../tests/ml/test_ota_ml.py) covers all four protection modes. This was question I3. | [ota_simulation.py](../src/security_hub/agents/ota_simulation.py) |
| D17 | Time from lost trust to a locked filter, measured with a stand-in for the kernel filter: about the interval at which the device asks the Hub. The filter also locks by itself when it hears nothing for five seconds. This was question I4. | [measure_hub.py](../scripts/measure/measure_hub.py), [socket_filter.py](../src/security_hub/hub/device/socket_filter.py) |
| D18 | Certificates revoked before they expire. A running Hub loads the new list, and an operator can block the device at the same time. The clearance gateway does not read the list; there, the device is removed. This was question I7. | [certificates.py](../src/security_hub/clearance/certificates.py), [service.py](../src/security_hub/hub/service.py) |
| D19 | Design and lab checks for handovers between ground and satellite networks (TN-NTN): encryption, keys, links from orbit, satellite orbit, and the device's position | [Design](design/ntn-security.md), [ntn.py](../src/security_hub/hub/satellite/ntn.py), [orbit.py](../src/security_hub/hub/satellite/orbit.py) |
| D20 | Security while the Hub is down. A [slice watchdog](../src/security_hub/hub/access/slices.py) on another host withdraws every slice when the Hub stops renewing it for 15 seconds, measured 13.4 s in the median and within 16 s after the Hub fell silent, also for a device that ignores its own filter. At a restart, the audit log keeps blocked devices blocked, even if the stored states were replaced. Clients refuse a server that is not a Hub. Measured: the filter locks within 5 s, the slice within 16 s, and 1,000 devices are back 13.3 s after the new Hub started. | [Hub outage](design/hub-outage-security.md), [measure_outage.py](../scripts/measure/measure_outage.py) |
| D21 | No check is skipped under high load. With 64 clients for 32 places, 2,788 requests failed and were sent again, and none of 2,000 decisions was wrong. A [test](../tests/hub/test_service.py) checks the reason and state of nine kinds of device under overload. | [Hub outage, section 6](design/hub-outage-security.md#6-under-high-load), [measure_hub.py](../scripts/measure/measure_hub.py) |
| D22 | The satellite rules checked with independent tools: the orbit calculation against SGP4, the handover keys with ProVerif, and jamming with the 3GPP propagation models in ns-3 | [Simulations](../simulations/README.md), [TN-NTN security](design/ntn-security.md#11-simulation-results) |
| D23 | A stricter trust limit for devices with AI agents: 0.95, against 0.90. The operator lists the devices that may run agents; any other device cannot connect an agent. A drop below 0.95 returns a device with agents to quarantine; below 0.72 it is blocked. | [policy.py](../src/security_hub/hub/access/policy.py), [Defense in depth](design/defense-in-depth.md#5-devices-with-and-without-ai-agents) |
| D24 | Strict deadlines: a grant without a deadline, with a past one, or with one beyond the longest lifetime sends the device back to quarantine. All its agents must then wait for a new clearance, and the refusal counts as a failed attempt. | [grants.py](../src/security_hub/agents/grants.py), [on_device.py](../src/security_hub/hub/device/on_device.py) |
| D25 | Defense in depth for each layer, and what happens when the network changes during a clearance, with a test for six kinds of change | [Defense in depth](design/defense-in-depth.md), [test_ntn.py](../tests/hub/test_ntn.py) |
| D26 | A revoked or ended grant closes the open connections of its agent at the device's next question to the Hub, without touching other agents. The operator's lists of slices and agent devices can change while the Hub runs; only the devices that the change affects return to quarantine. This was limitation L18. | [on_device.py](../src/security_hub/hub/device/on_device.py), [service.py](../src/security_hub/hub/service.py) |
| D27 | Slice withdrawals are sent while the device states are unlocked, so a slow watchdog no longer holds up other devices with each one. A new clearance can still wait once for the client's timeout when the watchdog falls silent. This was question I11. | [quarantine.py](../src/security_hub/hub/access/quarantine.py), [measure_endurance.py](../scripts/measure/measure_endurance.py) |
| D28 | Design for zero trust between network functions, checked against TS 33.501 and the 3GPP studies TR 33.894 and TR 33.794. It covers direct requests, proxies, roaming, micro-segmentation, API security, eBPF, a compromised function, and measured costs. | [Zero trust for the service-based architecture](design/zero-trust-sba.md) |
| D29 | Threat and risk analysis: 35 threats with their risk, prevention, detection, reaction, and a test as proof, and the weaknesses of the code. The ratings are the project's own. | [Threat and risk analysis](design/threat-and-risk-analysis.md) |
| D30 | Agents that work together: telemetry store, investigation, detection of slow attempts, incidents that join signs from different sources, and a desk where only an operator decides | [investigation.py](../src/security_hub/agents/investigation.py), [incidents.py](../src/security_hub/agents/incidents.py), [desk.py](../src/security_hub/hub/response/desk.py) |
| D31 | Guardrails for agents: emergency stop, budget, automatic stop, and checks of input and output | [guardrails.py](../src/security_hub/agents/guardrails.py) |
| D32 | Training that follows the hour and the load, sets its alarm limit on separate data, counts false alarms on new data, and needs a person for a large change | [train.py](../src/security_hub/ml/train.py) |
| D33 | Every measured claim with its value, its plot, and whether it holds. A test compares the plots with the stored results. | [Claims and measurements](measurements.md) |
| D34 | Twelve use cases with a demo and a test for each, and a list of those that are not covered | [Use cases](use-cases.md) |
| D35 | A check of single subscribers, in Python and C++: an AMF registers with a recent authentication and reads only whom it serves; an SMF gets session data only, for a limited number of subscribers. The registration follows TS 33.501 clause 6.1.4. | [subscribers.py](../src/security_hub/hub/network_functions/subscribers.py), [Zero trust](design/zero-trust-sba.md#may-this-function-touch-this-subscriber) |
| D36 | The NRF in C++, with the same tests as in Python | [native](../native/README.md) |
| D37 | Security design for the whole SA core, the PS domain, and the AI domain, with 31 attacks by AI agents and a test for each | [Design](design/ps-and-ai-domain-security.md) |
| D38 | Who is responsible for each step of a security procedure, and what each part must not do | [AI agents guide](guides/ai-agents.md#who-is-responsible-for-what) |
| D39 | The AUSF of free5GC, unchanged and with an adapter, gets tokens from the lab NRF (Python and C++), finds the lab UDM, and confirms an authentication there | [Results](design/zero-trust-sba.md#12-test-with-an-open-source-5g-core) |
| D40 | Requests to the NRF without a slice, addresses in discovery, and tokens for the NRF's own services, in Python and C++ | [zero trust](design/zero-trust-sba.md#12-test-with-an-open-source-5g-core) |
| D41 | A security design for voice over 5G (VoNR) and 6G, with 12 attacks and a test for each | [Design](design/voice-security.md) |
| D42 | One running Hub for devices, voice calls, AI agents, network functions, and incidents. A lost clearance reaches every part in the same request. | [parts.py](../src/security_hub/hub/parts.py), [design](design/security-hub-design.md#how-the-parts-of-the-hub-work-together) |
| D43 | One rule for emergency calls across voice, slices, satellites, and outages | [Outage design](design/hub-outage-security.md#9-emergency-calls) |
| D44 | Several Hubs that work as one: each decision is stored on most of three keepers before it counts, another Hub takes over after 3 to 4 seconds, and a Hub that wakes up late can no longer decide. Tested with simulated faults and with killed and frozen processes. | [cluster](../src/security_hub/hub/cluster/hub.py), [design](design/several-hubs.md) |
| D45 | BibTeX entries for the project, its sources, and the standards | [README](../README.md#citation), [citations](citations.md) |
| D46 | Signaling between the Hub, the RAN, and the core, each message in the form of its standard: slice authentication with EAP-TLS (H1), events of the AMF, SMF, and NWDAF (H2 to H4), and reports of a gNB (H5). A running Hub keeps its subscriptions alive, notices a function that is silent, and repeats a withdrawal until it is confirmed. The functions on the other side are lab versions. | [core_network](../src/security_hub/hub/core_network/), [design](design/security-hub-design.md#signaling-between-the-hub-the-ran-and-the-core) |
| D47 | The gate of the AI domain and the PS domain in C++, with the same tests as in Python and 700 random requests that must get the same answer. The C++ programs also keep their state over a restart, use several threads, and speak IPv6. | [native](../native/README.md) |
| D48 | The design in 17 PlantUML diagrams: interfaces, protocol stacks from L1 to the Hub, message sequences, activities, and agents. A test compares the messages, addresses, and reasons in the document with the code. | [Design](design/security-hub-design.md#protocol-stacks), [sources](diagrams/) |
| P4 | Commands to train a telemetry baseline and score new telemetry | [train.py](../src/security_hub/ml/train.py), [score.py](../src/security_hub/ml/score.py) |
| P5 | Records for completed, failed, and cancelled simulation runs, each with a code hash | [runner.py](../src/security_hub/simulation/ota/runner.py) |
| P7 | Results from five independent runs of 5,000 packets per scenario | [Simulation results](results.md) |
| N9 | Application-level authentication mode (`cipher_app_auth`) | [packets.py](../src/security_hub/simulation/ota/packets.py) |
| N2 | Policy engine that combines identity, posture, trust, risk, evidence age, and slice, with limits from an operator's [policy file](../examples/access_policy.json). The values are examples until Q2 is answered. | [policy.py](../src/security_hub/hub/access/policy.py) |
| P6 | Simulation events sent to the Hub over mutual TLS; a sender without the right certificate is refused | [service.py](../src/security_hub/hub/service.py) |

## Partially done

The lab versions below use default limits that this project chose. The open questions still need an answer before the values mean anything for a real network.

| ID | Item | Works today | Still missing |
| --- | --- | --- | --- |
| P1 | Device identity | Each device signs with its own P-256 key. A lab authority can issue a certificate, which stops working when it expires or, for connections to the Hub, when it is revoked (D18). | Keys held in device hardware (Q3) |
| P2 | Network-side trust score | A [monitor](../src/security_hub/ml/monitor.py) measures trust and risk from telemetry and reports them to the Hub. A device cannot report its own scores. | Measurements from a real network, and a calibrated scale (Q2, Q11) |
| P3 | Agent identity | Only a verified grant can produce a verified identity; code that builds its own `Principal` gets an unverified one | Identities from a managed provider (Q7) |
| N1 | [Running Hub service](../src/security_hub/hub/service.py) | A lab service joins quarantine, attestation, trust scores, PS access, voice, the AI domain, network functions, and incidents over mutual TLS. Blocked devices and failed attempts [survive a restart](../src/security_hub/storage.py); cleared devices must show fresh evidence. Another Hub [takes over](design/several-hubs.md) when the first one fails (D44), and a device whose monitor stops reporting goes back to quarantine. While the Hub is down, a watchdog on another host withdraws every slice (D20). [Several watchdogs](design/hub-outage-security.md#8-several-watchdogs) on different hosts cover the failure of one. | A test on separate hosts, a list of keepers that can change without a stop, and rules for an outage (Q1, Q5) |
| N3 | [Audit log](../src/security_hub/hub/audit/audit_log.py) | Detects changed, reordered, inserted, and, with a saved copy of the last hash, missing records. A [witness on another host](../src/security_hub/hub/audit/witness.py) keeps that hash where the Hub's own host cannot change it. Archives old records, deletes them after a chosen time, and exports syslog lines (RFC 5424). | The retention time, the fields a real SIEM needs, and who runs the witness (Q6). The witness keeps hashes only. [Keepers](design/several-hubs.md) keep full copies, but a log with keepers cannot be archived yet. |
| N5 | [Quarantine flow](../src/security_hub/hub/access/quarantine.py) | Holds, clears, returns, blocks, and releases devices. A [signed attestation result](../src/security_hub/hub/access/attestation.py) for the right device, request, and software is verified. Each decision also [changes the allowed slice](../src/security_hub/hub/access/slices.py) in a lab model of the core, or [through an NSSAAF](../src/security_hub/hub/core_network/slice_authentication.py) (D46). | A test with an NSSAAF of another project (Q1, Q4), and evidence from device hardware behind the signed result (Q3) |
| N6 | On-device agent access to the PS domain | A [bootstrap agent](../src/security_hub/hub/device/on_device.py) controls an [eBPF filter in C](../bpf/ps_domain_filter.bpf.c). The filter blocks each agent until the device is cleared and the network has allowed a connection of that agent. It stops open connections when trust is lost or the agent's grant ends. It locks by itself when the bootstrap agent stops. CI tests both in a Linux kernel. | A test on a target device, and a boot chain that starts the bootstrap agent first (Q3) |
| N7 | [Agent grants](../src/security_hub/agents/grants.py) | Short-lived signed grants that can only be narrowed when delegated, at most four times. A service with the public key can check grants but not create them. Keys can be [replaced without an interruption](../src/security_hub/keys.py). | A managed issuer (Q7) |
| N8 | Agent revocation and discovery | Revoking a grant also stops everything delegated from it: on one host [through a file](../src/security_hub/agents/revocations.py), on others through the Hub. With several Hubs, a revocation is in the audit log, and every later Hub knows it. A [registry](../src/security_hub/agents/registry.py) finds agents by the capabilities their grant proves. | One session across several agent protocols (Q7) |
| N13 | Post-quantum migration | Clearance requests, grants, and attestation results can carry an [ML-DSA-65 signature](../src/security_hub/clearance/post_quantum.py) next to the classical one. Both are then required. TLS can [require a hybrid key exchange](../src/security_hub/hub/service.py) with ML-KEM-768 on Python 3.15. Certificates for TLS can use ML-DSA-65 where the installed `cryptography` version supports it; CI tests this. The [inventory](design/security-algorithms.md#3-algorithms-used-in-this-repository) exists. | A choice of what moves first, and of the certificate format (Q10) |
| N11 | 6G AI domain | A [gate](../src/security_hub/hub/ai_domain/gate.py) checks what AI agents on devices and at edge sites ask of the PS domain. Every change is limited and ends by itself, and a person approves great impact. It runs inside one program, with a model of the core. | A connection to an AI gateway and a real core (Q8, Q1), and a [design for the other connections](scope.md#ai-domain): between agents, models, training data, and operations systems |
| N14 | Path reports for TN-NTN handovers | The Hub judges [path reports](../src/security_hub/hub/satellite/ntn.py) and withdraws access after a bad one. All reports are simulated. | Reports from the AMF, SMF, and LMF of a real network (Q1, Q12) |
| N17 | Voice over 5G (VoNR) and 6G | A [guard](../src/security_hub/hub/voice/guard.py) checks registrations, shown numbers, calls, and flows, and never stops an emergency call. A [learned limit](../src/security_hub/hub/voice/traffic.py) notices some kinds of hidden data by the counters of a flow. All calls are simulated. | A real P-CSCF and PCF (Q1), counters of real calls (Q11), and a specification for 6G voice |
| N16 | Zero trust between network functions | An [NRF, a producer, and a proxy](../src/security_hub/hub/network_functions/sba_service.py) run over HTTP/2 and mutual TLS, with signed web tokens, certificates, and errors in the form of 3GPP. [Each request](../src/security_hub/hub/network_functions/sba.py) is checked for function, service, slice, network, and time, and at the UDM also for the subscriber. A proxy needs the consumer's own proof, limits each function's rate, and [reports](../src/security_hub/hub/network_functions/sba_proxy.py) unusual signaling. The Hub can have a function isolated, automatically only for the types that the operator lists, one at a time, and never the last one of a type. Isolations survive a restart, and a restarted producer hears of them again. An [XDP filter](../bpf/sba_segments.bpf.c), tested in a Linux kernel, drops packets between functions that may not communicate. The NRF, the UDM, and the proxy also run [in C++](../native/README.md) and pass the same attack tests. [Latency, attacks, and detection](design/zero-trust-sba.md#9-measured-latency-and-security) are measured. See the [full list](design/zero-trust-sba.md#11-done-not-done-and-further-improvements) of done, not done, and further improvements. | A test with real network functions (Q1), N32 between networks, the filter in a real cluster, training on real signaling (Q11), and the operator's choice of types (Q13) |

## Not done

These items need something that does not exist in this repository, such as a network, a radio, hardware, or a finished standard. They are left open instead of being imitated.

| ID | Item | Design | Waiting for |
| --- | --- | --- | --- |
| N4 | Connections to a commercial AMF, SMF, NWDAF, NSSAAF, and gNB, and any connection to a PCF or an NEF. The messages for the first five exist and were exchanged with lab versions (D46). | [Signaling](design/security-hub-design.md#each-network-element-and-the-hub) | Q1 |
| N10 | Real 5G stack and radio waveform tests | [Simulation design](design/ota-bit-flip-simulation-design.md#12-implementation-sequence-and-deliverables) | Q9 |
| N12 | 6G radio security features | [6G access security](design/6g-access-stratum-security.md) | 3GPP decisions |
| N15 | Verification of the TN-NTN rules with open-source 5G software: [tasks V1 to V9](design/ntn-security.md#tasks) | [TN-NTN security](design/ntn-security.md#9-verification-with-open-source-software) | A Linux test host for V1 to V6 and V8, two hosts for V7, and Q1 and Q12 for V9 |

## Needs more design information

These questions cannot be settled inside this repository. Until someone answers them, the code uses the assumption shown.

| ID | Question | The lab version assumes | Information needed | Who can answer |
| --- | --- | --- | --- | --- |
| Q1 | How does the Hub connect to each network function? | The interfaces of 3GPP Release 18 (D46), tried with lab versions of the functions. For slices, the Hub is the AAA server behind the NSSAAF, over RADIUS and TLS. | Which of these events and versions the operator's functions support, and latency limits | Network operator and vendors |
| Q2 | How is an access decision calculated? | All checks must pass; scores are not weighted. The limits are in a policy file: quarantine ends at a trust of 0.90 with risk of at most 0.30, and at 0.95 for a device that runs AI agents. In the separate clearance demo, a device signs at 0.70 and the gateway accepts at 0.72. | Inputs, their weight, and agreed trust limits | Project owner and operator |
| Q3 | What proves that a device is genuine and healthy? | A lab verifier signs a result that names the device, the request, and its software. It does not check any hardware evidence first. | Attestation format, hardware root of trust, and who verifies it | Device vendors and operator |
| Q4 | How does a device leave quarantine? | Three failed attempts or 300 seconds block the device. An operator releases it back to quarantine. | Slice and data network names, time limits, and retry rules. The 3GPP procedure is settled (D15). The lab uses EAP-TLS with TLS 1.3, and an operator may need another method. | Operator |
| Q5 | What happens when the Hub is down? | No access without the Hub: a failed audit write or an unknown state means refusal. The device's filter locks within 5 seconds, and a watchdog withdraws every slice after 15 seconds. 3GPP has no rule for an AAA server that stops answering. Emergency calls go on without the Hub (D43). Normal calls and everything else end. | Which other access continues, for how long, and who can override it | Mission-critical service owner |
| Q6 | What must be logged, and for how long? | Time, event, subject, target, outcome, reason, and policy version. By default, nothing is deleted. | Event fields, retention, access rules, and SIEM format | Operator security and privacy teams |
| Q7 | Which agent credentials are used? | Grants signed with Ed25519, or with a shared key in the small demo, valid for at most 300 seconds. Revocation applies at the next check. | Credential format, issuer, lifetime, and how fast revocation must take effect | Project owner and operator |
| Q8 | How would the Hub admit traffic to the AI domain, and where is the check in front of the PS domain? | The clearance demo checks a device for a slice named "AI domain". The gate stands between the translator and the PS domain, with a request format of this project. | The final AI1 and AI2 interfaces, and an agreed role for the Hub at the AI gateway | 3GPP study results |
| Q9 | Which 5G test stack is used? | A packet model without a radio or 5G stack. | Pinned software version, radio setup, and permission to test | Lab owner |
| Q10 | What has to move to post-quantum algorithms first? | ML-DSA-65 is optional for requests, grants, and attestation, and ML-KEM-768 for the TLS key exchange. Certificates are classical by default, and the audit log uses HMAC-SHA-256. | How long each kind of data must stay secret, the target algorithms, and the same inventory for the operator's systems | Operator and vendors |
| Q11 | Which data can train the models? | Generated telemetry and simulator runs. | Authorized, representative telemetry with labeled anomalies | Operator |
| Q12 | Which network functions report how a device is connected? | One trusted report holds everything: access type, protection, origin of the key, satellite, and position. No 5G interface delivers this together. | The source of each field, above all the origin of the key and the protection of the feeder link; which position method is trusted for geostationary satellites | Operator, core and satellite vendors |
| Q13 | Which network functions may the Hub isolate by itself? | None by default. For the types on the operator's list, two bad reports in a row are enough, unless it is the last available function of its type or another one is already isolated. | NF types, trust limits, the number of spare functions, and who reviews at any hour | Network operator |

## Needs investigation

These questions need a measurement, a test, or a closer reading of a specification, not a decision. The most important come first.

| ID | What to find out | Why it matters | How to start |
| --- | --- | --- | --- |
| I2 | How the detectors behave on real telemetry | False-alarm and detection rates are known for synthetic data only (L1) | Get authorized, labeled data (Q11), then measure both rates |
| I5 | Whether the eBPF filter works on real device kernels | It was tested on one Ubuntu kernel, over loopback only (L13) | Test on the target device, with its kernel version and network interfaces |
| I6 | How the Hub behaves over days, and with clients on many computers | Measured on one computer: 1,000 devices for 10 minutes without growing memory, 1,000 path reports, 8 at a time, twice as many clients as the Hub accepts, and a killed, frozen, or cut-off part. The start takes longer as the audit log grows: 10.5 s for 193,051 records. | Run `scripts/measure/measure_endurance.py --only long` for days, then send requests from several hosts |
| I8 | What post-quantum algorithms cost on a small device | [Sizes and times](design/security-algorithms.md#what-the-new-methods-cost) are known for one computer only. An ML-DSA-65 signature has 3,309 bytes, which matters on a slow radio link. | Run `scripts/measure/measure_crypto.py` on the target device, then measure over a radio link |
| I9 | Whether an outside reviewer can break the design | All reviews so far came from this project | Arrange an independent security review before any field trial |
| I10 | How to notice a short relay on a satellite link, or a manipulated modem | A relay that adds less than about 30 microseconds often passes the position check (L16) | Compare with a second satellite, or with a position method that the device cannot influence |

## Limitations

- **L1. Synthetic data only.** No model is calibrated for real traffic, and none may drive a production decision.
- **L2. No live network.** Nothing connects to a commercial 5G core, a radio, or a real device. The AMF, SMF, NWDAF, NSSAAF, and gNB in the tests are lab versions, and only the AUSF comes from another project.
- **L3. Stand-in cryptography in the simulation.** By default it imitates encryption and integrity protection. The published results and the packaged model use these stand-ins. The real AES-based pair is optional; SNOW 3G, ZUC, and the 256-bit algorithms are not implemented.
- **L4. Training data must be trusted.** The device's own baseline is bad if its first 20 samples are bad. The telemetry training tolerates a few bad rows and refuses many, but the first model has no previous one to compare with. An attack that is in all of its data stays unnoticed.
- **L5. Replay protection is in memory by default.** Without the optional file, a gateway restart forgets used tokens, so one could be replayed until it expires, about 30 seconds after it was issued. The file is shared by gateways on one host only.
- **L6. The simulation model sees only what a run shows.** It flagged all 30 encryption-only validation runs, but 21 of 30 shuffling runs. In the other nine, no altered packet got through, so they looked like protected runs. The fixed rule in D16 finds them, but it relies on the report saying honestly how many packets were authenticated.
- **L7. The 6G material may change.** It follows vendor proposals and unfinished 3GPP studies.
- **L8. No compliance claim.** Alignment with 3GPP, GSMA, ETSI, NIST, and ISO/IEC standards is a design aim.
- **L9. Application authentication does not cover packet headers.** Random flips that cancel out inside the header can pass while the data stays correct.
- **L10. State is saved only on request.** Without the optional files or [keepers](design/several-hubs.md), device states and revoked grants are forgotten when the process ends. Trust scores are never saved, so the monitor has to report again after a restart. The same holds for path reports.
- **L11. A shared grant key is still possible.** With it, anyone who can check a grant can also create one. Use an Ed25519 key pair instead, as the Hub service demo does.
- **L12. The Hub service is for a lab.** Its certificates come from a throwaway authority, and revocation lists have to be renewed and copied to the Hub by hand. A client can occupy all 32 connections by opening new ones again and again, so the Hub must not be reachable from an open network. It was tested under load on one computer only and has had no independent security review.
- **L13. The eBPF filter trusts root.** A process with root rights on the device can change it, and it was tested only over the loopback interface. It remembers at most 64 agent cgroups. Once they are used up, for example by many restarts in new cgroups, it can stay locked until the bootstrap agent restarts.
- **L14. The model of the core is only a model.** `LabCore` follows the slice rules in TS 23.502 clause 4.2.9. The lab AMF and NSSAAF around it exchange real messages, but NAS protection, NGAP, the radio, and Diameter are missing.
- **L15. Path reports are trusted.** The Hub believes what the network reports about a device's connection. All satellites, orbits, and delays so far are simulated.
- **L16. The position check has gaps.** Positions up to about 10 km away and short relays pass, about 16% of honest reports are refused with a beam of 100 km radius and about 47% with 500 km, and a single geostationary satellite cannot be checked at all.
- **L17. The slice watchdog is a lab design.** It sits where TS 23.502 allows an AAA proxy, but no real core knows such a lease. If every watchdog fails together with the Hub, slices stay open. With several watchdogs, one that loses only the Hub ends all access. Each restart of the watchdog gives every known device one more lease.
- **L19. The filter tells agents apart, not networks.** When one grant of an agent ends, all its connections end, also those to other networks, and it has to connect again.
- **L20. The network functions are lab versions.** They speak HTTP/2 and mutual TLS, but were tested only with each other and with one function of another project, on one computer. They cover a small part of the 3GPP interfaces. N32 between networks is a function call.
- **L21. Isolation is not always immediate.** 3GPP tokens cannot be revoked. A producer that misses the notice accepts an existing token until it expires, at most 120 seconds in the lab. A partner network gets no notice.
- **L22. The proxy misses quiet misuse.** In the simulation, theft at a normal rate was never noticed. The proxy's own rule also misses one forbidden attempt in 10 seconds; the agents find it by adding up the windows. A wrong setting that causes refusals isolated a healthy function in every run, if the operator allowed automatic isolation for its type, and the agents propose the same in 99 of 100 runs.
- **L24. Refusals in groups cause false alarms.** If a client tries each mistake three times, the agents raise about 26 false alarms a day for each function.
- **L23. The C++ programs are new.** They cover the NRF, the UDM, the proxy, and the gate of the AI domain, without roaming. One lock covers all decisions of a role. They were tested with memory checks and random input, but nobody outside this project has reviewed them.

- **L25. A fast AMF can take over a subscriber.** The UDM knows that a subscriber was authenticated, but not through which AMF. A compromised AMF that registers before the right one gets the subscriber until the next authentication. A handover to another AMF without a new authentication is refused. Subscribers are known by IMSI only, and the register is in memory.
- **L26. The gate for AI agents judges requests, not intentions.** An agent within its rights and limits can still mean harm, many devices together can use up the limits of the network, and a translator can drop requests unnoticed.
- **L27. Hidden data that behaves like speech passes.** The voice guard sees only counters. Data in turns (about 6 kbit/s) or in one direction (about 13 kbit/s) was never noticed. The limits come from simulated calls, and 0.14% of the good ones were ended by mistake.
- **L28. Voice over 6G has no specification.** The guard follows agreed principles of a draft study, which can change.
- **L29. The exception for emergency calls trusts the P-CSCF.** One that was taken over can mark any call as an emergency. The Hub records the calls, and does not stop them. The phone must also keep its own calls outside the control group of the AI agents, which the filter cannot check.
- **L30. Keepers must be honest.** A keeper that was taken over cannot forge a record, but it can hide some or grant the active place twice. Only the slice watchdog refuses a Hub that was replaced; a real core does not know which Hub is active. All Hub hosts share the audit key.
- **L31. The Hub trusts what the core reports.** An AMF that was taken over can say that a device left, and the device then needs a new clearance. It cannot clear a device this way. A function that stops reporting without an error is noticed only when its subscription is renewed, after 300 s at most.
- **L32. No proof against the radio.** The Hub reads counters, alarms, and causes that the gNB and the AMF report. It cannot see L1 and L2 itself, so an attack that causes none of them stays unnoticed.

## Suggested order

Most remaining steps start with a decision, a device, or a network:

1. Agree on the trust limits (Q2) and put them in the policy file. Find telemetry to calibrate the monitor (Q11, P2).
2. Settle the attestation format (Q3), and confirm EAP-TLS for slice authentication with an operator (Q4), then finish P1 and N5.
3. Choose the agent credentials and their issuer (Q7), then finish P3, N7, and N8.
4. Pick a target device, and test the bootstrap agent and the eBPF filter on it (N6).
5. Run the satellite tasks V1 to V6 in simulation (N15). They need a Linux host, but no radio and no operator.
6. Connect more functions of open-source cores to the lab, for example an AMF or an NSSAAF (N16), and an open-source IMS (N17). They need a Linux host too.
7. Work with an operator on Q1, Q5, Q6, and Q12 before finishing N1, N3, and N14 and starting N4.
