<h1 align="center">Changelog</h1>

## Unreleased

**Before you upgrade from 0.2.3:**

- Upgrade the Hub and its devices together. The answer to `/v1/state` has a new field, and a device with this version does not open its socket filter without it.
- `PsDomainGateway` needs `networks`, the address ranges of each network, and the gate in C++ needs the same in its settings. Without ranges, a connection is refused with `network_has_no_addresses`. The ranges must cover everything that an agent needs, also its name server.
- Load the new `ps_domain_filter.bpf.c`. The map `approved_agents` is now `agent_networks`.
- Each agent now needs an allowed connection before the socket filter opens for it. A cleared device alone is not enough.
- A program that has its own socket filter class needs `follow` instead of `approve`, and its `set_cleared` gets the age of the answer as a second argument. One that has its own gateway class needs `cleared_agents`, which returns the address ranges of each agent.
- Imports from `security_hub.hub` and `security_hub.agents` stay the same. Imports of a module inside them change, because the modules are now in folders:

| Before | Now |
| --- | --- |
| `security_hub.hub.attestation`, `policy`, `quarantine`, `slices` | `security_hub.hub.access.` and the same name |
| `security_hub.hub.on_device`, `socket_filter` | `security_hub.hub.device.` and the same name |
| `security_hub.hub.ntn`, `orbit` | `security_hub.hub.satellite.` and the same name |
| `security_hub.hub.audit` | `security_hub.hub.audit.audit_log` |
| `security_hub.hub.witness` | `security_hub.hub.audit.witness` |
| `security_hub.agents.governance`, `grants`, `guardrails`, `registry`, `revocations` | `security_hub.agents.identity.` and the same name |
| `security_hub.agents.incidents`, `intent`, `investigation`, `local_inference`, `network_analysis`, `ota_simulation`, `placement`, `telemetry`, `translator` | `security_hub.agents.analysis.` and the same name |

`security_hub.hub.service` did not move.

- `train.load_jsonl` and `train.read_records` return a `Sample` with the metrics and the time, not only the metrics.
- `security-hub-train-baseline` needs about 400 events at the default false alarm rate. The option `--threshold` is gone, because the limit now comes from the data.
- `RobustBaselineDetector.score`, `top_metric`, and `TrustMonitor.assess` need the time of an event if the model has a daily profile.
- The translator refuses unknown metrics, windows, and missing parameters. The capability `security_events.query` is gone, because nothing answered it.
- `AnomalyAssessment` has two new fields, `occurred_at` and `metric`.

### Changed

- One command, `python scripts/check.py`, runs every test, claim, and demo side by side. It fails if a test did not run, and it names each skipped one.
- The code is easier to read: no Python function has more than 12 branches, repeated code is in one place, and each public class and function says what it is for. The style check in CI now enforces this. No decision and no reason has changed.
- `HubClient` starts with the address that answered last, and goes on to the next one if a Hub says that it is not active.
- An incident that a person has decided stays closed after a restart. Before, reading the log again opened it again.
- `AuditLog` can confirm many records at once (`batch`) and can be closed.
- A grant that is revoked or ends also closes the open connections of its agent to that network, at the device's next question to the Hub. Its other networks and other agents on the device go on.
- After a new clearance, every agent has to connect again.
- Slice withdrawals are sent while the device states are unlocked, so a slow watchdog no longer holds up other devices with each one. After a missing answer, new clearances are refused at once until the watchdog answers again.
- `NetworkAnalysisAgent` compares only findings that lie within 5 minutes. Before, it ignored the time.
- The packet simulation and its model training need half the time. The results are the same, but the code hash in the reports is new.
- The poster shows how network functions trust each other, how a person decides about an incident, and what stops an AI agent that turns against the network.
- The example telemetry covers two weeks with quiet nights and weekends.
- The scripts are in folders by purpose: `scripts/data`, `scripts/measure`, and `scripts/release`. The tests follow the folders of the code.
- `PsDomainGateway` takes `agent_stopped`, so that an agent that the guardrails stopped also loses its open connections.
- The main design has one 5G-EIR, as 3GPP has, and shows that the UDM, and not the AMF or SMF, uses the UDR.
- Every source file starts with what it is for and how it fits into the design.
- The slice is optional in requests to the NRF, as in TS 29.510. The token then lists only the slices that both sides share.
- The filter's lease counts from when the device asked, not from when the answer came.

### Added

- The socket filter for AI agents tells networks apart. An agent reaches only the address ranges of the networks that it has a grant for, over IPv4 and IPv6. Before, a grant for one network opened all of them, and the end of one closed all.
- The filter between network functions also works with IPv6. An IPv6 packet that poses as an allowed IPv4 address is dropped, and so are extension headers and router advertisements.
- Several Hubs that work as one (`security_hub.hub.cluster`): three keepers store every decision, and another Hub takes over in 3 to 4 seconds. See the [design](docs/design/several-hubs.md), `examples/demos/run_cluster_demo.py`, and `scripts/measure/measure_cluster.py`.
- **Folders have clearer names.** Documents are in `docs/project`, `docs/evidence`, `docs/poster`, `docs/design`, and `docs/guides`. Examples are split into `examples/demos` and `examples/data`. `simulations` is now `external-models`. The tests of the Hub are in the same folders as its code, and those of the C++ programs in `tests/native`.
- **Changed imports:** the agent modules moved to `security_hub.agents.identity` and `security_hub.agents.analysis`. Names imported from `security_hub.agents` itself work as before.
- Fixed: the tests stopped with an import error when they were started with `discover -s tests`, as the CI does. The type check needed packages that the CI did not install. One test needed a file that the source archive does not have, which stopped the delivery check.
- When a Python test fails in the CI, the page of the run names it and shows its traceback. Before, only people with a GitHub account could read the reason.
- Removed the page with BibTeX entries for the sources. The entry for this project stays in the README.
- The PDF edition is now a research report: a full cover picture, a title page, an abstract with keywords, chapters from introduction to conclusion, numbered figures, and numbered references. The new page on [research questions and method](docs/project/research-method.md) belongs to it.
- A chapter on [security contexts](docs/design/security-hub-design.md#security-contexts): the keys, counters, and states of 3GPP, the context that the Hub decides with, how both meet, and which attacks stay open.
- `AGENTS.md` with the rules and commands for AI tools, and quick links at the top of the README.
- `validators.toml` links each claim to its proof, and `scripts/data/validate_claims.py` checks all of them offline in seconds.
- Signaling between the Hub, the RAN, and the core (`security_hub.hub.core_network`): slice authentication with EAP-TLS, events of the AMF, SMF, and NWDAF, reports of a gNB, and withdrawals over RADIUS and TLS. `CoreSignaling` and `ConnectedHub` join it to a running Hub. See `examples/demos/run_signaling_demo.py`.
- `HubService.withdraw` returns a device to quarantine when the core reports something about it.
- The [main design](docs/design/security-hub-design.md) shows every interface, protocol stack, message, and agent, with 19 PlantUML diagrams in `docs/diagrams/`, and compares the project with TS 33.501.
- The gate of the AI domain in C++, state that survives a restart, several threads, and IPv6 for the C++ programs. `RemoteGate` connects the Hub to that gate.
- Agents that work together from a question to a decision: `TelemetryStore`, `InvestigationAgent`, `IncidentAgent`, and the `IncidentDesk`, with `examples/demos/run_agents_demo.py`. Only an operator can block or isolate.
- A [security design](docs/design/ps-and-ai-domain-security.md) for all functions of the 5G SA core, the PS domain, and the AI domain, with 31 attacks by AI agents on devices and at edge sites.
- `AiDomainGate`: checks what AI agents ask of the network through the AI domain, with `examples/demos/run_ai_domain_demo.py`.
- `VoiceGuard`: checks registrations, calls, and flows of voice over 5G (VoNR), prepared for 6G, with a [design](docs/design/voice-security.md), `examples/demos/run_voice_demo.py`, and `scripts/measure/measure_voice.py`.
- `HubParts`: the running Hub now also serves the voice guard, the AI domain gate, network functions, and the incident desk, with `examples/demos/run_whole_hub_demo.py`. A device that loses its clearance loses its calls and the changes of its agents in the same request.
- `VoiceProxy`: emergency calls start and go on while the Hub is down. `LabCore` models sessions for emergency calls.
- `AuditLog.read_on`: a reader gets only the new records, verified. The incident desk uses it and no longer reads the whole log each time.
- `IncidentDesk.decide` can check that a grant belongs to the person who sent it.
- `scripts/measure/measure_core.py` connects the AUSF of the open-source core free5GC to the lab NRF and UDM.
- `NfAddress` in a profile tells consumers where a function is. The NRF also issues tokens for its own services.
- The NRF and the UDM in C++.
- `SubscriberRegister`: the UDM checks which AMF serves a subscriber, and limits how many an SMF may ask about. A valid token alone does not open every subscriber.
- A producer or proxy that registers again after a restart hears of every isolation again.
- [Who is responsible](docs/guides/ai-agents.md#who-is-responsible-for-what) for each step of a security procedure.
- `Guardrails` for agents: an emergency stop, a budget, an automatic stop after refusals, and checks of input and output.
- `SlowAttemptDetector` notices rare refused requests by adding them up over many windows.
- `train_validated`: training with a daily profile, the influence of the load, an alarm limit from separate data, and a test on new data. It refuses data that contains many unusual events, and a large change against the previous model.
- [Claims and measurements](docs/evidence/measurements.md) with plots, and [use cases](docs/project/use-cases.md).
- `SeveralWatchdogs`: slice watchdogs on different hosts, so that one of them may fail together with the Hub.
- `HubService.enroll` replaces the lists of slices and agent devices while the Hub runs. Only the devices that the change affects return to quarantine.
- `scripts/measure/measure_endurance.py` measures many path reports at once, a silent watchdog, and a long run.
- A design for [zero trust between network functions](docs/design/zero-trust-sba.md), with a lab model in `security_hub.hub.network_functions.sba`, a demo, and tests. It covers tokens, proxies, roaming, micro-segmentation, and isolating a compromised function.
- A lab proxy that watches signaling (`security_hub.hub.network_functions.sba_proxy`), and an XDP filter that separates network functions (`bpf/sba_segments.bpf.c`).
- An NRF, a producer, and a proxy that run over HTTP/2 and mutual TLS (`security_hub.hub.network_functions.sba_service`), with the paths, tokens, certificates, and errors of 3GPP as far as the lab uses them. They need the new optional extra `sba`.
- The proxy [in C++](native/README.md), with the same tests as the Python version, a fuzz test, and a comparison in the benchmark.
- A [scope page](docs/project/scope.md): what is in scope and what is not, the limitations and their consequences, what the design recommends, what is built or missing, what the AI part is, and who can use the project.
- A [threat and risk analysis](docs/design/threat-and-risk-analysis.md). CI also checks the packages for known vulnerabilities.
- Isolations of network functions can be stored, so that they survive a restart of the NRF.
- `scripts/measure/measure_sba.py` measures what the checks between network functions cost and stop. It needs the `sba` extra.
- The poster is also available as a [JPEG](docs/poster/poster.jpg).

### Fixed

- The thread check of the C++ programs in the CI no longer reports races inside OpenSSL that are none. It still reports those of this project.
- The test of many slice withdrawals in one request no longer fails now and then in the CI. It depended on how fast the disk of the computer is.
- `measure_endurance.py` can run for up to 24 hours. Before, its certificates ended after one hour. It now also stops at the first failure, and not only at the end.
- An answer of the Hub that arrives late no longer opens the socket filter again after a newer one has closed it.
- The C++ programs finish reading the certificate of the authority and sort the revocation list before the threads share them. Before, the first requests could make two threads use the same data at once.
- Each server and client of the Hub refuses settings that allow a version of TLS before 1.3. Before, only the settings made by `tls_context` were safe.
- A server that was closed could still take the first connection of the next one at the same moment, and drop it. `Listener` now ends for certain before its port is free, for HTTP/2 and RADIUS. Too many open files no longer end a server.
- The training times on the claims page did not match the stored measurement. A test now compares them.
- In the PDF edition, wide drawings were cut off on the right. They now shrink to the page.
- A bootstrap agent that restarts removes the agents that an earlier one left in the filter. Before, they kept their access.
- The `sba` extra requires `h2` 4.4.1 and `hpack` 4.2.0. Older versions have known vulnerabilities, one of which lets a crafted header take very long to read.
- A certificate with a critical extension that the check does not know is refused, as RFC 5280 requires.
- A failed change of the filter is tried again, also when its result is not known.
- A watchdog that refuses the Hub's certificate role counts as a refusal, not as a missing answer.

## 0.2.3 (2026-12-29)

**Before you upgrade from 0.2.2:**

- Add `production_trust_with_agents` to your policy file, for example `0.95`. Without it, the file is refused.
- Name the devices without AI agents by passing the others as `PsDomainGateway(agent_devices=[...])`. Without that list, every device needs the higher trust.
- Upgrade the Hub and its devices together. A device with this version does not open its socket filter for an older Hub.
- Give the Hub's certificate the role `hub`. Clients refuse any other server.
- Renew grants before they end. One expired grant sends a cleared device back to quarantine.

### Changed

- The release workflow uploads to PyPI only if the repository variable `PUBLISH_TO_PYPI` is `true`, so a missing PyPI publisher no longer fails a release.
- The source archive includes the ProVerif model that a test reads.
- Policy files need `production_trust_with_agents`. The version of the lab policy is now `lab-access-policy-v2`, and that of the PS-domain check `lab-ps-access-v2`.
- A grant that is not yet valid raises "not valid yet". One without a deadline, past its deadline, or with a deadline beyond the longest lifetime raises `GrantDeadlineError`, a kind of `GrantError`.
- `HubService` refuses a `slice_renewal_s` that is not a positive number.
- `HubClient` checks the role in the server's certificate: `hub` by default. A client for an audit witness needs `server_role="witness"`.
- `SliceControl` needs `renew` and `revoke_all`, so that slices can end by themselves when the Hub falls silent. `LabCore` has both.
- The poster shows the RAN, transport, and core domains, and the policy engine inside the Hub.
- A bootstrap agent waits a random 80 to 100% of its interval, so devices do not all return at the same moment.
- The poster image shows ground and satellite access, and how a device loses access again.
- The repository is now called `5G-CN-Security-Hub`. GitHub redirects the old address. The package and container names stay the same.

### Added

- A stricter trust limit for devices with AI agents (0.95 against 0.90), `AccessContext.runs_agents`, and `PsDomainGateway(agent_devices=...)` for the operator's list of devices that may run agents.
- The delivery ZIP includes `external-models/`, which the documents link to.
- A [defense-in-depth document](docs/design/defense-in-depth.md) for each layer, with what happens when the network changes during a clearance.
- `QuarantineController.return_for_clearance`.
- `SliceWatchdog.close` stops its threads.
- `SliceWatchdog` and `RemoteSlices`: a watchdog on another host withdraws every slice about 15 seconds after the Hub stops renewing it. A [design document](docs/design/hub-outage-security.md) describes the threats while the Hub is down, and `scripts/measure/measure_outage.py` measures them.
- A test and a measurement under overload: with twice as many clients as the Hub accepts, no check is skipped.
- [Simulations](external-models/README.md) of the satellite rules with SGP4, ProVerif, and ns-3, with their results in the TN-NTN design and further satellite challenges.
- `AuditLog.records` yields the verified records.
- Type checking with Pyright and linting with Ruff in CI. All 222 type errors are fixed.
- A TN-NTN section in the README with the checks and the open debt.
- A citation with the article's details at the end of the README.
- A [description of every security algorithm](docs/design/security-algorithms.md) that protects on-device AI agents with a 5G SA core, with an inventory, test results, and measured costs.
- The real 5G algorithms 128-NEA2 and 128-NIA2 in the simulation (`--algorithms nr-aes`, clearance extra), checked against published 3GPP test vectors.
- `tls_context(post_quantum=True)` requires a key exchange that combines X25519 with ML-KEM-768. It needs Python 3.15 and OpenSSL 3.5.
- `AuditWitness` keeps the newest hash of the audit log on another host.
- `QuarantineController(slices=...)` allows and revokes the production slice. `LabCore` models the 3GPP rules for tests.
- `scripts/measure/measure_crypto.py` measures the size and time of the algorithms.
- Security for handovers between ground and satellite networks (TN-NTN): a [design document](docs/design/ntn-security.md), `AccessPathMonitor`, the Hub route `/v1/path`, a demo, and `scripts/measure/measure_ntn.py`.
- Certificate revocation: `LabCertificateAuthority.revoke` and `tls_context(revoked=...)`. Operators can block a device with `/v1/block`.
- Post-quantum certificates with ML-DSA-65, where the installed `cryptography` version supports them.
- A second Hub on the same host takes over when the first one stops (`ActiveLock`, `HubClient(standby=...)`).
- `scripts/measure/measure_hub.py` measures load, the time to cut off a device, and the takeover.
- The simulation report assessment names runs whose packets had no integrity protection.

### Security

- A grant without a deadline, with a past one, or with one too far away sends a cleared device back to quarantine, so all its agents must wait for a new clearance.
- The slice watchdog expires leases in threads of its own and returns within about a second, however slowly the core answers. An authorization that could not start in time is dropped. One that had already started can still complete, and the Hub then withdraws it. A withdrawal ends the lease at once, before the core is asked.
- A restart can no longer release a blocked device when the stored device states were replaced with older ones or lost. The audit log decides.
- Slices of cleared devices no longer stay open while the Hub is down.
- Another server of the same certificate authority can no longer pose as the Hub.
- The on-device socket filter locks by itself when the bootstrap agent stops.
- A device goes back to quarantine when its monitor stops reporting.
- A connection to the Hub ends after 30 seconds, so slow clients cannot hold every place.

### Fixed

- A half-written audit record after a full disk no longer makes the log unreadable.
- The design named the wrong 3GPP service for changing a device's slice. It now uses slice-specific authentication (TS 23.502 clause 4.2.9).
- An audit log with a saved copy of its last hash no longer reports missing records after a crash during archiving.
- Running all release jobs again no longer fails because the release exists, and an already published version can be uploaded to PyPI by hand.

## 0.2.2 (2026-12-29)

The Python code is the same as in 0.2.1.

### Added

- The release workflow also publishes the Python package to PyPI as `security-hub-ai`, with its own short project page.

## 0.2.1 (2026-12-29)

The Python code is the same as in 0.2.0.

### Added

- The published container image also supports 64-bit ARM, such as Apple silicon and ARM servers. CI tests it on ARM hardware.

## 0.2.0 (2026-12-29)

### Changed

- The device clearance code is now one package, `security_hub.clearance`. Its optional extra is called `clearance` instead of `legacy`.
- The simulation model is new. Version 1 was trained on hand-written random numbers and flagged every attacked run. Version 2 learns from simulator runs and tells blocked attacks from successful ones.
- The simulation model ships inside the Python package, so `security-hub-run-ota` works from any folder.
- `security-hub-train-ota-baseline` writes to `artifacts/` unless you name another file.
- Only a verified grant can produce a verified `Principal`. Its `verified` argument is gone.
- `docs/README.md` is now an index. The main design document moved to `docs/design/`.
- Reference PDFs have short, consistent names and an [index](references/README.md).
- The delivery ZIP includes every tracked file in `deploy/`, `docs/`, and `examples/`.

- The source archive includes the examples, so its tests can run. Package metadata now states the license and project links.
- Packages are built from a clean copy of the tracked files, so local leftovers cannot end up in them.

### Fixed

- A device that left out a metric received full trust.
- The gateway accepted settings that switched off its trust check, keys of the wrong type, and a second registration that replaced a device's key.
- Two copies of one token, sent at the same moment, could both pass the replay check.
- Training on a metric that never changed made any later change an alert.
- Bad input files and arguments crashed the commands with a traceback. They now print one line and exit with status 2.
- Reusing a run name replaced the earlier report.
- An agent could still be connected if its device was blocked while the decision was being made.
- JSON files with a repeated key were accepted, and the last value won silently.
- One key could be used for every role, and grants could be delegated without limit.
- A clock that ran backwards could extend the quarantine time or bring a revoked grant back.
- Names could contain control characters or look-alike Unicode forms.

### Added

- Lab versions of the access policy, quarantine flow, on-device agent access to the PS domain, audit log, and agent grants, with a demo.
- A lab Hub service over mutual TLS, with a role for each client, and a demo. Simulation events can be sent to it.
- An eBPF socket filter in C that keeps on-device agents off the network until the device is cleared.
- An operator policy file, signed attestation results, and a syslog export of the audit log.
- Ed25519 grants, key replacement, revocation across processes and hosts, an agent registry, device certificates, and optional ML-DSA-65 signatures.
- Files that keep device states, revoked grants, and used tokens across a restart; archives and a retention limit for the audit log.
- A monitor that measures the trust and risk scores for the Hub.
- Six agents that verify the repository, and three AI reviewer definitions.
- `security-hub-score-telemetry`, the `cipher_app_auth` protection mode, records of failed and cancelled runs, and measured [results](docs/evidence/results.md).
- A [security policy](SECURITY.md), weekly dependency updates, and CodeQL code scanning.
- README sections for the vision, objectives, and goals, the conclusion, a disclaimer, and the author and license.
- An explanation for every class and function, enforced by a test.
- A release workflow: a version tag tests, builds, and publishes the packages and the container image.
- Tests that check documentation links, indexes, and reference file names.

### Removed

- `requirements.txt`. Install `'.[clearance]'` instead; it lists the same two packages.

### Update your code

| Before | Now |
| --- | --- |
| `security_hub.agents.behavior` | `security_hub.clearance.behavior` |
| `security_hub.agents.device_agent` | `security_hub.clearance.device_agent` |
| `security_hub.gateway.core_gateway` | `security_hub.clearance.core_gateway` |
| `pip install '.[legacy]'` | `pip install '.[clearance]'` |

### Moved files

| Before | Now |
| --- | --- |
| `docs/README.md` | `docs/design/security-hub-design.md` |
| `examples/run_simulation.py` | `examples/demos/run_clearance_demo.py` |
| `models/ota-simulation-anomaly-v1.json` | `src/security_hub/ml/pretrained/ota-simulation-anomaly-v2.json` |
| `src/security_hub/agents/behavior.py` | `src/security_hub/clearance/behavior.py` |
| `src/security_hub/agents/device_agent.py` | `src/security_hub/clearance/device_agent.py` |
| `src/security_hub/gateway/core_gateway.py` | `src/security_hub/clearance/core_gateway.py` |

### Renamed references

Each file stayed in its folder.

| Before | Now |
| --- | --- |
| `industry/09_29_Capgemini-press-release_Capgemini-enables-Swedens-next-generation-emergency-communications-network-2.pdf` | `capgemini-sweden-emergency-network.pdf` |
| `industry/6G Core AI Infusion.pdf` | `6g-core-ai-infusion.pdf` |
| `industry/6G Security.pdf` | `6g-access-stratum-security.pdf` |
| `industry/AI Cyber Defense Playbook.pdf` | `ai-cyber-defense-playbook.pdf` |
| `industry/Architecture of the AI domain in the 6G core network.pdf` | `ericsson-6g-ai-domain-architecture.pdf` |
| `industry/Interworking-Function-IWF-Interworking-of-LMR-networks-with-3GPP-Mission-Critical-Services.pdf` | `tcca-lmr-3gpp-interworking.pdf` |
| `industry/security_article_web.pdf` | `ericsson-securing-5g-networks.pdf` |
| `industry/zero-trust-and-5g (1).pdf` | `ericsson-zero-trust-5g.pdf` |
| `research/6G-Security-Challenges-and-Opportunities.pdf` | `6g-security-challenges-and-opportunities.pdf` |
| `research/6G-Wireless-Communications-Security-Technologies-and-Research-Challenges.pdf` | `6g-wireless-security-technologies.pdf` |
| `research/A_Systematic_Analysis_of_5G_Networks_With_a_Focus_.pdf` | `5g-core-security-systematic-analysis.pdf` |
| `research/Bit-Flipping_Attack_Exploration_and_Countermeasure.pdf` | `5g-bit-flipping-attack.pdf` |
| `research/Cybersecurity landscape.pdf` | `railway-signaling-cybersecurity.pdf` |
| `research/E2E_Network_Slicing_for_Enhanced_Cybersecurity_Orc.pdf` | `network-slicing-cybersecurity.pdf` |
| `research/Next-Generation_Security_in_the_6G_Era_The_Role_of_AI_in_Safeguarding_Future_Networks.pdf` | `6g-ai-security-survey.pdf` |
| `research/Novel Zero-Trust Identity Framework for Agentic AI.pdf` | `agentic-ai-zero-trust-identity.pdf` |
| `research/Paper6-IJIRMPS-Mission-CriticalP5GNetworkPlanning.pdf` | `private-5g-mission-critical-planning.pdf` |
| `research/Review-on-PLS-1.pdf` | `physical-layer-security-review.pdf` |
| `research/Security Vulnerabilities in 5G Control and User Planes.pdf` | `5g-control-user-plane-vulnerabilities.pdf` |
| `research/Semantic Meta-Alignment for Zero-Shot Threat Classification.pdf` | `smeta-zsl-threat-classification.pdf` |
| `standards-and-guidance/20260217-SP-Cybersecurity-Spec-1.1-Decision-2026-01.pdf` | `eu-rail-cybersecurity-spec-1.1-decision.pdf` |
| `standards-and-guidance/C2M2 Version 2.1 June 2022.pdf` | `doe-c2m2-v2.1.pdf` |
| `standards-and-guidance/CYBERSECURITY BEST PRACTICES GUIDANCE.pdf` | `fcc-csp-cybersecurity-best-practices.pdf` |
| `standards-and-guidance/D07360000060019PDFE.pdf` | `itu-telecom-cybersecurity-regulation.pdf` |
| `standards-and-guidance/D07360000060020PDFE.pdf` | `itu-workshop-regulation-trends.pdf` |
| `standards-and-guidance/DOC-425928A1.pdf` | `international-partners-joint-statement-2026.pdf` |
| `standards-and-guidance/Key_Practices_for_Incident_Readiness_and_Response_in_Super_Intelligence _Training_and_Evaluation.pdf` | `si-incident-readiness-key-practices.pdf` |
| `standards-and-guidance/NIST.IR.8623.ipd.pdf` | `nist-ir-8623-ipd.pdf` |
| `standards-and-guidance/NIST.SP.1347.pdf` | `nist-sp-1347.pdf` |
| `standards-and-guidance/NIST.SP.2400-101.pdf` | `nist-sp-2400-101-ipd.pdf` |
| `standards-and-guidance/NIST.SP.800-61r3.pdf` | `nist-sp-800-61r3.pdf` |
| `standards-and-guidance/Using-TLS-to-protect-data_0.pdf` | `ncsc-tls-guidance.pdf` |
| `standards-and-guidance/cybersecurity-threat-profile-development-guide-july-2026.pdf` | `doe-threat-profile-development-guide.pdf` |

## 0.1.0

First version: design documents, advisory agents, bit-flip simulation, device clearance demo, and delivery package.
