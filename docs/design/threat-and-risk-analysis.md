<h1 align="center">Threat and risk analysis</h1>

This page answers four questions for every threat in the [scope](../project/scope.md#scope) of the project: how serious is it, what prevents it, how is it noticed, and what stops it. It also analyzes the weaknesses of the project's own code. The threats of single areas are explained in more depth in the documents on [zero trust](zero-trust-sba.md#8-threats-and-what-stops-them), [satellite networks](ntn-security.md), and [outages](hub-outage-security.md).

## 1. Short answer

- **Well handled in the lab:** stolen, forged, and replayed credentials, devices without good evidence, agents without a grant, and failure of the Hub. For these, prevention, detection, and reaction exist and are tested.
- **Partly handled:** compromised functions, devices, and AI agents that behave almost normally. They are limited in what they can reach, but often not noticed.
- **Not handled:** signaling floods from the radio side, the user plane, and the platform that runs the core. The Hub neither sees nor stops them.
- **No finding means little.** The ratings are the project's own judgment. No operator has confirmed them, and nobody outside the project has tested the code (I9).

## 2. Method

1. **Find:** go through each connection in the design and ask what happens if one side is false, compromised, overloaded, or silent. The published threats come from the [5G vulnerability survey](security-hub-design.md#5g-control--and-user-plane-vulnerability-review) and the 3GPP studies TR 33.894 and TR 33.794.
2. **Rate:** likelihood and impact each get 1 (low), 2 (medium), or 3 (high). The risk is their product: 1 to 2 is low, 3 to 4 medium, and 6 to 9 high.
3. **Treat:** name what prevents, detects, and stops the threat.
4. **Prove:** name a test that carries out the attack. A control without a test does not lower the risk here.
5. **Rate again:** the risk that is left, if the lab control worked in the same way in a real network.

The likelihood assumes a network of a mission-critical operator with capable attackers. An operator has to rate each threat again for its own network.

| Attacker | Can do |
| --- | --- |
| Outsider | Reach interfaces without a valid certificate |
| Compromised device or AI agent | Use its own keys, ignore its own software, and lie about itself |
| Compromised network function | Use its own certificate and tokens |
| Compromised satellite or partner network | See or change what passes through it |
| Careless or dishonest administrator | Change settings, copy keys, and delete records |

## 3. Threats, detection, and reaction

"Before" is the risk without the control, and "after" the risk that is left. A dash means that nothing exists.

### Devices and AI agents

| ID | Threat | Before | Prevented by | Noticed by | Stopped by | After | Proof |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T1 | An unknown or changed device enters | 9 | Quarantine; signed evidence over a fresh nonce | Failed evidence, in the audit log | Blocked after 3 failures or 300 s | 3 | `test_a_device_leaves_quarantine_only_with_good_evidence` |
| T2 | A token or evidence is used twice | 6 | Each nonce works once | The second use is refused and recorded | Refusal | 2 | `test_a_restart_or_a_second_gateway_does_not_allow_a_replay` |
| T3 | A cleared device is compromised later | 9 | Short validity of evidence | The monitor's trust score | Quarantine below 0.90 (0.95 with agents), blocked below 0.72 | 6 | `test_production_access_is_withdrawn_when_evidence_worsens` |
| T4 | A device lies about its own trust | 6 | It cannot report its own scores | The network's score overrides its claim | The lower score decides | 2 | `test_network_assessment_overrides_the_device_claim` |
| T5 | An AI agent on the device goes rogue | 9 | Approved code hash, and a grant for each network | Refused connections | The filter lets it reach only the networks of its grants, and closes its connections about 1 s after a grant is revoked | 4 | `test_the_filter_follows_the_grant_of_each_agent` |
| T6 | A device ignores its own filter | 6 | - | The Hub refuses the agent's request | Its slice is withdrawn | 4 | `test_the_network_decides_even_if_the_device_skips_its_check` |
| T7 | An agent widens a delegated right | 4 | A grant can only become narrower | Refusal | Revoking a grant also ends everything below it | 1 | `test_delegation_can_only_narrow` |
| T8 | An attack is taught slowly to the detector | 4 | Samples far from the first ones are refused; a new telemetry model is compared with the previous one | Drift from the reference | No clearance; a person has to accept the new model | 2 | `test_slow_drift_cannot_teach_the_agent_to_trust_an_attack`, `test_a_large_change_needs_a_person` |

### Network functions

| ID | Threat | Before | Prevented by | Noticed by | Stopped by | After | Proof |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T9 | A stolen token or proof is used | 9 | The caller's certificate must match the token | Refusals, counted by the proxy | Refusal at the producer | 2 | `test_a_stolen_token_is_useless_to_another_function` |
| T10 | A function calls services that it does not need | 9 | A token for one service and slice; pairs in the XDP filter | Refused requests in 10 s windows, and added up over many windows | Isolation after 2 bad windows, if the operator allows it for the type | 3 | `test_forbidden_attempts_isolate_a_function_everywhere` |
| T11 | A valid function reads the data of all subscribers | 9 | An AMF reads only subscribers that it serves, and it needs a new authentication to take one over. An SMF gets session data only, for a limited number of subscribers. | Refused requests | Refusal at the UDM; an isolated AMF loses its subscribers | 4 | `test_a_valid_function_cannot_read_other_subscribers`, `test_an_smf_cannot_collect_subscribers` |
| T12 | One function floods others | 6 | A limit for each function | High rate, sent to review | Answer 429; others go on | 2 | `test_a_flood_gets_429_and_others_go_on` |
| T13 | The proxy itself is compromised | 6 | The consumer signs a proof that the proxy cannot create | - | A person isolates it | 4 | `test_a_proxy_needs_the_consumers_own_proof` |
| T14 | An attacker makes the Hub isolate healthy functions | 6 | High rate alone never isolates; the last one of a type stays | Every isolation is recorded | Only an operator releases it | 3 | `test_many_requests_alone_never_isolate` |
| T15 | A producer misses the notice of an isolation | 4 | Tokens last at most 120 s | The NRF gets no confirmation | The notice is sent again, and all of them when a producer registers after a restart; the token ends | 1 | `test_a_restarted_receiver_hears_of_isolations_again`, `test_without_a_notice_access_ends_with_the_token` |
| T16 | A partner network is compromised | 6 | Only listed partners, through the edge | Refusals | The token ends; there is no notice to partners | 4 | `test_a_partner_reaches_a_producer_only_through_the_edge` |

### Ground and satellite access

| ID | Threat | Before | Prevented by | Noticed by | Stopped by | After | Proof |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T17 | A handover to weaker protection | 6 | Rules for encryption, integrity, and links | The path report | Quarantine at once | 3 | `test_access_ends_at_once_after_a_bad_handover` |
| T18 | A satellite uses an old key after it was taken over | 4 | Keys that a satellite knew are refused | The origin of the key in the report | Refused until the core renews the key | 2 | `test_a_key_that_a_satellite_knows_is_not_used_afterwards` |
| T19 | A false position | 6 | Measured delays must fit the orbit | Contradiction in the measurement | Refusal | 4 | `test_false_positions` |
| T20 | Radio jamming | 6 | - | The device loses the Hub | Access ends safely, but service is lost | 6 | [ns-3 result](ntn-security.md#11-simulation-results) |

### The Hub itself

| ID | Threat | Before | Prevented by | Noticed by | Stopped by | After | Proof |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T21 | The Hub is killed, frozen, or cut off | 6 | [Several Hubs](several-hubs.md), of which another one takes over | Missing renewals | The filter locks within 5 s; a watchdog withdraws slices within 16 s | 4 | `test_a_silent_hub_loses_every_slice` |
| T22 | Overload of the Hub | 6 | 32 places, and time limits | Refused connections | Clients try again; no check is skipped | 4 | `test_no_check_is_skipped_under_high_load` |
| T23 | Records are changed or deleted | 6 | Linked, keyed records | Verification, and a witness on another host | No decision without a record | 2 | `test_a_shortened_or_rewritten_log_is_noticed` |
| T24 | Another server poses as the Hub | 6 | The role in the server's certificate | The client refuses | No connection | 1 | `test_a_device_cannot_pose_as_the_hub` |
| T25 | A key of the Hub, NRF, or authority is stolen | 6 | - | - | Revocation and replacement by hand | 6 | None: keys are files (Q7) |
| T26 | A false operator command | 6 | A certificate with the role `operator` | The name is recorded | - | 4 | `test_roles_and_bodies_are_checked` |

### Data and models

| ID | Threat | Before | Prevented by | Noticed by | Stopped by | After | Proof |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T27 | Bits are flipped in encrypted packets | 6 | Integrity protection | The receiver's check | The packet is dropped | 1 | `test_cipher_nia_rejects_without_recalculating_tag` |
| T28 | The packaged model file is damaged or replaced | 4 | Strict reading of the file; no executable format | Verification of the repository | The model is refused if it is damaged. A well-made false model is found only by comparing it with a new training run in CI. | 2 | `test_damaged_model_files_are_refused` |
| T29 | An AI result changes the network by itself | 9 | Plans of the Hub's own agents cannot be executed | - | A person decides | 1 | `test_intent_planning_is_authorized_and_never_executable` |

### AI agents in the AI domain

| ID | Threat | Before | Prevented by | Noticed by | Stopped by | After | Proof |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T34 | An AI agent on a device or at an edge site attacks the PS domain through the AI domain | 9 | A gate checks each signed request: host, grant, action, target, and limits. A person approves great impact. | Refusals, which become a sign of an incident | The agent is stopped in both domains, and its changes end | 4 | `test_random_events_never_break_the_rules`, `test_trust_lost_in_the_ai_domain_ends_access_to_the_ps_domain` |

T34 stands for 31 single attacks, each with its own test, in the [design for the AI domain](ps-and-ai-domain-security.md#4-how-an-ai-agent-can-attack-through-the-ai-domain). It stays at 4, because an agent within its limits can have a bad intention, and because messages between agents, models, and training data in that domain are not covered.

### Voice calls

| ID | Threat | Before | Prevented by | Noticed by | Stopped by | After | Proof |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T36 | A voice call shows a false number, or calls flood a victim | 6 | The number must belong to the registration; limits for calls and attempts | Refusals, which become a sign of an incident | Refusal | 4 | `test_a_false_number_is_refused` |
| T37 | A voice flow carries hidden data | 4 | A flow needs a call and fits its media | Fixed and learned limits for its counters | The call ends | 3 | `test_traffic_that_is_not_speech_ends_the_call` |
| T38 | The protection itself ends an emergency call: by lost trust, an unsafe path, an outage, or a restart of the Hub | 9 | No rule applies to an emergency call, and the P-CSCF can go past the Hub | The Hub records each one that went past it | - | 3 | `test_it_survives_every_loss_of_access`, `test_without_the_hub_only_an_emergency_call_starts` |
| T39 | A device loses its clearance, but keeps its calls or the changes of its AI agents | 6 | All parts follow one device state | A check each second | Calls and changes end in the same request | 2 | `test_lost_trust_ends_calls_and_changes_of_agents` |

T36 stays at 4, because calls from other networks and forged voices are not checked. T37 stays at 3, because data that behaves like speech passes. T38 stays at 3, because the core and the IMS are models. All attacks are in the [voice design](voice-security.md#3-what-an-attacker-wants-and-what-the-guard-does).

### Threats without any control here

| ID | Threat | Risk | What an operator needs instead |
| --- | --- | --- | --- |
| T30 | Signaling flood from devices against the AMF | 9 | Overload control in the RAN and AMF. The Hub gets a sign from the gNB (H5) and the AMF (H2) and shows it to a person, but it stops nothing |
| T31 | Escape from a container, or a takeover of the platform | 9 | Runtime protection, signed images, and few rights |
| T32 | False PFCP sessions on N4 | 6 | IPsec, a check of the peer, and a check of the session state. The Hub sees only sessions that the SMF reports (H3) |
| T33 | GTP-U abuse, or one device attacking another | 6 | Filters at the UPF, and monitoring of the user plane |
| T35 | A changed supplier component in the core | 6 | An SBOM, and checks of origin |

## 4. From detection to reaction

```mermaid
flowchart LR
    accTitle: From a sign of an attack to recovery
    Sign["1. Sign<br/>refusal, low trust,<br/>silence, bad path"] --> Judge["2. Judge<br/>fixed policy"]
    Judge -->|"clear"| Stop["3. Neutralize<br/>quarantine, block,<br/>isolate, withdraw"]
    Judge -->|"not clear"| Person["Review by a person"]
    Person --> Stop
    Stop --> Record["4. Record<br/>audit log and witness"]
    Record --> Recover["5. Recover<br/>new evidence, or<br/>release by an operator"]
```

| Sign | Time to notice | Time to stop | Who acts |
| --- | --- | --- | --- |
| Trust of a device drops | At the monitor's report | At once in the Hub, about 1 s at the device's filter | Hub |
| A grant is revoked | At once | About 1 s | Hub and device |
| A bad handover | At the network's report | At once | Hub |
| The monitor is silent | 60 s | At the next maintenance pass | Hub |
| The Hub is silent | 5 s at the filter, 15 s at the watchdog | Within 16 s | Filter and watchdog |
| Forbidden requests of a network function, one each second | 2 windows of 10 s | At once after the notice, 120 s at most without it | Hub if the operator allows it, or a person |
| Forbidden requests, one in 10 seconds | 1.7 minutes (median) by adding up the windows | When an operator decides | The agents propose it, a person decides |
| Forbidden requests, one or two a minute | 35.5% noticed within 15 minutes | When an operator decides | The same |
| Theft at the normal rate | Never noticed (0 of 600 windows) | - | Nobody |

| An AI agent misuses the AI domain | At the refusal | After 5 refusals by default; its changes at the next pass, once a second | Gate and guardrails |

The three rows before the last are measured in [simulations](../evidence/measurements.md#agents). Reactions are deliberately few: the Hub limits access. It does not repair a device, remove malware, or look for the attacker. The incident agent calls a function that the operator supplies when an incident is new or gets worse. The connection to a telephone, mail, or ticket system is not part of this project.

## 5. Weaknesses of this code

Checked on 30 December 2026:

| Check | Result |
| --- | --- |
| Known vulnerabilities of the Python packages (`pip-audit`) | Three in `cryptography` 48.0.1, see below. The older versions of `h2` and `hpack` that the project allowed had three more. |
| Static analysis of the Python code (`bandit`) | 83 notes, all of the lowest level, and none of a higher one. They concern calls of fixed programs, assertions, and random numbers in simulations and waiting times. |
| Python types and style (`pyright`, `ruff`) | No findings |
| C++ compiled with all warnings as errors, with GCC and Clang | No findings |
| C++ with memory checks and random input | About 1.3 million inputs on an earlier run and 0.7 million on this one, now also for the NRF and the subscriber checks, without a fault |
| Tests of the tests | Protections were removed one at a time. Tokens and proxies in Python: 49 of 51 noticed. Subscriber checks in Python: 59 of 61. The four others change nothing, because another check gives the same result. Gate for AI agents: all 81. C++: all 137. |
| Review by outsiders, or a penetration test | Not done (I9) |

### Vulnerabilities in other packages

| Vulnerability | Where | Does it reach this code? | Treatment |
| --- | --- | --- | --- |
| CVE-2026-59980 | `hpack` before 4.2.0: a crafted header takes very long to read | Yes, the HTTP/2 services read headers from other functions, although only after mutual TLS | The project now requires 4.2.0 |
| CVE-2025-57804, CVE-2026-71554 | `h2` before 4.4.1: headers that confuse a translation to HTTP/1.1 | No, nothing is translated to HTTP/1.1 | The project now requires 4.4.1 anyway |
| CVE-2026-69247 | `cryptography` 44 to 49: decryption of PKCS#7 | No, PKCS#7 is not used | Install version 50 or later where possible |
| CVE-2026-69248, CVE-2026-69249 | `cryptography` before 49: its check of certificate chains | No, chains are checked by OpenSSL, and proofs by the project's own code | The same |

The minimum version of `cryptography` stays lower on purpose: from version 49 on, there is no ready-made package for Macs with Intel processors. CI installs the newest versions and stops at any known vulnerability. The C++ programs use OpenSSL and nghttp2 of the operating system, so its updates have to be installed.

### Known weaknesses

| Weakness | Kind | Consequence | Status |
| --- | --- | --- | --- |
| An AMF that is faster than the right one can take over a subscriber just after an authentication | CWE-639 | T11 | Open. The specification has the same gap, because the UDM does not know which AMF asked for the authentication. |
| A compromised AUSF can confirm an authentication that never happened | CWE-639 | T11 | Open |
| Who serves which subscriber is kept in memory only | Design limit | After a restart, nobody can read until the subscribers are authenticated again | Open |
| Keys in files | CWE-522 | T25 | Open, needs hardware (Q7) |
| One certificate authority for every role | Design limit | A stolen authority key opens everything | Open (Q7) |
| A client with a certificate can fill all 32 connections of the Hub | CWE-770 | T22 | Open (L12) |
| A proxy can use a proof again until it ends, 5 s by default | CWE-294 | T13 | Accepted, as in 3GPP |
| A restarted producer does not know earlier isolations until it registers | CWE-613 | An older token works until the notices arrive | Accepted |
| Incidents are kept in memory only | Design limit | A restart forgets open incidents; the audit log keeps the decisions | Open |
| A wrong setting looks like an attack | Design limit | The agents propose to isolate a healthy function in 99 of 100 runs | A person decides |

## 6. What to do next

In the order of the risk that is left, as far as it can be solved in this repository:

| Step | Reduces | How to know that it works |
| --- | --- | --- |
| 1. Bind the confirmation of an authentication to the AMF that asked for it | T11 | An AMF that is faster than the right one is refused |
| 2. Receipts that the gate signs, and shares of the limits for important services | T34 | An agent notices that its request was dropped; many devices cannot use up everything |
| 3. Store who serves which subscriber | T11 | After a restart, the right AMF can go on, and no other can |

Step 1 needs a change on both sides: the AMF tells the AUSF who it is, and the AUSF passes it on. TS 29.503 has no field for it, so it would be an addition of this project.

**Done since the first version:** incidents that join signs from different sources, a message to an operator, detection of slow attempts, guardrails for agents, the check of single subscribers, isolations that a restarted producer hears of again, and a gate for AI agents. Theft at a normal rate still looks normal. What changed is how much can be stolen: an AMF reaches only the subscribers that it serves.

T30 to T33 and T35 need a real core and platform. T20 needs radio planning, and T25 needs hardware.
