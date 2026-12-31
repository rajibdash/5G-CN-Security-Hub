<h1 align="center">Use cases</h1>

This page lists what the Security Hub is meant to do in a 5G core network, and how far each case works here. "Lab" means that code and a test exist, with stand-ins for the network. No case was tried in a real network.

## Overview

| ID | Use case | Who uses it | State |
| --- | --- | --- | --- |
| U1 | [Let a new device in](#u1-let-a-new-device-in) | Security operations | Lab |
| U2 | [Control AI agents on a device](#u2-control-ai-agents-on-a-device) | Device owner, security operations | Lab |
| U3 | [Remove a compromised device](#u3-remove-a-compromised-device) | Security operations | Lab |
| U4 | [Limit what a network function may do](#u4-limit-what-a-network-function-may-do) | Core engineering | Lab |
| U5 | [Isolate a compromised network function](#u5-isolate-a-compromised-network-function) | Security operations, core engineering | Lab |
| U6 | [Check a handover to a satellite](#u6-check-a-handover-to-a-satellite) | Mission-critical service | Lab, with known gaps |
| U7 | [Stay safe while the Hub is down](#u7-stay-safe-while-the-hub-is-down) | Operations | Lab |
| U8 | [Let agents watch telemetry](#u8-let-agents-watch-telemetry) | Security analyst | Lab |
| U9 | [Prove what was decided](#u9-prove-what-was-decided) | Auditor | Lab |
| U10 | [Train the detector and keep it current](#u10-train-the-detector-and-keep-it-current) | Data engineer, security analyst | Lab |
| U11 | [Compare protections against altered packets](#u11-compare-protections-against-altered-packets) | Researcher | Simulation |
| U12 | [Let AI agents ask for changes in the network](#u12-let-ai-agents-ask-for-changes-in-the-network) | Owner of an AI service, core engineering | Lab |

The [measurements](../evidence/measurements.md) show how well they work. The [threat analysis](../design/threat-and-risk-analysis.md) rates the threats named here.

## Cases that work in the lab

### U1. Let a new device in

- **Starts when:** a device registers for the first time, or comes back after losing trust.
- **Flow:** quarantine, then signed evidence about its software, then the trust and risk scores from the network's monitor. A fixed policy decides, and the core changes the allowed slice.
- **Goes wrong when:** evidence is old, forged, or missing. After three failures or 300 seconds, the device is blocked until an operator releases it.
- **Try it:** `python examples/demos/run_hub_demo.py`, or `python examples/demos/run_hub_service_demo.py` with real connections.
- **Proof:** `test_a_device_leaves_quarantine_only_with_good_evidence`
- **Still missing:** evidence from device hardware (Q3), and the NSSAAF and AMF of a vendor (N4). `python examples/demos/run_signaling_demo.py` shows the whole dialogue with lab versions.

### U2. Control AI agents on a device

- **Starts when:** an AI agent on a cleared device opens a connection.
- **Flow:** the agent needs approved code and its own short-lived grant. The Hub decides, and a filter in the Linux kernel opens the addresses of this network for this agent only.
- **Goes wrong when:** the grant ends or is revoked. The filter then closes the agent's open connections to that network.
- **Try it:** `python examples/demos/run_hub_demo.py`; the kernel filter needs Linux and `sudo python3 bpf/test_filter.py`.
- **Proof:** `test_the_filter_follows_the_grant_of_each_agent`
- **Still missing:** a test on a target device (I5).

### U3. Remove a compromised device

- **Starts when:** its trust score falls, the monitor stops reporting, or an operator blocks it.
- **Flow:** the Hub withdraws the slice, and the device's filter closes. Coming back needs new evidence, or an operator.
- **Try it:** `python examples/demos/run_hub_service_demo.py`
- **Proof:** `test_a_person_blocks_an_attacked_device`
- **Still missing:** a trust score from real measurements (Q11). A device that behaves almost normally is not noticed.

### U4. Limit what a network function may do

- **Starts when:** one network function calls another, for example an AMF that asks the UDM.
- **Flow:** the NRF issues a token for one service and slice. The producer checks the token, the caller's certificate, and the proof behind a proxy. The UDM also checks the subscriber: an AMF reads only those that it serves. An XDP filter drops packets between functions that never need to talk.
- **Try it:** `python examples/demos/run_zero_trust_sba_demo.py`
- **Proof:** `test_a_function_reaches_only_its_service_slice_and_time`, `test_a_stolen_token_is_useless_to_another_function`, `test_a_valid_function_cannot_read_other_subscribers`
- **Still missing:** an AMF that is faster than the right one can take over a subscriber just after an authentication (L25). Other functions than the UDM have no such check.

### U5. Isolate a compromised network function

- **Starts when:** the proxy counts refused requests.
- **Flow:** many refusals in one window ask for a review, or isolate the function if the operator allows this for its type. Rare refusals add up over many windows. If a second source also notices something, the agents propose isolation, and an operator decides at the incident desk.
- **Try it:** `python examples/demos/run_agents_demo.py`
- **Proof:** `test_slow_attempts_of_a_function_are_noticed_and_it_is_isolated`, `test_only_a_person_ends_an_incident`
- **Still missing:** theft at a normal rate is not noticed, and a wrong setting looks like an attack.

### U6. Check a handover to a satellite

- **Starts when:** a device moves between a ground cell and a satellite.
- **Flow:** the network reports the new path. The Hub checks encryption, keys, orbit, and position, and ends access if one of them is not good enough.
- **Try it:** `python examples/demos/run_ntn_demo.py`
- **Proof:** `test_access_ends_at_once_after_a_bad_handover`
- **Still missing:** false positions below about 10 km pass, and 16% to 47% of honest reports are refused (L16).

### U7. Stay safe while the Hub is down

- **Starts when:** the Hub stops, freezes, or cannot be reached.
- **Flow:** the filter on the device closes within 5 seconds. A watchdog on another host withdraws every slice within 16 seconds. An emergency call goes past the Hub. [Another Hub](../design/several-hubs.md) takes over in about 3 to 4 seconds, and knows every block.
- **Try it:** `python scripts/measure/measure_outage.py`
- **Proof:** `test_a_silent_hub_loses_every_slice`, `test_without_the_hub_only_an_emergency_call_starts`
- **Still missing:** a rule for other access that must go on, such as normal calls of rescue services (Q5) and a test on separate hosts (N1).

### U8. Let agents watch telemetry

- **Starts when:** an agent with a grant asks about one function or the whole network.
- **Flow:** the guardrails check the question, the coordinator checks the rights, and the translator turns it into a read-only request. The model judges the events, and signs from different sources become one incident.
- **Goes wrong when:** an agent asks too often, tries forbidden things, or sends text instead of names. The guardrails stop it until an operator looks.
- **Try it:** `python examples/demos/run_agents_demo.py`
- **Proof:** `test_an_unusual_function_leads_to_one_incident`, `test_too_many_refusals_stop_an_agent_until_a_person_looks`
- **Still missing:** telemetry from a real core. No language model is used, so there are no protections made for one.

### U9. Prove what was decided

- **Starts when:** an auditor asks why a device or function had access.
- **Flow:** each decision is one record in a log whose entries depend on each other. A witness on another host keeps the newest hash. The log can be exported as syslog.
- **Proof:** `test_an_audit_witness_on_another_host`, `test_no_access_is_granted_when_the_audit_log_fails`
- **Still missing:** agreed fields and retention (Q6), and a second copy of the records.

### U10. Train the detector and keep it current

- **Starts when:** normal telemetry of some weeks exists, or the detector raises far more alarms than promised.
- **Flow:** learn from the older half, set the alarm limit with part of the newer half, and test with the rest. A large change against the previous model needs a person.
- **Try it:** `security-hub-train-baseline examples/data/normal_telemetry.jsonl baseline-model.json`
- **Proof:** `test_a_few_bad_rows_are_tolerated_and_many_are_refused`, `test_a_large_change_needs_a_person`
- **Still missing:** real, labeled telemetry (Q11).

### U11. Compare protections against altered packets

- **Starts when:** somebody asks why integrity protection matters if traffic is encrypted.
- **Flow:** a packet model flips bits after encryption and counts what the receiver accepts.
- **Try it:** `security-hub-run-ota examples/data/ota_packet_scenario.json --demo-context --no-pacing`
- **Proof:** the [simulation results](../evidence/results.md)
- **Still missing:** a real radio link and 5G stack (N10).

### U12. Let AI agents ask for changes in the network

- **Starts when:** an AI agent on a device or at an edge site asks for something through the AI domain, for example a higher bit rate for one minute.
- **Flow:** the agent signs its request. A gate in front of the PS domain checks who asks, whether its host is cleared, its grant, the values, the target, and the limits. A change with great impact waits for a person. Every change ends by itself.
- **Goes wrong when:** a part of the AI domain changes a request, an agent reaches for another device, or many agents together ask for too much. After five refusals, the agent is stopped in both domains.
- **Try it:** `python examples/demos/run_ai_domain_demo.py`
- **Proof:** `test_an_agent_on_a_device_cannot_touch_another_device`, `test_nothing_happens_before_a_person_approves_and_then_once`
- **Still missing:** a real AI gateway and core (Q8). An agent with a bad intention that stays within its limits is not noticed (L26).

### U13. Protect a voice call over 5G

- **Starts when:** a phone registers for voice or starts a call. Over 6G the steps are the same, as far as 3GPP has agreed on them.
- **Flow:** the guard checks the P-CSCF, the address, the shown number, the clearance, and the number of calls. It lets the core open one flow for each kind of media, watches its counters, and closes it with the call.
- **Goes wrong when:** a number is false, calls come in a flood, or a flow carries more than speech. An emergency call always goes on, also when the Hub is down or the device is on a refused satellite path.
- **Try it:** `python examples/demos/run_voice_demo.py`, or with the whole Hub `python examples/demos/run_whole_hub_demo.py`
- **Proof:** `test_a_false_number_is_refused`, `test_an_emergency_call_passes_when_everything_else_fails`, `test_traffic_that_is_not_speech_ends_the_call`
- **Still missing:** a real IMS (N17). Hidden data that behaves like speech, and a forged voice, are not noticed (L27).

## Cases that are not covered

These belong to the security of a 5G core, but nothing here handles them:

| Use case | Why it is missing |
| --- | --- |
| Stop a signaling flood from the radio side at the AMF | Needs a connection to the AMF and the base stations |
| Protect the user plane: PFCP on N4 and GTP-U on N3 | No inspection of these protocols exists here |
| Let outside applications use the network through the NEF | CAPIF and the protection of public interfaces are not built |
| Protect roaming over a real N32 connection | Roaming is checked, but the two networks are in one program |
| Protect the containers and servers of the core | The Hub does not see the platform |
| Protect messages between AI agents, and their models and data | Only what an agent asks of the network is checked (U12) |
| Connect to a real AI gateway | The interfaces of the 6G AI domain are not final (Q8) |
| Security of 4G, EN-DC, and IMS services other than voice over 5G | Described in the [design](../design/security-hub-design.md) only |

The IDs are explained in the [status tracker](status.md).
