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

The [measurements](measurements.md) show how well they work. The [threat analysis](design/threat-and-risk-analysis.md) rates the threats named here.

## Cases that work in the lab

### U1. Let a new device in

- **Starts when:** a device registers for the first time, or comes back after losing trust.
- **Flow:** quarantine, then signed evidence about its software, then the trust and risk scores from the network's monitor. A fixed policy decides, and the core changes the allowed slice.
- **Goes wrong when:** evidence is old, forged, or missing. After three failures or 300 seconds, the device is blocked until an operator releases it.
- **Try it:** `python examples/run_hub_demo.py`, or `python examples/run_hub_service_demo.py` with real connections.
- **Proof:** `test_a_device_leaves_quarantine_only_with_good_evidence`
- **Still missing:** evidence from device hardware (Q3), and a real NSSAAF and AMF (N4).

### U2. Control AI agents on a device

- **Starts when:** an AI agent on a cleared device opens a connection.
- **Flow:** the agent needs approved code and its own short-lived grant. The Hub decides, and a filter in the Linux kernel opens the network for this agent only.
- **Goes wrong when:** the grant ends or is revoked. The filter then closes the agent's open connections.
- **Try it:** `python examples/run_hub_demo.py`; the kernel filter needs Linux and `sudo python3 bpf/test_filter.py`.
- **Proof:** `test_the_filter_follows_the_grant_of_each_agent`
- **Still missing:** a test on a target device (I5).

### U3. Remove a compromised device

- **Starts when:** its trust score falls, the monitor stops reporting, or an operator blocks it.
- **Flow:** the Hub withdraws the slice, and the device's filter closes. Coming back needs new evidence, or an operator.
- **Try it:** `python examples/run_hub_service_demo.py`
- **Proof:** `test_a_person_blocks_an_attacked_device`
- **Still missing:** a trust score from real measurements (Q11). A device that behaves almost normally is not noticed.

### U4. Limit what a network function may do

- **Starts when:** one network function calls another, for example an AMF that asks the UDM.
- **Flow:** the NRF issues a token for one service and slice. The producer checks the token, the caller's certificate, and the proof behind a proxy. An XDP filter drops packets between functions that never need to talk.
- **Try it:** `python examples/run_zero_trust_sba_demo.py`
- **Proof:** `test_a_function_reaches_only_its_service_slice_and_time`, `test_a_stolen_token_is_useless_to_another_function`
- **Still missing:** nobody checks which subscriber is read. This is the largest open risk (T11).

### U5. Isolate a compromised network function

- **Starts when:** the proxy counts refused requests.
- **Flow:** many refusals in one window ask for a review, or isolate the function if the operator allows this for its type. Rare refusals add up over many windows. If a second source also notices something, the agents propose isolation, and an operator decides at the incident desk.
- **Try it:** `python examples/run_agents_demo.py`
- **Proof:** `test_slow_attempts_of_a_function_are_noticed_and_it_is_isolated`, `test_only_a_person_ends_an_incident`
- **Still missing:** theft at a normal rate is not noticed, and a wrong setting looks like an attack.

### U6. Check a handover to a satellite

- **Starts when:** a device moves between a ground cell and a satellite.
- **Flow:** the network reports the new path. The Hub checks encryption, keys, orbit, and position, and ends access if one of them is not good enough.
- **Try it:** `python examples/run_ntn_demo.py`
- **Proof:** `test_access_ends_at_once_after_a_bad_handover`
- **Still missing:** false positions below about 10 km pass, and 16% to 47% of honest reports are refused (L16).

### U7. Stay safe while the Hub is down

- **Starts when:** the Hub stops, freezes, or cannot be reached.
- **Flow:** the filter on the device closes within 5 seconds. A watchdog on another host withdraws every slice within 16 seconds. A standby on the same host can take over.
- **Try it:** `python scripts/measure/measure_outage.py`
- **Proof:** `test_a_silent_hub_loses_every_slice`
- **Still missing:** a rule for calls that must go on, such as emergency calls (Q5), and Hubs on several hosts (N1).

### U8. Let agents watch telemetry

- **Starts when:** an agent with a grant asks about one function or the whole network.
- **Flow:** the guardrails check the question, the coordinator checks the rights, and the translator turns it into a read-only request. The model judges the events, and signs from different sources become one incident.
- **Goes wrong when:** an agent asks too often, tries forbidden things, or sends text instead of names. The guardrails stop it until an operator looks.
- **Try it:** `python examples/run_agents_demo.py`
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
- **Try it:** `security-hub-train-baseline examples/normal_telemetry.jsonl baseline-model.json`
- **Proof:** `test_a_few_bad_rows_are_tolerated_and_many_are_refused`, `test_a_large_change_needs_a_person`
- **Still missing:** real, labeled telemetry (Q11).

### U11. Compare protections against altered packets

- **Starts when:** somebody asks why integrity protection matters if traffic is encrypted.
- **Flow:** a packet model flips bits after encryption and counts what the receiver accepts.
- **Try it:** `security-hub-run-ota examples/ota_packet_scenario.json --demo-context --no-pacing`
- **Proof:** the [simulation results](results.md)
- **Still missing:** a real radio link and 5G stack (N10).

## Cases that are not covered

These belong to the security of a 5G core, but nothing here handles them:

| Use case | Why it is missing |
| --- | --- |
| Stop a signaling flood from the radio side at the AMF | Needs a connection to the AMF and the base stations |
| Protect the user plane: PFCP on N4 and GTP-U on N3 | No inspection of these protocols exists here |
| Let outside applications use the network through the NEF | CAPIF and the protection of public interfaces are not built |
| Protect roaming over a real N32 connection | Roaming is checked, but the two networks are in one program |
| Protect the containers and servers of the core | The Hub does not see the platform |
| Decide which subscriber a function may read | Needs a source that knows which AMF serves which subscriber |
| Connect AI agents in the 6G AI domain | The interfaces are not final (Q8) |
| Security of 4G, EN-DC, and IMS | Described in the [design](design/security-hub-design.md) only |

The IDs are explained in the [status tracker](status.md).
