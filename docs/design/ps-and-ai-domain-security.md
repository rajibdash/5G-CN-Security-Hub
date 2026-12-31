<h1 align="center">Security of the 5G SA core, the PS domain, and the AI domain</h1>

This document answers two questions. Does the design cover every network function of a 5G standalone (SA) core and the packet-switched (PS) domain? And what can an AI agent, on a device or at an edge site, do to the PS domain through the AI domain?

> **Status of the AI domain.** It is a proposal in the 6G studies of 3GPP, not part of 5G. Its interfaces are not final, so the form of the requests here is this project's own. The names of its parts come from [Ericsson's proposal](../../references/industry/ericsson-6g-ai-domain-architecture.pdf), and the translator from the [6G Core AI Infusion presentation](../../references/industry/6g-core-ai-infusion.pdf). The threats are this project's own analysis.

## 1. Short answer

- **The design names every function of the SA core, but the code protects only some of them.** The checks between functions exist in the lab for the NRF, UDM, AUSF, AMF, SMF, and SCP. The user plane, the radio side, exposure through the NEF, charging, and analytics have no code here.
- **The entrance to the PS domain is built, the inside is not.** The Hub decides who may enter. What happens in a session, in the UPF, or on N4 is not seen.
- **Attacks by AI agents through the AI domain are now designed and tested in the lab.** A [gate](../../src/security_hub/hub/ai_domain/gate.py) in front of the PS domain checks every request again and trusts nothing in the AI domain.
- **"All" attacks cannot be claimed.** Section 4 lists the cases that were worked out, with a test for each one, and section 6 those that remain open.

## 2. Each function of the 5G SA core

The list follows clause 4.2.2 of TS 23.501 v20.4.0. "Lab" means code and tests with stand-ins. "Design" means that a document here describes it. "Named" means that it is only listed here. The list leaves out the device, the radio network, and the data network, which are not functions of the core. The [signaling chapter](security-hub-design.md#signaling-between-the-hub-the-ran-and-the-core) covers the gNB (H5) and shows every message. The SMSF, which TS 23.501 describes elsewhere, has the same state as the NSSF.

| Function | What an attacker wants | What 3GPP offers | State here |
| --- | --- | --- | --- |
| **AMF** | Read or take over subscribers; flood it with registrations | Tokens (TS 33.501 clause 13.4), protection of N2 (9.2) | Lab: reads only subscribers that it serves, and reports lost links and repeated registrations to the Hub (H2). A flood becomes a sign, but nothing stops it (T30) |
| **SMF** | Set up sessions with wrong rules; collect subscriber data | Tokens; protection of N4 (9.9) | Lab: limited reading at the UDM. It reports each new session (H3), and the Hub withdraws one on a protected slice without a clearance. N4 is not checked (T32) |
| **UPF** | Redirect or read traffic; reach other devices | Protection of N3 (9.3) and N9 (9.9); IPUPS between networks (5.9.3.4) | Design only (T33) |
| **AUSF** | Confirm an authentication that never happened | Tokens; the UDM keeps the result (6.1.4) | Lab: only an AUSF can report one, and only its own. A compromised AUSF can still lie |
| **UDM, UDR** | Read all subscribers | Tokens; the UDM may refuse a registration without a recent authentication (6.1.4) | Lab for the UDM, in Python and C++. The UDR is only named |
| **NRF** | Issue false tokens; hide functions | Certificates and tokens (13.3, 13.4) | Lab, in Python and C++ (T9, T25) |
| **SCP** | Change requests, or invent a consumer | Signed proof of the consumer (13.3.8) | Lab, in Python and C++ (T13) |
| **SEPP** | Enter from a partner network | Protection of N32 (13.1, 13.2) | Lab for the decision (T16). N32 as a connection does not exist |
| **NSSAAF** | Let a refused device into a slice | Slice-specific authentication (16.3) and its withdrawal (16.5) | Lab: EAP-TLS and withdrawal over RADIUS and TLS (H1). This is where the Hub acts |
| **NSSF** | Send a device to the wrong slice | Tokens; authorization of slices (16.2) | Design only |
| **NSACF** | Use up the places of a slice | Limits for devices and sessions of a slice (TS 23.501 clause 5.15.11) | Named |
| **PCF** | Get better service or other rules | Tokens | Design only. The gate in section 5 limits what AI agents may ask of it |
| **NEF, AF** | Misuse the network from outside | Mutual authentication and authorization of the application, CAPIF (12) | Design only |
| **CHF** | Avoid or falsify charging | Tokens | Design only |
| **NWDAF, DCCF, ADRF, MFAF** | Poison analytics; steal data or models | Rules for data and models (Annex X) | Lab for the findings of an NWDAF, which are signs for the Hub (H4). The rest is named. The Hub's own models are checked (T8, T28) |
| **5G-EIR** | Use a stolen device | Tokens | Design only |
| **EASDF** | Send edge traffic to a false server | Security for edge computing (Annex T), protected DNS (Annex P) | Named |
| **UDSF, UCMF, TSN AF, TSCTSF, EIF** | Read or change stored states, capabilities, or time | Tokens | Named |
| **N3IWF, TNGF, TWIF, W-AGF, NSWOF** | Enter through Wi-Fi or a fixed line | IPsec and separate procedures (7, 7A, 7B, Annex S) | Named |

The IMS is not a function of the core, but its P-CSCF asks the PCF for voice flows. [Voice over 5G and 6G](voice-security.md) covers that step.

The checks of a producer do not depend on the type of a function. A function that is "design only" or "named" could use the same token check. But the question "may this caller touch this object?" needs its own rule for each one, and here it exists only for the UDM and the gate.

## 3. Challenges inside the PS domain

| Challenge | Rule or advice of 3GPP | State here | Threat |
| --- | --- | --- | --- |
| User data is changed on the radio link | The SMF's policy decides whether integrity protection is on (TS 33.501 clause 6.6.1) | [Simulation](../evidence/results.md) shows why it matters. The Hub refuses a path report without it | T27 |
| N2, N3, N4, and N9 are read or changed | Protected transport. Using cryptography is the operator's choice (9.2, 9.3, 9.9) | The Hub reads this from a report for satellite paths only | T17 |
| A false SMF or UPF sets rules over N4 | IPsec with certificates (9.9) | Not covered | T32 |
| A tunnel carries packets for a session that does not exist | Between networks, the IPUPS drops them (5.9.3.4) | Not covered | T33 |
| One device attacks another through the UPF | Advice to limit ICMP (Annex P.3) | Not covered | T33 |
| A device enters a slice that it must not use | Slice-specific authentication (16.3), and its withdrawal (16.5) | Lab, with a model of the core | T1, T3 |
| An AI agent uses the network without permission | None for single agents | Lab: a grant for each agent, a kernel filter, and a second check in the network | T5, T6 |
| An AI agent changes the network through the AI domain | None yet | Lab: section 4 | T34 |

## 4. How an AI agent can attack through the AI domain

```mermaid
flowchart LR
    accTitle: The way of a request from an AI agent to the PS domain
    D["Agent on a device"] -->|"signed request"| GW
    E["Agent at an edge site"] -->|"signed request"| GW
    subgraph AI["AI domain: not trusted"]
        GW["AI gateway<br/>AIGW"] --> H["Handlers<br/>AIHF"]
        H --> T["Translator"]
    end
    T -->|"request, grant"| Gate
    Gate["Gate<br/>checks everything again"] -->|"loan of a change"| PS["PS domain<br/>PCF, SMF, NEF"]
    Hub["Security Hub<br/>clearance of devices<br/>and edge sites"] -.-> Gate
    Net["Network<br/>which device is where"] -.-> Gate
    Person(["Operator"]) -.->|"approves, stops"| Gate
```

An agent on a device and one at an edge site differ. The first is one of millions, runs on hardware of the customer, and has business only with its own device. The second runs on a server of the operator or a partner and may act for many devices. Its compromise therefore reaches further, and its claim to serve a device must not be believed.

### Somebody else speaks for the agent

| ID | Attack | What stops it | Test |
| --- | --- | --- | --- |
| A1 | A program that is not the translator calls the PS domain | Only listed translators, by certificate | `test_only_the_translator_may_hand_over_requests` |
| A2 | A compromised handler or translator changes or invents a request | The agent's signature covers every value. The translator's own rights do not count (no confused deputy) | `test_the_translator_cannot_invent_or_change_a_request` |
| A3 | It exchanges the grant for a weaker or ended one | The signature covers the grant too | `test_the_grant_cannot_be_exchanged_on_the_way` |
| A4 | It sends a request twice, late, or with a changed clock | Each request works once, within 10 s | `test_a_request_works_once_and_only_while_it_is_new`, `test_a_used_request_stays_used_when_the_clock_goes_back` |
| A5 | It uses old requests after a restart of the gate | Nothing from before the start counts, and all changes end | `test_a_restart_accepts_no_earlier_request_and_ends_all_changes` |
| A6 | It frames an honest agent, so that this one is stopped | Refusals that a messenger can cause are not held against the agent | `test_a_messenger_cannot_have_an_honest_agent_stopped` |
| A7 | It sends damaged text to crash the gate | Strict reading; one error for all | `test_damaged_requests_are_refused_without_a_crash` |

### The agent reaches too far

| ID | Attack | What stops it | Test |
| --- | --- | --- | --- |
| A8 | It uses no grant, an ended one, or that of another agent | A grant for this agent, action, target, and service | `test_each_request_needs_the_agents_own_grant` |
| A9 | An agent on a phone acts on another phone | Only its own device, whatever its grant says | `test_an_agent_on_a_device_cannot_touch_another_device` |
| A10 | Two agents on different devices exchange their rights | A passed-on right does not open another device | `test_a_delegated_grant_does_not_open_another_device` |
| A11 | An edge agent claims devices at other sites | The network, not the site, says where a device is | `test_an_edge_agent_reaches_only_devices_that_the_network_sees_at_its_site` |
| A12 | An agent poses as the other kind | The kind comes from the operator's list | `test_an_agent_cannot_pose_as_the_other_kind` |
| A13 | It asks for an unknown action, or for values such as -1 or 10^300 | A fixed list of actions, with limits for each value | `test_unknown_actions_and_values_are_refused` |
| A14 | It hides an instruction for a language model in a name | Names cannot hold a sentence | `test_a_sentence_for_a_language_model_does_not_pass` |
| A15 | It collects secrets from answers | Answers with subscriber numbers, keys, or tokens are held back | `test_an_answer_with_a_secret_is_held_back` |
| A16 | It learns from refusals which devices exist | The agent sees only "no". The reason is in the log | `test_the_answer_does_not_tell_whether_another_device_exists` |

### Many small steps

| ID | Attack | What stops it | Test |
| --- | --- | --- | --- |
| A17 | Many agents on one host each ask for a little | One limit for the host | `test_many_agents_on_one_host_share_one_limit` |
| A18 | Many hosts together ask for more than the network has | One limit for the network | `test_all_hosts_together_share_the_limit_of_the_network` |
| A19 | Requests at the same moment pass the check together | One decision at a time | `test_requests_at_the_same_moment_do_not_pass_the_limit_together` |
| A20 | Two agents pull a device in two directions | One change of a kind for each target | `test_two_agents_cannot_pull_one_target_in_two_directions` |
| A21 | Agents of one host take turns to hold a target | After a change, the whole host has to wait | `test_agents_of_one_host_cannot_take_turns_to_hold_a_target` |
| A22 | An agent floods the gate | A budget, then a stop | `test_an_agent_that_asks_too_often_is_stopped` |

### Around the person

| ID | Attack | What stops it | Test |
| --- | --- | --- | --- |
| A23 | An agent or the translator approves a request | Only listed operators | `test_no_agent_and_no_translator_can_approve` |
| A24 | An approval is used twice, or for something else | It counts once, for the exact signed values | `test_nothing_happens_before_a_person_approves_and_then_once` |
| A25 | The situation changes between request and approval | Everything is checked again | `test_everything_is_checked_again_at_the_approval` |
| A26 | An agent tires a person with requests | Three open requests for each host | `test_one_host_cannot_bury_a_person_in_requests` |

### Trust is lost later

| ID | Attack or failure | What stops it | Test |
| --- | --- | --- | --- |
| A27 | A device or site is compromised after its request was allowed | Each change is a loan. It ends with the clearance, the grant, the presence at the site, or its time | `test_a_change_ends_when_what_it_rests_on_ends` |
| A28 | It loses its clearance and gets it back at once | Changes belong to one clearance | `test_a_device_that_was_cleared_again_does_not_keep_old_changes` |
| A29 | An agent that was caught in the AI domain goes on in the PS domain | Both domains use the same stop, so its open connections end too | `test_trust_lost_in_the_ai_domain_ends_access_to_the_ps_domain` |
| A30 | The core does not answer when a change is made or ended | It is taken back, tried again, and counts for the limits until then | `test_a_change_that_the_core_does_not_remove_is_tried_again_and_still_counts` |
| A31 | The audit log or the clock fails | No new change. Old ones still end | `test_nothing_changes_without_an_audit_record` |

A test with 2,000 random steps also checks after each one that no limit is passed and that no change stays without clearance (`test_random_events_never_break_the_rules`). To test the tests, each check was removed from a copy of the code. The tests noticed every one.

## 5. The way of one request

```mermaid
sequenceDiagram
    accTitle: A change that needs a person, and how it ends
    participant A as Agent
    participant T as Translator
    participant G as Gate
    participant P as Operator
    participant C as Core (PCF, SMF)
    A->>T: Signed request, grant
    T->>G: The same, unchanged
    Note over G: Sender, signature, age, first use
    Note over G: Budget, host cleared, grant, action, values
    Note over G: Target, limits of host and network
    G-->>P: Review, with the exact values
    P->>G: Approve
    Note over G: Checks everything again
    G->>C: Record first, then change
    Note over G: Once a second: does every reason still hold?
    G->>C: End the change
```

| Kind of action | Example | Decided by |
| --- | --- | --- |
| Reads | Location of the own device | The gate |
| Small and limited | A higher bit rate for a minute | The gate |
| Great impact | Another slice | A person, after the gate |
| Not on the list | Anything else | Refused |

Which action belongs to which kind is the operator's decision. The values in the tests are examples.

**If an agent misbehaves,** its refusals become a sign for the [incident agent](../guides/ai-agents.md#who-is-responsible-for-what). If telemetry also shows a loss of trust, it proposes to block the device, and a person decides.

## 6. What stays open

| Gap | Consequence | What would help |
| --- | --- | --- |
| An agent within its rights and limits has a bad intention, or was talked into it | It looks like any other (`test_known_gap_an_agent_within_its_limits_can_have_a_bad_intention`) | Narrow limits, and detection on real traffic (Q11) |
| Many compromised devices use up the limit of the network | Honest agents find nothing left (`test_known_gap_many_devices_together_use_up_the_limit_of_the_network`) | Reserved shares, for example for emergency services |
| The translator drops requests | Nobody notices (`test_known_gap_the_translator_can_drop_requests`) | Receipts signed by the gate |
| The agent's key is stolen | The thief can do what the agent may do, on its device only | Keys in device hardware (Q3) |
| The network gives a false place for a device | An edge agent reaches the wrong device | Several sources (Q12) |
| Traffic goes around the AI domain | A device could try to reach network functions directly | Filters at the UPF, which do not exist here (T33) |
| Messages between agents (AI domain connection 3) | The gate does not see them. It sees only what an agent then asks for | Signed messages and groups |
| Models, training data, and operations systems (connections 8 to 10) | Not covered by the gate | A design for each |
| A core call that hangs | The gate waits | A time limit in each call to the core |

The gate is a Python library with a [demo](../../examples/demos/run_ai_domain_demo.py) and [tests](../../tests/hub/ai_domain/test_ai_domain.py). It has no network interface, no real core behind it, and no C++ version, because it decides rarely compared with the checks between functions. Whether the 3GPP studies will place such a check at this point is not known (Q8).

## 7. Try it

```sh
python examples/demos/run_ai_domain_demo.py
python -m unittest tests.hub.ai_domain.test_ai_domain
```

## 8. Sources

1. 3GPP TS 23.501 v20.4.0, *System architecture for the 5G System*: clauses 4.2.2 and 5.15.11.
2. 3GPP TS 33.501 v20.3.0, *Security architecture and procedures for 5G System*: the clauses named in the tables.
3. Ericsson, *Architecture of the AI domain in the 6G core network*, in the [reference library](../../references/README.md). It asks for protection "from rogue agents" but does not describe it.
4. *6G Core AI Infusion*, in the same library: the translator function.
