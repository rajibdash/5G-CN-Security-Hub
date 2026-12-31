# Defense in Depth for the Security Hub

This document covers each layer between an on-device AI agent and a packet data network: the controls in that layer, what they stop, and what still holds when that layer fails. It also covers what happens when the network changes while a device is being cleared. Trust between network functions is covered in [Zero trust for the service-based architecture](zero-trust-sba.md), and what an AI agent can do through the 6G AI domain in [its own document](ps-and-ai-domain-security.md).

"Lab" means the control exists in this repository and is tested, but only against stand-ins, not a real network. "Not here" means the control belongs to another system, and this repository only checks a report about it or names it as a gap.

## 1. Short answer

- No single layer decides access on its own. A device reaches the PS domain only if the device, its agent, the access path, the transport, the core, and the Hub all agree at the same moment.
- Every layer fails closed. When it cannot decide, cannot write its record, or does not hear from the layer above it in time, access ends.
- A device that runs AI agents needs more trust than one that does not: 0.95 against 0.90. These are lab values that an operator has to choose. Only the operator's list decides which devices may run agents, never the device itself.
- A grant whose deadline is missing, has passed, or lies too far away does more than fail. If the device is cleared, it returns to quarantine, and every agent on it must wait for a new clearance.
- If the network changes between the nonce and the evidence, the evidence is refused. If it changes after clearance, the clearance is withdrawn.

## 2. The layers

```mermaid
flowchart TB
    accTitle: The layers between an AI agent and the operator
    Agent["AI agent<br/>code hash, grant, deadline"] --> Device["Device<br/>bootstrap agent, kernel filter, attestation"]
    Device --> RAN["RAN and satellite access<br/>integrity, encryption, location"]
    RAN --> Transport["Transport<br/>N2/N3 protection, TLS 1.3, certificate roles"]
    Transport --> Core["5G core<br/>slice through NSSAAF, slice watchdog lease"]
    Core --> Hub["Security Hub<br/>policy engine, quarantine, audit log"]
    Hub --> Ops["Operations<br/>operator, monitor, SIEM export"]
```

## 3. Controls in each layer

| Layer | Controls | What they stop | Status |
|---|---|---|---|
| **AI agent** | The agent must be on the device's approved list with an unchanged SHA-256 code hash. Each agent needs its own signed grant for one service and the networks it names, checked for one network at each connection. A grant lasts at most 300 s, can be delegated at most 4 times, never becomes broader, and can be revoked with everything delegated from it. When a grant ends or is revoked, the connections of its agent end too, at the device's next question to the Hub. A grant without a deadline, with a past deadline, or with a deadline more than 300 s after its issue sends the device back to quarantine. | A changed or unknown agent, a grant stolen from another agent, a grant reused after it ended, and a grant made without a deadline. | Lab |
| **Device** | The bootstrap agent locks every socket until the network has cleared the device. On Linux an eBPF filter enforces that, also for connections that are already open. It opens for each agent separately, once the network has allowed a connection of that agent, and only for the address ranges of that network. It locks again by itself if the bootstrap agent stops renewing it for 5 s. Evidence is signed by a verifier over a fresh nonce, and each nonce works once. | An agent that skips its own checks, a device whose software changed, and replayed evidence. | Lab (filter tested in a Linux kernel, not on a target device: N6) |
| **RAN and satellite access** | The Hub refuses a path with integrity NIA0, a user plane without integrity or encryption, a satellite that cannot be seen from the reported place, a location that cannot be measured or contradicts itself, a key known to a previous satellite, and satellite evidence older than its limit. | A downgrade at handover, a false location, a key that an earlier satellite knew, and outdated ephemeris. | Lab: the Hub checks the network's report. The radio security itself is not here. Jamming cannot be prevented (Section 11 of [ntn-security.md](ntn-security.md)). |
| **Transport** | Every Hub connection uses TLS 1.3 with a client certificate. The certificate's role decides what a caller may do. A device cannot act as a monitor. No other server of the same authority can pose as the Hub, and a client set up for the watchdog accepts only the watchdog role. The X25519 and ML-KEM-768 key exchange can be required. Revoked certificates are refused from the next connection on. When the satellite carries a gNB, the path report must show the links that leave orbit (N2 and N3, or N2, N4, and N9) and the link that carried the key as protected. | A device that acts as the network, a false Hub, recorded traffic decrypted later, and an unprotected backhaul. | Lab. IPsec or TLS on N2 and N3 is not here. |
| **5G core** | The Hub, as the AAA server, allows a slice through the NSSAAF. The slice watchdog sits in the AAA proxy position of TS 23.502 clause 4.2.9 and withdraws each slice that the Hub does not renew within 15 s, counted from when the request arrived. Withdrawal follows within one maintenance pass, if the core answers. Several watchdogs on different hosts can each keep their own leases. | A compromised device that keeps its slice while the Hub is down or frozen. | Lab, with a stand-in core (N5, L14) |
| **Security Hub** | The policy engine evaluates in a fixed order and never weighs one check against another. Quarantine blocks a device after 3 failed attempts or 300 s. No decision of the PS-domain check, and no change of a device state, is returned without its audit record. A request refused before that, for example for an unknown path or an old monitor report, gets an error answer without a record. The audit log is a hash chain protected by a key. A second Hub takes over only with the active lock. Under overload a request is refused, never decided with fewer checks. | A partial pass, a decision without a record, a log that was changed later, two active Hubs, and checks skipped under load. | Lab |
| **Operations** | A monitor must report every 60 s, or the device loses access. Only an operator can release a blocked device, only back to quarantine, and the operator's name is recorded. The audit log can be exported to a SIEM. | A device without a watcher, and a release that nobody can trace. | Lab. A real monitor and SIEM are not here. |

**Agents that also use the AI domain** pass one more layer: a [gate](ps-and-ai-domain-security.md#5-the-way-of-one-request) checks each request to change something in the network. It uses the same grants, guardrails, and clearance as this document. So an agent that is stopped there loses its open connections here, and a device that loses its clearance here loses its changes there.

## 4. What still holds when one layer fails

| If this fails | Then | Still holding |
|---|---|---|
| The agent's own check (the agent is changed) | The code hash differs. | The bootstrap agent refuses it. |
| The device (it ignores its filter) | It sends traffic anyway. | The network decides every connection again, from the device state, the grant, and the policy. The core withdraws the slice. |
| The bootstrap agent stops | The filter is not renewed. | The filter locks by itself after 5 s. A new bootstrap agent first removes what the earlier one left in the filter. |
| The filter cannot be changed | An agent might keep its place. | The filter locks for every agent until the change is confirmed. |
| The path report is false | The Hub accepts a path. | Location checks against several measurements, the agent's grant, the policy, and the slice watchdog. |
| The Hub is killed or frozen | No decisions and no renewals. | The filter locks within 5 s: at once when the Hub refuses connections, after its 5 s lease when the Hub hangs. The watchdog withdraws each slice after its 15 s lease; measured: within 16 s. |
| The watchdog is silent | Slice changes and renewals fail. | The Hub refuses new clearances and keeps trying to withdraw. Devices that are already cleared stay in production at the Hub, with open filters, until the watchdog's own lease ends their slice. If the watchdog itself is down, the slice stays open (L17), unless a second watchdog on another host runs. |
| The audit log cannot be written | No record. | No access: the decision is not returned. |
| The monitor is silent | The scores are outdated. | Clearance is withdrawn after 60 s and refused until a new report arrives. |
| One of several watchdogs fails | The others answer. | The Hub goes on with the others, and each of them still withdraws every slice when the Hub falls silent. |
| The AI domain is compromised | It drops, delays, or changes requests of agents. | The gate accepts only what the agent signed, once, and within 10 s. |
| A grant leaks | Another caller has it. | The grant names one agent on one device, so it works nowhere else. It ends within 300 s and can be revoked. |

## 5. Devices with and without AI agents

| | Device without agents | Device with agents |
|---|---|---|
| Who decides | The operator's list (`agent_devices`). Without a list, every device counts as one with agents, and so does a request that does not say. | The same list. The device cannot claim it. |
| Refused below | 0.72 | 0.72 |
| Quarantine up to | 0.90 (`trust_below_production`) | 0.95 (`trust_below_production_with_agents`) |
| Risk at most | 0.30 | 0.30 |
| May connect an agent | No (`device_not_enrolled_for_agents`), and its own filter stays locked | With an approved code hash, a grant, and governance |
| Checked again | At every monitor report | At every monitor report, against 0.95 |

Both limits are in the policy file ([examples/data/access_policy.json](../../examples/data/access_policy.json)). The policy refuses a file in which the limit for devices with agents is lower than the general one.

## 6. When the network changes during a clearance

A clearance has two steps: the device asks for a nonce, then sends its evidence. The Hub handles one request at a time, so a change falls either before or after a decision, never inside one.

| Change between nonce and evidence | Result | Test |
|---|---|---|
| A handover to a path that is not accepted | The evidence is refused (`access path refused`). | `test_the_network_changes_in_the_middle_of_a_clearance` |
| An unusable path report | The old path no longer counts, and the evidence is refused. | Same |
| The monitor falls silent | The evidence is refused (`no recent assessment`). | Same |
| The trust score drops | Quarantine (`trust_below_production`). | Same |
| An operator blocks the device | Refused (`device_blocked`). | Same |
| The core cannot allow the slice | Not cleared. The withdrawal is retried until the core confirms it. | Same |
| The nonce is used twice | The second use is refused, and a new nonce is issued. | `test_a_device_leaves_quarantine_only_with_good_evidence` |
| The Hub restarts | Every cleared device returns to quarantine and needs new evidence. A blocked device stays blocked. | `test_a_restart_keeps_blocks_and_ends_production` |

| Change after clearance | Result |
|---|---|
| A handover that is not accepted, or an unusable report | Back to quarantine at once, and the slice is withdrawn. |
| A good handover, TN to NTN or back | Access continues. |
| Satellite evidence expires | Back to quarantine at the next maintenance pass. |
| Trust drops below the limit for the device | Back to quarantine. Below 0.72 the device is blocked. |
| The monitor falls silent for 60 s | Back to quarantine at the next maintenance pass. |
| An operator blocks the device | Blocked, and the slice is withdrawn. Only an operator can release it, and only to quarantine. |
| The watchdog answers that the slice's lease has ended | Back to quarantine (`slice_authorization_ended`). |
| Clearance is lost while a connection is being decided | That connection is refused (`test_clearance_lost_during_a_decision_stops_the_connection`). |
| An agent's grant is revoked or ends | The filter closes the agent's open connections to that network at the device's next question to the Hub, about one second later. Its other networks (`test_each_network_opens_and_closes_on_its_own`) and other agents on the device (`test_the_filter_follows_the_grant_of_each_agent`) go on. A new connection with a revoked grant is refused. An agent that shows an ended grant again sends the whole device back to quarantine. |
| The operator changes a device's slices or the agent list | Only the devices that the change affects return to quarantine (`enrollment_changed`, `test_the_lists_change_while_the_hub_runs`). |

## 7. What stays open

- **The filter knows addresses, not services:** an agent may use every port of a network that it was allowed, and a server there could pass its traffic on (L19).
- **Enrollment has no interface of its own:** `HubService.enroll` changes the lists while the Hub runs, but only the program that runs the Hub can call it. No request leads there.
- **Shared trust roots:** one certificate authority signs every role, and one key protects the audit log. Each must be kept in separate hardware in a real network (Q7).
- **Late core changes:** an authorization that has not started within 1 s is dropped. One that has already started when the watchdog answers that it failed can still complete. The Hub then withdraws it at its next attempt.
- **Timeouts:** withdrawals and renewals no longer hold up other devices. A new clearance still does, because the slice must be allowed before the decision counts. If the watchdog falls silent, the first such request holds the Hub for up to the client timeout, for each watchdog and each standby address. After that, the Hub refuses clearances at once until a renewal or withdrawal is answered again.
- **Hung core calls:** each call to the core needs its own time limit. The watchdog has 16 threads for lease expiry and 16 for the Hub's changes. 16 expiry calls that never return stop later expiries, and 16 hung changes stop later withdrawals that the Hub asks for.
- **One lifetime limit everywhere:** the issuer and every service that checks grants need the same longest lifetime. A service with a lower limit sends a device back for each longer grant, and so does a service whose clock runs ahead.
- **Any expired grant counts:** one agent that retries with an old grant sends the whole device back to quarantine. This is intended, but agents must renew their grants in time.
- **Values:** 0.95, 0.90, and every other limit are lab values for an operator to set (Q2).
