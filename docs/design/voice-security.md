# Security of Voice over 5G and 6G

This document covers voice calls over 5G (VoNR) and the same service over 6G: who can attack them, what the guard in this repository checks, and what stays open.

- The [guard](../../src/security_hub/hub/voice/guard.py) decides about registrations, calls, and flows.
- The [traffic check](../../src/security_hub/hub/voice/traffic.py) learns what speech looks like and notices some kinds of hidden data.
- There is a [demo](../../examples/demos/run_voice_demo.py), a [simulation of conversations](../../src/security_hub/simulation/voice.py), a [measurement](../../scripts/measure/measure_voice.py), and [tests](../../tests/hub/voice/test_voice.py).

**State:** a lab version with a model of the IMS and the core. The [running Hub](security-hub-design.md#how-the-parts-of-the-hub-work-together) offers the guard over mutual TLS, with its own request format instead of a 3GPP interface. No real call, phone, or IMS was used (status item N17).

## 1. Short answer

| Question | Answer |
| --- | --- |
| Is VoNR covered? | The decisions around a call are, in the lab: who calls, with which number, for which flow, and when the flow ends |
| Is voice over 6G covered? | Only as far as 3GPP has agreed on it. No 6G voice specification exists yet, so nothing here can claim to follow one |
| What does the AI part do? | It learns from the counters of good calls how active two people are, and ends a flow that is busier. It never hears a call |
| Can it notice a forged voice (deepfake)? | No. It does not see the content of a call |
| Can it end an emergency call? | No. It only records what looks wrong |
| What if the Hub does not answer? | Normal calls do not start. Emergency calls go past the Hub ([outage design](hub-outage-security.md#9-emergency-calls)) |
| Are calls over a satellite covered? | Yes, with the path rules of the [satellite design](ntn-security.md#voice-and-emergency-calls-over-a-satellite) |

## 2. How a voice call works

Voice is not a function of the 5G core. The IP Multimedia Subsystem (IMS) sets up the call. Its proxy, the P-CSCF, asks the policy function (PCF) for a flow with a guaranteed bit rate.

```mermaid
flowchart LR
    accTitle: A voice call over 5G or 6G, and where the guard stands
    UE["Phone"] ---|"5G NR or 6G"| RAN["Base station"]
    RAN --- UPF["UPF"]
    UPF ---|"signaling"| PC["P-CSCF"]
    UPF ---|"speech"| GW["Other side<br/>or media gateway"]
    PC --- SC["S-CSCF and HSS<br/>who has which number"]
    PC -->|"asks for a flow"| Guard["Voice guard<br/>checks each step"]
    Guard -->|"allowed flow"| PCF["PCF, then SMF"]
    PCF -.-> UPF
    UPF -.->|"counters of the flow"| Guard
    SMF["SMF<br/>who has which address"] -.-> Guard
    Hub["Security Hub<br/>is the device cleared?"] -.-> Guard
```

| Flow | 5QI (TS 23.501 table 5.7.4-1) | Guaranteed bit rate |
| --- | --- | --- |
| Signaling of the IMS | 5 | No |
| Speech | 1 | Yes |
| Video of a call | 2 | Yes |

### What is known about 6G

The study [TR 23.801-01](https://www.3gpp.org/ftp/Specs/archive/23_series/23.801-01/) V0.11.0 is a draft. Its clauses 7.1.12 and 7.1.13 list agreed principles:

| Agreed principle | What the guard makes of it |
| --- | --- |
| The existing IMS and its identities are used again | The same checks of registration and number |
| Voice uses a flow with a guaranteed bit rate | The same checks of a flow. The study gives no 5QI, so the lab uses that of 5G |
| The P-CSCF asks the PCF, or the function that takes its place, over Rx or a service-based interface | The guard stands at the same place |
| A call goes on between 6G and 5G, because the address of the device stays | A move keeps the call. A new address ends it |
| If 6G has no voice in a cell, the call may fall back to another access | A fallback is allowed. Many in a short time are reported |
| Emergency calls are served whatever the result of the authentication | The guard never refuses them |

Open in the study: the exact way of a fallback, whether a fallback to 4G is possible, and the work with 4G in general. When the specifications exist, this table has to be checked again.

## 3. What an attacker wants, and what the guard does

| ID | Attack | What the guard does | Test |
| --- | --- | --- | --- |
| V1 | A program that is no P-CSCF asks for a flow, or a P-CSCF touches a call of another one | Only known names, taken from the certificate. Each call belongs to one P-CSCF | `test_only_a_known_proxy_and_only_for_its_own_calls` |
| V2 | A device registers with the address of another one | The core says who has the address, not the device (TS 33.203 names this attack) | `test_a_registration_belongs_to_the_device_with_this_address` |
| V3 | Somebody on the way reads or changes the signaling | A registration without IPsec or TLS is refused | `test_a_registration_belongs_to_the_device_with_this_address` |
| V4 | A caller shows the number of another person | The number must belong to the registration | `test_a_false_number_is_refused` |
| V5 | A device that the Hub does not trust makes calls | It needs a clearance. If it loses it for any reason, its calls end in the same request, and at the latest a second later | `test_a_device_without_clearance_or_registration_cannot_call`, `test_every_way_to_lose_the_clearance_ends_the_calls`, `test_a_loss_that_nobody_reported_is_found` |
| V6 | Many calls at once or one after the other, so that a victim's phone never stops ringing | Two calls at a time, six attempts a minute | `test_a_flood_of_calls_is_stopped` |
| V7 | A robot calls very many people | Reported to a person, because a doctor's office does the same | `test_a_robot_that_calls_many_people_is_reported_once` |
| V8 | A fast flow is opened without a call, or stays after it | Each flow needs a call. One without is closed | `test_a_flow_needs_a_call_and_fits_it`, `test_a_flow_without_a_call_is_closed` |
| V9 | Data is sent for free while the phone rings | Five seconds of traffic from the device, and three minutes of ringing | `test_a_free_channel_before_the_answer_is_closed`, `test_a_call_that_nobody_answers_does_not_stay` |
| V10 | Data is hidden in a voice flow | Fixed limits and a learned one, see [section 4](#4-the-ai-part-hidden-data-in-a-voice-flow) | `test_traffic_that_is_not_speech_ends_the_call` |
| V11 | A device is pushed to 4G again and again, where other attacks are easier | Three fallbacks in ten minutes are reported | `test_repeated_fallback_to_lte_is_reported` |
| V12 | The core or the log fails at a bad moment | No flow opens without a record. Flows still end, and closing is tried again | `test_nothing_opens_without_an_audit_record`, `test_a_flow_that_the_core_does_not_close_is_tried_again` |

V4, V6, V9, and V10 follow attacks that researchers have shown on real 4G and Wi-Fi calls: [caller ID spoofing, many call attempts at once, abuse of the time before the answer, and data smuggled over the voice session](https://par.nsf.gov/servlets/purl/10356695). We found no published test of V10 on the speech flow of VoNR.

**Emergency calls.** Once a known P-CSCF reports an emergency call, the guard refuses nothing: no registration, no clearance, no limit, and no working log is needed. Whether a call is one is the P-CSCF's finding from the called number, never the word of the device. Suspicious signs are recorded for a person. Tests: `test_an_emergency_call_passes_when_everything_else_fails`, `test_an_emergency_call_is_watched_but_never_ended`.

An earlier version of the guard broke this rule after a restart: it did not know the running call, and closed its flow as one without a call. Now it asks the core first, see the [outage design](hub-outage-security.md#9-emergency-calls).

**AI agents.** An agent in the AI domain has no way to a voice flow: the [gate](ps-and-ai-domain-security.md) allows only listed actions, and a voice flow is none of them. An agent on a phone that makes calls through the phone's own dialer looks like its owner. Only the limits V6 and V7 apply to it.

**After a sign.** False numbers and misuse of a flow become signs of an [incident](../guides/ai-agents.md). The IMS knows the subscriber, and the Hub knows the device. The operator's list `Subscribers` connects both, so that signs from a call and from telemetry meet in one incident, and blocking reaches the device. They never lead to a proposal to block a device on their own, because a noisy call can look like hidden data.

## 4. The AI part: hidden data in a voice flow

A voice flow has priority and may cost nothing extra, so it is worth hiding data in it. The guard sees only what a UPF can count: packets and bytes in each direction, every ten seconds (TS 29.244).

People take turns. While one speaks, the other side sends one small packet each 160 ms instead of 50 packets a second. So the counters show how much of the time each side was active.

| Check | Kind | Finds |
| --- | --- | --- |
| More bytes than the flow was opened for | Fixed rule | Large packets |
| More packets than a codec sends | Fixed rule | Many small packets |
| Both sides together are busier, over a minute, than in good calls | Learned limit | Data while the other side speaks |
| The quieter side is busier than in good calls | Learned limit | Data in both directions |

The limits are learned from 20,000 simulated good calls, so that one good call in 1,000 may be ended by mistake. Two limits are easy to explain and to check, which a neural network would not be. It would also learn only the simulation.

### Measured

Other simulated calls than those for learning, three minutes each:

| Flow | Ended by the guard | Time until then | Data from the device |
| --- | --- | --- | --- |
| Good calls | 27 of 20,000 (0.14%) | 110 s | - |
| Good calls over a geostationary satellite, 544 ms more round-trip time | 28 of 20,000 (0.14%) | 105 s | - |
| Large packets, as fast as possible | 100% | 10 s | 456 kbit/s |
| Speech-sized packets, both ways all the time | 100% | 60 s | 13.2 kbit/s |
| Speech-sized packets all the time, while the other side speaks | 80.7% | 60 s | 13.2 kbit/s |
| Speech-sized packets, one way only | **0%** | - | 13.2 kbit/s |
| Speech-sized packets, in turns like speech | **0%** | - | 5.9 kbit/s |

So the guard cannot prevent hidden data. It limits it to the speed of speech: whoever behaves like a conversation gets about 6 kbit/s, and one way about 13 kbit/s. Music on hold looks like data in one direction, so a stricter rule would end good calls. The good calls ended a little more often than the target of 0.1%.

All decisions of one call take about 0.7 ms, most of it for four audit records. Judging ten seconds of a flow takes about 11 µs. The [output](../evidence/raw/voice.txt) is unchanged.

### How real is the simulation?

| Part | Source |
| --- | --- |
| Who speaks when | The method of ITU-T P.59 clause 3. The simulated shares were compared with its table 1 in a test |
| Size and number of packets | The EVS codec at 13.2 kbit/s (TS 26.445), with 60 bytes of IPv6, UDP, and RTP headers |
| Differences between people, noise, music on hold | **Assumed by this project**, not measured |

Real calls will differ, for example with other codecs, conference calls, or lost packets. The limits have to be learned again from real counters before anybody ends a real call because of them.

## 5. Limits

- **Content.** A forged voice, a lie, or a threat is not noticed. The guard has no access to speech, on purpose.
- **Calls from other networks.** Their number cannot be checked here. Signed numbers (STIR/SHAKEN, TS 33.203) are the answer, and they are not built.
- **The rest of the IMS.** The S-CSCF, the HSS, and SIP itself are not protected. The guard gets steps, not SIP messages, so faults in reading SIP are not covered.
- **Encryption of speech.** Between phone and base station it is the task of the radio, and inside the IMS that of TS 33.328. The guard does not check either.
- **Normal calls depend on the Hub.** A network that uses this guard cannot start normal calls while the Hub is down. Whether that is acceptable is a decision for the operator (Q5).
- **A P-CSCF that was taken over** can lie about calls and mark any call as an emergency. The records show it, but nothing stops it.
- **Group calls and mission-critical voice** (5QI 65) are not covered.
- **One process.** The state is in memory. After a restart, all devices have to register again. Normal calls that were running end when their counters arrive, because the guard does not know them. Emergency calls go on.
- **Python only.** The guard has no C++ version.

## 6. Done and not done

| Item | State |
| --- | --- |
| Checks V1 to V12, emergency calls, and failures | Done in the lab. Each of the 49 rules that was removed on trial made a test fail |
| Detection of hidden data | Partly: two of five kinds always, one mostly, two never |
| 6G | Prepared from the agreed principles. Waits for a specification |
| One Hub for devices, calls, AI agents, and incidents, and emergency calls without the Hub | Done in the lab. Each of 46 more rules that was removed on trial, also in the parts around the guard, made a test fail |
| A real P-CSCF and PCF | Not done. An open-source IMS with a 5G core would be the first step |
| Signed numbers, SIP parsing, group calls | Not done |

## 7. Sources

1. 3GPP TR 23.801-01 V0.11.0, *Study on Architecture for 6G System*: clauses 5.12, 5.13, 7.1.12, and 7.1.13. It is a draft and can change.
2. 3GPP TS 23.501 v20.4.0, *System architecture for the 5G System*: clauses 5.7.4, 5.16.3, and 5.16.4.
3. 3GPP TS 33.203 v20.0.0, *Access security for IP-based services*.
4. 3GPP TS 33.328 v20.1.0, *IMS media plane security*.
5. 3GPP TS 29.514, *Policy Authorization Service*, and TS 29.244 v20.2.0, *Interface between the Control Plane and the User Plane nodes*.
6. 3GPP TS 26.445 v19.1.0, *Codec for Enhanced Voice Services (EVS)*.
7. ITU-T P.59 (03/93), *Artificial conversational speech*.
8. Lu et al., 2023: [vulnerabilities of calls over the IMS](https://par.nsf.gov/servlets/purl/10356695).
