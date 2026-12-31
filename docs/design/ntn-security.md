<h1 align="center">Security when ground and satellite networks connect (TN-NTN)</h1>

A device can reach the 5G core through a cell on the ground, a **terrestrial network (TN)**, or through a satellite, a **non-terrestrial network (NTN)**. This document describes what changes for security when a device moves between the two, what the Security Hub checks, and how to verify it with open-source 5G software.

**What exists:** a [path monitor](../../src/security_hub/hub/satellite/ntn.py), its [orbit and position calculations](../../src/security_hub/hub/satellite/orbit.py), a [demo](../../examples/demos/run_ntn_demo.py), tests, and [simulations](#11-simulation-results) with SGP4, ProVerif, and ns-3. All input is simulated. Nothing here has been connected to a satellite, a radio, or a 5G core.

## 1. Short answer

- **The rules for user data stay the same everywhere.** Encryption and integrity protection must both be on, on the ground and in orbit. A handover that switches either of them off ends the access.
- **What the satellite does decides what else needs protection.** A satellite with a base station on board removes the radio encryption in orbit. The links from there to the ground then need IPsec.
- **A device's own position is not proof.** The Hub compares it with radio delays that the network measured. A single geostationary satellite cannot provide this proof.
- **Keys must not outlive a satellite.** After a device leaves a base station in orbit, it needs a key that this base station never knew.
- **No ground contact means no access,** because the Hub could not withdraw the access.
- **An emergency call is the exception.** No rule on this page ends one or refuses one ([section 7](#voice-and-emergency-calls-over-a-satellite)).
- **3GPP gap:** TS 33.501, the main 5G security specification, does not mention satellites at all in version 20.3.0. The satellite rules are spread over other documents, listed in [section 8](#8-what-3gpp-says).

## 2. The two kinds of satellite

```mermaid
flowchart LR
    accTitle: Where radio encryption ends with a transparent satellite and with a base station in orbit
    UE["Device"]
    subgraph TN["Ground cell (TN)"]
        G1["Base station"]
    end
    subgraph T["Transparent satellite"]
        S1["Repeats the signal<br/>cannot read it"]
    end
    GW["Ground station<br/>and base station"]
    subgraph R["Satellite with a base station"]
        S2["Removes the<br/>radio encryption"]
    end
    GW2["Ground station"]
    CORE["5G core"]
    HUB["Security Hub"]
    UE ==>|"encrypted radio"| G1
    G1 -->|"N2, N3"| CORE
    UE ==>|"encrypted radio"| S1
    S1 ==>|"feeder link:<br/>still encrypted"| GW
    GW -->|"N2, N3"| CORE
    UE ==>|"encrypted radio"| S2
    S2 -->|"feeder link: N2 and N3,<br/>need IPsec"| GW2
    GW2 --> CORE
    CORE -.->|"path report<br/>(lab model only)"| HUB
```

| Satellite | Radio encryption ends | Links that the Hub requires to be protected |
| --- | --- | --- |
| Transparent: repeats the signal | On the ground | None beyond a ground network |
| Base station on board | In orbit | N2 and N3 |
| Base station and UPF on board | In orbit, and user data leaves the 5G system there | N2, N4, and N9 |
| Handover over Xn to a base station in orbit | | Also Xn, because the new key travels over it |

TS 33.501 clauses 9.2 to 9.4 require IPsec to be implemented for N2, N3, and Xn. Using it is the operator's decision when the base station is in a physically secured environment. A radio link from orbit to the ground is not such an environment, so this design always requires it.

## 3. Threats

| Threat | Why it is different with satellites | What the Hub does | State |
| --- | --- | --- | --- |
| User data is changed on the radio link | The signal can be received over a very large area | Refuses a path without encryption or integrity protection | Tested |
| Someone listens on the feeder link | With a base station in orbit, N2 and N3 cross a radio link | Requires these links to be protected | Tested |
| The device reports a false position | One satellite cell can cover several countries, so the cell does not prove the country | Compares the position with measured delays | Tested on simulated orbits |
| False or old satellite data (ephemeris) | Devices calculate timing from data that the cell broadcasts | Checks that the orbit is possible, current, and fits the access type | Tested |
| The device adds a false height to hide a false position | Height and position both change the delay | The claim must also fit a device on the ground | Tested, and measured: none of 2,000 random attempts succeeded |
| A relay between device and satellite | A delay of milliseconds is normal here, so a relay is harder to notice | The added delay moves the measured position | Tested; small delays go unnoticed |
| A satellite is taken over after the device has left it | Nobody can inspect a satellite, and handovers are frequent | Refuses a key that a previous base station in orbit knew | Tested |
| An old path report is sent again | Paths change every few minutes | Requires increasing numbers and recent times | Tested |
| A report is made unusable so that the old path stays valid | A report has many fields, some from the device | An unusable report that names the device ends the access. Otherwise the old path expires within 15 minutes. | Tested |
| The satellite works without ground contact | Requests are stored and answered later | Refuses access | Tested |
| Jamming of the satellite or of GNSS | Signals from space are weak: a few milliwatts nearby are enough ([section 11](#11-simulation-results)) | Cannot prevent it. Access ends when the device loses the Hub or the evidence expires. | Simulated, not prevented |
| Calls after a move to an unsafe path | A handover can happen in the middle of a call | Ends normal calls in the same request that refuses the path. An emergency call goes on. | Tested |
| Attack on the satellite's own control link | A different system, outside 5G | Nothing | Out of scope |

## 4. A handover between ground and satellite

```mermaid
sequenceDiagram
    accTitle: The Hub checks a handover from the ground to a satellite
    participant D as Device
    participant N as 5G network
    participant H as Security Hub
    N->>H: Path report: ground cell, accepted
    D->>H: Evidence from the device
    H-->>D: Cleared
    D->>N: Handover to a satellite
    N->>N: New radio key, then measure delays
    N->>H: Path report: satellite, links, key, position
    alt Every check passes
        H-->>N: Accepted, access continues
    else One check fails
        H-->>N: Refused, slice withdrawn
        H-->>D: Socket filter locks at the next check
        Note over D,H: The device needs a good path and fresh evidence
    end
```

A good handover does not interrupt the access. A bad one ends it at once, and a later good report does not bring it back: the device has to prove itself again.

### Keys

| How the new base station got its key | Who else knows it | Decision |
| --- | --- | --- |
| From the core: registration, N2 handover, or a refresh after an Xn handover | Nobody | Accepted |
| From the previous base station (Xn handover, TS 33.501 clause 6.9.2.3.2) | The previous base station | Accepted, unless a previous base station was in orbit |
| From the core or a previous base station, but over an unprotected link to or from orbit | Anyone who listened | Refused, also when the link is protected later |
| Unclear, because a path report could not be used | Unknown | Refused |
| No new key after a change of base station. With a base station in orbit, the next satellite is another base station. | The previous base station | Refused |
| The first report says that the key came from a previous base station, which the Hub never saw | Unknown | Refused |

The monitor remembers a refused key over any number of further handovers, until the core supplies a new one. The rule about base stations in orbit is this project's choice; 3GPP does not require it.

## 5. Checking a position

The network measures how long a signal takes to the satellite and back, at several moments. The satellite moves about 7.5 km per second in a low orbit, so each moment gives another distance. Only one place, and its mirror image on the other side of the satellite's path, fits all of them. This is the multi-RTT method with one satellite from TS 38.305. A position counts as verified when it matches within 10 km; the 3GPP study TR 38.882 recommends 5 to 10 km.

The device also states its height, and a false height shifts the result. The Hub therefore repeats the calculation for height zero and uses the worse of the two. The price is that an aircraft or a device on a high mountain can be refused although it is honest.

The check was attacked with 2,000 random satellite passes for each case:

| Report | Accepted | Most common reason for a refusal |
| --- | --- | --- |
| Honest | 84.2% | Two solutions in the same beam: 11.8% |
| Honest, 1 microsecond of measuring error | 84.2% | Two solutions in the same beam: 11.5% |
| Honest, measured for 10 instead of 60 seconds | 77.3% | Too little movement to measure: 15.4% |
| Honest, beam with a radius of 500 instead of 100 km | 53.4% | Two solutions in the same beam: 42.5% |
| Claims a place 9 km away, within the tolerance | 84.4% | Two solutions in the same beam: 10.9% |
| Claims a place 11 km away | 0.2% | Does not match: 94.8% |
| Claims a place 20 or 50 km away | 0% | Does not match |
| Claims a place 20 km away, with any height up to 20 km | 0% | Does not match |
| A relay adds 10 microseconds | 73.3% | Does not match: 26.0% |
| A relay adds 30 microseconds | 40.2% | Does not match: 59.9% |
| A relay adds 100 microseconds | 0% | Does not match |

To repeat it, run `python scripts/measure/measure_ntn.py`. It takes about ten seconds.

**What this means:**

- **Honest devices are sometimes refused.** Near the satellite's path, or in a wide beam, one satellite cannot decide between two places. The network has to measure again with the next satellite.
- **Short relays stay hidden.** A relay that adds less than about 30 microseconds, roughly 4.5 km of distance, often passes.
- **A geostationary satellite does not move,** so this method cannot work with it. The operator can choose to trust another method of the core for that access type. By default the Hub refuses.
- **A manipulated radio chip can still lie.** Part of the measurement comes from the device itself. The check finds a device that is deceived, for example by false GNSS signals. It does not prove the position of a device whose modem is under an attacker's control.

## 6. What the Hub checks, in order

| Step | Check | Reason given when it fails |
| --- | --- | --- |
| 1 | Report is readable, complete, and at most 30 seconds old | `path_report_not_valid`. A repeated report is only ignored. |
| 2 | Access type is allowed by the operator | `access_type_not_allowed` |
| 3 | User data is encrypted and has integrity protection | `user_plane_not_encrypted`, `user_plane_without_integrity` |
| 4 | Nobody else can know the key | `key_needs_renewal_by_the_core`, `key_known_to_a_previous_satellite` |
| 5 | Links from orbit are protected | `link_not_protected_N2`, and the same for N3, N4, N9, and Xn |
| 6 | Satellite has ground contact | `satellite_without_ground_contact` |
| 7 | Orbit data is current, possible, and fits the access type | `ephemeris_not_current`, `ephemeris_not_possible`, `ephemeris_does_not_fit_the_access_type` |
| 8 | Satellite is at least 10 degrees above the horizon there | `satellite_not_visible_from_there` |
| 9 | Place is in the serving area, if the operator sets one, and in the beam | `outside_the_serving_area`, `location_outside_the_beam` |
| 10 | Device did not move faster than 1,200 km/h since the last verified place | `location_changed_too_fast` |
| 11 | Measured delays confirm the place | `location_not_measured`, `location_measurement_not_current`, `location_cannot_be_measured`, `location_measurements_contradict`, `location_does_not_match`, `location_has_two_solutions` |

Steps 6 to 11 apply to satellites only. Every path has to be reported again within 15 minutes, on the ground too (`access_path_not_current`). A satellite path ends earlier if its orbit data expires (`satellite_evidence_expired`). Without a new report, the device then goes back to quarantine. A device whose path was never reported gets no access (`access_path_unknown`).

The limits are in `NtnPolicy`, except the heights of the orbits, which are fixed in `ntn.py`. Apart from the 5 to 10 km and the heights of LEO and MEO orbits, they are lab values that an operator has to replace.

To see it work without any network, run:

```sh
python examples/demos/run_ntn_demo.py
```

## 7. Delay and loss of contact

The Hub itself may also be reached over the satellite. The longest one-way delays below come from TS 22.261 version 20.8.1, table 7.4.1-1. The other numbers were measured on one computer, with a TLS 1.3 connection to the Hub that was delayed artificially.

| Path | Delay each way | One request to the Hub | Longest of the measured cut-offs |
| --- | --- | --- | --- |
| Ground | 0 ms | under 0.01 s | 1.0 s |
| LEO | 26 ms | 0.18 s | 1.2 s |
| MEO | 198 ms | 1.2 s | 2.2 s |
| GEO | 272 ms | 1.7 s | 2.7 s |

The device asked the Hub every second. Each row shows the longest of five to ten attempts, with a stand-in for the kernel filter, so slightly longer times are possible. If the Hub cannot be reached at all, the [socket filter](../../bpf/ps_domain_filter.bpf.c) in the device's kernel locks by itself when its lease ends, after five seconds by default. The lease must therefore stay longer than one request plus the interval. To repeat the measurement, run `python scripts/measure/measure_hub.py`.

### Voice and emergency calls over a satellite

The path rules on this page and the [voice guard](voice-security.md) work together in one Hub:

| Situation | Normal call | Emergency call |
| --- | --- | --- |
| Good path over a satellite | Allowed | Allowed |
| The device moves to a path that the Hub refuses | Ends in the same request, together with the clearance | Goes on |
| The device is on a refused path, or has none | Refused | Allowed |
| The satellite has no contact with the ground | Impossible: storing speech and sending it later is no call | Impossible for the same reason. A stored message for help would be another service, and is not covered here. |
| The Hub does not answer over the satellite | Refused | The P-CSCF asks the policy function directly |

- **Why the exception?** TS 23.501 clause 5.16.4 lets a network serve emergency calls even of a device that it could not authenticate. A person in danger under a satellite may have no other network.
- **What it costs.** On a path without encryption, others can listen to the emergency call. The Hub records the refused path, so an operator can see it.
- **The position still matters.** The network may check it for an emergency registration as well (clause 5.4.11.4), so that the call reaches the right country. The Hub does not choose the emergency center.
- **The delay does not disturb the check of the traffic.** In 20,000 simulated calls with 544 ms more round-trip time, the guard ended 0.14% by mistake, the same as on the ground. How people speak differently on such calls was not modeled.
- **IMS functions in orbit.** In TS 23.501 clause 5.4.14, two devices under satellites can speak without the ground, with a UPF on board. The counters for the guard then come from orbit. This case is not covered.

Tests: `test_it_survives_every_loss_of_access`, `test_it_starts_for_a_blocked_phone_on_a_refused_path`, `test_a_call_over_a_satellite_still_looks_like_speech`.

## 8. What 3GPP says

| Topic | Document | What it says |
| --- | --- | --- |
| Main security specification | TS 33.501 v20.3.0 | No mention of satellites or NTN. Its general rules for keys and links still apply. |
| Access types | TS 23.501 clause 5.4.10 | The core tells NR(LEO), NR(MEO), NR(GEO), and NR(OTHERSAT) apart. The PCF can receive the type from the AMF and SMF, so a policy can depend on it. |
| Position | TS 23.501 clause 5.4.11.4 | The network may verify the position and refuse or deregister a device in a country that the operator may not serve |
| How to verify it | TS 38.305 v19.4.0, TR 38.882 | Several delay measurements with one satellite; a match within 5 to 10 km |
| Position from the device | TS 38.300 v19.5.0 clause 16.14.8 | Accurate to about 2 km, and sent only after radio security is set up |
| Handover | TS 38.300 clause 16.14.3 | Handovers in both directions between NTN and TN; also by time or place |
| Feeder link switch | TS 38.300 clause 16.14.4 | The satellite changes its ground station, with or without a short interruption |
| Satellite used only between base station and core | TS 23.501 clause 5.43 | The core can report this as a satellite backhaul category |
| Coverage forecasts | TR 33.700-28 | Only operation and maintenance may supply them, so no new security work was needed |
| Store and forward | TR 33.700-29 v19.1.0 | Normal security procedures are used, with security ending on the satellite. How to protect traffic between proxies in orbit and on the ground is outside 3GPP. Protection against overload before authentication was left to later work. |

## 9. Verification with open-source software

### What the projects support today

This was read from their source code on 29 December 2026. **None of these projects was run yet.** The state can change with every version.

| Project | Version read | Satellite support that matters here |
| --- | --- | --- |
| [OpenAirInterface](https://gitlab.eurecom.fr/oai/openairinterface5g) | 2026.w52 | Simulates GEO and LEO without radio hardware, also with the base station in orbit. **Its ready-made LEO setup uses no encryption (`nea0`) and switches integrity protection of user data off.** |
| [OCUDU](https://gitlab.com/ocudu/ocudu), the successor of srsRAN | commit `28e9092` | Broadcasts satellite data (SIB19), switches satellites, and tells the core the satellite access type |
| [UERANSIM](https://github.com/aligungr/UERANSIM) | commit `e22e057`, after 3.4.0 | Can report a satellite access type (`cellAccessType: nr-leo`) but simulates no radio link |
| [Open5GS](https://github.com/open5gs/open5gs) | commit `b6a72ea`, after 2.8.0 | Knows the satellite types in its interfaces, but **its AMF and SMF always use plain `NR`**. A policy for satellites would therefore not take effect. |
| [free5GC](https://github.com/free5gc/amf) | AMF 1.4.7 | No satellite support found in the AMF |

Open5GS and UERANSIM use the AGPL license. Run them as separate programs, and do not copy their code into this repository.

### Tasks

These tasks together are item N15 in the [status tracker](../project/status.md#not-done). The order puts tasks without radio hardware first.

| ID | What to verify | Software | Passed when | Needs first |
| --- | --- | --- | --- | --- |
| V1 | The core learns that a device uses a satellite | UERANSIM or OCUDU with Open5GS | The policy function receives `NR_LEO`, not `NR` | A change in Open5GS |
| V2 | User data is encrypted and has integrity protection over a satellite link | OpenAirInterface in simulation, Open5GS | A capture shows 128-NEA2 and 128-NIA2 on the data bearer | Settings changed to `nea2` and `drb_integrity = "yes"` |
| V3 | An altered packet is dropped over a satellite link | As V2, with bits flipped in the simulated channel | No altered packet is delivered; without integrity protection some are, as in the [simulation results](../evidence/results.md) | V2 |
| V4 | A handover between ground and satellite changes the key | OpenAirInterface or OCUDU | The key differs, and after an N2 handover the old base station cannot calculate it | V2 |
| V5 | A change of satellite or ground station does not lower the protection | OCUDU, with its satellite switch example | The algorithms and the protected links stay the same | V4 |
| V6 | False satellite data is noticed | OpenAirInterface or OCUDU, isolated | The device loses the connection at worst, and the Hub refuses the orbit data | V2 |
| V7 | N2 and N3 are protected on the feeder link | Any base station, Open5GS, strongSwan for IPsec | A capture between both ends shows only encrypted packets | A test network with two hosts |
| V8 | The Hub keeps its time limits over a real satellite delay | The Hub, OpenAirInterface in LEO and GEO simulation | Cut-off times match [section 7](#7-delay-and-loss-of-contact) | V2 |
| V9 | Path reports from a real core reach the Hub | Open5GS, and an adapter for its events | `AccessPathMonitor` judges reports that no test wrote | V1, and answers to Q1 and Q12 |

**Rules for every task:** note the exact version, use an isolated network and test SIM values only, keep the captures, and transmit nothing over the air without permission.

## 10. Limits and open questions

- **The report is a lab format.** No 5G interface delivers all of its fields together. The access type exists in the AMF, the protection of user data in the SMF, and the position in the LMF. Which function could tell the Hub where a key came from is open (Q12 in the [status tracker](../project/status.md#needs-more-design-information)).
- **The network is trusted.** A false report from the core is believed. The Hub checks the certificate of the sender and whether the orbit and delays fit together.
- **The orbit calculation is simple.** It includes the Earth's rotation and flattening, but not air drag or the Moon. That is enough for the 15 minutes it is used.
- **A satellite between a ground cell and the core** (satellite backhaul) is not recognized. The Hub sees an ordinary ground path and does not ask for protected links.
- **The history is in memory.** After a restart, the Hub accepts only a key from the core, and every path has to be reported again. The network must number its reports without starting again.
- **Platforms on aircraft or balloons** are not supported, because the orbit check would refuse them.

## 11. Simulation results

Three independent tools checked parts of the rules above. The programs and the commands to run them are in [simulations](../../external-models/README.md). They ran on 29 December 2026.

### The orbit calculation, compared with SGP4

SGP4 is the standard model for published satellite orbits. Both models started from the same position and speed, without air drag, and were compared over the 15 minutes that the Hub uses an orbit.

| Orbit | After 60 s | After 300 s | After 900 s | Error in the delay at 900 s |
| --- | --- | --- | --- | --- |
| LEO 550 km, 53° | 1 m | 2 m | 9 m | 0.06 µs |
| LEO 1,200 km, 87.9° | 0 m | 2 m | 13 m | 0.09 µs |
| LEO 600 km, 97.8° (sun-synchronous) | 1 m | 5 m | 30 m | 0.20 µs |
| MEO 8,062 km, 0.05° | 0 m | 1 m | 2 m | 0.01 µs |
| MEO 20,200 km, 55° | 1 m | 3 m | 10 m | 0.07 µs |

**What this means:** the orbit adds at most about 30 m to the position check, against a tolerance of 10 km. Measuring errors and relays matter far more (section 5).

To make sure the comparison can fail, the Earth's flattening was switched off in the Hub's calculation, by a change made by hand for this check; the script has no option for it. The error after 15 minutes then grew to 4.7 to 6.7 km in low orbits. Without the Earth's rotation, it grew to hundreds of kilometres.

### The handover keys, proved with ProVerif

ProVerif checks whether an attacker can learn a secret in a protocol model. The model gives the attacker the key of a satellite base station that the device has left, and control of every unprotected link.

| Case | Attacker learns the new key | Hub decision |
| --- | --- | --- |
| Xn handover: the previous base station calculates the key | Yes | Refused: `key_known_to_a_previous_satellite` |
| N2 handover: the core sends a fresh value over IPsec | No | Accepted |
| The same, over a feeder link without IPsec | Yes | Refused: `link_not_protected_N2` |
| Xn handover, followed by a new key from the core | No | Accepted after the new key |
| No new key | Yes | Refused |

A [test](../../tests/hub/satellite/test_ntn.py) runs the same five cases through the Hub and compares its decisions with the results that ProVerif 2.05 gave for this model. It also fails if the list of queries in the model changes. The test does not run ProVerif itself. The model is simple. Peltonen, Sasse, and Basin modelled the four 5G handover protocols in much more detail with Tamarin ([WiSec 2021, summary](https://ssg.aalto.fi/wp-content/uploads/2021/06/demo_day_2021_aleksi_peltonen.pdf)). [5G Handover: When Forward Security Breaks](https://www.scitepress.org/Papers/2023/121284/121284.pdf) describes how forward security of the handover keys is lost. Running those models is left open.

### Jamming, simulated with ns-3

ns-3 3.49 contains the propagation models of TR 38.811 for satellites and TR 38.901 for ground cells. The program calculates how much power an attacker 10 m above the ground needs so that a handheld device loses its cell. The satellite values come from TR 38.821 table 6.1.1.1-1, for the S band at 2 GHz. The device loses the cell below a signal-to-interference-and-noise ratio of −6 dB, which is an assumption of this project.

| Serving cell | Signal-to-noise ratio | Jammer needed at 100 m | at 1 km | at 5 km |
| --- | --- | --- | --- | --- |
| LEO 600 km, overhead, open sky | 14.8 dB | 5.2 mW | 36.6 W | 22.9 kW |
| LEO 600 km, 30° elevation, open sky | 9.7 dB | 1.6 mW | 11.2 W | 7.0 kW |
| GEO, 30° elevation, open sky | 3.6 dB | 359 µW | 2.5 W | 1.6 kW |
| Ground cell 500 m away, open sky | 51.1 dB | 22.8 W | 159.3 kW | 100 MW |
| Ground cell 500 m away, behind buildings | 22.9 dB | 34.7 mW | 242.1 W | 151.3 kW |
| LEO 600 km, 30° elevation, behind buildings | −8.7 dB | none: no service at all | | |

Powers are the attacker's radiated power over 20 MHz. Shadowing is switched off, so these are median values.

**What this means:**

- **A satellite cell is about 35 dB easier to jam than a ground cell.** A transmitter of a few milliwatts nearby, or a few watts within a kilometre, is enough.
- **A false satellite cell needs only a few watts.** At 1 km, 1.4 to 18.5 W overshadow the real satellite by 3 dB. Such a cell can broadcast false orbit data (SIB19), because 3GPP does not sign system information.
- **The Hub cannot stop jamming.** It must fail closed: the filter locks when the device loses the Hub, and a false cell gets no access, because only the core can send a path report.
- **Behind buildings, a handheld device has no satellite service at all,** so jamming changes nothing there.

## 12. Further challenges

| Challenge | Why it matters | What the Hub does | State |
| --- | --- | --- | --- |
| False orbit data (SIB19) broadcast to devices | Devices calculate timing and the position from it. System information is not signed in 3GPP. Signed broadcasts are proposed in [research](https://vtechworks.lib.vt.edu/items/b2faf7aa-041a-46a0-94bb-8d9b890ec84b). | Checks the orbit data that the network reports, not what the device received | Device side open |
| Jamming and false cells | Section 11 | Fails closed | Simulated |
| False GNSS signals | The device reports a false position | The delay measurement finds a deceived device (section 5) | Tested |
| Many handovers at the same moment | A low satellite crosses a cell in a few minutes, so all its devices change at once | Each path report is judged alone. 1,000 reports, 8 at a time, took 3.2 s, and all were judged correctly ([measurement](hub-outage-security.md#many-path-reports-at-once)). | Measured on one computer (I6) |
| Feeder link switch | The satellite changes its ground station | Every report is checked in full, so a switch that drops a protection is refused | Tested |
| Store and forward | The satellite has no ground contact | Refused | Tested |
| Satellite behind a ground cell (backhaul) | The core sees an ordinary ground path | Not recognized | Open (section 10) |
| Aircraft and balloons | Platforms that are neither ground cells nor satellites | Refused by the orbit check | Open |
| Post-quantum signatures | An ML-DSA-65 signature has 3,309 bytes, which costs time on a slow link. The GSMA describes the migration for satellite networks in [PQ.07](https://www.gsma.com/solutions-and-impact/technologies/security/?p=14033). | Optional ML-DSA-65 signatures and hybrid TLS | Measured on one computer (I8) |
| Delays of authentication | Each round trip to a geostationary satellite takes more than half a second, so EAP and evidence take seconds | One request to the Hub takes 1.7 s over GEO. The leases leave room for it. | Measured (section 7) |
| The Hub is down, or reached only over the satellite | Nobody can withdraw access | The filter locks, and a watchdog withdraws the slice | Measured ([Hub outage](hub-outage-security.md)) |
| A survey of further threats | Satellite networks have many more, outside 5G | See the [survey of satellite security](https://arxiv.org/pdf/2112.11324) | Out of scope |
