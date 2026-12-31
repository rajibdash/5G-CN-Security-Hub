<h1 align="center">Scope and limitations</h1>

This page defines what this repository is, what it is not, and what limits its results. Where another document can be read in a wider sense, this page counts. It describes the state of 31 December 2026.

## Short answer

- **Not every function of the design is built.** The Hub's own decisions are built and tested in a lab: which device, which AI agent, and which network function may do what. Most of the operational security around them is not.
- **Nothing here was tested in a 5G network.** The data is synthetic, and the core, the devices, and the satellites are models.
- **The PS domain is protected at its entrance, not inside.** For the AI domain, the way from an AI agent to the PS domain is designed and tested in a lab, and the rest is not. See [both domains](#the-ps-domain-and-the-ai-domain).
- **The AI is small on purpose.** It consists of statistics that raise a warning. It never decides alone and never changes a network. Who is responsible for each step is in the [AI agents guide](../guides/ai-agents.md#who-is-responsible-for-what).
- **Do not use it to protect a network.** It can serve as a reference for a design, a lab, or a proof of concept.

Under [coverage](#coverage-of-the-design), "Lab" means that the code exists here and is tested, but only against stand-ins. The [status tracker](status.md) has the details for each ID.

## Scope

**In one sentence:** this repository designs a Security Hub for 5G core networks, and shows in a lab how the Hub decides which devices, AI agents, and network functions get access, and how it takes that access away again.

### In scope

| Area | What the repository delivers |
| --- | --- |
| Access of devices | Quarantine, evidence, trust limits, and withdrawal of access |
| Access of AI agents on a device | A grant for each agent, and a Linux kernel filter that enforces it |
| Trust between network functions | Tokens, certificates, a proxy, micro-segmentation, a check of which function serves which subscriber, and isolation of a compromised function |
| AI agents that act on the network | A gate that checks each request from the proposed 6G AI domain |
| Ground and satellite handovers | Rules for protection, keys, orbit, and position |
| Behavior when the Hub fails | How access ends without the Hub, and how it returns |
| Proof of decisions | An audit log that shows later changes |
| Effect of altered packets | A simulation that compares four kinds of protection |
| Design documents | The architecture for 5G, with 4G, EN-DC, and 6G as design only |

### Out of scope

| Not part of this project | Who is responsible for it |
| --- | --- |
| Authentication of subscribers (5G-AKA, EAP-AKA′), SIM, and SUCI | The operator's core |
| Handling of subscriber keys, subscriber data, or user traffic | The operator's core. The Hub must never receive them. |
| An implementation of a 5G core, a base station, or a phone | Core and radio vendors, and open-source projects |
| Radio transmission, jamming, or tests on live networks | A licensed lab |
| Prevention of radio jamming | Radio planning. The Hub can only end access safely. |
| Certification, or a statement of compliance with 3GPP, NIST, GSMA, ETSI, or ISO/IEC | An accredited body |
| Protection of emergency services or other live systems | A tested and certified product |

A function that is in scope of the design but not built is listed as "Missing" under [coverage](#coverage-of-the-design).

## Limitations in depth

The most important limits come first. The last column names the entry in the [status tracker](status.md).

### Limits of the evidence

| Limitation | Consequence | What would remove it | ID |
| --- | --- | --- | --- |
| All telemetry, reports, and traffic are generated | Detection and false-alarm rates say nothing about a real network | Authorized, labeled data of an operator | L1, Q11 |
| Of a real core, only one function was connected: the AUSF of free5GC, with an adapter. No radio, device, or operator network was | It is not known whether other products accept the interfaces | More functions of open-source cores, then a test with an operator | L2, N4, N16 |
| Trust limits such as 0.90 and 0.95 were chosen by the project | They cannot be defended as correct for any network | A decision by the operator, based on measured data | Q2 |
| Every measurement comes from one computer | Speed and recovery times do not carry over to a real installation | The same measurements on several hosts, for days | I6 |
| Nobody outside the project has reviewed the design or the code | Errors that the author does not see stay hidden | An independent security review | I9 |

### Limits of the decisions

| Limitation | Consequence | What would remove it | ID |
| --- | --- | --- | --- |
| No hardware evidence behind the attestation | A device whose verifier is deceived looks healthy | A hardware root of trust, and an agreed format | Q3, N5 |
| Reports about a device's connection are believed | A network function that lies can keep a bad connection open | Several independent sources | L15, Q12 |
| The position check has gaps | Short relays pass, and 16% to 47% of honest reports are refused, depending on the size of the beam | A second satellite or another method | L16, I10 |
| Without the Hub, all access except emergency calls ends within seconds, also for open sessions. Normal calls do not start | Unsuitable for critical services | A rule for outages that the service owner approves | Q5 |
| An AMF that is faster than the right one can take over a subscriber just after an authentication | A compromised AMF can read some subscribers that it does not serve | A binding of the authentication to one AMF, which 3GPP does not have | L25, N16 |
| An AI agent within its rights and limits can have a bad intention | It looks like any other agent | Narrow limits, and detection on real traffic | L26, N11 |
| Data hidden in a voice flow passes if it behaves like speech | A device can send about 6 kbit/s in turns, or 13 kbit/s one way, in a priority flow | Nothing that sees only counters; the damage is limited to the speed of speech | L27, N17 |
| Quiet misuse is not noticed | Theft at a normal rate stays invisible | Better detection, tested on recorded traffic | L22 |
| The agents cannot tell a wrong setting from an attack | They propose to isolate a healthy function, so a person has to decide each time | More sources, such as the record of planned changes | L22 |

### Limits of the software

| Limitation | Consequence | What would remove it | ID |
| --- | --- | --- | --- |
| [Several Hubs](../design/several-hubs.md) work as one, but were tested on one computer only | Whether a takeover works as fast between real hosts is not known | Tests on separate hosts, and a list of keepers that can change without a stop | N1 |
| Keys are files, and one lab authority signs every role | Whoever copies a key can act as its owner | Hardware storage and a managed authority | Q7, L12 |
| At most 32 connections to the Hub | One client with a certificate can fill them | A design for many clients | L12 |
| The kernel filters trust root | Whoever has root rights on the host can remove them | A verified boot chain | L13, Q3 |
| The filter between network functions needs fixed addresses, all IPv4 or all IPv6 | It does not fit a container cluster yet | Support for container networks | N16 |
| The C++ programs cover the NRF, the UDM, the proxy, and the gate for AI agents | Roaming and the rest of the Hub run in Python only | More work in C++, if a measurement shows a need | L23 |
| The gate for AI agents speaks an interface of this project | No product of others can use it as it is | Final interfaces of the AI domain (Q8) | N11 |
| The interfaces cover a small part of 3GPP | A real network function will miss some operations | Subscriptions, heartbeat, and profile updates | L20 |
| Post-quantum signatures are optional | The default is not safe against a future quantum computer | A decision on what moves first | Q10, N13 |

### Limits of the simulation

| Limitation | Consequence | ID |
| --- | --- | --- |
| It works on packets, not on radio waves | It does not show how likely an attack over the air is | L2, N10 |
| It uses stand-ins for encryption by default | The published results do not test the 5G algorithms. The real 128-bit AES pair is optional. | L3 |
| The satellites follow calculated orbits | Real delays, clock errors, and weather are missing | L15 |

The [threat and risk analysis](../design/threat-and-risk-analysis.md) rates each threat and shows which ones are not handled.

## Coverage of the design

This part compares the code with the [main design](../design/security-hub-design.md).

The rows follow the [recommended technologies](../design/security-hub-design.md#security-technology-recommendations) of the main design.

### Device and identity

| Function | State | What exists | What is missing |
| --- | --- | --- | --- |
| Certificates and revocation | Lab | A lab authority, certificates with roles, revocation lists | A managed authority, and automatic renewal |
| Attestation and secure boot | Partly | The Hub checks a signed attestation result | Evidence from device hardware (Q3) |
| Keys in an HSM, a TPM, or a secure element | Missing | Keys are files | Any hardware protection |
| Protection software on the device (EDR, MTD) | Missing | A kernel filter controls only the network access of AI agents | Detection of malware or of a changed system |

### Access and transport

| Function | State | What exists | What is missing |
| --- | --- | --- | --- |
| Quarantine before access | Lab | States, policy, evidence, and slice authentication with EAP-TLS over a lab NSSAAF and AMF (D46) | The NSSAAF, AMF, and SMF of a vendor (N4, N5) |
| Signaling with RAN and core | Lab | Events of the AMF, SMF, and NWDAF, reports of a gNB, and withdrawals, in the form of 3GPP | A real gNB and core, NAS protection, NGAP, and Diameter (N4) |
| Micro-segmentation | Lab | An XDP filter for pairs of network functions, for IPv4 and IPv6 | Container networks, and a real cluster |
| Mutual TLS | Lab | TLS 1.3 with a certificate on both sides, everywhere in the lab | IPsec for N2, N3, and N4 is only read from a report |
| Rate limits | Partly | Limits in the proxy, the services, and the Hub. A gNB and an AMF report a flood as a sign. | Protection of the radio access and the AMF against signaling floods. The Hub only tells a person. |
| Intrusion detection (IDS, IPS, NDR) | Missing | The proxy counts requests of each network function. The Hub reads causes, counters, and alarms that others report | Inspection of NGAP, PFCP, GTP-U, or Diameter |
| Ground and satellite handovers | Lab | Checks of protection, keys, orbit, and position | Reports from a real network (N14, N15) |

### 5G core and services

| Function | State | What exists | What is missing |
| --- | --- | --- | --- |
| Zero trust between network functions | Lab | Tokens, certificates, a proxy, roaming rules, and isolation (N16) | More real network functions than the AUSF of free5GC, and N32 as a network connection |
| API security | Partly | Function, service, slice, network, and time of each request, and whether an AMF serves this subscriber | The same question for other functions than the UDM, and checks against the 3GPP schemas |
| API exposure through the NEF (CAPIF, WAF) | Missing | - | All of it |
| User plane (UPF, N4) | Missing | A simulation shows why integrity protection matters | Any check of PFCP or GTP-U |
| All other functions of the SA core | Missing | [Named with their threats](../design/ps-and-ai-domain-security.md#2-each-function-of-the-5g-sa-core) | Code for the PCF, CHF, 5G-EIR, and others. The NWDAF, AMF, SMF, and NSSAAF exist as lab versions that only do what the Hub's tests need |
| Voice over 5G (VoNR) | Partly | A [guard](../design/voice-security.md) for registrations, calls, and flows, with a model of the IMS (N17) | A real IMS, SIP, signed numbers, and group calls |
| Voice over 6G | Partly | The same guard, prepared from the agreed principles of the 6G study | A specification: none exists yet |
| 4G, EN-DC, other IMS services, and mission-critical services | Missing | Described in the design | All of it |
| Container and platform security | Missing | The project's own container runs without rights or a network | Protection of the platform that a core runs on |

### Hub and operations

| Function | State | What exists | What is missing |
| --- | --- | --- | --- |
| Policy decisions | Lab | One policy file, with a recorded reason for each decision | Limits that an operator agreed to (Q2) |
| Audit log | Lab | Linked records, a witness on another host, and syslog export | Write-once storage, and a second copy of the records |
| Analysis of behavior | Partly | Simple statistics, see [below](#the-ai-part) | Calibration with real data (Q11) |
| Correlation of events (SIEM) | Partly | Signs from the proxy, the audit log, and telemetry become one incident for each device or function | Stored incidents, other sources, and a connection to a real SIEM |
| Automatic response (SOAR) | Partly | Two fixed reactions, and an incident desk where an operator approves a block or an isolation | Playbooks, tickets, and a second person for approval |
| Administrator access (PAM, MFA) | Missing | A certificate with the role `operator` | Personal logins, a second factor, and sessions that are recorded |
| Screen for operators | Missing | - | All of it |
| High availability | Partly | [Several Hubs](../design/several-hubs.md), of which one decides and another takes over in about 3 to 4 seconds, and watchdogs. Tested as separate processes on one computer. | Tests on separate hosts, updates without interruption (N1) |

### Governance and recovery

| Function | State | What exists | What is missing |
| --- | --- | --- | --- |
| Secure software supply | Partly | Pinned build steps, checksums, code scanning, and dependency updates | An SBOM, and signed packages |
| Vulnerability and configuration management | Missing | - | For the operator's systems, all of it |
| Backup and recovery | Partly | Restart rules, tested on one computer | Backups, and a tested recovery after a loss |
| Independent review | Missing | Tests that attack the code, by this project only | A review by others (I9) |

## Are the interfaces telco grade?

**No.** They follow 3GPP in the parts that the lab uses, but "telco grade" also means proven availability, load, interworking, and operation. This table compares them:

| Expected of a telco product | Here | Gap |
| --- | --- | --- |
| Forms of 3GPP: HTTP/2, TLS 1.3, tokens, errors | Built for the NRF, UDM, and proxy (TS 29.500, TS 29.503, TS 29.510), and for events, slice authentication, and withdrawal (TS 29.508, TS 29.518, TS 29.520, TS 29.526, TS 29.561, TS 28.532) | A small part of the operations. The Hub's interface for devices and people is HTTP/1.1 with JSON and follows no standard. |
| Published interface description (OpenAPI) | None for the Hub's own paths. Each message to and from the core was compared with the files that 3GPP publishes. | A description of each path of the Hub |
| Interworking with other vendors | Tested with one function of another project, the AUSF of free5GC | Tests with a whole core and a gNB of others |
| Availability of 99.999%, about 5 minutes a year | Several Hubs with a common log. A takeover takes about 3 to 4 seconds on one computer. | Separate hosts, updates without interruption, and proof over months |
| Load | 5,237 requests per second for the C++ producer with one thread; 32 connections to the Hub | Several threads, and scaling over many hosts |
| Overload control | A limit for each function, with status 429 or 503 and `Retry-After` | The load and overload headers of TS 29.500, and priorities of messages |
| Versions and upgrades | One version, `v1`, `v2` in the path | Negotiation of optional features, and rules for old clients |
| Operation | An audit log, and syslog export | Metrics, traces, alarms for the operator's systems, and configuration while running |
| Security assurance | The project's own tests | GSMA NESAS and the 3GPP SCAS tests, and an independent review (I9) |

Most of this cannot be reached by more code in this repository. It needs a second implementation to test with, several hosts, time, and an accredited lab.

## The PS domain and the AI domain

The **PS domain** is the packet-switched core with its data networks. The **AI domain** is a proposal in 3GPP's 6G studies: a separate part of the core for intents and for communication between AI agents. The [poster](../poster/poster.md#where-the-ai-domain-fits) shows its connections. The security of the two is not equally far:

- **PS domain:** the entrance is designed and built in the lab. The security inside it, above all in the UPF, is not.
- **AI domain:** the way from an agent to the PS domain has a [design with 31 attacks](../design/ps-and-ai-domain-security.md) and a tested gate. Messages between agents, models, training data, and operations systems have only general rules.

### PS domain

| Question | State | What exists | What is missing |
| --- | --- | --- | --- |
| Which device may enter? | Lab | Quarantine, evidence, and a slice change in a model of the core | A real core |
| Which AI agent may enter? | Lab | A grant for each agent and network, a kernel filter on the device, and a second check in the Hub | Enforcement of the grant in the network, for example in the UPF. A device that ignores its filter is stopped only by losing its slice. |
| Which destinations may an agent reach? | Lab | The operator lists the address ranges of each network. The kernel filter opens only those of the networks that the agent has a grant for | Rules for single services and ports, and the same check in the UPF (L19) |
| Is the session set up correctly? | Missing | Described in the design | Checks of the SMF's decisions and of the PFCP rules in the UPF |
| Is the traffic itself normal? | Missing | - | Counters of each session from the UPF, and detection of GTP-U abuse |
| Can a device reach another device, or another slice? | Missing | - | Isolation between sessions and slices, and a test of it |

### AI domain

The numbers are those of the connections in the poster.

| Connection | Main threat | What exists | What is missing |
| --- | --- | --- | --- |
| Device to AI gateway (1) | A false or compromised agent sends intents | Each request is signed by the agent and checked by the gate in front of the PS domain | The same check at the AI gateway itself |
| Application to AI gateway (2) | An outside application asks for too much | - | Authorization for each application, and limits |
| Agent to agent (3) | A manipulated agent misleads others, or passes on its rights | Grants can only be narrowed when they are passed on | Signed messages between agents, groups, and protection against replay |
| Gateway to AI handlers, and support functions (4, 5) | Hidden instructions in an intent or in data (prompt injection); a compromised handler changes requests | Only fixed actions and names are accepted, and a changed request loses its signature | Checks for free text and language models, which the package does not use |
| AI handlers to network functions (6, 7) | An AI decision changes the network | The gate: limits for each action, host, and the whole network; changes that end by themselves; approval by a person. It runs as a service in C++ | A real PCF or SMF behind it |
| Models to network functions (8) | A changed or poisoned model | The repository's own model is checked | Signed models, their origin, and a way back to the last good one |
| Data for AI services (9) | Subscriber data leaks, or training data is poisoned | A rule not to use such data | Purpose, consent, and origin of each data set |
| Operations systems (10) | A path around the core's protection | - | Rules for this connection |
| Hub to AI gateway (H) | The Hub's decision is ignored or forged | An idea of this project, in no 3GPP document | An agreed interface (Q8) |

### Between the two domains

An AI agent often needs both. The PS domain decides last, and does not believe the AI domain. Trust that is lost in one ends access in the other: an agent that is stopped at the gate also loses its open connections, and a device that loses its clearance also loses the changes that its agents asked for. Both write to the same audit log.

The final 6G interfaces are not known (N11, Q8), so the form of the requests is this project's own.

## The AI part

| Part | What it is | What it may do |
| --- | --- | --- |
| Telemetry baseline | Medians and robust distances for six metrics, by hour and load, tested on data that was not used to learn | Mark an event for a person |
| Slow attempts | A sum of the evidence over many windows (CUSUM) | Mark a network function for a person |
| Incidents | Fixed rules that join signs from different sources | Tell a person, and propose a block or an isolation |
| Guardrails | Fixed rules for budget, input, output, and an emergency stop | Stop an agent |
| Behavior of a device | Running mean and variance (`River`) | Lower the device's trust score |
| Trust monitor | The telemetry baseline, turned into a score | Send trust and risk to the Hub, whose fixed policy decides |
| Signaling of network functions | A comparison of the request rate with normal windows | Ask for a review. Only refused requests can lead to isolation, and only for types that the operator listed. |
| Simulation model | The same robust distances, trained on simulator runs | Judge a finished simulation report |
| Agents for intents, placement, and translation | Fixed rules, no learning | Write a plan that cannot be executed |
| Gate for AI agents of others | Fixed rules, no learning | Lend a small change to an agent, or ask a person |

There is no neural network and no language model in the package. This is a choice: an access decision has to be predictable, and a simple model can be checked. There is also a gap: without real telemetry, nobody knows how many attacks these statistics find or how often they are wrong in a real network. Quiet misuse is not noticed even in the [simulation](../evidence/measurements.md#agents).

So the accurate statement is: **"AI supports the decisions of the Hub with warnings."** The statement "AI secures the 5G core" would be wrong.

## Who can use this repository

| Reader | Useful for | Not useful for |
| --- | --- | --- |
| Security architects of an operator | Discussing a design, comparing it with their own controls, and planning a proof of concept | A purchase or a rollout |
| University or research lab | Running, attacking, and extending every part on one computer | Statements about a live network |
| Vendor of a core, a proxy, or a device | Trying out interfaces and test cases, such as stolen tokens or isolation | A certified or interoperable product |
| Private 5G lab with an open-source core | The next test: connecting one network function to the lab NRF | Production traffic |
| Public safety, railway, or other critical service | Reading the design questions, above all what happens when the Hub is down (Q5) | Any use that people's safety depends on |

What can be said to a customer today:

> This is a published design with a tested lab prototype. It shows how devices, AI agents, and network functions can be checked before each access, and how access ends when trust is lost. It has not been connected to a 5G core, and it has had no independent review. We suggest a proof of concept with one enforcement point in your lab.

## Before a first deployment

Each step gives a result that the next one needs:

1. **Open-source core in a lab.** One of its network functions gets a token here and uses a service. This shows whether other software accepts the interfaces.
2. **One enforcement point.** An operator chooses one, and settles the trust limits and the behavior during an outage (Q1, Q2, Q5).
3. **Real telemetry.** Measure false alarms and missed attacks (Q11).
4. **Managed keys and identities**, in hardware where possible (Q3, Q7).
5. **Independent security review** (I9), then a limited field trial.

The questions (Q), investigations (I), and items (N) are in the [status tracker](status.md).
