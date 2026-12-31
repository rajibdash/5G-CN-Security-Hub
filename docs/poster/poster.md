<h1 align="center">Security Hub for 5G Core Networks</h1>

<p align="center"><strong>Check every device, AI agent, and network function before each access, and leave the network in control of its own decisions.</strong></p>

<p align="center">Rajib Dash · Research prototype · <a href="https://github.com/rajibdash/5G-CN-Security-Hub">Repository</a> · <a href="../design/security-hub-design.md">Full design document</a></p>

<p align="center"><a href="poster.svg"><img src="poster.svg" width="900" alt="Project poster. The Security Hub advises the 5G core and stays outside the user-data path. Devices connect over a ground cell or a satellite. A device starts in quarantine, shows evidence, and reaches production when every check passes; it loses access when trust drops. Network functions need a token for each service, a proxy counts refused requests, and an operator decides about an isolation. One diagram shows what the Hub exchanges with the RAN and the core: slice authentication, events, and reports of the gNB. Another diagram shows the ten connections of a proposed 6G AI domain, and one more how a gate checks what AI agents ask of the network. With encryption only, 49 of 100 altered packets were accepted in simulation; with integrity protection, none were."></a></p>

<p align="center"><em>Select the poster to open it at full size. It is also available <a href="poster.jpg">as a JPEG</a>. The sections below give the details.</em></p>

| 49 of 100 | 0 of 100 | 0 |
| :---: | :---: | :---: |
| altered packets **accepted** when traffic is only encrypted | altered packets **accepted** when integrity protection is added | network actions the AI agents can **execute** on their own |

*Packet figures come from the synthetic simulation described in [section 6](#6-result-encryption-alone-is-not-enough), not from a radio or a live network.*

## 1. The problem

Mission-critical 5G networks serve public safety, government, and other high-resilience users. Subscriber authentication confirms the subscription. It does not show whether the device is healthy, or whether an AI agent running on it can be trusted.

| Gap | Why it matters |
| --- | --- |
| **Untrusted devices and agents** | An on-device AI agent can turn rogue at any point during network operation. |
| **Altered data** | Flipped bits can pass through encryption unnoticed and mislead the systems that act on the data. |
| **Core overload and compromise** | Signaling floods and container compromise can affect the whole core. |
| **Aging cryptography** | Moving to post-quantum algorithms should not require a redesign. |

## 2. The proposal

The **Security Hub** is a separate security layer beside the 5G Core. It combines device identity, device posture, and risk signals into scoped input for the network functions that decide on access.

| Principle | What it means in the design |
| --- | --- |
| **Supplement, do not replace** | 5G-AKA / EAP-AKA′ subscriber authentication stays as it is. The Hub never handles subscriber keys. |
| **Stay out of the data path** | User traffic never passes through the Hub. The function that owns an action enforces the decision. |
| **Keep AI advisory** | Agents supply evidence and recommendations. An operator or network function decides. |

## 3. Architecture

Solid lines between domains are standard 5G paths; inside the Hub they join its parts. Dotted lines are the connections of the Hub. Some use 3GPP messages, others belong to this project; the [next table](#what-the-hub-exchanges-with-the-network) tells them apart.

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart LR
    accTitle: Security Hub beside the RAN, transport, and core domains
    Evidence["Device posture,<br/>monitor scores,<br/>path reports"]
    subgraph Hub["SECURITY HUB"]
        Policy["Policy engine<br/>decides access"]
        Quarantine["Quarantine<br/>device states"]
        Audit["Audit log<br/>every decision"]
    end
    Ops["Operator review<br/>SIEM / SOAR"]
    Watchdog["Slice watchdog<br/>withdraws slices<br/>if the Hub is silent"]

    UE["Device<br/>AI agents, eBPF filter"]
    subgraph RAN["RAN domain"]
        GNB["Ground cell<br/>gNB (TN)"]
        SAT["Satellite<br/>(NTN)"]
    end
    subgraph Transport["Transport domain"]
        BH["Backhaul<br/>N2, N3, IPsec"]
        FL["Feeder link<br/>N2, N3 if the gNB<br/>is in orbit, IPsec"]
    end
    subgraph Core["Core domain (PS)"]
        AMF["AMF, SMF, PCF<br/>NSSAAF"]
        UPF["UPF<br/>Packet forwarding"]
    end
    DN["Data<br/>network"]

    Evidence -.-> Policy
    Policy --- Quarantine
    Quarantine --- Audit
    Audit -.->|"Alerts and<br/>audit"| Ops
    Quarantine -.->|"Allow or withdraw<br/>the slice"| Watchdog
    Watchdog -.->|"Slice revocation<br/>through the NSSAAF"| AMF
    Quarantine -.->|"Clearance for<br/>the filter"| UE
    UE <-->|"Radio"| GNB
    UE <-->|"Radio"| SAT
    GNB <--> BH
    SAT <--> FL
    BH <--> AMF
    BH <--> UPF
    FL <--> AMF
    FL <--> UPF
    AMF <-->|"N4"| UPF
    UPF <-->|"N6"| DN

    classDef hub fill:#12395f,stroke:#12395f,color:#ffffff
    classDef proposed fill:#e8eef5,stroke:#12395f,color:#12395f
    classDef data fill:#e3f3e6,stroke:#2f7d43,color:#173d21
    class Policy,Quarantine,Audit hub
    class Evidence,Watchdog,Ops proposed
    class UE,GNB,SAT,UPF,DN data
```

Dark blue marks the Hub, which exists as lab code. Light blue marks the evidence, the slice watchdog (lab code), and operator review: input and output of the Hub. Green marks the user-data path, which the Hub does not sit in or inspect. This view is simplified: AMF and SMF events also feed the Hub, as shown in the [design notes](../design/design-notes.md#hub-placement-trust-boundaries-and-interaction).

### What the Hub exchanges with the network

| Interface | Between | Content | Form |
| --- | --- | --- | --- |
| **H1** | NSSAAF and Hub | May this device have the slice? And the withdrawal | EAP-TLS in RADIUS over TLS, as in 3GPP |
| **H2, H3, H4** | AMF, SMF, NWDAF to Hub | Lost registrations and radio links, new sessions, strange behavior | Events of 3GPP, over HTTP/2 |
| **H5** | gNB to Hub | Crossed limits of counters, and security alarms | Notifications of 3GPP management, over HTTP/2 |
| **H9** | Device and Hub | Signed evidence, and the state of the device | Of this project, over mutual TLS |

All of them run in the lab, with lab versions of the network functions. The Hub sends no command to the RAN. The [design document](../design/security-hub-design.md#signaling-between-the-hub-the-ran-and-the-core) shows every layer and message, from the radio up.

### Where the AI domain fits

3GPP's 6G studies include a dedicated **AI domain** in the core network. It sits beside the packet-switched (PS) domain, which is the evolved 5G Core, and is not part of it. It handles intents and the communication between AI agents.

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart TB
    accTitle: Every connection to the proposed 6G AI domain
    UE["UE<br/>AI agents and<br/>intent client"]
    UPF["UPF<br/>PS domain"]
    AF["AF<br/>Application"]
    EXP["Exposure<br/>layer"]
    Hub["SECURITY HUB<br/>Clearance and risk"]
    GW["AIGW with ACGW<br/>AI and agent gateway"]
    H["AIHF<br/>AI handlers"]
    S["AISF<br/>AI support"]
    OSS["OSS / BSS"]
    DATA["Data<br/>framework"]
    NF["Network<br/>functions"]
    NEF["Enhanced<br/>NEF"]
    LOCAL["Local AI in<br/>functions"]

    UE <-->|"1 and 3"| UPF
    UPF <-->|"1 and 3"| GW
    AF <-->|"2"| EXP
    EXP <-->|"2"| GW
    Hub -.->|"H"| GW
    GW <-->|"4"| H
    S <-->|"5"| H
    OSS <-->|"10"| H
    H <-->|"6"| NF
    H <-->|"7"| NEF
    H <-->|"8"| LOCAL
    H <-->|"9"| DATA

    classDef hub fill:#12395f,stroke:#12395f,color:#ffffff
    classDef ai fill:#f2efff,stroke:#5b3fa8,color:#3a2478
    classDef core fill:#f4f6f8,stroke:#8b9aab,color:#1c2733
    class Hub hub
    class GW,H,S ai
    class UPF,NF,NEF,LOCAL core
```

| No. | Connection | What it carries | Source |
| :---: | --- | --- | :---: |
| 1 | Device to AI gateway (**AI1**) | Intents, agent messages, and AI service requests, in a dedicated AI session through the base station and UPF | A |
| 2 | Application to AI gateway (**AI2**) | The same services plus network capability exposure, through an exposure layer. A trusted application can connect directly. | A |
| 3 | Device agent to device agent | One-to-one and group messages through the agent communication gateway (ACGW) | A |
| 4 | AI gateway to AI handlers | Requests sent to the right service function | A |
| 5 | AI support to the rest of the domain | Identity, authentication, authorization, discovery, and context | A |
| 6 | AI handlers to network functions (**SBI**) | Requested actions, capability exchange, and monitoring. Source B places a translator function here. | A, B |
| 7 | Enhanced NEF to AI handlers | Closed-loop feedback on whether an intent is met | B |
| 8 | AI domain to local AI in network functions | Models, policies, and operating parameters out; measured outcomes back | B |
| 9 | AI handlers to the data framework | Data for AI services | A |
| 10 | AI handlers to OSS/BSS | Exchanges with operations and business support systems | A |
| H | Security Hub to AI gateway | Admission input. **This is the project's own proposal** and is in neither source. | None |

**Sources:** A is Ericsson's [AI domain architecture paper](../../references/industry/ericsson-6g-ai-domain-architecture.pdf). B is the [6G Core AI Infusion presentation](../../references/industry/6g-core-ai-infusion.pdf). Both are proposals to an ongoing 3GPP study, so names and interfaces may change. The other reference PDFs do not describe an AI domain.

Compute and sensing resources can also support the AI domain. Source A shows them connected through the PS domain.

- **Authority:** the AI domain asks for network services. The network functions still carry them out.
- **Hub role:** the clearance prototype checks a device for a slice of this domain, without a connection to an AI gateway. A gate checks what AI agents ask of the PS domain through this domain ([design](../design/ps-and-ai-domain-security.md)). The [scope page](../project/scope.md#the-ps-domain-and-the-ai-domain) lists what is still missing. The link from the Hub to the AI gateway is this project's proposal, not part of the 3GPP studies.

The [6G Core design](../design/6g-core-ai-infusion.md#22-separate-logical-ai-subsystem-sv-183) compares this domain with AI built into network functions.

## 4. How a device gets access

### Built: signed device clearance

This flow runs in the prototype on synthetic telemetry. Every failed check ends in a rejection.

```mermaid
sequenceDiagram
    accTitle: Signed device clearance in the prototype
    participant D as Edge agent
    participant G as Core gateway
    Note over G: Device public key is already registered
    D->>D: Learn normal telemetry (at least 20 samples)
    D->>D: Score current behavior
    alt Trust below 0.70
        D->>D: Refuse to sign, no request sent
    else Trust is sufficient
        D->>G: Token signed with ECDSA
        G->>G: 1. Is the device registered?
        G->>G: 2. Is the nonce unused?
        G->>G: 3. Is the token fresh (30 s)?
        G->>G: 4. Is the signature valid?
        G->>G: 5. Is the slice allowed?
        G->>G: 6. Do device and network trust reach 0.72?
        alt All checks pass
            G-->>D: Cleared for the AI domain slice
        else Any check fails
            G-->>D: Rejected with a reason
        end
    end
```

### Built as a lab model: quarantine slice first

The prototype makes these decisions, and its signaling runs with a lab AMF and NSSAAF. Hardware attestation is design only. A device starts in an isolated slice and moves to production after its attestation is verified.

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart TB
    accTitle: Quarantine-slice flow
    A["Device registers"] --> B["Quarantine slice only<br/>Other on-device agents blocked"]
    B --> C["Device sends signed<br/>attestation token"]
    C --> D{"Signature valid and<br/>trust at least 0.90?"}
    D -->|"No"| B
    D -->|"Yes"| E["Core updates the<br/>allowed slice"]
    E --> F["Production access"]
    F --> G["Continuous<br/>integrity checks"]

    classDef hold fill:#fdf0d5,stroke:#a86400,color:#4d2e00
    classDef ok fill:#e3f3e6,stroke:#2f7d43,color:#173d21
    class B hold
    class E,F,G ok
```

## 5. AI agents that advise and never act

This is about the Hub's own agents. AI agents of others, on devices and at edge sites, are controlled instead: the [guide](../guides/ai-agents.md#who-is-responsible-for-what) shows who is responsible for each step.

The agents work in one chain in the prototype. It ends with a proposal, and only a person can turn it into an action. [Guardrails](../guides/ai-agents.md#guardrails) check each question and each answer.

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart TB
    accTitle: From a question to the decision of a person
    I["Question of an agent"] --> GA["Guardrails and governance<br/>Deny by default"]
    GA -->|"Allowed"| P["Plan<br/>executable = false"]
    P --> T["Translator<br/>Read-only request"]
    T --> L["Local inference<br/>One network function"]
    L --> N["Network analysis<br/>Compares functions"]
    L --> S["Incident<br/>Joins signs"]
    E["Refused requests<br/>at the proxy"] --> S
    S -->|"Proposal"| R["Operator decides<br/>at the incident desk"]

    classDef gate fill:#fdf0d5,stroke:#a86400,color:#4d2e00
    classDef review fill:#12395f,stroke:#12395f,color:#ffffff
    class GA gate
    class R review
```

- **Verified identity comes first.** Governance checks identity, issuer, capability, and target. It denies the request if any check fails.
- **The detector is transparent.** It uses medians and robust z-scores over six telemetry metrics, follows the hour and the load, and stores its model as plain JSON.
- **The wider identity design** covers agent credentials, short-lived permissions, and revocation. See the [agent identity framework](../design/agentic-ai-identity-framework.md).

## 6. Result: encryption alone is not enough

The simulation flips two aligned bits in each of 100 encrypted packets. One bit changes a sensor value. The other can hide that change from the packet's checksum.

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart LR
    accTitle: Bit-flip simulation flow
    A["Build<br/>packet"] --> B["Encrypt"]
    B --> C["Flip<br/>2 bits"]
    C --> D["Receive<br/>and check"]
    D --> E["Record<br/>outcome"]
    E --> F["Advisory<br/>report"]

    classDef attack fill:#fbe3e1,stroke:#a4322a,color:#5c1611
    class C attack
```

| Protection | Accepted with altered data | Rejected | Outcome |
| --- | :---: | :---: | --- |
| Encryption only | **49** | 51 | The checksum caught about half |
| Encryption + bit shuffling (experimental) | **1** | 99 | Fewer accepted, but not a replacement for integrity protection |
| Encryption + integrity protection | **0** | 100 | Every altered packet was rejected before delivery |

**Recommendation:** enable and verify user-plane integrity protection wherever the deployment supports it.

The table shows one run of 100 packets per mode. Over five runs of 5,000 packets, 50.66%, 0.68%, and 0% were accepted; see the [full results](../evidence/results.md). The model uses synthetic packets and stand-in cryptography. It does not show how likely such an attack is over the air. See the [simulation design](../design/ota-bit-flip-simulation-design.md).

## 7. Which threats come first

These priorities come from the published 5G vulnerability survey reviewed in the [design document](../design/security-hub-design.md#5g-control--and-user-plane-vulnerability-review). Each operator should score them again for its own network.

| Priority | Threat | Main defenses |
| --- | --- | --- |
| **Urgent** | Signaling and registration floods | Validation, rate limits, prioritization |
| **Urgent** | Container or orchestration compromise | Signed images, least privilege, runtime detection |
| **High** | PFCP abuse on N4 | Peer authentication, state validation |
| **High** | User-plane interception and GTP-U amplification | Protected transport, user-plane monitoring |
| **High** | Weak slice isolation | Isolation checks, contention monitoring |
| **By context** | Radio jamming, spoofing, identifier exposure | Radio monitoring, fallback, data minimization |

## 8. The path to 6G

| Direction | Design response |
| --- | --- |
| **AI inside the core** | Fast decisions run near the network function. Training and network-wide analysis run in the separate AI domain. [Read more](../design/6g-core-ai-infusion.md) |
| **Protection below PDCP** | Extend integrity and replay protection to critical MAC signaling, and sign broadcast system information. [Read more](../design/6g-access-stratum-security.md) |
| **Changing cryptography** | Use separate keys for each role, 256-bit options, and negotiable algorithms so that post-quantum migration needs no redesign. |

## 9. What exists today

| Area | Status |
| --- | --- |
| Signed device clearance | Runs on synthetic data |
| Agents, guardrails, incidents, and telemetry detector | Lab version runs on synthetic data. Quiet theft is not noticed, and a wrong setting looks like an attack ([measurements](../evidence/measurements.md)). |
| Bit-flip packet simulation and its anomaly model | Run on synthetic data |
| Signaling with the RAN and the core ([design](../design/security-hub-design.md#signaling-between-the-hub-the-ran-and-the-core)) | Lab version runs with lab network functions; not tested with a real core or gNB |
| Access policy, quarantine flow, on-device agent access, and audit log | Lab version runs on example data |
| Short-lived agent grants, revocation, and discovery | Lab version runs with signed grants |
| Repository verification agents | Run in CI |
| Hub service, device certificates, and attestation results | Lab version runs over mutual TLS |
| eBPF socket filter for on-device agents | Tested in a Linux kernel, not on a device |
| Checks for handovers between ground and satellite networks ([TN-NTN](../design/ntn-security.md)) | Lab version runs on simulated orbits |
| Simulations with SGP4, ProVerif, and ns-3 ([simulations](../../external-models/README.md)) | Run; the key and orbit rules held, and jamming cannot be prevented |
| Security while the Hub is down or overloaded ([outage](../design/hub-outage-security.md)) | Lab version measured on one computer |
| Zero trust between network functions ([design](../design/zero-trust-sba.md)) | Lab version runs over HTTP/2, in Python and C++; not tested with a real core |
| Check of which AMF may read which subscriber | Lab version runs, with one [known gap](../project/status.md#limitations) (L25) |
| Gate for AI agents that act through the AI domain ([design](../design/ps-and-ai-domain-security.md)) | Lab version runs in Python and C++, with a model of the core |
| Administrator access, user-plane checks, and 4G | Not built; see the [scope page](../project/scope.md) |
| Hardware attestation | Design only |
| Managed agent credentials | Design only |
| Connection to a 6G AI domain, and other 6G extensions | Design only, based on studies that are still changing |

The [status tracker](../project/status.md) lists each item, its missing parts, and the open design questions.

**Limits:** the design has not been tested in an operator network, and the models are not calibrated for real traffic. Alignment with 3GPP, NIST, GSMA, ETSI, and ISO/IEC standards is a design aim, not a claim of compliance.

## 10. Next steps

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart LR
    accTitle: Recommended next steps
    A["Inventory and<br/>threat-model"] --> B["Close<br/>known gaps"]
    B --> C["Pilot one<br/>use case in a lab"]
    C --> D["Test outages<br/>and recovery"]
    D --> E["Validate with<br/>real data"]
    E --> F["Plan the move to<br/>post-quantum"]
```

The [conclusion](../project/conclusion.md#recommended-next-steps) explains each step.

## Try it

Run from a repository checkout with Python 3.10 or later. If you have the delivery package, follow the [deployment guide](../guides/deployment.md) instead.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[clearance]'
python examples/demos/run_clearance_demo.py
python examples/demos/run_hub_demo.py
python examples/demos/run_agents_demo.py
security-hub-run-ota examples/data/ota_packet_scenario.json --demo-context --no-pacing
```

The first demo shows device clearance. The second shows quarantine and on-device agents reaching the PS domain. The third shows agents that notice a slow attack, and an operator who decides. The last command runs the encryption-only simulation. For the other rows in section 6, copy the scenario file and set `protection.mode` to `cipher_shuffle` or `cipher_nia`.

<p align="center"><a href="../design/security-hub-design.md">Design document</a> · <a href="../guides/ai-agents.md">AI agents guide</a> · <a href="../guides/deployment.md">Deployment guide</a> · <a href="../project/reference-synthesis.md">Sources</a> · <a href="../../LICENSE">GPLv3</a></p>
