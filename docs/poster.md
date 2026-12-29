<h1 align="center">Security Hub for 5G Core Networks</h1>

<p align="center"><strong>Check every device and AI agent before it reaches the core, and leave the network in control of its own decisions.</strong></p>

<p align="center">Rajib Dash · Research prototype · <a href="https://github.com/rajibdash/Security-Hub-framework-design-for-5G-CN">Repository</a> · <a href="README.md">Full design document</a></p>

<p align="center"><a href="poster.svg"><img src="poster.svg" width="900" alt="Project poster. The Security Hub sits beside the 5G Core, outside the user-data path. A device is cleared in five steps. With encryption only, 49 of 100 altered packets were accepted in simulation; with integrity protection, none were."></a></p>

<p align="center"><em>Select the poster to open it at full size. The sections below give the details.</em></p>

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

Solid lines are standard 5G paths. Dotted lines are proposed, operator-defined Hub integrations, not standardized 3GPP interfaces.

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart TB
    accTitle: Security Hub beside the 5G Core
    Evidence["Device posture<br/>and attestation"]
    Hub["SECURITY HUB<br/>Identity • posture<br/>risk • audit"]
    PEP["Operator-owned policy<br/>and admission controls"]
    Ops["Operator review<br/>SIEM / SOAR"]

    AMF["AMF<br/>Access"]
    PCF["PCF<br/>Policy"]
    SMF["SMF<br/>Sessions"]

    UE["UE<br/>Device"]
    RAN["gNB<br/>Base station"]
    UPF["UPF<br/>Packet forwarding"]
    DN["Data<br/>network"]

    Evidence -.-> Hub
    Hub -.->|"Scoped<br/>decision input"| PEP
    Hub -.->|"Alerts and<br/>audit"| Ops
    PEP -.-> AMF
    PEP -.-> PCF
    PEP -.-> SMF
    AMF <--> PCF
    PCF <--> SMF
    RAN <-->|"N2: signaling"| AMF
    SMF <-->|"N4: rules"| UPF
    UE <-->|"Radio"| RAN
    RAN <-->|"N3: user data"| UPF
    UPF <-->|"N6"| DN

    classDef hub fill:#12395f,stroke:#12395f,color:#ffffff
    classDef proposed fill:#e8eef5,stroke:#12395f,color:#12395f
    classDef data fill:#e3f3e6,stroke:#2f7d43,color:#173d21
    class Hub hub
    class Evidence,PEP,Ops proposed
    class UE,RAN,UPF,DN data
```

Green marks the user-data path, which the Hub does not touch. This view is simplified: AMF and SMF events also feed the Hub, as shown in the [design notes](design/design-notes.md#hub-placement-trust-boundaries-and-interaction).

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
            G-->>D: Cleared for the slice
        else Any check fails
            G-->>D: Rejected with a reason
        end
    end
```

### Proposed: quarantine slice first

This is a design only and is not implemented yet. A device starts in an isolated slice and moves to production after its attestation is verified.

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart TB
    accTitle: Proposed quarantine-slice flow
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

The prototype has three separate agent paths. Each one ends in output for a person or a network function to review.

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart TB
    accTitle: The three agent paths in the prototype
    I["Operator intent"] --> GA["Governance<br/>Deny by default"]
    GA -->|"Allowed"| P["Placement<br/>Near the NF or shared"]
    P --> PL["Plan<br/>executable = false"]

    Q["Telemetry query"] --> GB["Governance<br/>Deny by default"]
    GB -->|"Allowed"| T["Translator<br/>Fixed request shapes"]
    T --> RQ["Read-only<br/>request"]

    E["NF telemetry"] --> L["Local inference<br/>Baseline detector"]
    L --> N["Network analysis<br/>Compares NFs"]
    N --> S["Advisory<br/>signal"]

    PL --> R["Review by the operator or responsible NF"]
    RQ --> R
    S --> R

    classDef gate fill:#fdf0d5,stroke:#a86400,color:#4d2e00
    classDef review fill:#12395f,stroke:#12395f,color:#ffffff
    class GA,GB gate
    class R review
```

- **Verified identity comes first.** Governance checks identity, issuer, capability, and target. It denies the request if any check fails.
- **The detector is transparent.** It uses medians and robust z-scores over six telemetry metrics, and stores its model as plain JSON.
- **The wider identity design** covers agent credentials, short-lived permissions, and revocation. See the [agent identity framework](design/agentic-ai-identity-framework.md).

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

The model uses synthetic packets and stand-in cryptography, with one run of 100 packets per mode. It does not show how likely such an attack is over the air. See the [simulation design](design/ota-bit-flip-simulation-design.md).

## 7. Which threats come first

These priorities come from the published 5G vulnerability survey reviewed in the [design document](README.md#5g-control--and-user-plane-vulnerability-review). Each operator should score them again for its own network.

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
| **AI inside the core** | Fast decisions run near the network function. Training and network-wide analysis run in a separate AI subsystem. [Read more](design/6g-core-ai-infusion.md) |
| **Protection below PDCP** | Extend integrity and replay protection to critical MAC signaling, and sign broadcast system information. [Read more](design/6g-access-stratum-security.md) |
| **Changing cryptography** | Use separate keys for each role, 256-bit options, and negotiable algorithms so that post-quantum migration needs no redesign. |

## 9. What exists today

| Area | Status |
| --- | --- |
| Signed device clearance | Runs on synthetic data |
| Advisory agents and telemetry detector | Run on synthetic data |
| Bit-flip packet simulation and its anomaly model | Run on synthetic data |
| Hub integration with a 5G Core | Design only |
| Quarantine slice and on-device socket control | Design only |
| Agent credentials, discovery, and revocation | Design only |
| 6G extensions | Design only, based on studies that are still changing |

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

The [conclusion](conclusion.md#recommended-next-steps) explains each step.

## Try it

Run from a repository checkout with Python 3.10 or later. If you have the delivery package, follow the [deployment guide](guides/deployment.md) instead.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[legacy]'
python examples/run_simulation.py
security-hub-run-ota examples/ota_packet_scenario.json --demo-context --no-pacing
```

The first demo shows device clearance, and the second runs the encryption-only simulation. For the other rows in section 6, copy the scenario file and set `protection.mode` to `cipher_shuffle` or `cipher_nia`.

<p align="center"><a href="README.md">Design document</a> · <a href="guides/ai-agents.md">AI agents guide</a> · <a href="guides/deployment.md">Deployment guide</a> · <a href="reference-synthesis.md">Sources</a> · <a href="../LICENSE">GPLv3</a></p>
