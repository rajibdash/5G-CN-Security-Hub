<h1 align="center">5G Core Security Hub — Implementation Design Notes</h1>

> **Status:** design proposal by the author. It does not represent the objectives of any telecom operator, and it is
> not a 3GPP specification. The [status tracker](../project/status.md) shows which parts have code.

## Purpose and placement

The Security Hub coordinates device-posture assessment, policy visibility, and security monitoring across a 5G core. It supplements—rather than replaces—subscriber authentication, authorization, and controls owned by each network function (NF). Keep it in the management/security plane, outside the user-data path; integrate through supported NF, platform, and operator-defined policy or telemetry interfaces. Hub integrations are design proposals, not standardized 3GPP interfaces.

## Reference paper Figure 1 — security-topic overview

Figure 1 in the reference paper is a scope overview, not a network topology. This Mermaid map preserves its four topic groups and color key; it does not imply Hub interfaces or replace the deployment views below.

```mermaid

flowchart LR
    Figure["5G core security topics"]
    SBA["Service-based architecture<br/>and Network Functions"]
    Access["UE / NG-RAN<br/>connection<br/>management<br/>and handover"]
    Mechanisms["5G security mechanisms<br/>5G-AKA<br/>control plane • user plane<br/>roaming • non-roaming"]
    CAPIF["Common API<br/>Framework<br/>and<br/>API security"]

    Figure --> SBA
    Figure --> Access
    Figure --> Mechanisms
    Figure --> CAPIF

    classDef sba fill:#f8d7da,stroke:#a33
    classDef access fill:#dbeafe,stroke:#357
    classDef mechanisms fill:#d9ead3,stroke:#385
    classDef capif fill:#fce5cd,stroke:#a63
    class SBA sba
    class Access access
    class Mechanisms mechanisms
    class CAPIF capif

```

*The paper's legend associates red with SBA/NFs, blue with UE and NG-RAN connection management, green with security mechanisms, and orange with CAPIF.*

## Hub placement, trust boundaries, and interaction

**Access, sessions, and user traffic:**

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart TB
    accTitle: Access, sessions, and user traffic
    subgraph Access["UE / RAN trust boundary"]
        UE["UE"]
        RAN["gNB"]
        UE <-->|"Radio"| RAN
    end

    App["External<br/>application"]

    subgraph Core["5G core trust boundary"]
        AMF["AMF"]
        AUSF["AUSF"]
        UDM["UDM"]
        PCF["PCF"]
        SMF["SMF"]
        UPF["UPF"]
        NEF["NEF"]
        AMF <-->|"Subscriber<br/>authentication"| AUSF
        AUSF <-->|"Authentication<br/>support"| UDM
        AMF <-->|"Access<br/>policy"| PCF
        PCF <-->|"Session<br/>policy"| SMF
    end

    DN["Data network"]
    UE -.->|"NAS via RAN"| AMF
    RAN -->|"User plane"| UPF
    SMF -->|"Session<br/>control"| UPF
    UPF --> DN
    App -->|"Authorized<br/>exposure"| NEF
```

**Security Hub evidence and enforcement** (AMF and SMF appear twice because they both send events and apply decisions):

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart TB
    accTitle: Security Hub evidence and enforcement
    subgraph Operator["Operator platform / management boundary"]
        Platform["Orchestration and<br/>attestation services"]
    end

    subgraph Sources["5G core event sources"]
        AMF["AMF"]
        SMF["SMF"]
        NRF["NRF"]
    end

        Hub["Separate security plane:<br/>Security Hub<br/>Posture • risk • audit"]
        PEP["Separate security plane:<br/>Operator-owned policy /<br/>admission enforcement points"]
        Hub -.->|"Scoped decision input"| PEP

    subgraph Targets["5G core functions that apply the decision"]
        AMF2["AMF"]
        PCF2["PCF"]
        SMF2["SMF"]
        NEF2["NEF"]
    end

    Platform -.->|"Posture evidence<br/>where available"| Hub
    AMF -.->|"Authorized<br/>outcomes / events"| Hub
    SMF -.->|"Policy /<br/>session events"| Hub
    NRF -.->|"NF identity /<br/>discovery events"| Hub
    PEP -.-> Targets
```

Subscriber authentication remains the UE–AMF/AUSF/UDM procedure. Hub posture and risk evaluation is a separate input to supported admission or policy controls; the Hub does not handle subscriber keys or authentication vectors. Dotted Hub links are illustrative, operator-defined integrations. User traffic continues through the RAN, UPF, and data network, never through the Hub.

## Runtime components

- **Integration adapters** receive events and policy context from NFs, gateways, and orchestration systems. Use versioned adapters so NF-specific details do not leak into the core policy model.
- **Identity and trust validator** validates device cryptographic identity and posture, workload identities, certificate status, attestation evidence where available, and caller identity. Preserve native 5G-AKA/EAP-AKA′ and SUCI handling; the Hub consumes authorized outcomes and does not handle subscriber keys or authentication vectors.
- **Policy engine** evaluates identity, posture, requested action, risk, and slice/tenant context against operator policy. Return a scoped decision and reason to an authorized enforcement point.
- **Telemetry collector** authenticates sources, validates event schemas, timestamps and normalizes events, and filters fields before forwarding them.
- **Correlation and detection layer** correlates policy, identity, NF, and platform events to detect abuse, unexpected NF interactions, and slice-policy violations; it can raise alerts or request a policy reevaluation.
- **Audit and security-event store** maintains access-controlled, tamper-evident decision and administrative records, with defined retention and export to the operator’s SIEM.

### The policy engine

The policy engine is the Hub's policy decision point. It decides; other parts carry the decision out. In the code it has two policies: one for the device, and one for agents that is applied to each agent's grant. Every request to the PS domain must pass both. Path reports are judged separately, by the access path checks.

```mermaid
flowchart LR
    accTitle: Inputs, decisions, and enforcement points of the policy engine
    subgraph Inputs["Inputs"]
        Cert["Client certificate<br/>who is asking"]
        Attest["Signed attestation<br/>software of the device"]
        Monitor["Monitor<br/>trust and risk scores"]
        Path["Network<br/>access path report"]
        Grant["Signed grant<br/>for one agent"]
    end
    subgraph Engine["Policy engine in the Hub"]
        Device["Device policy<br/>trust, risk, evidence age, slice<br/>higher trust with agents"]
        Paths["Access path checks<br/>ground or satellite"]
        Agent["Agent policy<br/>capability, network, deadline"]
        States["Quarantine<br/>state of each device"]
    end
    subgraph Enforcement["Enforcement points"]
        Gateway["PS-domain check<br/>in the Hub"]
        Slice["Slice in the core<br/>through the watchdog"]
        Filter["eBPF filter<br/>on the device"]
    end
    Cert --> Device
    Attest --> Device
    Monitor --> Device
    Path --> Paths
    Paths --> States
    Paths --> Service["Hub service<br/>refuses unknown paths"]
    Service --> Gateway
    Grant --> Agent
    Device --> States
    States --> Gateway
    Agent --> Gateway
    States --> Slice
    States --> Filter
    Engine --> Log["Audit log"]
```

| Part | Code | Decides |
| --- | --- | --- |
| Device policy | [policy.py](../../src/security_hub/hub/access/policy.py), with limits from an [operator file](../../examples/data/access_policy.json) | Allow, quarantine, or deny |
| Access path checks | [ntn.py](../../src/security_hub/hub/satellite/ntn.py) | Whether the ground or satellite connection is safe enough |
| Device states | [quarantine.py](../../src/security_hub/hub/access/quarantine.py) | Quarantine, production, or blocked |
| Agent policy | [governance.py](../../src/security_hub/agents/identity/governance.py), [grants.py](../../src/security_hub/agents/identity/grants.py) | Whether one agent may reach one network |
| PS-domain check | `PsDomainGateway` in [on_device.py](../../src/security_hub/hub/device/on_device.py) | Both of the above, recorded before the answer. The Hub service checks the access path before it, and such a refusal is an error answer without a record. |

A device that runs AI agents needs more trust to leave quarantine: 0.95, against 0.90 for a device without agents. Each of its agents can act on the network by itself. The operator lists the devices that may run agents (`agent_devices`), and a device that is not on the list cannot connect an agent at all. Each agent then also needs its own grant. A grant whose deadline is missing, has passed, or lies beyond the longest lifetime sends a cleared device back to quarantine. The layers around the policy engine are in [Defense in depth](defense-in-depth.md). Choosing the limits is question Q2 in the [status tracker](../project/status.md#needs-more-design-information).

## NF integration and enforcement

Integrate through authenticated APIs, event subscriptions, and deployment-supported policy hooks. Enforce decisions at the NF or gateway that owns the action; do not assume the Hub can intercept every SBI request or user-plane packet.

| NF / boundary | Useful integration context | Enforcement or Hub action |
| --- | --- | --- |
| **AMF** | Registration, mobility, access outcome, and device identity/posture references | Provide a scoped device-clearance or posture/risk input to supported admission or access-policy decisions; preserve baseline subscriber authentication. |
| **AUSF / UDM** | Authorized authentication outcomes and minimum necessary subscription attributes | Validate service/workload access and audit outcomes; never ingest credentials, keys, or raw authentication vectors. |
| **SMF / UPF** | Session lifecycle, authorized counters, and policy-enforcement outcomes | Send session policy to supported SMF/PCF controls; use aggregate or sampled UPF telemetry rather than payload inspection by default. |
| **NRF** | NF registration, discovery, and consumer/producer identity | Validate NF identity and authorization, detect unexpected discovery, and audit relevant calls. |
| **PCF / NSSF** | Policy decisions, slice identifiers, and selection context | Apply scoped, slice-aware policy through supported policy interfaces and flag cross-slice violations. |
| **NEF** | External application identity, requested capability, and API outcome | Apply client authorization, request/schema validation, quotas or rate limits, and audit logging at the NEF or its API enforcement layer. |

The table shows the functions that the Hub works with. [All functions of the SA core](ps-and-ai-domain-security.md#2-each-function-of-the-5g-sa-core) are listed with their threats elsewhere.

Across these boundaries, enforcement capabilities should include caller authentication, scoped authorization, request and schema validation, rate limiting, slice-aware policy evaluation, and auditable allow/deny decisions. Use mutual authentication and least privilege for Hub connections. Keep enforcement at established control points; the Hub coordinates decisions and visibility without bypassing NF-local checks.

## Deployment and data handling

Deploy the Hub as a logically separate security-plane service, decomposed into independently scalable adapters/collectors, policy and detection services, and protected audit storage. Run redundant instances across failure domains; isolate administration from NF-facing interfaces; protect service-to-service connections; and use explicit health, timeout, and unavailable-policy behavior configured by the operator. Keep decision interfaces small and asynchronous telemetry off latency-sensitive NF paths.

Collect only fields needed for a defined policy or detection purpose. Prefer pseudonymous device/subscriber references, identifiers scoped to the operator, event type, time, NF identity, slice context, decision, and reason over SUPI/SUCI values, credentials, full request bodies, or user-plane payloads. Redact or tokenize identifiers at ingestion where feasible, restrict access by role and purpose, encrypt data in transit and at rest, and apply documented retention/deletion limits. Treat exported telemetry and derived alerts as sensitive.

## Extensibility

Define stable internal event and policy schemas, with versioned adapters for NF/API variations and explicit handling of unknown fields or unsupported versions. Keep detectors and enforcement connectors replaceable. Track applicable 3GPP releases and deployment capabilities, and verify each integration against the operator’s supported interfaces; do not assume a future standard or optional feature is universally available.

## Views an implementation needs

Before building an integration, document these views for the target network:

- Security Hub placement alongside 5G core NFs, outside the user-data path.
- Trust boundaries between NFs, the Hub, platform services, and external applications.
- Authentication and authorization flow, distinguishing subscriber authentication from NF/client and device-posture checks.
- The slice-aware enforcement path from context and policy decision to the enforcing NF.
- The telemetry-to-detection pipeline, including minimization, correlation, alerting, and audit storage.

## Other repository design diagrams

The complete design document ([Security Hub design](security-hub-design.md)) contains additional views whose distinctions should be retained when implementing or expanding these notes:

| Existing design view | Design detail to retain |
| --- | --- |
| 5G SA access/session and supporting-service diagrams (Diagrams 1–3) | Separate user traffic from control/SBI paths; include authentication, discovery, slice selection, and optional SMSF / 5G-EIR functions when needed. |
| 5G Hub observation/enforcement and EPC views | Observe authorized events and enforce through supported NF or gateway controls. EPS-AKA via MME/HSS remains distinct from Hub posture checks. |
| EPC-anchored EN-DC and mission-critical guidance | EN-DC adds an NR leg but does not make EPC access 5G-SA authentication; bearer paths are deployment-dependent, and service security needs its own endpoints and controls. |
| ZTA/ZTNA layout and 5G attack-boundary diagram (Diagram 5) | Keep privileged operator access on the management path, separate from user traffic; correlate risk with NF, interface, plane, slice, and evidence confidence. |

## How to isolate unverified/untrusted devices in a _Quarantine Slice_ before granting access to the Production PS Domain.

The proposed approach has three stages:

1. **On-device gating:** a bootstrap AI agent uses eBPF to lock down sockets at kernel level, so no other on-device agent can reach the network yet.
2. **5G core signaling:** the device first receives only a quarantine slice. After its attestation is verified, the core updates its allowed slice to the production PS domain, as shown below.
3. **Continuous integrity:** an MLOps pipeline keeps checking device integrity after access is granted.

The prototype models stages 1 and 2 in software: [`run_hub_demo.py`](../../examples/demos/run_hub_demo.py) shows a device leaving quarantine and its on-device agents then reaching the PS domain. The [eBPF filter](../../bpf/ps_domain_filter.bpf.c) is built, and a [lab model of the core](../../src/security_hub/hub/access/slices.py) follows the slice changes below. The [signaling with the core](security-hub-design.md#procedures-step-by-step) is built with lab versions of the AMF and NSSAAF. Hardware attestation and a test with a real core are missing. The [status tracker](../project/status.md#partially-done) follows them as N5 and N6.

```text

[User Device / UE]                [5G Core: AMF / SMF / PCF]              [Attestation & Policy Engine]
       |                                       |                                       |
       |                                       |                                       |
       |--- 1. Registration Request ---------->|                                       |
       |    (Requested S-NSSAI: Quarantine)    |                                       |
       |<-- 2. Registration Accept ------------|                                       |
       |    (PDU Session: Quarantine DNN)      |                                       |
       |                                       |                                       |
       |=== 3. Request Nonce & Send Signed EAT Token (Over Quarantine Slice) =========>|
       |                                       |                                       |
       |                                       |       4. Verify Hardware Signature    |
       |                                       |       5. Evaluate OPA Security Policy |
       |                                       |          (Trust Score >= 0.90)        |
       |                                       |                                       |
       |                                       |<---- 6. Slice authentication ---------|
       |                                       |       succeeds (AAA, through NSSAAF)  |
       |<-- 7. UE Configuration Update --------|                                       |
       |    (Allowed S-NSSAI: Production PS)   |                                       |
       |                                       |                                       |
       |--- 8. PDU Session Est. Request ------>|                                       |
       |    (DNN: internet / enterprise-ps)    |                                       |
       |<-- 9. PDU Session Est. Accept --------|                                       |
       |                                       |                                       |
       | [Bootstrap Agent Unlocks eBPF Map]    |                                       |
       |========= 10. Other On-Device Agents Access PS Domain ========================>|

```

Step 6 uses slice-specific authentication and authorization (TS 23.502 clause 4.2.9), with the Hub as the AAA server. If the device loses trust later, the Hub revokes the slice in the same way. An earlier version named `Npcf_PolicyAuthorization`, which does not change the allowed slices. See [how a Hub decision changes the slice](security-algorithms.md#6-how-a-hub-decision-changes-the-slice).

## Reference

- [A Systematic Analysis of 5G Networks With a Focus on 5G Core Security](../../references/research/5g-core-security-systematic-analysis.pdf)
