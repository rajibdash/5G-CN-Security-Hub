<h1 align="center">Security Hub framework design for 5G core networks</h1>

This document proposes a Network Security Hub that assesses and clears devices before they access a 5G SA core network. It also covers applicable 4G/LTE-to-5G mobility cases.

**Cryptographic device identification** is one necessary input to each access decision: it links a verified device identity to the decision made about that device. It does not replace baseline subscriber authentication, authorization, or ongoing security monitoring. The Security Hub also gates all on-device agents to protect the packet-switched (PS) domain.

**NOTE:** This work also considers **bit-flipping attacks**, in which an attacker alters individual bits in 5G/6G protocol data, AI models, or over-the-air (OTA) waveforms to corrupt data. Bad actors could use such an attack to deceive an AI system, including a multi-agent system, and cause it to act on false information. The open question is how to prevent such attacks or limit their effect. The [bit-flip simulation design](ota-bit-flip-simulation-design.md) examines it for encrypted user-plane traffic.

## Security technology recommendations

These are recommendations for an operator's network, not a list of what this repository contains. The [scope page](../project/scope.md) compares them with the code.

| Layer | Recommended technologies |
| --- | --- |
| Device and identity | PKI, certificate lifecycle management, HSM/TPM/secure element, secure boot, remote attestation, EDR/MTD where supported |
| Access and transport | Firewalls, microsegmentation, IDS/IPS/NDR, mutual TLS, IPsec or equivalent transport protection, rate limiting, anti-DDoS controls |
| 5G core and services | API gateway, WAF/API security, service mesh policy, HSM-backed key management, least-privilege IAM, container/runtime security |
| Security Hub and operations | SIEM, SOAR, PAM, UEBA/risk analytics, immutable logging/WORM storage, time synchronization, log integrity controls |
| Governance and recovery | Backup encryption, tested recovery, signed SBOMs, supply-chain provenance, vulnerability management, configuration drift detection, security testing |

### Recommended control intent

- Use identity and key-management controls to establish and protect trusted device, user, workload, and API identities.
- Apply segmentation, transport protection, detection, and rate limiting at trust boundaries to contain abuse and lateral movement.
- Enforce least privilege and API/service policies across 5G core and Hub services.
- Centralize monitoring and response while protecting privileged access, logs, backups, and software supply-chain evidence.

## Security objectives

The design targets alignment with 3GPP, GSMA, ETSI, NIST, and ISO/IEC 27001 security requirements. It applies defense in depth across the device, access network, 5G core, cloud/virtualization, management, and governance planes.

## Security technologies in detail

The architecture should be implemented with layered security technologies rather than relying on any single control. The following recommendations map to the Hub and the surrounding 5G/EPC environment.

### Device and identity technologies

- **PKI** for device, operator, workload, and API identities.
- **Certificate lifecycle management** for issuance, rotation, renewal, revocation, and trust-store control.
- **HSM, TPM, secure element, or TEE** to protect private keys and support attestation where hardware allows it.
- **Device posture / EDR / mobile threat defense** where the endpoint class supports it.
- **Secure boot and remote attestation** for trusted startup and integrity verification.

### Access, transport, and perimeter technologies

- **Mutual TLS (mTLS)** for service-to-service authentication in SBI and Hub integrations.
- **IPsec or equivalent transport protection** where trust boundaries require network-layer confidentiality/integrity.
- **Firewalls and microsegmentation** between device, RAN, core, management, tenant, and cloud zones.
- **IDS/IPS/NDR** at ingress/egress and east-west boundaries to detect signaling abuse, lateral movement, and protocol anomalies.
- **Rate limiting and anti-DDoS controls** for signaling storms, API abuse, and brute-force attempts.

### 5G core, API, and platform technologies

- **API gateway / service mesh policy enforcement** for authentication, authorization, schema validation, and traffic shaping.
- **WAF / API security controls** for NEF, AF, and exposed management APIs.
- **HSM-backed key management** for NF credentials, signing keys, and sensitive secrets.
- **Least-privilege IAM** with strong authentication for NF administrators and automation identities.
- **Container and runtime security** for CNFs, orchestration, admission control, image verification, and runtime threat detection.

### Security Hub and operations technologies

- **SIEM** to aggregate, normalize, correlate, and retain security telemetry.
- **SOAR** to automate triage, containment, approval workflows, and response playbooks.
- **PAM** for privileged operator and administrator access to the Hub and supporting platforms.
- **UEBA / risk analytics** to score device, session, NF, and operator behavior.
- **Immutable logging / WORM storage** for audit-grade evidence.
- **Time synchronization and log integrity controls** for trusted event correlation.

### Governance, recovery, and assurance technologies

- **Backup encryption and tested recovery** for Hub, policy, identity, and telemetry services.
- **Signed SBOMs and supply-chain provenance** for software, images, and ML artifacts.
- **Vulnerability management and patch orchestration** across infrastructure and workloads.
- **Configuration baselines and drift detection** for telecom and cloud assets.
- **Security testing and continuous assurance** including control validation, red-team/blue-team exercises, and recovery drills.

## Current Best Thinking

The goal is an end-to-end security architecture for public safety, mission-critical communications, and telecom infrastructure. The scope of this design, which is wider than the [scope of the code](../project/scope.md#scope), covers 4G/LTE, 5G, RAN, EPC/5GC, IMS, OSS/BSS, and Non-Terrestrial Networks (NTN).

- **Path to 6G:** the same security infrastructure should scale and extend to __6G security__, because 6G targets AI-based network operation across cluster deployments.
- **Larger attack surface:** AI-based access and operation add attack surfaces across existing network services and applications. Security policies must therefore adapt to changes in network state and AI-agent behaviour. This also applies to hybrid models that use vendor- or operator-specific information for authorization.
- **AI security and safety:** the small and large language models (SLMs/LLMs) used in the network must themselves be kept secure and safe.
- **Cyberphysical security:** in an AI-native RAN, agents and their operations are integrated with the physical layer, so digital compromise can have physical effects.
- **Rogue agents:** an on-device AI agent can become rogue at any point during network operation. Public-safety deployments need clear guidance and stronger controls for this case.

**AI and non-AI clusters:** non-AI clusters keep using legacy encryption methods, so their compute needs stay at the baseline. AI clusters need the additional controls described above.

## Layered architecture and controls

| Layer | Security controls |
| --- | --- |
| Device and identity | Verify device credentials and cryptographic signatures, certificate validity and revocation, secure boot/attestation where supported, and software/inventory status. Bind identities to PKI, HSM-backed keys, and posture signals. |
| Access and transport | Apply 5G authentication and key-management procedures, mutual authentication where supported, protected signaling/user-plane transport, segmentation, and rate limits. Do not trust transport alone; combine **firewalls**, **IDS/IPS**, and **encryption** at boundaries. |
| 5G core and services | Enforce least-privilege authorization between network functions, secure service-based interfaces, validate API inputs, protect credentials and keys, and isolate tenants and workloads. Use **mTLS**, **API gateway**, **WAF/API security**, **HSM**, and **service-mesh policy** where appropriate. |
| Cloud, virtualization, and supply chain | Harden hosts and containers, restrict administrative interfaces, separate management and workload planes, maintain signed and traceable software artifacts, and verify builds and images. Use **EDR/XDR**, **container runtime security**, **SBOM/provenance**, and **configuration drift detection**. |
| Security Hub and operations | Centralize policy decisions and auditable security events; protect the Hub as a critical control plane; use role separation, strong administrator authentication, tamper-evident logging, **SIEM**, **SOAR**, **PAM**, and **UEBA** for detection and response. Use **ZTNA** for privileged and remote access to the Hub and telecom operations environment. |
| Governance and recovery | Maintain risk assessments, asset ownership, incident response and recovery plans, access reviews, evidence of control operation, and continual improvement. Apply information protection, backup encryption, key rotation, and disaster recovery testing. |

## Core network architectures and flows

The diagrams below cover the main functions and end-to-end paths for **non-roaming 5G standalone (SA)** and **4G/LTE Evolved Packet Core (EPC)** access.

These are logical reference architectures, not deployment inventories or exhaustive maps of every optional 3GPP interface. Functions may be distributed or combined; roaming, interworking, non-3GPP access, and local breakout can add additional paths.

**How to read the diagrams**

- **Solid links:** standardized connectivity, labeled with the interface and its purpose.
- **Dotted links:** logical signaling or the proposed Security Hub integration, as labeled.
- **Arrows:** interaction paths, not a message sequence. User traffic is bidirectional.
- **Short node labels:** function acronyms and roles; full names appear below each view.

The 5G architecture is split into two complementary views to keep the access/session path separate from supporting services. Neither view places the Security Hub in the user-data path. How AI agents could attack this core through the proposed 6G AI domain is covered in [its own document](ps-and-ai-domain-security.md).

### 5G SA Core network

#### Diagram 1. Access, sessions, policy, and user traffic

```mermaid
flowchart TB
    UE5["UE<br/>Device"]
    gNB["gNB<br/>5G base station"]
    AMF["AMF<br/>Access and mobility"]
    SMF["SMF<br/>Sessions"]
    PCF["PCF<br/>Policy"]
    UPF["UPF<br/>Packet forwarding"]
    DN5["DN<br/>Internet / enterprise / IMS"]
    Hub5["Security Hub<br/>Clearance / risk / audit"]

    UE5 <-->|"Uu: radio"| gNB
    UE5 -.->|"N1: NAS<br/>via gNB"| AMF
    gNB <-->|"N2: access<br/>signaling"| AMF
    gNB <-->|"N3: GTP-U<br/>data"| UPF
    AMF <-->|"N11: session<br/>setup"| SMF
    AMF <-->|"N15: access<br/>policy"| PCF
    PCF <-->|"N7: session<br/>policy"| SMF
    SMF <-->|"N4: PFCP<br/>rules"| UPF
    UPF <-->|"N6: data"| DN5
    gNB -.->|"H5: alarms,<br/>counters"| Hub5
    AMF -.->|"H2: events"| Hub5
    SMF -.->|"H3: events"| Hub5
```

*5G SA access/session view: AMF coordinates access, SMF manages sessions, and UPF forwards user traffic.*

- **Registration:** UE → gNB → AMF; N1 is a logical UE–AMF association carried over the radio and N2 path, not a direct physical connection.
- **Session and policy:** AMF → SMF; PCF supplies access/session policy, and SMF installs UPF rules.
- **User traffic:** UE ↔ gNB ↔ UPF ↔ DN. AMF, SMF, and the service-based interfaces (SBI) do not forward user payload.
- **Hub integration:** the dotted links carry standard notifications to the Hub. [Signaling](#signaling-between-the-hub-the-ran-and-the-core) shows each message.

**Function names:** 
* UE — User Equipment 
* AMF — Access and Mobility Management Function
* SMF — Session Management Function 
* PCF — Policy Control Function 
* UPF — User Plane Function 
* DN — Data Network

#### Diagram 2. Authentication, discovery, and supporting services

```mermaid
flowchart LR
    AMF["AMF"]
    SMF["SMF"]
    PCF["PCF"]
    AUSF["AUSF<br/>Authentication"]
    UDM["UDM<br/>Subscriber data"]
    UDR["UDR<br/>Data repository"]
    NRF["NRF<br/>NF discovery"]
    NSSF["NSSF<br/>Slice selection"]
    CHF["CHF<br/>Charging"]
    AF5["AF<br/>Application"]
    NEF["NEF<br/>Controlled exposure"]

    AMF <-->|"Nnrf:<br/>discovery"| NRF
    AMF <-->|"N22: slice<br/>selection"| NSSF
    AMF <-->|"N12:<br/>authentication"| AUSF
    AUSF <-->|"N13: auth<br/>support"| UDM
    AMF <-->|"N8:<br/>subscription"| UDM
    SMF <-->|"N10: session<br/>data"| UDM
    SMF <-->|"Nchf:<br/>charging"| CHF
    UDM <-->|"N35: data<br/>access"| UDR
    PCF <-->|"N36: policy<br/>data"| UDR
    NEF <-->|"N37: data<br/>access"| UDR
    AF5 <-->|"N5: trusted<br/>AF policy"| PCF
    AF5 <-->|"Authorized<br/>exposure"| NEF
```

*5G SA supporting-services view: authentication, subscriber data, slice selection, discovery, charging, and application exposure.*

- **Authentication:** AMF → AUSF → UDM; device posture supplements subscriber authentication.
- **Discovery:** the AMF–NRF link is representative; NFs register and discover authorized services through NRF.
- **Applications:** trusted AFs can use N5; external/untrusted AF access is mediated by NEF with authorization and filtering.

**Function names:** AUSF — Authentication Server Function; UDM — Unified Data Management; UDR — Unified Data Repository; NRF — Network Repository Function; NSSF — Network Slice Selection Function; CHF — Charging Function; AF — Application Function; NEF — Network Exposure Function.

**SBI routing:** NF consumers invoke producer services directly or indirectly through an optional Service Communication Proxy (SCP), according to the deployment model. There is no extra network function inserted into the user-data path.

Producer API names are **Namf, Nsmf, Nnssf, Nnrf, Nausf, Nudm, Npcf, Nudr, Nnef, and Nchf**. Reference-point labels in the diagrams identify key NF relationships; the flow details below pair them with the relevant procedures.

##### 5G SA diagram scope note

The SA diagrams above are **intentionally simplified** for readability. They show the primary access, session, policy, subscriber-data, discovery, charging, and exposure functions, but they are **not exhaustive**.

The following 5GC network elements are not shown in the first two diagrams because they were omitted for visual clarity or because they are supporting functions that can be added in expanded views:

- **SMSF** — Short Message Service Function, support for SMS-based services
- **5G-EIR** — 5G Equipment Identity Register, which tells whether a device is stolen or blocked
- **NSSAAF** — Network Slice-specific and SNPN Authentication and Authorization Function. **The Hub acts through it:** the Hub is the AAA server behind the NSSAAF, and decides whether a device may use a slice.
- **NSACF** — Network Slice Admission Control Function, which limits how many devices and sessions a slice has
- **NWDAF** — Network Data Analytics Function, the core's own analytics
- **SCP and SEPP** — proxies inside a network and between networks, see [zero trust](zero-trust-sba.md)

TS 23.501 names more functions. [Security of the SA core, the PS domain, and the AI domain](ps-and-ai-domain-security.md#2-each-function-of-the-5g-sa-core) goes through all of them, with the threat, the protection that 3GPP offers, and what this repository covers.

#### Diagram 3. Expanded 5G core supporting-services view including omitted functions

```mermaid
flowchart TB
    AMF["AMF<br/>Access and<br/>mobility"]
    SMF["SMF<br/>Sessions"]
    SMSF["SMSF<br/>SMS session<br/>support"]
    AUSF["AUSF<br/>Authentication"]
    UDM["UDM<br/>Subscriber data"]
    UDR["UDR<br/>Data repository"]
    NRF["NRF<br/>NF discovery"]
    NEF["NEF<br/>Controlled<br/>exposure"]
    NSSF["NSSF<br/>Slice<br/>selection"]
    PCF["PCF<br/>Policy"]
    CHF["CHF<br/>Charging"]
    EIR["5G-EIR<br/>Equipment<br/>identity"]
    NSSAAF["NSSAAF<br/>Slice<br/>authentication"]
    NSACF["NSACF<br/>Slice limits"]
    NWDAF["NWDAF<br/>Analytics"]
    AF5["AF<br/>Application"]
    Hub["Security Hub<br/>as AAA server"]

    EIR <-->|"N17"| AMF
    SMSF <-->|"N20"| AMF
    NSSAAF <-->|"N58"| AMF
    NSSAAF <-->|"N59"| UDM
    Hub <-.->|"H1: RADIUS"| NSSAAF
    NSACF <-->|"N80"| AMF
    NSACF <-->|"N81"| SMF
    NWDAF <-->|"N23"| PCF
    NRF <-->|"Nnrf"| AMF
    NSSF <-->|"N22"| AMF
    AMF <-->|"N12"| AUSF
    AUSF <-->|"N13"| UDM
    AMF <-->|"N8"| UDM
    CHF <-->|"Nchf"| SMF
    SMF <-->|"N10"| UDM
    UDM <-->|"N35"| UDR
    AF5 <-->|"N5"| PCF
    PCF <-->|"N36"| UDR
    NEF <-->|"N37"| UDR
```

*Expanded supporting-services view: this adds the SMSF, 5G-EIR, NSSAAF, NSACF, and NWDAF without changing the main access/session view. On the dotted link, the Hub acts as the AAA server of 3GPP's slice authentication.*

##### Why these functions were not in the first diagram

- **SMSF** is an auxiliary service-support function rather than a primary access/session controller.
- The **5G-EIR, NSSAAF, NSACF, and NWDAF** serve special purposes and would have made the main SA diagram too dense.
- This page keeps the first SA diagram focused on the most common access/session path and uses the supporting-services diagram for identity, discovery, policy, and exposure functions.

#### 5G SA flow details

##### Discovery and slice selection

NFs register profiles and service availability with the NRF and discover authorized producers using **Nnrf**. The AMF consults the NSSF using **N22 / Nnssf** for slice selection; subscription, availability, and policy data support the decision.

##### Registration and authentication

UE sends a NAS Registration Request over **N1**, relayed by the gNB over **N2 (NGAP / SCTP)**. The AMF coordinates identity, authentication, NAS security, subscription checks, and registration acceptance.

AMF invokes AUSF over **N12 / Nausf**; AUSF uses UDM over **N13 / Nudm** for authentication support. UDM's authentication credential processing function (ARPF) handles home-network credentials.

**5G-AKA or EAP-AKA'**, as applicable, establishes authenticated access and key material. NAS and access-stratum security are activated in their respective procedures. Device posture does not replace subscriber authentication; it supplements it.

##### PDU session establishment

UE requests a PDU session through AMF; AMF invokes SMF over **N11 / Nsmf**. SMF obtains session subscription data through **N10 / Nudm**, selects a UPF, and establishes **N4 / PFCP** rules.

N1/N2 session signaling configures UE and gNB resources and N3 tunnel information before user traffic is forwarded.

##### Policy, application influence, and charging

- **Access and session policy:** AMF obtains access/mobility policy over **N15 / Npcf**; SMF obtains session policy over **N7 / Npcf**.
- **Repository access:** PCF uses **N36 / Nudr**, UDM uses **N35 / Nudr**, and NEF can use **N37 / Nudr** for authorized repository access.
- **Application influence:** a trusted AF can use **N5** toward PCF; external/untrusted AF access is mediated by NEF with authorization and filtering.
- **Charging:** SMF exchanges charging requests and usage information with CHF over **Nchf**. UPF usage reporting reaches SMF over N4; charging can affect session handling according to operator policy.

##### User-plane forwarding and lifecycle

**UE ↔ gNB ↔ UPF ↔ DN** uses Uu, **N3 / GTP-U**, and **N6**. SMF programs packet detection, forwarding, QoS enforcement, and usage reporting in UPF over N4; multiple UPFs may add **N9 / GTP-U** for inter-UPF paths.

Mobility updates tunnels, and session release removes the associated resources and forwarding state. AMF, SMF, and the SBI are not in the user-data path.

#### Diagram 4. Security Hub observation and enforcement in 5G

```mermaid
flowchart LR
    Radio["gNB"]
    Core["AMF, SMF, NWDAF"]
    Own["Device evidence,<br/>trust monitor"]
    Hub5["Security Hub"]
    NSSAAF["NSSAAF"]
    AMF["AMF"]
    Session["SMF, UPF, gNB"]
    NRF["NRF"]

    Radio -.->|"H5"| Hub5
    Core -.->|"H2, H3, H4"| Hub5
    Own -.->|"H9"| Hub5
    Hub5 -.->|"H1: accept<br/>or withdraw a slice"| NSSAAF
    NSSAAF --> AMF
    AMF -->|"end the session"| Session
    Hub5 -.->|"H7: isolate<br/>a function"| NRF
```

- **Observe:** the core and the gNB report through standard notifications, and the device shows evidence.
- **Enforce:** the Hub accepts or withdraws a slice through the NSSAAF. AMF, SMF, and UPF carry it out. An input to the policy of the PCF would be possible too, but is not built.
- **Protect interfaces:** protect SBI with authenticated, authorized service access, TLS and applicable OAuth 2.0 controls. Protect N2/N3/N4 transport according to trust boundaries, restrict exposure, and monitor anomalies. [Zero trust for the service-based architecture](zero-trust-sba.md) describes the checks and their measured cost.
- **Minimize sensitive data:** do not export subscriber keys or raw authentication vectors to the Hub; minimize identity and traffic metadata.

##### How the parts of the Hub work together

The Hub has several parts that decide about different things. In the [running service](../../src/security_hub/hub/service.py), one module, [parts.py](../../src/security_hub/hub/parts.py), joins them:

```mermaid
flowchart LR
    accTitle: The parts of the running Hub, who may ask each one, and what follows from a lost clearance
    subgraph Asks["Who asks, proved by a certificate"]
        DEV["Device, monitor,<br/>network"]
        PC["P-CSCF, UPF"]
        TR["Translator of<br/>the AI domain"]
        OP["Operator"]
    end
    subgraph HUB["One running Hub"]
        Q["Quarantine<br/>is the device cleared?"]
        V["Voice guard"]
        G["AI domain gate"]
        F["Trust in<br/>network functions"]
        I["Incident desk"]
        A["Audit log"]
    end
    DEV --> Q
    DEV -->|"scores of functions"| F
    PC --> V
    TR --> G
    OP --> I
    Q ==>|"clearance lost:<br/>calls end"| V
    Q ==>|"clearance lost:<br/>changes end"| G
    V & G & Q & F -->|"records"| A
    A -->|"signs"| I
    I -->|"a person blocks"| Q
    I -->|"a person isolates"| F
```

| Event | What follows, and when |
| --- | --- |
| A device loses its clearance, by trust, risk, path, a silent monitor, or an operator | In the same request: its slice, its calls, and the changes of its AI agents end. If one of these steps fails, it is tried again each second. |
| A call shows a false number, or a flow carries data | A sign for the incident desk about the device, not only about the subscriber |
| Signs of several parts about one device | One incident. A person decides, with a grant in the person's own name. |
| One part fails | The others go on. The failure is reported each second until it is over. |
| An emergency call | None of this ends it ([rules](hub-outage-security.md#9-emergency-calls)) |

Some programs stay outside on purpose: the NRF and the signaling proxy, because the core must work without the Hub; the trust monitor, so that whoever controls the Hub's requests does not also produce the scores; and the watchdog and the audit witness, because they must survive the Hub.

To see it: `python examples/demos/run_whole_hub_demo.py`. Tests: [test_parts.py](../../tests/hub/test_parts.py).

##### 5GC function coverage table

| Function | Where it appears | Notes |
| --- | --- | --- |
| AMF | Diagram 1, Diagram 2, Diagram 3, text | Primary access and mobility control function. |
| SMF | Diagram 1, Diagram 2, Diagram 3, text | Primary session management function. |
| SMSF | Diagram 3, text | Added in the expanded supporting-services view. |
| AUSF | Diagram 2, Diagram 3, text | Authentication support. |
| UDM | Diagram 2, Diagram 3, text | Subscriber data and auth support. |
| UDR | Diagram 2, Diagram 3, text | Shared data repository. |
| NRF | Diagram 2, Diagram 3, text | NF discovery. |
| NEF | Diagram 2, Diagram 3, text | Controlled exposure. |
| NSSF | Diagram 2, Diagram 3, text | Slice selection. |
| PCF | Diagram 1, Diagram 2, Diagram 3, text | Policy control. |
| CHF | Diagram 2, Diagram 3, text | Charging. |
| AF | Diagram 2, Diagram 3, text | Application function. |
| 5G-EIR | Diagram 3, text | Equipment identity register. |
| NSSAAF | Diagram 3, text | Slice authentication. The Hub acts through it. |
| NSACF | Diagram 3, text | Limits of each slice. |
| NWDAF | Diagram 3, text | Analytics of the core. |
| SCP, SEPP | Text, [zero trust](zero-trust-sba.md) | Proxies inside and between networks. |
| All others | [Table of all functions](ps-and-ai-domain-security.md#2-each-function-of-the-5g-sa-core) | With threat and state. |

### 4G/LTE EPC Core network

#### Attach, bearers, IMS, and user traffic

**Attach, bearers, and user traffic:**

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart TB
    accTitle: 4G/LTE EPC: attach, bearers, and user traffic
    subgraph Access4G["Device and E-UTRAN"]
        UE4["UE<br/>Device"]
        eNB["eNodeB<br/>LTE base station"]
    end

    subgraph Control4G["#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;EPC control"]
        MME["MME<br/>Mobility and attach"]
        HSS["HSS<br/>Subscriber and auth data"]
    end

    subgraph Gateways4G["EPC gateways#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;"]
        SGW["SGW<br/>Serving gateway"]
        PGW["PGW<br/>PDN gateway / PCEF"]
    end

    DN4["PDN<br/>Internet / enterprise<br/>(external networks and services)"]

    UE4 <-->|"LTE-Uu: radio"| eNB
    UE4 -.->|"NAS: via eNodeB"| MME
    eNB <-->|"S1-MME: attach<br/>signaling"| MME
    MME <-->|"S6a: authentication"| HSS
    MME <-->|"S11: bearer<br/>control"| SGW
    eNB <-->|"S1-U: GTP-U data"| SGW
    SGW <-->|"S5: control + data"| PGW
    PGW <-->|"SGi: IP data"| DN4
```

**Policy, IMS, and the Security Hub** (PGW and HSS are the same functions as above):

```mermaid
flowchart TB
    accTitle: 4G/LTE EPC: policy, IMS, and the Security Hub
    Hub4["Proposed Security Hub<br/>Posture / risk / audit"]
    PCRF["PCRF<br/>Policy and charging"]
    PGW["PGW<br/>PDN gateway / PCEF"]
    IMS["IMS<br/>Includes P-CSCF"]
    HSS["HSS<br/>Subscriber and auth data"]

    Hub4 -.->|"Proposed policy input"| PCRF
    PCRF <-->|"Gx: policy rules"| PGW
    IMS <-->|"Rx: media policy"| PCRF
    PGW <-->|"SGi: IMS connectivity"| IMS
    IMS <-->|"Cx: subscriber services"| HSS
```

*4G/EPC view: MME handles attach, SGW/PGW provide packet connectivity, and PCRF supplies bearer policy. IMS is an optional service branch.*

- **Attach and authentication:** UE → eNodeB → MME; MME obtains authentication and subscription data from HSS.
- **Bearers and policy:** MME controls bearer setup through SGW/PGW; PCRF supplies rules to PGW.
- **User traffic:** UE ↔ eNodeB ↔ SGW ↔ PGW ↔ external PDN or IMS. MME, HSS, and PCRF do not forward user payload.
- **IMS:** Rx carries P-CSCF media-policy requirements; Cx connects I-CSCF/S-CSCF subscriber services to HSS.
- **Hub integration:** the dotted policy input is operator-defined, **not a standardized 3GPP interface**.

**Function names:** MME — Mobility Management Entity; HSS — Home Subscriber Server; SGW — Serving Gateway; PGW — PDN Gateway; PDN — Packet Data Network; PCRF — Policy and Charging Rules Function.

This shows the **GTP-based EPC option with integrated gateway control/user-plane functions**. S5 connects SGW and PGW within a PLMN; **S8** is the corresponding inter-PLMN reference point for applicable roaming deployments.

IMS is an optional service domain reached through packet connectivity, not a mandatory hop for Internet traffic. Its internal CSCF/media architecture is abbreviated.

#### EPC flow details

##### EPS attach and authentication

UE sends a NAS Attach Request via eNodeB and **S1-MME (S1AP / SCTP)** to MME. MME coordinates identity, security, and location registration with HSS over **S6a / Diameter**; subscription and APN authorization are part of the attach procedure.

MME retrieves authentication vectors from HSS over S6a and conducts **EPS-AKA** with UE. The resulting key hierarchy supports NAS security between UE/MME and access-stratum security between UE/eNodeB.

The Hub's posture checks supplement, but do not replace, subscriber authentication.

##### PDN connection and default bearer

Typically alongside initial attach, MME selects SGW/PGW and sends a Create Session request over **S11 / GTPv2-C**; SGW forwards it over **S5 / GTPv2-C** to PGW. PGW allocates the UE's PDN address and default bearer parameters.

MME/eNodeB establish the radio and S1 bearer resources, and S11 bearer updates convey tunnel endpoints. Attach Accept/default EPS bearer activation completes connectivity.

##### Policy and dedicated bearers

PCRF supplies policy and charging-control rules over **Gx / Diameter** to the PCEF in PGW. When authorized QoS needs a dedicated bearer, PGW initiates bearer creation along this control path:

**PGW → S5/S8 → SGW → S11 → MME → S1-MME → eNodeB**, with NAS bearer signaling to UE.

##### IMS voice and multimedia

UE obtains IMS PDN connectivity, then performs SIP registration through P-CSCF toward the IMS core. IMS authentication/subscriber services use **Cx** between I-CSCF/S-CSCF and HSS, distinct from EPS attach.

P-CSCF supplies media-session requirements over **Rx / Diameter** to PCRF; Gx rules can trigger dedicated bearers for VoLTE media. SIP and media use packet bearers, not MME's signaling path.

##### User-plane forwarding and lifecycle

**UE ↔ eNodeB ↔ SGW ↔ PGW ↔ external PDN/IMS** uses LTE-Uu, **S1-U / GTP-U**, **S5 / GTP-U**, and **SGi / IP**. SGW anchors access mobility; PGW provides PDN connectivity and policy enforcement.

Handover/path-switch procedures update tunnels, and detach/PDN disconnection releases bearers and gateway state.

#### Security Hub observation and enforcement in EPC

- **Observe:** correlate authorized MME/HSS authentication events, Diameter and GTP signaling anomalies, gateway telemetry, and IMS events.
- **Enforce:** apply risk decisions through operator-supported admission and PCRF/PCEF policy integrations. Do not insert the Hub as an undocumented S1/S6a/Gx intermediary.
- **Protect interfaces:** filter and rate-limit Diameter/GTP at trust boundaries, secure transport and administrative access, segment control/user/IMS domains, and protect subscriber identifiers and keys.
- **Protect applications:** LTE radio user-plane protection is not equivalent to end-to-end application protection; apply appropriate transport/application security beyond the radio link.

### EN-DC connectivity (5G NSA with EPC)

**E-UTRA–NR Dual Connectivity (EN-DC)** is a 5G non-standalone (NSA) arrangement in which an LTE eNB is the master node (MN/MeNB) and an NR en-gNB is the secondary node (SN/SgNB). The UE remains anchored to the EPC: its control-plane connection reaches the MME through the eNB over S1-MME. EN-DC is dual connectivity, not 5GC/SA registration and not simply an LTE-to-NR handover.

The baseline is EPS attach and EPS-AKA using the MME and HSS. Adding an NR secondary leg does not itself introduce AUSF/AMF, SUCI, 5G-AKA, or 5G-SA security guarantees. NGEN-DC and NE-DC are distinct dual-connectivity arrangements involving 5GC and are outside this EPC-anchored diagram.

#### EN-DC situation and bearer-dependent paths

- **LTE-only attachment:** the UE initially attaches through LTE; EPS authentication, EPC control, and LTE user-plane connectivity operate without an NR secondary node.
- **NR secondary addition:** when UE capability, NR coverage, admission policy, and the applicable security-context checks permit, the network adds or configures an en-gNB secondary node over X2. The LTE eNB remains the master and EPC control anchor.
- **Concurrent LTE/NR data:** configured master-cell-group (MCG), secondary-cell-group (SCG), or split bearers can use LTE, NR, or both radio legs. The user-plane route depends on bearer configuration: traffic may pass through the master over X2-U, or an NR bearer may use an en-gNB S1-U connection to the SGW where configured. The diagram shows alternatives, not simultaneously active paths in every deployment.
- **Modification, release, or NR coverage loss:** the network may change or release the NR secondary leg. Service can continue on LTE if LTE coverage, capacity, bearer configuration, and operator policy permit it. Loss of the LTE master/anchor is not automatically survivable by NR.
- Deployments commonly called **options 3, 3a, and 3x** differ in user-plane split/forwarding and S1-U termination. Select paths per the deployed profile and bearer; do not infer that every option uses every route shown.

#### Diagram EN-DC. EPC-anchored dual connectivity

**Radio access, control, and bearers:**

```mermaid
flowchart TB
    accTitle: Diagram EN-DC. Radio access, control, and bearers
    UEENDC["UE"]
    MNENDC["LTE eNB<br/>Master node (MN/MeNB)"]
    SNENDC["NR en-gNB<br/>Secondary node (SN/SgNB)"]
    MMEENDC["MME"]
    HSSENDC["HSS"]
    SGWENDC["SGW"]

    UEENDC <-->|"LTE-Uu"| MNENDC
    UEENDC <-->|"NR-Uu<br/>(when configured)"| SNENDC
    MNENDC <-->|"X2-C / X2AP<br/>X2-U / GTP-U<br/>(bearer-dependent)"| SNENDC
    MNENDC <-->|"S1-MME / S1AP"| MMEENDC
    MMEENDC <-->|"S6a / Diameter"| HSSENDC
    MMEENDC <-->|"S11 / GTPv2-C"| SGWENDC
    MNENDC <-->|"S1-U / GTP-U"| SGWENDC
    SNENDC <-->|"Optional S1-U / GTP-U<br/>for configured bearer"| SGWENDC
```

**Services, policy, and the Security Hub** (the eNB, en-gNB, and SGW are the same nodes as above):

```mermaid
flowchart TB
    accTitle: Diagram EN-DC. Services, policy, and the Security Hub
    MNENDC["LTE eNB<br/>Master node (MN/MeNB)"]
    SNENDC["NR en-gNB<br/>Secondary node (SN/SgNB)"]
    HUBENDC["Proposed Security Hub<br/>Telemetry / risk"]
    PCRFENDC["PCRF"]
    SGWENDC["SGW"]
    PGWENDC["PGW / PCEF"]
    MCSVCENDC["MC services network<br/>MCPTT / MCVideo /<br/>MCData / dispatcher"]

    MNENDC -.->|"Operator management<br/>telemetry"| HUBENDC
    SNENDC -.->|"Operator management<br/>telemetry"| HUBENDC
    HUBENDC -.->|"Operator-defined<br/>risk/policy input"| PCRFENDC
    PCRFENDC <-->|"Gx / Diameter policy"| PGWENDC
    SGWENDC <-->|"S5 / GTP-C and GTP-U"| PGWENDC
    PGWENDC <-->|"SGi / IP"| MCSVCENDC
```

Solid links are standardized interfaces; dotted Hub links are illustrative, operator-defined integrations using supported management or policy interfaces. X2-U and the secondary-node S1-U route are bearer-dependent; the diagram is illustrative, not a message sequence or a claim that all routes are active. The Security Hub is not in the user-data path and is not an inline X2/S1 intermediary. EN-DC has no en-gNB S1-MME, N2, or N3 connection in this EPC architecture.

#### Mission-critical communication security

**Yes.** Add an application/service security layer for mission-critical communications (MCX), because EPS access security and radio-link protection do not provide end-to-end service protection. Treat this as a layered, threat-model-based recommendation; it is not a claim that every control or product below is mandated by 3GPP. EN-DC adds LTE-anchor, X2, and dual-RAN trust boundaries. Radio, transport, and application encryption have distinct endpoints and termination points: hop-by-hop TLS or network protection is not automatically end-to-end encryption (E2EE).

EN-DC security context and key derivation are EPS-based under TS 33.401. Do not assume user-plane integrity is universally absent or universally active: support and activation depend on the applicable release, UE/network capabilities, bearer, and PDCP termination. Verify deployed behavior and retain appropriate application-layer protection. Never expose subscriber or RAN keys to the Hub.

| Threat or gap | Additional controls | Placement | Validation and evidence |
| --- | --- | --- | --- |
| SIM/device identity is not MC service identity or authorization | Authenticate MC service users; authorize roles, groups, and service actions separately from EPS subscriber authentication. PKI or attestation may supplement EPS authentication, not act as generic enterprise NAC on public radio access. | MC service clients, identity services, MC server | Test role/group boundaries, join/leave, lost-device revocation, and audit records. |
| Signaling, media, or data exposed beyond radio protection | Apply TS 33.180-aligned protection and E2EE where supported and required; document actual endpoints and trusted MC server, interworking, and recording termination. TLS protects only to its termination point. | MC client-to-service and inter-MC interfaces | Verify negotiated mechanisms, endpoint identities, termination exceptions, and downgrade behavior. |
| Group key compromise, stale membership, or unavailable KMS | Govern key issuance, rotation/rekey, revocation, and recovery; protect critical server keys with HSM-backed storage and UE keys with platform-supported protected storage. Do not assume every UE or NF must have an HSM. | MC group/key management, KMS, server and UE storage | Exercise rekey under load, revoked-member exclusion, recovery, and KMS outage. |
| X2/S1/backhaul exposure and signaling abuse | Protect transport per trust boundary and security profile; authenticate peers, segment domains, apply telecom-aware filtering for GTP and SCTP signaling (EN-DC uses S1AP/X2AP, not NGAP), and deploy IDS/NDR. | RAN, X2, S1, backhaul, EPC boundaries | Review peer authentication, rules, captures/configuration, and detection tests. |
| Privileged management compromise | Isolate management networks; require PAM, MFA, least privilege, and audited time-bounded administration. | Hub, RAN, EPC, MC, KMS management | Test privileged-access workflows, session records, and emergency access review. |
| Uncorrelated incidents or unsafe automation | Correlate LTE, NR, EPC, MC, and Hub events in SIEM without exporting keys or plaintext subscriber content. Bound SOAR actions; require human approval for service-impacting changes. | Operator monitoring and response plane | Test event provenance, stale/missing telemetry alerts, playbook limits, and approvals. |
| Denial of service or loss of emergency priority | Apply overload/DDoS controls and policy-appropriate QoS, admission, and pre-emption for authorized MC service. QoS is not encryption; APN separation alone is not full isolation. Ordinary Internet service or VoLTE is not automatically MCX-assured. | RAN, transport, EPC, MC service edge | Measure congestion behavior and verify authorized priority without bypassing authorization. |

#### Availability and acceptance

Assess failures of the LTE anchor, NR leg, backhaul, EPC, MC server, identity/KMS, and Hub independently. Provide redundant services and diverse failure domains where feasible; EN-DC itself is not independent redundancy. Define and test latency, jitter, loss, and call-setup budgets under peak load and failover, including security overhead, group rekey, revoked-member exclusion, mobility, NR release, downgrade detection, and missing or stale telemetry.

Pre-approve narrowly scoped, time-limited degraded operation and audited break-glass procedures. Do not fail open to unrestricted new or elevated access, silently downgrade encryption, or tear down an ongoing critical call solely because the Hub is unreachable. (The lab version is stricter for on-device AI agents: their connections end within seconds without the Hub. See Q5 in the [status tracker](../project/status.md#needs-more-design-information).) Offline/direct mode or LMR interworking is available only when separately supported, engineered, and tested; it is not an automatic EN-DC feature.

#### Standards references for EN-DC and MC security

Use the edition applicable to the deployment; the linked editions are references, not a mandated profile or a claim of formal compliance.

- [3GPP TS 37.340, ETSI TS 137 340 V18.7.0 (Release 18)](https://www.etsi.org/deliver/etsi_ts/137300_137399/137340/18.07.00_60/ts_137340v180700p.pdf), especially clauses 4.1.2 and 4.3.2: dual-connectivity architecture and bearer-dependent user-plane paths.
- [3GPP TS 33.401, ETSI TS 133 401 V19.2.0 (Release 19)](https://www.etsi.org/deliver/etsi_ts/133400_133499/133401/19.02.00_60/ts_133401v190200p.pdf): EPS security, EN-DC security context, and user-plane integrity provisions.
- [3GPP TS 33.180, ETSI TS 133 180 V15.6.0 (Release 15)](https://www.etsi.org/deliver/etsi_ts/133100_133199/133180/15.06.00_60/ts_133180v150600p.pdf) ([3GPP specification record](https://portal.3gpp.org/desktopmodules/Specifications/SpecificationDetails.aspx?specificationId=3127)): security of mission-critical services. Verify mechanisms, endpoints, and edition for the deployed MC service.

### Architecture references and scope

For procedure and security detail, use the applicable releases of:

- **5GS:** 3GPP TS 23.501, 23.502, and 33.501.
- **EPC and policy control:** 3GPP TS 23.401, 23.203, and 33.401.
- **IMS:** 3GPP TS 23.228 and 33.203.

The Hub integrations above are proposal-specific and need deployment-specific threat modeling and assurance evidence.

## Security contexts

A security context is what two sides must both remember to protect or judge a connection: who the other side is, which keys and algorithms are in use, and which counters stop repeated messages. Two kinds matter here, and they must not be confused:

| Context | Defined by | Held by | Answers |
| --- | --- | --- | --- |
| **5G security context** | 3GPP, TS 33.501 clause 3.1 | Device, AMF, and gNB | Is this message from the right sender, unchanged, new, and secret? |
| **Context of the Hub for a decision** | This project, `AccessContext` in [policy.py](../../src/security_hub/hub/access/policy.py) | The Hub only | May this device use this slice now? |

**The Hub never holds, receives, or derives a key of the 5G security context.** It cannot decrypt radio or NAS traffic, and an attacker who takes over the Hub finds none of these keys. In return, the Hub depends on what the core and the RAN report about that context.

The clauses in this chapter are those of TS 33.501 V18.7.0. This project does not build the 5G security context. It is described because the decisions of the Hub depend on it.

![Who holds which part of a security context, and that the Hub holds no key of 3GPP](../diagrams/security-contexts.svg)

### The 5G security context

It has two parts (clause 3.1). The NAS part protects signaling between device and core. The AS part protects the radio.

| | 5G NAS security context | 5G AS security context (3GPP access) |
| --- | --- | --- |
| **Between** | Device and AMF | Device and gNB |
| **Keys** | K_AMF. If the context is full, also K_NASint and K_NASenc | K_gNB, and from it K_RRCint, K_RRCenc, K_UPint, and K_UPenc |
| **Name of the key** | ngKSI | NCC, the counter of the Next Hop key NH |
| **Counters against repetition** | NAS COUNT of 24 bits, up and down, for each NAS connection (clause 6.4.3.1) | PDCP COUNT of 32 bits, for each bearer and direction (clause 6.5.1) |
| **Also contains** | Chosen algorithms, security capabilities of the device | Chosen algorithms, security capabilities, security policy for user data and whether it is active |
| **Starts with** | NAS Security Mode Command (clause 6.7.2) | AS Security Mode Command (clause 6.7.4). User data follows with an RRC Reconfiguration (clause 6.6.2) |
| **Ends** | Can stay after the device has left the network (clause 6.8.1.1.1) | Deleted when the device becomes idle (clause 6.8.1.2.4) |

Over an untrusted non-3GPP access, such as public Wi-Fi, the AS part is an IPsec association with the key K_N3IWF instead. The Hub does not cover that access.

A context also has a type and a state:

| Word | Meaning (clause 3.1) |
| --- | --- |
| **Partial native** | Created by an authentication, but no NAS Security Mode Command yet. It has K_AMF, and no NAS keys |
| **Full native** | The same after the NAS Security Mode Command, with NAS keys and algorithms |
| **Mapped** | K_AMF was derived from the keys of a 4G connection, after a move from 4G |
| **Current** or **non-current** | The one activated last, or a native one that is kept next to it. A non-current one has no AS part |

#### The keys

Each key is derived from one above it (clause 6.2.1). The function only works in one direction, so a stolen lower key does not reveal a higher one.

| Key | Known to, besides the device | Used for |
| --- | --- | --- |
| K | UDM/ARPF, and the SIM | The start of everything. It never leaves them |
| K_AUSF | AUSF | Home network |
| K_SEAF | SEAF. Deleted once K_AMF exists | Anchor for the serving network |
| K_AMF | AMF | NAS keys, K_gNB, and NH |
| K_NASint, K_NASenc | AMF | Integrity and encryption of NAS |
| K_gNB, NH | gNB, AMF | The keys of the radio |
| K_RRCint, K_RRCenc | gNB | Integrity and encryption of RRC |
| K_UPint, K_UPenc | gNB | Integrity and encryption of user data |

#### Algorithms, and what may be left out

| Traffic | Integrity | Encryption |
| --- | --- | --- |
| NAS and RRC | Always, except for some first messages and unauthenticated emergency calls | Optional to use (clause 5.2.2). NEA0 means none |
| User data | **Optional** (clause 5.3.3). The SMF sends a policy: required, preferred, or not needed (clause 6.6.1) | By the same kind of policy |

This is the most important gap for the Hub: 3GPP allows user data without integrity protection. The [bit-flip simulation](ota-bit-flip-simulation-design.md) shows what can then happen. So the Hub asks for more than 3GPP does.

#### What a handover does to the key

| Handover | Where the new key comes from | Who could know it |
| --- | --- | --- |
| Xn, from gNB to gNB | The old gNB calculates it and passes it on (clause 6.9.2.3.2) | **The old gNB still knows the new key.** The AMF then supplies a fresh NH, but it protects only the next handover |
| N2, through the AMF | The AMF supplies a fresh NH, or a new K_gNB (clause 6.9.2.3.3) | Not the old gNB |
| New K_gNB without moving | The AMF, after a NAS Security Mode Command (clause 6.9.4.4) | Not the gNB of before |

### The context of the Hub

For each request, the Hub builds an `AccessContext` from what it knows. **The device supplies only the name of the slice.** Everything else comes from a certificate, a signed result, a monitor, or a list of the operator.

| Field | Where it comes from | If it is missing or wrong |
| --- | --- | --- |
| `device_id` | The client certificate on H9 | No TLS connection, so no request |
| `identity_verified` | The same certificate, and the revocation list | `identity_not_verified`: refused |
| `requested_slice` | The device | `slice_not_allowed`: refused |
| `allowed_slices` | The operator's list | `slice_not_allowed`: refused |
| `trust_score`, `risk_score` | A monitor, over `/v1/assessment` | Not a number from 0 to 1: `invalid_score`, refused. Older than 60 s: no decision, and a cleared device goes back to quarantine |
| `attestation_verified` | The signed result of the attestation service, tied to the nonce of the Hub | `attestation_not_verified`: quarantine |
| `evidence_age_s` | The time in that signed result | `evidence_not_fresh`: quarantine |
| `runs_agents` | The operator's list. If nobody says otherwise, yes | The stricter limit applies |

The policy then checks in a fixed order, and the first problem decides. The limits are values for the lab. An operator has to choose its own in the [policy file](../../examples/data/access_policy.json).

| Limit | Lab value | Result below or above it |
| --- | --- | --- |
| `deny_below_trust` | 0.72 | `trust_too_low`: refused |
| `maximum_evidence_age_s` | 30.0 | `evidence_not_fresh`: quarantine |
| `maximum_risk` | 0.3 | `risk_too_high`: quarantine |
| `production_trust` | 0.9 | `trust_below_production`: quarantine |
| `production_trust_with_agents` | 0.95 | `trust_below_production_with_agents`: quarantine |

Next to this, the Hub remembers for each device:

- **Its state:** quarantined, in production, or blocked, with the count of failures and the next nonce. Blocks and failures survive a restart if the Hub has a file for them. A device in production starts again in quarantine.
- **Its path:** the last report of the network about algorithms, the source of the key, and the satellite.
- **Its agents:** which agents hold a grant, and until when.

### How the two contexts meet

![The life of the 3GPP security context next to the life of a clearance of the Hub](../diagrams/seq-context.svg)

| In the 5G security context | What the Hub learns | What it does |
| --- | --- | --- |
| Primary authentication succeeds | Nothing | Nothing. A valid SIM alone clears no device |
| The slice needs its own authentication (clause 16.3) | H1: EAP-TLS with the certificate of the device | Accepts only a cleared device. This uses its own credentials, not those of the SIM |
| Encryption or integrity of a session is refused | H2: NGAP cause 30, 37, or 38 | A sign for the incident agent |
| The check value (MAC-I) of a packet is wrong | H5: alarm `INTEGRITY_VIOLATION`, if the gNB raises one | A sign for the incident agent |
| The device becomes idle | Nothing | The clearance stays while the scores are current |
| Handover, new algorithm, or new key | `/v1/path`, a message of this project | Checks the path, see below |
| The device leaves on every access | H2: `DEREGISTERED` | Back to quarantine, and the slice is withdrawn |

And in the other direction: **a decision of the Hub changes no key and no algorithm.** It gives or takes a slice. If a new key is needed, only the core can supply it.

#### Checks of the path

If the Hub was started with an `AccessPathMonitor`, a device needs an acceptable [path report](../../src/security_hub/hub/satellite/ntn.py), on the ground and over a satellite. These rules judge the security context:

| Reason of the refusal | Rule |
| --- | --- |
| `access_type_not_allowed` | The operator does not allow this kind of access |
| `user_plane_not_encrypted` | User data runs with NEA0 |
| `user_plane_without_integrity` | User data runs with NIA0, which here also stands for no integrity protection |
| `key_needs_renewal_by_the_core` | It is not clear where the key came from, or it crossed an unprotected link |
| `key_known_to_a_previous_satellite` | A gNB in orbit had this key, or calculated it |
| `link_not_protected_` and the link | A link from orbit has no IPsec |

The path report is simulated. **No standard message brings the algorithms or the source of a key to the Hub**, so a real network would need an extension in the AMF or the gNB (N14 in the [status tracker](../project/status.md)).

### Attacks on a security context

| Attack | What stops it in 3GPP | What the Hub adds | What stays open |
| --- | --- | --- | --- |
| Force a weaker algorithm | The device compares its capabilities in the NAS Security Mode Command (clause 6.7.2) | Refuses a path with NEA0 or NIA0 | An operator that allows them, without a path report |
| Send an old message again | Each COUNT is accepted once (clauses 6.4.3.2 and 6.5.1) | Nonce, sequence, and age of its own messages | - |
| Same key and counter twice | A COUNT starts at zero only with a new K_AMF (clause 6.4.5), and the key is changed before the count runs out (clause 6.9.4) | Nothing | The Hub cannot see it |
| Take over a gNB, then follow the device | An N2 handover brings a key that the old gNB does not know | Asks for a key from the core after a gNB in orbit | After an Xn handover on the ground, the Hub accepts the key |
| Take over the AMF | Little, because it holds K_AMF | The AMF cannot clear a device | It can read signaling, and report falsely (L31) |
| Steal the SIM or its key | Nothing: it can authenticate | Asks for the certificate and the evidence of the device too | - |
| Take over the Hub | No key of 3GPP is there | A [witness](hub-outage-security.md) and several Hubs | It can clear or cut off devices |

### What is missing

- The 5G security context itself: 5G-AKA, NAS protection, and PDCP keys are not built. The [scope page](../project/scope.md) leaves them to the operator.
- A real source for the path report (N14).
- A sign that the NAS context was mapped from 4G. The Hub treats such a device like any other.
- Security contexts between networks, such as N32 for roaming (clause 13.2). The Hub has no role there.

## Signaling between the Hub, the RAN, and the core

This chapter shows every message between the Hub and a network, layer by layer: who sends it, over which interface, with which content, and how it is protected. Each table says whether a message comes from a standard or from this project, and whether it is built.

- **Built** means: the code sends and reads this message, and a test does so over a real connection. `python examples/demos/run_signaling_demo.py` prints each one.
- **3GPP only** means: the network sends it, this project does not. It is listed to show what happens below and around the Hub.
- All names come from the published standards of Release 18. The JSON messages were checked against 3GPP's own schema files.

The diagrams are written in PlantUML. Their sources are in [docs/diagrams](../diagrams/).

### Interfaces at a glance

3GPP has no "Security Hub". The Hub therefore takes roles that 3GPP does have: it is the **AAA server** for slice authentication, a **consumer of events** of the core, and a **consumer of management services** of the RAN. Only where no standard fits does it use messages of its own.

![Interfaces between the device, the RAN, the core, and the Security Hub](../diagrams/interfaces.svg)

| Interface | From, to | Purpose | Code |
| --- | --- | --- | --- |
| **H1** | NSSAAF and Hub, both ways | Give a slice to a device, and take it back | [aaa.py](../../src/security_hub/hub/core_network/aaa.py), [slice_authentication.py](../../src/security_hub/hub/core_network/slice_authentication.py) |
| **H2, H3, H4** | AMF, SMF, NWDAF to Hub | Learn what a device does in the network | [events.py](../../src/security_hub/hub/core_network/events.py), [messages.py](../../src/security_hub/hub/core_network/messages.py) |
| **H5 (H-RAN)** | gNB to Hub | Learn what happens on the radio, without the core in between | the same two files |
| **H6, H7** | Hub to NRF | Get a token; isolate a network function | [sba_service.py](../../src/security_hub/hub/network_functions/sba_service.py) |
| **H8** | Hub to SCP | Fetch counts of forbidden calls | [sba_service.py](../../src/security_hub/hub/network_functions/sba_service.py) |
| **H9** | Device to Hub | Show evidence, ask for the own state | [service.py](../../src/security_hub/hub/service.py) |
| **H10** | Hub and the gate of the AI domain | Say who is cleared, let a person decide | [remote_gate.py](../../src/security_hub/hub/ai_domain/remote_gate.py), [gate_service.cpp](../../native/src/gate_service.cpp) |
| **H11** | P-CSCF to Hub | Check registrations and calls | [parts.py](../../src/security_hub/hub/parts.py) |

The numbers H1 to H11 are names of this project. **There is no command from the Hub to the RAN.** Switching a cell off would cut emergency calls, so the Hub cuts off one device, through the core.

### Protocol stacks

The control plane carries signaling. NAS runs between device and core, and passes through the gNB unread:

![Protocol stack of the control plane between UE, gNB, AMF, and SMF](../diagrams/stack-control-plane.svg)

The user plane carries the data of the user:

![Protocol stack of the user plane between UE, gNB, UPF, and data network](../diagrams/stack-user-plane.svg)

The Hub sits above both. Its own interfaces all end in TLS 1.3 with certificates on both sides:

![Protocol stacks of the Hub's own interfaces](../diagrams/stack-hub.svg)

The next drawing joins these stacks into one: every layer from the radio of a device to the Hub, while the Hub decides about a slice. Only the two ends take part in the TLS handshake inside EAP. Each element on the way carries it in another protocol.

![Every layer from the device over gNB, AMF, and NSSAAF to the Security Hub](../diagrams/stack-ue-to-hub.svg)

The same stack as a table, for each hop. The upper two rows pass from end to end:

| Layer | UE to gNB (Uu) | gNB to AMF (N2) | AMF to NSSAAF (N58) | NSSAAF to Hub (H1) |
| --- | --- | --- | --- | --- |
| Proof of identity | TLS 1.3 handshake inside EAP-TLS | the same bytes | the same bytes | the same bytes |
| Authentication | EAP | EAP | EAP, as base64 | EAP, in pieces of up to 253 bytes |
| Carried in | NAS messages 50, 51, 52 (L3) | the same NAS message | `Nnssaaf_NSSAA`, JSON | RADIUS, with Message-Authenticator |
| Below it | RRC on SRB2 (L3) | NGAP | HTTP/2 | - |
| Security of the hop | NAS security and PDCP (L2) | NAS security. IPsec, if the operator uses it | TLS 1.3 | TLS 1.3 |
| Transport (L4) | - | SCTP | TCP | TCP, port 2083 |
| Network (L3) | - | IP | IP | IP |
| L2 | RLC, MAC | data link of the operator | data link of the operator | data link of the operator |
| L1 | PHY: PDSCH and PUSCH | fibre or radio link | fibre | fibre |
| **In this project** | NAS 50 to 52 built, the rest is a method call | a method call | **built** from TCP up | **built** from TCP up |

In the other direction, the Hub must learn what happens on L1 to L3 without being there. The gNB and the core see it and report it. This drawing shows for each layer who sees it, which message carries it, and which function of the code reads it.

![How reports about each layer reach the Security Hub](../diagrams/stack-reports-to-hub.svg)

### What each layer offers

![Services of each layer, attacks on it, and what the Hub learns](../diagrams/layer-services.svg)

**The Hub never receives a bit of L1 or L2.** It has no radio and no place in the gNB. It knows about these layers only what the gNB and the core report. An attack on the radio that neither of them notices stays unknown.

### Layer 1: physical layer (PHY)

L1 has no messages with fields for a security system. It has channels and signals (TS 38.202, 38.211, 38.212, 38.213):

| Channel or signal | Direction | Content | Protected? |
| --- | --- | --- | --- |
| SS/PBCH block: PSS, SSS, PBCH | gNB to UE | Timing, cell identity, MIB | No |
| PRACH | UE to gNB | Random access preamble | No |
| PDCCH | gNB to UE | DCI: which resources to use. Formats 1_x schedule data to the UE, 0_x from it | No |
| PDSCH | gNB to UE | System information, paging, signaling, user data | Only by PDCP above |
| PUSCH | UE to gNB | Signaling, user data, and control information | Only by PDCP above |
| PUCCH | UE to gNB | HARQ acknowledgment, scheduling request, channel state | No |
| Reference signals | both | For measuring the channel | No |

| Attack or fault | What the gNB can notice | What reaches the Hub |
| --- | --- | --- |
| Jamming | The link to the device is lost | H2: `ranReleaseCode` group 0, value 21 (radio-connection-with-ue-lost), five times in 300 s |
| Flood of preambles that become connection requests | The counter `RRC.ConnEstabAtt` rises | H5: `notifyThresholdCrossing` |
| False base station | Little, because the device talks to another station | Nothing directly. The device appears as lost, or its registrations repeat |
| Overshadowing one signal of a real cell | Usually nothing | **Nothing** |

### Layer 2: MAC, RLC, PDCP, and SDAP

| Sublayer | What it does | Signaling of its own | Protected? |
| --- | --- | --- | --- |
| **MAC** (TS 38.321) | Scheduling, multiplexing, HARQ, random access | Random Access Response with timing advance, uplink grant, and temporary C-RNTI; control elements such as C-RNTI, buffer status, power headroom, DRX command, timing advance, contention resolution identity | No |
| **RLC** (TS 38.322) | Segments packets and, in acknowledged mode, repeats lost ones | STATUS PDU, polling bit | No |
| **PDCP** (TS 38.323) | Encrypts, protects integrity, keeps the order | Status report. MAC-I of 32 bits at each signaling packet | **This layer protects.** Its own control PDUs are not encrypted |
| **SDAP** (TS 37.324) | Maps a QoS flow to a radio bearer | QFI in the header | The header is not encrypted |

A logical channel says what kind of content is carried, a transport channel how. BCCH goes over BCH and DL-SCH, PCCH over PCH, and CCCH, DCCH, and DTCH over DL-SCH and UL-SCH (TS 38.300 clause 6.2).

| Attack or fault | What the gNB can notice | What reaches the Hub |
| --- | --- | --- |
| Changed or replayed packets with integrity protection | The MAC-I is wrong | H5: `notifyNewAlarm` with `INTEGRITY_VIOLATION`, if the gNB raises one |
| Encryption or integrity is refused for a session | The gNB answers with an NGAP cause | H2: values 30, 37, and 38 |
| RLC reaches its last retransmission | The link fails | H2: value 21, or 24 (failure-in-radio-interface-procedure) |
| False MAC control element | Usually nothing, because it has no signature | **Nothing** |
| Flipped bits in data without integrity protection | Nothing | **Nothing.** This is why the design asks for integrity protection of user data, see the [bit-flip simulation](ota-bit-flip-simulation-design.md) |

### Layer 3 on the radio: RRC

RRC runs between device and gNB (TS 38.331). Which message is protected follows from the time it is sent, so the table lists it. "After" means: after the security mode command.

| Messages | Bearer, channel | Protection |
| --- | --- | --- |
| MIB, SIB1, SystemInformation | BCCH | Never |
| Paging | PCCH | Never |
| RRCSetupRequest, RRCSetup, RRCReject | SRB0, CCCH | Never |
| RRCResumeRequest, RRCReestablishmentRequest | SRB0, CCCH | A short code (resumeMAC-I, shortMAC-I) proves the device. Not encrypted |
| RRCSetupComplete, which carries the first NAS message | SRB1, DCCH | Not yet |
| SecurityModeCommand, SecurityModeComplete | SRB1, DCCH | Integrity, no encryption |
| UECapabilityEnquiry, UECapabilityInformation | SRB1, DCCH | Should only be sent after |
| RRCReconfiguration, RRCReconfigurationComplete | SRB1 or SRB3 | After: both. Never without for a handover or a data bearer |
| MeasurementReport, CounterCheck, FailureInformation | SRB1; reports also SRB3 | Always both |
| DLInformationTransfer, ULInformationTransfer, which carry NAS | SRB2, or SRB1 before it exists | After: both |
| RRCRelease | SRB1 | After: both |

**What reaches the Hub:** the counters `RRC.ConnEstabAtt` and `RRC.ConnEstabFailCause` (TS 28.552) through H5, when they pass a limit that the operator has set.

### Layer 3 to the core: NAS on N1

NAS runs between device and AMF, and for sessions between device and SMF (TS 24.501). RRC and NGAP only carry it.

| Messages | Task | Protection |
| --- | --- | --- |
| REGISTRATION REQUEST, ACCEPT, COMPLETE | Join the network | The first request is accepted without. The rest is protected |
| AUTHENTICATION REQUEST, RESPONSE, FAILURE | Prove the subscription | Before keys exist, so without |
| SECURITY MODE COMMAND, COMPLETE | Start encryption and integrity | The command: integrity only. The answer: both |
| CONFIGURATION UPDATE COMMAND | Change the allowed slices | Both |
| **NETWORK SLICE-SPECIFIC AUTHENTICATION COMMAND, COMPLETE, RESULT** | **Prove the device for one slice. The Hub decides** | Both |
| DEREGISTRATION REQUEST | Leave, or be removed | Both, but the AMF also reads one without |
| PDU SESSION ESTABLISHMENT, MODIFICATION, RELEASE | Data sessions, to the SMF | By the message that carries them |

The three messages in bold are built, byte by byte, in [nas.py](../../src/security_hub/hub/core_network/nas.py). The protection around them belongs to AMF and device, and is not part of this project.

### From the RAN to the core: N2, N3, Xn, and N4

| Interface | Stack above IP | Messages | Protection |
| --- | --- | --- | --- |
| **N2**: gNB, AMF | NGAP over SCTP, payload id 60 (TS 38.412, 38.413) | NG SETUP REQUEST; INITIAL UE MESSAGE; UPLINK and DOWNLINK NAS TRANSPORT; INITIAL CONTEXT SETUP REQUEST; PDU SESSION RESOURCE SETUP, MODIFY, RELEASE; UE CONTEXT RELEASE REQUEST, COMMAND, COMPLETE; HANDOVER REQUIRED; PATH SWITCH REQUEST; OVERLOAD START; ERROR INDICATION | IPsec, and DTLS. The operator decides (TS 33.501 clause 9.2) |
| **N3**: gNB, UPF | GTP-U over UDP | User data in tunnels | IPsec. The operator decides (clause 9.3) |
| **Xn**: gNB, gNB | XnAP over SCTP; GTP-U over UDP | Handover, forwarded data | IPsec, and DTLS for XnAP |
| **N4**: SMF, UPF | PFCP over UDP (TS 29.244) | Association Setup; Session Establishment, Modification, Deletion, Report; Node Report | Confidentiality, integrity, and replay protection are required (clause 9.9) |

The Hub has no connection to N2, N3, Xn, or N4. It learns about N2 through the AMF, and about sessions through the SMF.

### Between core functions: the service-based interfaces

| Interface | Service | Who asks whom | Built here |
| --- | --- | --- | --- |
| N58 | `Nnssaaf_NSSAA_Authenticate`, and its revocation notification | AMF and NSSAAF | Yes, both sides |
| N59 | `Nudm_UECM_Get` | NSSAAF asks UDM which AMF serves a device | No. A function call answers it |
| - | `Namf_EventExposure`, `Nsmf_EventExposure`, `Nnwdaf_EventsSubscription` | Hub asks AMF, SMF, NWDAF | Yes: subscription and notification |
| - | `Nnrf_NFManagement`, `Nnrf_NFDiscovery`, `Nnrf_AccessToken` | Every function asks the NRF | Yes, see [zero trust](zero-trust-sba.md) |
| N8 | `Nudm_SDM_Get` | AMF asks UDM | Yes, with a check per subscriber, see [zero trust](zero-trust-sba.md) |
| N11, N12, N7, N15 | `Nsmf_PDUSession`, `Nausf_UEAuthentication`, `Npcf` | AMF, SMF, AUSF, PCF | No |

All of them use HTTP/2 over TLS over TCP, with a token of the NRF.

### Procedures, step by step

#### A device connects

![Messages on L1, L2, and L3 while a device connects](../diagrams/seq-connection.svg)

This part is **3GPP only**, except the last message. Everything before the first security mode command can be read and forged by anyone near the device.

#### A device gets the protected slice

![Evidence, then slice authentication through AMF and NSSAAF](../diagrams/seq-clearance.svg)

The two halves have different jobs:

1. **Evidence** shows that the software is right and that the device behaves well. The result is only a permission.
2. **Slice authentication** proves over the network's own way that this device, with this subscription, holds the key of its certificate. Only then does the AMF allow the slice.

The device has to ask, because with RADIUS this release has no message with which an AAA server starts the dialogue (TS 29.561). The Hub decides twice in a dialogue, the second time just before "Success", so a clearance that ends in between counts.

#### A session, compared with the clearance

![PDU session establishment, and the check of the Hub](../diagrams/seq-session.svg)

This catches a core that allows too much, for example after a wrong setting.

#### The Hub takes a slice back

![Withdrawal from the Hub through NSSAAF and AMF to the radio](../diagrams/seq-withdrawal.svg)

If a withdrawal overtakes an "accept" that is still on its way, the withdrawal wins: the AMF drops the running dialogue.

#### The RAN reports

![Indirect reports through the AMF, and direct reports over H-RAN](../diagrams/seq-ran.svg)

### Message contents

The examples below are real messages of the demo. A test reads each of them with the code of the Hub, so they cannot differ from it.

#### H1: slice authentication (NSSAAF to Hub)

RADIUS (RFC 2865, 3579) inside TLS (RFC 6614), usually TCP port 2083. The slice attribute comes from TS 29.561 clause 16.3.

| Message | Attributes |
| --- | --- |
| **Access-Request** (1) | User-Name (1): `@hub.example`; NAS-Identifier (32): id of the NSSAAF; Calling-Station-Id (31): `491700000001`, the GPSI; Vendor-Specific (26), vendor 10415, type 200: `01 0000a1`, the S-NSSAI; EAP-Message (79), several if it is long; State (24), from the second request on; Message-Authenticator (80) |
| **Access-Challenge** (11) | EAP-Message; State, new each time and valid once for 30 s; Message-Authenticator |
| **Access-Accept** (2) | EAP-Message: Success; Message-Authenticator |
| **Access-Reject** (3) | EAP-Message: Failure; Message-Authenticator. The reason is only in the audit log |

Reasons for a reject: `device_not_cleared`, `certificate_of_another_device`, `device_not_authenticated`, `device_not_enrolled`, `slice_not_of_the_hub`, `dialogue_not_known`, `dialogue_of_another_device`, `dialogue_too_long`, `too_many_dialogues`, `not_an_enrolled_nssaaf`, `eap_not_valid`, `method_refused`.

Inside EAP runs a complete TLS 1.3 handshake (EAP-TLS, RFC 9190). The device shows only its realm in the open. Its name is in the certificate, which TLS encrypts.

#### N1: the same dialogue between AMF and device

| Bytes | Meaning |
| --- | --- |
| `7e` | 5GS mobility management |
| `00` | Security header: plain. A real network puts this message inside a protected one |
| `50`, `51`, or `52` | COMMAND, COMPLETE, or RESULT |
| `04 01 0000a1` | S-NSSAI: length, slice type 1, slice differentiator 0000a1 |
| `0005 01 00 0005 01` | EAP message: length, then Request, number 0, length 5, type Identity |

#### N58: the same dialogue between AMF and NSSAAF

`POST /nnssaaf-nssaa/v1/slice-authentications` starts it, and `PUT` to the address in the answer goes on (TS 29.526):

<!-- message: nssaa-request -->
```json
{"gpsi": "msisdn-491700000001", "snssai": {"sst": 1, "sd": "0000a1"},
 "eapIdRsp": "AgAAEQFAaHViLmV4YW1wbGU=",
 "amfInstanceId": "00000003-0000-4000-8000-000000000000"}
```

The answers hold `gpsi`, `snssai`, `eapMessage`, and at first `authCtxId`. The last one adds `authResult`: `EAP_SUCCESS` or `EAP_FAILURE`. A refusal of the first request is 403 `SLICE_AUTH_REJECTED`, and a Hub that does not answer is 504 `UPSTREAM_SERVER_ERROR`.

#### H1: withdrawal (Hub to NSSAAF)

| Message | Attributes |
| --- | --- |
| **Disconnect-Request** (40) | Calling-Station-Id, S-NSSAI, Event-Timestamp (55), Message-Authenticator. Older than 300 s is refused |
| **Disconnect-ACK** (41) | Message-Authenticator |
| **Disconnect-NAK** (42) | Error-Cause (101): 402 missing attribute, 404 invalid request, 501 not allowed, 503 no such session, 506 no resources |

The NSSAAF then tells the AMF with a POST to the address that the AMF gave it before. In this lab it is `/lab-amf/v1/slice-revocations`:

<!-- message: slice-revocation -->
```json
{"notifType": "SLICE_REVOCATION", "gpsi": "msisdn-491700000001",
 "snssai": {"sst": 1, "sd": "0000a1"}}
```

TS 29.561 lists the slice attribute only for the Access-Request, while TS 23.502 clause 4.2.9.4 wants the slice in the withdrawal too. The Hub follows TS 23.502.

#### H2: events of the AMF

The Hub subscribes with `POST /namf-evts/v1/subscriptions`. A subscription ends after 600 s, and the Hub renews it after 300 s.

<!-- message: amf-subscription -->
```json
{"subscription": {
  "eventList": [{"type": "REGISTRATION_STATE_REPORT"},
                {"type": "COMMUNICATION_FAILURE_REPORT"},
                {"type": "FREQUENT_MOBILITY_REGISTRATION_REPORT"}],
  "eventNotifyUri": "https://hub.example/lab-hub/v1/events/amf",
  "notifyCorrelationId": "ab79ba24e2c5364d98324f0da50b7719",
  "nfId": "00000002-0000-4000-8000-000000000000", "anyUE": true,
  "options": {"trigger": "CONTINUOUS", "expiry": "2026-12-31T15:33:38.827Z"}}}
```

The AMF reports to `/lab-hub/v1/events/amf`:

<!-- message: amf-notification -->
```json
{"notifyCorrelationId": "ab79ba24e2c5364d98324f0da50b7719", "reportList": [
  {"type": "REGISTRATION_STATE_REPORT", "state": {"active": true},
   "timeStamp": "2026-12-31T15:23:39.026Z", "supi": "imsi-001010000000001",
   "rmInfoList": [{"rmState": "DEREGISTERED", "accessType": "3GPP_ACCESS"}]},
  {"type": "COMMUNICATION_FAILURE_REPORT", "state": {"active": true},
   "timeStamp": "2026-12-31T15:23:39.052Z", "supi": "imsi-001010000000001",
   "commFailure": {"ranReleaseCode": {"group": 0, "value": 21}}}]}
```

| Event | What the Hub does |
| --- | --- |
| `DEREGISTERED` on every access | A cleared device goes back to quarantine, and its slice is withdrawn |
| NGAP cause 21 or 24 | Five in 300 s are a weak sign. It never leads to a block alone, because bad radio looks the same |
| NGAP cause 30, 37, or 38 | A sign: the session has no encryption or integrity |
| Many registrations | A weak sign |

#### H3: events of the SMF

Subscription at `/nsmf-event-exposure/v1/subscriptions` with `eventSubs` for `PDU_SES_EST`. The report goes to `/lab-hub/v1/events/smf`:

<!-- message: smf-notification -->
```json
{"notifId": "d52f7b3674819e53c25232250344338b", "eventNotifs": [
  {"event": "PDU_SES_EST", "timeStamp": "2026-12-31T15:23:39.018Z",
   "supi": "imsi-001010000000001", "pduSeId": 1,
   "snssai": {"sst": 1, "sd": "0000a1"}, "dnn": "internet"}]}
```

A session on a protected slice without a clearance is withdrawn at once, and is a sign for the incident desk.

#### H4: analytics of the NWDAF

Subscription at `/nnwdaf-eventssubscription/v1/subscriptions` for `ABNORMAL_BEHAVIOUR`. The report goes to `/lab-hub/v1/events/nwdaf`:

<!-- message: nwdaf-notification -->
```json
[{"subscriptionId": "fd8b683bc43d031d", "notifCorrId": "5344aa43c2b4ecb69ecc87e739e08ed2",
  "eventNotifications": [{"event": "ABNORMAL_BEHAVIOUR",
    "timeStampGen": "2026-12-31T15:23:39.052Z",
    "abnorBehavrs": [{"supis": ["imsi-001010000000001"],
      "excep": {"excepId": "SUSPICION_OF_DDOS_ATTACK"}, "confidence": 80}]}]}]
```

A finding with a confidence below 50 is left out. `UNEXPECTED_RADIO_LINK_FAILURES` and `PING_PONG_ACROSS_CELLS` count like a lost radio link.

#### H5: reports of the gNB (H-RAN)

A crossed limit goes to `/lab-hub/v1/ran/notificationSink` (TS 28.532):

<!-- message: ran-threshold -->
```json
{"href": "SubNetwork=lab,ManagedElement=gnb-1,GNBCUCPFunction=1,NRCellCU=1",
 "notificationId": 1, "notificationType": "notifyThresholdCrossing",
 "eventTime": "2026-12-31T15:23:39.069Z",
 "systemDN": "SubNetwork=lab,ManagedElement=gnb-1",
 "observedPerfMetricName": "RRC.ConnEstabAtt.mo-Signalling",
 "observedPerfMetricValue": 5200, "observedPerfMetricDirection": "UP",
 "thresholdValue": 3000, "monitorGranularityPeriod": 60}
```

An alarm goes to `/lab-hub/v1/ran/alarms` (TS 28.111):

<!-- message: ran-alarm -->
```json
{"href": "SubNetwork=lab,ManagedElement=gnb-1", "notificationId": 2,
 "notificationType": "notifyNewAlarm", "eventTime": "2026-12-31T15:23:39.077Z",
 "systemDN": "SubNetwork=lab,ManagedElement=gnb-1", "alarmId": "fc5f3444fa9e3e6d",
 "alarmType": "INTEGRITY_VIOLATION", "probableCause": "INDETERMINATE",
 "perceivedSeverity": "MAJOR"}
```

The certificate of the gNB must belong to its `systemDN`, and the cell in `href` must lie below it, so a gNB cannot accuse the cell of another one. The incident names the cell, and the proposal is always "investigate".

In many networks, an element manager collects these reports from the gNBs. It can send the same messages, but each gNB must then be enrolled with the certificate of that manager.

#### H6, H7, and H8: NRF and SCP

| Message | Content | Defined by |
| --- | --- | --- |
| H6 `POST /oauth2/token` | Form: `grant_type`, `nfInstanceId`, `nfType`, `targetNfType`, `scope`, `targetSnssaiList`, `targetNfInstanceId` | TS 29.510 |
| H7 `PUT` or `DELETE /lab-isolation/v1/functions/{id}` | The address names the function. The NRF then gives it no token and does not show it to others | This project |
| NRF to other functions, `/lab-callback/v1/nf-status` | Says that a function is isolated | This project |
| H8 `POST /lab-signaling/v1/windows` | Answer: for each function its requests, refusals, and unusual calls | This project |

#### H9, H11, and the people: the Hub's own service

HTTP/1.1 with JSON. The certificate names the caller and its role, so no request says who sent it.

| Role | Request | Content |
| --- | --- | --- |
| Device (H9) | `/v1/admit`, `/v1/nonce` | Empty. Answer: `nonce` |
| | `/v1/evidence` | `nonce`, `attestation`, `slice` |
| | `/v1/connect` | `agent`, `grant`, `network` |
| | `/v1/state` | Empty. Answer: `state`, `agents_allowed`, `agents` with the address ranges that each may reach |
| Monitor | `/v1/assessment` | `device_id`, `trust_score`, `risk_score` |
| | `/v1/function/assessment` | `instance_id`, `trust_score`, `risk_score` |
| Network | `/v1/path` | `device_id`, `sequence`, `reported_at`, `rat_type`, `base_station`, `ciphering`, `integrity`, `key_source`, `protected_links`, `satellite_link` |
| | `/v1/voice/counters` | `flow_id`, `seconds`, packets and bytes up and down |
| | `/v1/voice/moved` | `supi`, `access`, `address` |
| P-CSCF (H11) | `/v1/voice/register` | `supi`, `address`, `numbers`, `lasts_s`, `protected` |
| | `/v1/voice/deregister` | `supi` |
| | `/v1/voice/call` | `call_id`, `address`, `shown`, `called`, `emergency` |
| | `/v1/voice/flow` | `call_id`, `media`, `remote`, `bps` |
| | `/v1/voice/answered`, `/v1/voice/end`, `/v1/voice/late` | `call_id` |
| Translator | `/v1/agent/request` | `request`, `grant` |
| Operator | `/v1/agent/reviews`, `/v1/agent/approve`, `/v1/agent/reject` | `reference` |
| | `/v1/incidents`, `/v1/incident/decide` | `incident_id`, `action`, `grant` |
| | `/v1/release`, `/v1/block`, `/v1/function/isolate`, `/v1/function/release` | The device or the function |

#### H10: the gate of the AI domain in C++

| From, to | Message | Content |
| --- | --- | --- |
| Translator to gate | `POST /lab-ai/v1/requests` | `request`, signed by the agent, and `grant`. Answer: `outcome`, `reference`, perhaps `result` |
| Hub to gate | `PUT /lab-ai/v1/state`, each second | `number`, `lease_s`, `cleared`, `agent_devices`, `agents` with public keys, `present`, `revoked`. Answer: `sent_back` |
| Hub to gate | `GET /lab-ai/v1/reviews` | Answer: what waits for a person |
| Hub to gate | `POST /lab-ai/v1/reviews/{ref}/approve` or `/reject` | `operator` |
| Hub to gate | `POST /lab-ai/v1/agents/stop` or `/lab-ai/v1/agents/resume` | `agent`, `operator` |
| Access function to gate | `POST /lab-ps/v1/connections` | `device`, `agent`, `grant`, `network` |
| Access function to gate | `POST /lab-ps/v1/agents` | `device`. Answer: `agents` with the address ranges that each may reach |
| Gate to core | `PUT /lab-core/v1/changes/{ref}` | `agent`, `action`, `target`, `parameters`, `endsAt` |
| Gate to core | `DELETE /lab-core/v1/changes/{ref}`, or all at the start | Empty |
| Gate to core | `POST /lab-core/v1/readings` | `agent`, `action`, `target`, `parameters` |

### Each network element and the Hub

| Element | Sends to the Hub | Gets from the Hub |
| --- | --- | --- |
| UE | Evidence (H9). EAP through AMF and NSSAAF | Nonce, state. EAP. The end of its slice, through the AMF |
| gNB | Crossed limits and alarms (H5) | Nothing directly. The AMF tells it over N2 which session ends |
| AMF | Registration, lost links, repeated registrations (H2) | Subscription. Withdrawals through the NSSAAF |
| SMF | New sessions (H3) | Subscription |
| UPF | Nothing directly. A traffic counter, as the role "network" | Nothing. The SMF removes its rules over N4 |
| NWDAF | Findings (H4) | Subscription |
| NSSAAF | Access-Requests (H1) | Accept, reject, and withdrawals (H1) |
| NRF | Tokens (H6) | Isolation of a function (H7) |
| SCP | Counts of calls (H8) | Nothing |
| P-CSCF | Registrations and calls (H11) | Allowed or not, and the QoS of a flow |
| UDM | Nothing. It tells the NSSAAF which AMF serves a device | Nothing |
| AUSF, PCF, CHF, UDR, NEF, NSSF, NSACF, 5G-EIR, SMSF, SEPP | Nothing | Nothing. They can be isolated like any function (H7) |

### Where this runs in the Hub

One Hub is one `HubService` with its parts. `CoreSignaling` joins it to the network of the operator, and runs beside it:

| Task of `CoreSignaling` | Interface | What it calls in the Hub |
| --- | --- | --- |
| HTTP/2 server for events | H2, H3, H4, H5 | `HubService.withdraw` for a device that left. The incident agent for every sign |
| One subscription for each AMF, SMF, and NWDAF, kept alive in a thread of its own | H2, H3, H4, H6 | - |
| RADIUS server for slice authentication | H1, to the Hub | `SliceAuthenticator`, which asks whether the device is cleared |
| Withdrawals, repeated until they are confirmed | H1, from the Hub | `AaaSlices`, which `QuarantineController` uses too |

When `HubService.withdraw` takes the clearance of a device, its calls and the changes of its AI agents end in the same step. A person sees the signs under `/v1/incidents`, and can block the device there.

A Hub that hears nothing cannot tell a quiet network from a broken one. So the Hub writes the audit event `core_signaling` with `lost` when a function does not answer, and `restored` when it does again. It notices this when it renews a subscription, which is after 300 s at most.

`ConnectedHub` is both together. It tells an operator under `/v1/signaling` which functions are silent. With [several Hubs](several-hubs.md), only the active one talks to the core: it opens both addresses when it takes over, and closes them when it steps down. The NSSAAF must know the addresses of all Hubs, which is a setting of the operator.

### If a message is lost or wrong

| Case | What happens |
| --- | --- |
| The NSSAAF does not confirm a withdrawal | The Hub notes it, and tries again each second until it is confirmed. The device cannot be cleared before that |
| The Hub is silent during slice authentication | The AMF gets 504, nothing is allowed, and the device can ask again |
| The Hub is silent for longer | A slice that was given stays, because 3GPP has no time limit for it. The [slice watchdog](hub-outage-security.md) ends it, if it is used |
| The audit log cannot be written | No "accept" is sent. The AMF gets 503 for an event, and sends it again |
| A notification arrives twice | It counts once, by the number of the gNB. For AMF, SMF, and NWDAF the action is the same the second time |
| A notification is old or from the future | Older than one hour: no effect. More than 60 s ahead: refused |
| A function was restarted and forgot the subscription | The Hub subscribes again after 300 s at most |
| An unknown sender, or a known one with a wrong correlation id | Refused with 403 or 404, and 403 is recorded |

### How far this follows 3GPP

This table compares the project with the security standard TS 33.501, Release 18. **Following a clause in a lab is not the same as being compliant.** Compliance needs a product, a test after the 3GPP security assurance specifications, and a real network. This project has none of them.

| TS 33.501 | What it asks for | State here |
| --- | --- | --- |
| 5.2, 6.4 | NAS encryption and integrity in UE and AMF | **Missing.** Only the algorithms 128-NEA2 and 128-NIA2 exist, in the packet simulation |
| 5.3, 6.5, 6.6 | RRC and user data protection in the gNB | **Missing.** The Hub refuses a path report without integrity, and the [simulation](ota-bit-flip-simulation-design.md) shows why |
| 5.13 | The NSSAAF brings requests to the right AAA server, and translates its messages | **Built as a lab model,** for RADIUS |
| 6.1 | Primary authentication | **Missing.** The free5GC test uses its AUSF. The link between authentication and registration in the UDM (6.1.4) is built |
| 9.2, 9.3, 9.4, 9.9 | IPsec or DTLS on N2, N3, Xn, and N4 | **Missing.** A task of the operator. The Hub reads from a path report which links are protected |
| 13.1 | TLS between core functions | **Built:** TLS 1.3 with certificates on both sides |
| 13.2 | Protection between networks (N32) | **Partly.** The checks for a SEPP exist, the N32 protocol does not |
| 13.3 | Authentication between functions, also through a proxy (13.3.8) | **Built** |
| 13.4 | OAuth 2.0 tokens for each service | **Built** |
| 16.3 | Slice authentication with EAP | **Built,** with EAP-TLS between a lab device, AMF, NSSAAF, and the Hub |
| 16.4 | Re-authentication started by the AAA server | **Missing.** RADIUS has no message for it in this release |
| 16.5 | Withdrawal by the AAA server | **Built** |

And the parts about **AI**:

| Source | What it asks for | State here |
| --- | --- | --- |
| TS 33.501 annex X.10 | An AI model is shared between vendors only with a token that names the analytics and the vendor, and is stored encrypted | **Missing.** The one model of this project is checked by its hash |
| TS 33.501 annex X.9 | A token for each member of a federated learning group | **Missing.** There is no federated learning |
| TS 29.520 | Analytics of the NWDAF about abnormal behaviour | **Built** on the Hub's side (H4). The lab NWDAF does not analyse anything |
| No 3GPP standard in Release 18 | A check of what an **AI agent** may change in the network | **Built as a proposal:** grants, the gate, limits, and a person for great impact. Its messages belong to this project |

### What the signaling does not cover

- **The device side of the radio and N2** are models. No RRC or NGAP message is encoded, and there is no radio.
- **The protection of NAS** is not built, nor the registration around slice authentication.
- **Diameter** is the other protocol that TS 29.561 allows for H1. Only RADIUS is built. An AAA proxy between networks, and with it roaming, is missing.
- **Re-authentication started by the Hub** needs Diameter in this release. The Hub withdraws the slice instead.
- **The address of the Hub in a notification** and the addresses that start with `/lab-` belong to this project. 3GPP leaves them to the consumer, or has no such service.
- **No commercial core or gNB** has been connected. The [free5GC test](zero-trust-sba.md) covers the NRF only.

## AI agents in detail

"Agent" means several different things here. Those that act for an owner are controlled. The others control them, watch the network, or prepare a decision. None of them uses a language model. The [guide to the agents](../guides/ai-agents.md) shows how to run them.

![Every agent, its category, and what they exchange](../diagrams/agents.svg)

### Every agent: input, output, and limits

| Agent or guard | Gets | Gives | Limits |
| --- | --- | --- | --- |
| **Agent on a device** | A grant that is valid for at most five minutes, and its owner's task | A connection request, or a signed request to the network | Nothing without a cleared device. Only its own device |
| **Agent at an edge site** | A grant | A signed request | Only devices that the network sees at this site now |
| `BootstrapAgent` | Code of an agent, the Hub's answer to "am I cleared?" | Starts the agent, opens or locks the sockets of the device | Only code whose SHA-256 is approved. Asks about once a second, and locks when there is no answer |
| `PsDomainGateway` | Device, agent, grant, network | Allow or a reason | Trusts nothing that the device checked itself |
| `AiDomainGate` | A signed request through the translator | Allow, deny, or review | All checks in the diagram below. Trusts nobody in the AI domain |
| `QuarantineController` | Evidence, scores, decisions of a person | The state of a device: quarantined, production, blocked | Starts every device in quarantine. Three failures block it |
| `TrustMonitor` | Telemetry of a device | Trust and risk, 0 to 1 | Scores only. The device cannot send its own |
| `LocalInferenceAgent` | Events of one network function | Findings against a learned baseline | Never acts |
| `NetworkAnalysisAgent` | Findings of several functions, 300 s | Whether at least two agree | Never acts |
| `SlowAttemptDetector` | Counts of forbidden calls over a long time | A sign when they add up | Never acts |
| `IncidentAgent` | Signs of all sources, 15 minutes | Incidents with a proposal | 1,000 open incidents, 100 signs each. One source alone is never enough for a block |
| `IntentCoordinatorAgent` | A question, with a grant | A plan of four steps that only read | The plan can never be executed |
| `PlacementPolicy` | Deadline, compute, freshness | At the function or in the AI subsystem | At the function only if every condition holds |
| `CapabilityTranslatorAgent` | A step of a plan | A request for one metric, between 1 s and 24 h | Knows one action: `telemetry.query` |
| `InvestigationAgent` | A question, with a grant | The findings, after the output check | Runs the five above in a fixed order |
| `AgentRegistry` | Signed descriptions of agents | Which agent has a capability | 1,000 agents. A description gives no right |
| `GrantAuthority` | A request for rights | A signed grant | At most 300 s, passed on at most five times, each time with fewer rights |
| `GovernanceAgent` | Who asks for what | Allow or deny | Denies what no rule allows |
| `Guardrails` | Each request, refusal, and output | Stops an agent | 30 requests a minute; 5 refusals in 10 minutes stop it until a person decides |

The repository also has agents that check the repository itself, such as `SecretScanAgent`. They never see a network.

### An agent asks the network for a change

![Messages between agent, translator, gate, Hub, core, and a person](../diagrams/seq-ai-request.svg)

Every check, in the order of the code. The words in red are the reasons in the audit log. The agent learns only "deny":

![All checks of the gate in order](../diagrams/act-ai-request.svg)

The gate exists twice, in [Python](../../src/security_hub/hub/ai_domain/gate.py) and in [C++](../../native/src/gate.cpp). A test sends 700 random requests to both and compares each answer.

### The life of a device

![What the Hub does with a device, with every way back to quarantine](../diagrams/act-device.svg)

### From a sign to a decision

![Signs from all sources, the incident agent, and the decision of a person](../diagrams/act-incident.svg)

**An agent proposes, a person decides.** The reactions without a person only take access away: a lost clearance, a stopped agent, the end of a change, and the isolation of a function type that the operator has listed.

## Zero-trust and adaptive security access

Every access request is evaluated using verified identity, device posture, requested resource, service purpose, and current risk. Grant only the minimum necessary scope and duration. Reassess access when posture, identity assurance, or threat context changes.

The Hub should fail securely for new or elevated access when required identity or policy checks cannot be completed. Existing mission-critical sessions must follow a pre-approved, narrowly scoped degraded-access mode when defined by policy.

### Zero Trust Network Access (ZTNA)

ZTNA helps protect against malicious actors abusing third-party applications by providing contractors and IT users isolated, least-privilege access to approved resources from anywhere through a client or policy-enforcing router. In a 5G Core environment, use it for Security Hub and telecom operations, management, and support paths—not as a replacement for 3GPP subscriber authentication, SBI protection, or user-plane security. Pair ZTNA with PKI, MFA, PAM, segmentation, least privilege, SIEM, and audit logging for administration and support.

## ZTA layout for 5G Core Network

**Access decision:** how a user and device are verified before the enforcement point grants a session.

```mermaid
flowchart TB
    accTitle: ZTA access decision
    User(["Operator / contractor"])
    Client["ZTNA client<br/>(managed device)"]
    Identity["Identity and device trust<br/>PKI • MFA • posture / attestation"]
    Hub["Security Hub<br/>Risk • posture • audit input"]
    PDP["Policy Decision Point<br/>(PDP)"]
    PEP["Policy Enforcement Point<br/>(PEP)<br/>ZTNA gateway / admin proxy"]

    User -->|"Admin / support request"| Client
    Client -->|"Verify identity<br/>and device"| Identity
    Identity -->|"Signed claims /<br/>posture"| PDP
    Hub -->|"Risk and audit<br/>context"| PDP
    PDP -->|"Scoped allow /<br/>deny decision"| PEP
    Client -->|"Protected<br/>management session"| PEP
```

**Management access and user data:** approved access reaches the core only through the management plane, on a separate path from user data. The whole 5G Core boundary runs on cloud / virtualization infrastructure.

```mermaid
%%{init: {"layout": "dagre"}}%%
flowchart TB
    accTitle: ZTA management access and the separate user-data path
    PEP["Policy Enforcement Point<br/>(PEP)<br/>ZTNA gateway / admin proxy"]

    subgraph Management["#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;#emsp;Management plane"]
        PAM["PAM / bastion"]
        Ops["Operations consoles<br/>and admin APIs"]
    end

    subgraph RANBoundary["RAN trust boundary"]
        UE(["UE"])
        RAN["gNB"]
    end

    subgraph Core["5G Core trust boundary"]
        subgraph Managed["Managed functions"]
            ControlNFs["AMF • SMF • PCF"]
            IdentityNFs["AUSF • UDM / UDR<br/>• NRF"]
            NEF["NEF"]
        end
        UPF["UPF<br/>User-data path remains<br/>separate: ZTA / ZTNA<br/>is not inline here."]
    end

    DN(("Data<br/>network"))

    PEP -->|"Enforce approved access"| PAM
    PAM -->|"Privileged operations"| Ops
    Ops -.->|"Management<br/>interfaces"| Managed
    UE -->|"Radio access"| RAN
    RAN -->|"User-plane traffic"| UPF
    UPF -->|"User data"| DN
```

ZTA, with ZTNA as an access implementation, governs administrative and support access to 5G Core resources using identity, device trust, risk, and least-privilege policy. It complements—but does not replace—3GPP subscriber authentication or user-plane protections, and must not be inserted inline on user-data paths.

## Cyberphysical security for AI/ML-enabled telecom

Cyberphysical security protects the combined digital and physical system: sensing, computation, communication, and control that affect real-world network equipment and services. In this proposal, that includes AI-supported operational workflows, automated control loops, and fielded infrastructure.

### What is needed

- **Governance and accountability:** maintain an inventory of cyberphysical assets, owners, dependencies, safety and service criticality, and approved operating limits. Define who may approve, deploy, and override automated actions.
- **Secure architecture and boundaries:** map control, management, user, and safety-relevant paths across UE, RAN, core, edge/cloud, and supplier systems. Segment these domains, minimize exposed interfaces, and constrain administrative reach.
- **Identity and trust:** use unique, lifecycle-managed identities for devices, network functions, workloads, models, agents, and operators. Authenticate and authorize every interaction with least privilege.
- **Telemetry and observability:** correlate authorized network, system, radio, physical-condition, model, and agent-action telemetry with reliable time and asset context. Protect logs against tampering and preserve chain of custody.
- **Safety, resilience, and response:** define safe operating envelopes, human oversight and emergency stop/override paths, bounded actions, and pre-approved fallback behavior. Prepare coordinated cyber and physical incident response.

### Main challenges

- **AI/ML Ops and autonomy:** models can drift, be poisoned, or behave unexpectedly under changing conditions. Automated pipelines and agents increase the speed, scale, and reach of changes, while opaque decisions reduce explainability.
- **Mixed vendors and legacy systems:** equipment, interfaces, update practices, assurance evidence, and telemetry vary across suppliers and generations. Some fielded devices have limited cryptographic capability or weak remote management controls.
- **Physical-layer dependencies:** radio propagation, spectrum conditions, antennas, synchronization, power, backhaul, and site access affect service behavior. Physical faults and environmental changes can look like cyber issues, and vice versa.
- **Mission-critical consequences:** outages or unsafe changes can affect emergency communications and public safety. Availability and rapid recovery must be balanced with authentication, containment, and evidence preservation.
- **Operational complexity:** distributed edge sites, shared infrastructure, real-time constraints, data quality, and dependence on identity, time, telemetry, and model services complicate consistent control.

### Framework design

Use layered controls and defense in depth from physical sites and radio access through transport, core, edge/cloud, AI/ML pipelines, management, and operations. Apply zero trust to users, devices, workloads, models, agents, and vendors.

Constrain automation with narrowly scoped, time-limited permissions, action allowlists and rate limits, policy checks, independent safety constraints, and human approval for high-impact changes. Separate training, validation, deployment, and operational control.

Continuously monitor system and physical-layer indicators, compare observed behavior with approved baselines and safety limits, and investigate anomalies using correlated evidence. Prepare tested safe-mode and recovery procedures for critical services.

### High-level attack and failure categories

The following categories support threat modeling and defensive planning; they are not an exhaustive list or operational instructions.

| Category | Examples and potential effects |
| --- | --- |
| Radio and physical-layer interference | Jamming or harmful interference, spoofed or manipulated signals, positioning/timing deception, and exploitation of weak or misconfigured radio parameters can affect availability and trust. |
| Physical infrastructure and environment | Unauthorized site or equipment access, tampering with antennas/cabling, power or cooling disruption, environmental damage, and compromise of exposed edge equipment can create outage or safety impact. |
| RAN, transport, and control signaling | Malformed or abusive signaling, protocol or configuration weaknesses, routing/backhaul disruption, and manipulation of control-plane information can cause service degradation or unauthorized access. |
| Sensors, telemetry, and data integrity | Forged, replayed, missing, delayed, or biased measurements and logs can conceal faults, trigger incorrect controls, or contaminate operational and training data. |
| AI/ML pipeline and model | Training-data poisoning, model tampering or substitution, adversarial inputs, extraction or leakage, drift, and compromised dependencies can produce unsafe or misleading decisions. |
| Agents, APIs, and automation | Compromised agent identities, excessive tool permissions, prompt or context manipulation, unauthorized API actions, and unsafe feedback loops can turn a limited compromise into broader control loss. |
| Identity, software, and supply chain | Stolen credentials, weak key lifecycle, compromised updates or build systems, counterfeit or altered components, and unverified model/software provenance can undermine trust across the stack. |
| Availability, safety, and recovery | Denial of service, cascading failures, resource exhaustion, destructive changes, and attacks on backup, failover, or recovery dependencies can interrupt mission-critical services. |

## TCC and mission-critical operation or communications

For TCC deployments and other mission-critical services, include the operational threat model, service criticality, users, and safety constraints in policy and risk decisions. Preserve availability through layered detection, graceful degradation, fail-safe defaults, and tested recovery.

Prioritize essential communications under congestion, isolate faults and compromised components, and maintain a secure fallback mode with explicit limits and expiry. Test loss of connectivity to critical dependencies and verify emergency procedures.

## Standards and assurance crosswalk

| Framework | Design application | Assurance evidence |
| --- | --- | --- |
| 3GPP, especially TS 33.501 | Use the 5G system security architecture and procedures as the baseline for subscriber authentication, key handling, and protection of 5G interfaces. | Architecture and implementation mapping, test results, conformance evidence. |
| GSMA, including NESAS and the GSMA 5G security guidance | Apply network-equipment lifecycle assurance and telecom-specific security guidance to procurement, supplier evaluation, and operation. | Supplier assurance records, vulnerability handling process, control validation. |
| ETSI | Apply relevant telecom and NFV security specifications to virtualized network functions, cloud infrastructure, and management interfaces. | Hardening baselines, isolation tests, vulnerability scan reports. |
| NIST CSF 2.0, SP 800-207, and applicable SP 800-53 controls | Organize governance and risk outcomes, implement zero-trust access decisions, and select/test technical and operational controls. | Control register, risk treatment plan, identity and logging evidence. |
| ISO/IEC 27001:2022 | Operate the framework within a scoped information security management system, including risk treatment and continual improvement. | Defined ISMS scope, risk-treatment records, audit artifacts, corrective actions. |

This is a practical mapping, not a statement that the frameworks are interchangeable. Maintain a deployment-specific control register with the exact standard edition and clause/control, implementation status, and evidence.

## Validation and lifecycle management

Before deployment, threat-model each service and trust boundary; verify __cryptographic identity__ and authorization paths; test segmentation and micro-segmentation (traditional network segmentation combined with fine-grained workload separation) and failover; and confirm that monitoring, incident response, and recovery are exercised regularly.

## 5G control- and user-plane vulnerability review

This section consolidates the attached survey, *Investigating Security Vulnerabilities in 5G Control and User Planes: Attack Patterns and Protection Strategies*, as an additional threat-modeling reference.

### Scope, contribution, and analytical position

The paper is a vulnerability-prioritized survey of 5G Standalone (SA) control-plane, user-plane, and cross-plane weaknesses. Its contribution is to map reported threats to 5G network functions and interfaces rather than to propose a single defense architecture.

### Review protocol and architecture map

The authors describe a PRISMA-aligned literature review covering 2020–2025. They searched IEEE Xplore, ACM Digital Library, SpringerLink, Google Scholar, NVD/CVE records, GSMA material, 3GPP security documents, and related sources.

The paper classifies exposure by the primary affected domain:

- **Control plane:** UE/gNB signaling and N1/N2, AMF/SMF/AUSF/UDM/PCF, service-based interfaces (SBI), and SMF–UPF session control over N4/PFCP.
- **User plane:** UPF forwarding, GTP-U tunnels such as N3/N9, and traffic crossing slice boundaries.
- **Cross-plane and shared infrastructure:** slice isolation, shared-resource contention and side channels, common data repositories, virtualization/orchestration, and radio/spectrum conditions that affect both planes.

The following diagrams separate the concern areas so they remain easy to read in GitHub’s renderer.

#### Diagram 5. 5G reference architecture with representative attack boundaries

**Reference architecture:** the functions and the interfaces between them.

```mermaid
flowchart TB
    accTitle: Diagram 5a. 5G reference architecture
    UE["UE"]
    RAN["RAN / NG-RAN"]
    AMF["AMF"]
    SMF["SMF"]
    UPF["UPF"]
    DN["Data network"]
    UDM["UDM"]
    UDR["UDR"]

    UE <-->|"Uu / radio"| RAN
    UE -.->|"N1 / NAS"| AMF
    RAN <-->|"N2 / NGAP"| AMF
    RAN <-->|"N3 / GTP-U"| UPF
    AMF <-->|"N11"| SMF
    AMF <-->|"N8"| UDM
    SMF <-->|"N10"| UDM
    UDM <-->|"N35"| UDR
    SMF <-->|"N4 / PFCP"| UPF
    UPF <-->|"N6"| DN
```

**Attack boundaries:** dotted arrows show where each threat applies, including the CNF runtime dependencies of AMF and UPF.

```mermaid
flowchart LR
    accTitle: Diagram 5b. Representative attack boundaries
    RAN["RAN / NG-RAN"]
    AMF["AMF"]
    SMF["SMF"]
    UPF["UPF"]
    UDR["UDR"]
    CNF["CNF runtime"]

    RuntimeThreat["Runtime / supply chain"] -.-> CNF
    CNF -.->|"isolation /<br/>supply chain"| AMF
    CNF -.->|"isolation /<br/>supply chain"| UPF
    RadioThreat["Radio / jamming"] -.-> RAN
    SliceThreat["Slice / contention"] -.-> RAN
    SliceThreat -.-> UPF
    SignalThreat["Signaling / floods"] -.-> AMF
    PFCPThreat["PFCP abuse"] -.-> SMF
    APIThreat["API / exposure"] -.-> UDR
    UserThreat["User-plane attack"] -.-> UPF
```

This diagram keeps each boundary distinct:

- radio and NG-RAN
- control-plane signaling
- user-plane forwarding
- cloud-native/runtime dependencies
- slice-sharing effects

### Vulnerability classes and defensive priorities

| Area | Vulnerability patterns highlighted in the survey | Security Hub and operator focus |
| --- | --- | --- |
| Container and orchestration security | Untrusted or altered images, supply-chain compromise, excessive container privileges, runtime escapes, and exposed orchestration credentials can break workload isolation. | Enforce signed images, admission controls, least privilege, runtime detection, and secret protection. |
| Control-plane denial of service | NGAP signaling floods and registration/paging storms can consume AMF/UDM capacity; signaling may be costly to process even when rejected. | Apply signaling validation, rate limiting, prioritization, and capacity protection. |
| User-plane denial of service and visibility | GTP-U echo amplification can turn a compromised network element into a traffic amplifier; limited internal user-plane visibility can delay detection of attacks. | Monitor user-plane behavior, detect anomalies, and limit amplification paths. |
| PFCP / N4 | Association flooding or weak peer/node validation can exhaust SMF state or enable unauthorized association and forwarding-rule changes, bridging control decisions to user-plane impact. | Authenticate peers, validate state transitions, and protect PFCP sessions. |
| MitM and access paths | The survey discusses constrained exposure during initial registration before security activation, radio-access impersonation scenarios, and compromised untrusted non-3GPP access. | Use strong authentication, protected transport, and boundary controls. |
| Synchronization, jamming, and spoofing | SSB interference/jamming can disrupt synchronization and availability; spoofed or manipulated signals and physical tampering can mislead devices or impair access. | Combine radio monitoring, physical protection, and fallback procedures. |
| Spectrum slicing and isolation | Unauthorized spectrum use or inter-slice interference can degrade slice QoS; logical slices sharing RAN, backhaul, or compute may leak information through contention. | Enforce isolation, monitor contention, and validate slice policy. |
| Control-plane APIs and identity | Weak SBI/API authorization or input handling can expose NF services and common data. Control-plane identifier exposure (for example, IMEI/PEI or 5G-GUTI) can enable tracking or correlation. | Harden APIs, minimize identity exposure, and centralize authorization. |
| AKA and software-defined networking | The paper discusses literature claims about replay/session-confusion or integrity assumptions in AKA and notes software-defined control as an expanded programmability risk. | Validate implementations, monitor control logic, and protect trusted inputs. |

The mapping is useful for Security Hub telemetry and risk correlation: associate an alert with its NF, interface, plane, slice, asset owner, and evidence confidence. Keep enforcement at the relevant control point rather than inserting the Hub into data paths.

### Criticality scoring and risk prioritization

The paper describes a semi-quantitative score combining exploit probability, impact, real-world likelihood, and CVSS-derived severity, with inputs normalized to a 0–1 scale. Its narrative formula is useful as a prioritization aid, but it should be adapted to local architecture and mission context.

The survey’s overall prioritization is still useful qualitatively:

1. **Urgent assessment:** control-plane signaling/registration floods and container-runtime or orchestration compromise, because they can affect core availability or cross NF isolation.
2. **High-impact follow-up:** PFCP association abuse, GTP-U amplification and user-plane interception, access-path MitM, AKA implementation assumptions, and inter-slice interference/isolation.
3. **Context-dependent monitoring:** SSB jamming/spoofing and control-plane identifier exposure, whose impact depends on radio conditions, exposure, and service context.

Operators should independently score each threat using local exposure, exploit evidence, service/safety impact, existing controls, and recovery capability. Priorities must reflect actual architecture, not only literature frequency.

### Mitigation synthesis and implications for the Security Hub

The paper’s mitigation taxonomy spans identity/data protection, secure architecture, continuous monitoring and threat intelligence, personnel awareness, governance and collaboration, supply-chain controls, and post-incident learning.

- Give first attention to NF signaling overload protections, container/runtime isolation and provenance, authenticated N4/PFCP peers, and user-plane DDoS visibility.
- Harden SBI and exposed APIs with NF identity, least-privilege authorization, input validation, rate limits, and auditable policy changes; protect subscriber data and identifiers through minimization and logging controls.
- Continuously correlate control-plane events, UPF telemetry, slice/resource behavior, software inventory, and infrastructure findings, while preserving privacy and separating operational control from monitoring outputs.
- Test mitigations for performance and availability effects—including processing, latency, resource use, and guard-band costs—and define safe fallback behavior for mission-critical services.
- Track each finding to a specific asset/interface, evidence source, control owner, remediation, and retest. Distinguish a standards gap from a deployment/configuration gap; standards coverage does not eliminate the need for implementation assurance.

The survey concludes that control-plane signaling and virtualized infrastructure dominate its immediate concern, while user-plane monitoring and practical slice isolation remain under-addressed. It identifies a need for more work on AI/ML-assisted detection, dynamic adaptation, and broader validation under realistic network conditions.

## References

This design considers:

- **International standards:** 3GPP, GSMA, ETSI, NIST, and ISO/IEC 27001.
- **Best practices:** defense in depth, zero trust architecture, adaptive security mechanisms, cryptographic signatures, trusted boundaries, and hardening of network elements, for example with a Minimum Baseline Security Standard (MBSS) for telecom configuration.
- **Organizational security policies** of the operator.

Further reading:

- https://www.itbrew.com/topic/cybersecurity

## Disclaimer
*All opinions are my own. Some content was generated with AI assistance.*
  
