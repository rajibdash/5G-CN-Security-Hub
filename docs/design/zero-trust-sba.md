# Zero Trust for the Service-Based Architecture

This document covers trust between the network functions (NFs) of a 5G core: who may call which service, how each request is checked, and how a compromised function is cut off. It is the counterpart of [Defense in depth](defense-in-depth.md), which covers devices and AI agents.

**What exists:**

- The [decisions](../../src/security_hub/hub/network_functions/sba.py) of an NRF, a service producer, an edge proxy, and the Hub, with a [demo](../../examples/demos/run_zero_trust_sba_demo.py) and [tests](../../tests/hub/network_functions/test_sba.py).
- A [check of single subscribers](../../src/security_hub/hub/network_functions/subscribers.py): which function may read or take over which one, with [tests](../../tests/hub/network_functions/test_subscribers.py).
- The NRF, the [UDM](../../src/security_hub/hub/network_functions/udm_service.py), and the proxy as [services](../../src/security_hub/hub/network_functions/sba_service.py) over [HTTP/2 and mutual TLS](../../src/security_hub/hub/network_functions/http2.py), with [tests](../../tests/hub/network_functions/test_sba_service.py) over real connections.
- [Signed web tokens](../../src/security_hub/hub/network_functions/jws.py) and [certificates of network functions](../../src/security_hub/hub/network_functions/nf_certificates.py) in the form that 3GPP specifies.
- A [proxy that watches signaling](../../src/security_hub/hub/network_functions/sba_proxy.py), limits each function's rate, and reports unusual behavior to the Hub.
- An [eBPF/XDP filter](../../bpf/sba_segments.bpf.c) that lets network functions communicate only in allowed pairs, and its [controller](../../src/security_hub/hub/network_functions/segment_filter.py). It was [tested](../../bpf/test_segments.py) in a Linux kernel.
- A [benchmark](../../scripts/measure/measure_sba.py) of latency against security over real HTTP/2 and TLS 1.3 connections ([section 9](#9-measured-latency-and-security)).

The network functions, the traffic, and the attacks are synthetic, with one exception: the AUSF of the open-source core free5GC was connected ([section 12](#12-test-with-an-open-source-5g-core)). The [status page](../project/status.md) tracks the rest as item N16.

## 1. Short answer

- **3GPP already supplies most of the building blocks:** mutual TLS, OAuth 2.0 tokens from the NRF, and edge proxies between networks. An operator can still run with weaker settings, for example without TLS inside a network that it protects by other means.
- **What the standard does not do** is let observed behavior change a decision. TR 33.894 finds that access control looks at identity and credentials, not at security monitoring.
- **The Hub fills that gap as an advisor.** It judges network functions, and the NRF and the producers enforce. It stays outside the signaling path, so the core keeps working when the Hub is down.
- **Nothing is isolated automatically by default.** The operator names the NF types for which the Hub may act alone. Even then, it isolates one function at a time and never the last one of a type.
- **Many requests alone never lead to an isolation.** In the simulation, a harmless wave of registrations looked the same as an attack.
- **The checks cost time:** 0.6 ms for each request in this Python version, and 2.5 ms with the watching proxy. The eBPF filter added 0.6 to 3.3 µs to a round trip.
- **Tokens cannot be revoked** in TS 33.501. After an isolation, access ends at once at a producer that hears of it, and otherwise when the token expires.

## 2. Architecture

```mermaid
flowchart TB
    accTitle: Zero trust between network functions
    SCP -.->|"behavior in each window"| Hub
    Operator(["Operator"]) -->|"isolate, release"| Hub
    Hub["Security Hub<br/>decision point"] -.->|"isolate, release"| NRF
    Profiles["Operator's NF profiles<br/>slices, services, consumers"] --> NRF
    subgraph Core["5G core: service-based interfaces"]
        NRF["NRF<br/>registration, discovery, tokens<br/>enforcement point"]
        Consumer["Consumer NF<br/>for example AMF"]
        SCP["SCP<br/>optional proxy<br/>counts and reports"]
        Producer["Producer NF<br/>for example UDM<br/>enforcement point"]
        SEPP["SEPP<br/>edge proxy"]
    end
    Partner["Partner network<br/>its own NRF and SEPP"]
    Consumer -->|"1. asks for a token"| NRF
    Consumer ==>|"2. request and token"| Producer
    Consumer -->|"or through the proxy"| SCP
    SCP --> Producer
    NRF -.->|"isolation notice"| Producer
    NRF -.->|"allowed pairs"| Filter["eBPF/XDP filter<br/>on each NF host"]
    Filter -.->|"drops other packets"| Producer
    Partner <-->|"N32"| SEPP
    SEPP --> Producer
```

NIST SP 800-207 separates the decision from its enforcement. The roles here are:

| Role in SP 800-207 | Here | Why there |
|---|---|---|
| Policy decision point | The Hub, with the operator | It sees monitoring results that no single NF sees. TR 33.794 also places this role outside the 3GPP functions. |
| Policy enforcement point | The NRF: discovery and tokens | Every new authorization passes through it. |
| Policy enforcement point | Each producer | It handles every request, and it also stops a caller that skipped the NRF. |
| Policy enforcement point | The SEPP | Every message from a partner network passes through it. |
| Policy enforcement point | The SCP and the eBPF filter | The SCP forwards nothing for an isolated function, and the filter drops its packets. |
| Policy information | Operator's profiles, reports of the SCP, certificates | An NF must not be the source of its own rights. |

## 3. Micro-segmentation, API security, and eBPF

These three controls work at different depths. Each one covers something that the others cannot.

| Control | Question it answers | Here | Status |
|---|---|---|---|
| **API security** | Is this request, from this function, for this service and slice, allowed now? | Every check in [section 5](#5-what-each-producer-checks) | Lab |
| **Micro-segmentation** | Which functions may communicate at all? | `LabNrf.segments()` lists the allowed pairs from the same profiles that decide tokens. An isolated function disappears from the list. | Lab: the list and the filter that enforces it |
| **eBPF** | May this packet reach this function? | An XDP program drops every packet outside the allowed pairs before the network stack sees it. Another [filter](../../bpf/ps_domain_filter.bpf.c) in this repository controls AI agents on devices. | Lab: tested in Linux kernel 7.3, between network namespaces on one computer |

```mermaid
flowchart TB
    accTitle: One policy, enforced at two layers
    Policy["Operator's NF profiles"]
    Policy --> API["API layer: NRF and producer<br/>function, service, slice, token"]
    Policy --> Segment["Segment list<br/>allowed pairs of functions"]
    Segment --> Kernel["Kernel layer: XDP on the NF host<br/>drops packets outside a pair"]
    API --- Note["Only this layer sees the service and the slice,<br/>because requests are encrypted with TLS"]
```

**Identity comes first.** An IP address says where a packet comes from, not who sent it, and a container's address changes. The lower layers therefore repeat the policy. They do not replace the check of the certificate and the token.

**What the XDP filter lets through:** ARP, the two IPv6 messages that find a neighbor's network card, TCP to a service port of an allowed pair, and TCP back from that port, unless the packet tries to open a connection. It drops everything else, including UDP, fragments, tagged frames, IPv6 extension headers, and router advertisements. One list serves IPv4 and IPv6, and an IPv6 packet that poses as an allowed IPv4 address is dropped. A new list applies to connections that are already open. If its controller stops, the filter keeps the last list, so that the core goes on working. The filter needs a network that keeps a function from using another one's address.

A pair in the list means "may communicate directly". If all traffic goes through an SCP, the network policy has to allow the pairs with the SCP instead, and the API layer alone tells the consumers apart.

## 4. The request flow

### Direct communication

```mermaid
sequenceDiagram
    accTitle: Direct request with a token
    participant C as AMF (consumer)
    participant N as NRF
    participant P as UDM (producer)
    C->>N: Register over mutual TLS
    Note over N: Certificate must match the operator's profile
    C->>N: Token for UDM, service nudm-sdm, slice 1
    Note over N: Isolated? Slice served? Any producer that may serve an AMF?
    N-->>C: Token: one consumer, one service, one slice, 120 s
    C->>P: Request and token over mutual TLS
    Note over P: Checks token, caller, profile, and isolation
    P-->>C: Answer, or a refusal with a recorded reason
```

### What travels over the network

| Step | Request | Specified in |
|---|---|---|
| Register | `PUT /nnrf-nfm/v1/nf-instances/{nfInstanceId}` | TS 29.510 |
| Find producers | `GET /nnrf-disc/v1/nf-instances` | TS 29.510 |
| Get a token | `POST /oauth2/token` | TS 29.510 clause 6.3 |
| Confirm an authentication | `POST /nudm-ueau/v1/{supi}/auth-events`, from the AUSF | TS 29.503 |
| Serve a subscriber | `PUT` or `PATCH /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access`, from the AMF | TS 29.503 |
| Read data | `GET /nudm-sdm/v2/{supi}/am-data`, `.../sm-data?single-nssai=...`, and others | TS 29.503 |
| Choose the target behind the proxy | Header `3gpp-Sbi-Target-apiRoot` | TS 29.500 |
| Prove who asks behind the proxy | Header `3gpp-Sbi-Client-Credentials` | TS 29.500 clause 5.2.3.2.11 |
| Isolate or release a function | `/lab-isolation/v1/functions/{nfInstanceId}`, only for the Hub | This project |
| Tell others about it | `/lab-callback/v1/nf-status`, only from the NRF | This project, with the event names of TS 29.510 |

- **Tokens** are JSON Web Tokens signed with ES256. The producer's key decides the algorithm, so a token cannot ask for `none`. A key inside the token is refused (TS 33.210 clause 6.3.3).
- **Certificates** hold the instance id as `urn:uuid:`, the network in the host name, and the NF type as RFC 9310 specifies (TS 33.310 clause 6.1.3c). A certificate without them passes TLS but is no network function.
- **Limits** apply to connections in total and for each function, open requests, headers, bodies, cancelled requests, and time.
- **The proxy connects only to addresses that the operator listed**, and passes on only the headers that it knows.

An NF states only that it is available. Its type, slices, and services come from the operator's profile. TS 33.501 also lets an NF register its own profile. The lab is stricter, because a compromised NF could otherwise ask for more rights.

### Through a proxy (SCP)

Without more protection, the producer has to believe the proxy about who is asking. TS 33.501 says so in clause 13.3.1.2, NOTE 3: with hop-by-hop security only, the NRF cannot verify that a consumer authorized the request that an SCP sends for it.

```mermaid
sequenceDiagram
    accTitle: Request through a proxy with the consumer's own proof
    participant C as AMF (consumer)
    participant S as SCP (proxy)
    participant N as NRF
    participant P as UDM (producer)
    C->>S: Request and signed proof for NRF and UDM
    S->>N: Token request and the proof
    Note over N: Consumer = signer of the proof, not the SCP
    N-->>S: Token for the AMF
    S->>P: Request, token, and the proof
    Note over S: Subject of the proof = the function that TLS identified?
    Note over P: Signer of the proof = subject of the token?
    P-->>S: Answer
    S-->>C: Answer
```

The proof is the client credentials assertion (CCA) of clause 13.3.8. It carries the certificate of its signer. The receiver checks that certificate against the authority and its revocation list, then the signature. 3GPP leaves the use of a CCA to the operator. The lab always requires it behind a proxy.

The proxy also compares the proof with the function that TLS identified. The first version did not, and the benchmark showed the gap: a function with a stolen token and a stolen proof got through, because the producer sees only the proxy.

### From a partner network (roaming)

```mermaid
sequenceDiagram
    accTitle: Request from a partner network
    participant C as AMF (visited)
    participant V as NRF (visited)
    participant H as NRF (home)
    participant E as SEPP (home)
    participant P as UDM (home)
    C->>V: Token for the UDM of the home network
    Note over V: Checks its own AMF
    V->>H: Request, through both SEPPs
    Note over H: Partner known? May its AMFs use this service?
    H-->>C: Token with both network identities
    C->>E: Request and token over N32
    Note over E: Sender's network = network in the token?
    E->>P: Request and token
    Note over P: Checks the token and its own list of partners
```

A CCA cannot normally be used here: clause 13.3.8.1 says that the home network cannot verify it without cross-certification. The home network therefore trusts the visited network about its own functions. It limits that trust to the partners and services in the producer's profile.

## 5. What each producer checks

The checks run in this order, and the first failure ends the request. Each decision is written to the [audit log](../../src/security_hub/hub/audit/audit_log.py) before the answer leaves, and without a record there is no access.

| Check | Stops | Reason in the log | TS 33.501 |
|---|---|---|---|
| Signature of the token | A forged or changed token | `token_missing`, `token_not_authentic` | 13.4.1.1.2 |
| Issuer | A token from another NRF | `token_from_another_issuer` | 13.4.1.1.2 |
| Time | An expired token, or one from the future | `token_expired`, `token_time_not_valid` | 13.4.1.1.2 |
| Longest lifetime | A token that an NRF made too long-lived | `token_lasts_too_long` | Lab rule; local policy may use the issue time |
| Producer's network | A token for another network | `token_for_another_network` | 13.4.1.2.2 (roaming) |
| Audience | A token for another NF type or instance | `token_for_another_audience` | 13.4.1.1.2 |
| Service | Use of another service | `service_not_allowed` | 13.4.1.1.2 |
| Slice | Use in another slice | `slice_not_allowed` | 13.4.1.1.2, stricter here: every token names the slices that both sides share |
| Caller = subject | A stolen token | `token_of_another_function` | 13.4.1.1.2 |
| Proof behind a proxy | A proxy that invents a consumer | `proof_missing` and others | 13.3.8.3, optional there |
| Consumer's type in the producer's own profile | A wrong decision of the NRF, within one network | `consumer_type_not_allowed` | Lab rule |
| Isolation | A function that the Hub or an operator cut off | `function_isolated` | Not in TS 33.501; see section 6 |

### May this function touch this subscriber?

A token says "this AMF may use the subscriber data service". It does not say for which subscribers. The UDM therefore asks a second question, with the order of steps that TS 23.502 clause 4.2.2.2.2 already has:

```mermaid
sequenceDiagram
    accTitle: How an AMF gets the right to read one subscriber
    participant A as AMF
    participant S as AUSF
    participant U as UDM
    A->>S: Authenticate the subscriber
    S->>U: Authentication succeeded, in this network
    Note over U: Only the AUSF that did it may say so
    A->>U: I serve this subscriber now
    Note over U: Authenticated in the last 60 s?<br/>Not used by another AMF?
    U-->>A: Registered
    A->>U: Read access data
    Note over U: Does this AMF serve the subscriber?<br/>Does an AMF need this data?
    U-->>A: Data
```

| Attempt | Reason in the log |
|---|---|
| Read a subscriber that another AMF serves, or nobody | `subscriber_not_served` |
| Read data that the type of function does not need, for example an SMF that asks for access data | `data_not_allowed` |
| Take over a subscriber without a recent authentication, or with one that another AMF used | `reauthentication_required` |
| Register or report in the name of another function | `registration_of_another_function`, `event_of_another_function` |
| Remove the registration of another AMF | `not_the_registered_amf` |
| An SMF that asks about more than 100 new subscribers in a minute | `too_many_subscribers` |

- **From 3GPP:** the UDM keeps the result of the authentication and may refuse a registration without a recent one (TS 33.501 clauses 6.1.4.1a and 6.1.4.2). How recent is the operator's choice.
- **Added here:** only one AMF can use a confirmation, each type reads only its own data, and an SMF has a limit. An SMF reads before it registers (TS 23.502 clause 4.3.2.2.1), so the UDM cannot check that it serves the subscriber.
- **Not solved:** the UDM does not learn which AMF asked for the authentication. A compromised AMF that registers faster than the right one gets the subscriber. A compromised AUSF can confirm what never happened.
- **Left out:** a change of the AMF without a new authentication is refused, although a real network needs it for some handovers. An SMF in a visited network, subscriber names other than the IMSI, and notices to the old AMF are missing. The register is in memory, so after a restart nobody reads until subscribers are authenticated again.

### What the caller sees

The caller sees less than the log. The answers follow TS 29.500 clauses 6.7.3 and 6.7.5:

| Refused because of | Answer |
|---|---|
| No token | 401 with a `WWW-Authenticate` header |
| Invalid or expired token | 401, `error="invalid_token"` |
| Service not covered | 403, `error="insufficient_scope"` |
| Wrong audience, network, slice, or caller | 403, `ACCESS_TOKEN_CLAIM_MISMATCH` |
| Proof missing or not valid | 403, `CCA_VERIFICATION_FAILURE` |
| Token and proof of different functions | 403, `TOKEN_CCA_MISMATCH` |
| Subscriber not served, or data that the type does not need | 403 without a cause, so that it reveals nothing |
| No recent authentication | 403, `REAUTHENTICATION_REQUIRED` |
| Too many requests at the proxy, or too many subscribers for one SMF | 429, `NF_CONGESTION_RISK`, with `Retry-After` |

The NRF gives one answer, `no_authorized_producer`, for "none exists" and "you may not use it". A caller cannot learn which functions exist by asking.

## 6. When a function is compromised

```mermaid
sequenceDiagram
    accTitle: Isolating a compromised network function
    participant M as SCP
    participant H as Security Hub
    participant O as Operator
    participant N as NRF
    participant P as Producers
    M->>H: Trust 0.40 for amf-1
    Note over H: First bad report: review only
    M->>H: Trust 0.40 for amf-1
    alt The operator allows automatic isolation of AMFs, and another AMF is available
        H->>N: Isolate amf-1
    else Any other case
        H->>O: Review needed
        O->>H: Isolate amf-1
        H->>N: Isolate amf-1
    end
    N->>P: Isolation notice, also to the SCP and the filter
    Note over N: No token, no discovery, no new registration
    Note over P: Refuse amf-1 at once, even with a valid token
    O->>H: Release after repair
    H->>N: Release amf-1
    Note over N: amf-1 must register again
```

3GPP studied this in TR 33.794. Solution #10 blocks token and discovery requests at the NRF based on the operator's security function. Solution #12 isolates a function with NRF configuration and short token lifetimes. The report concludes that no normative work is needed (clause 8.2), so the interface between the Hub and an NRF is up to the operator and the vendor.

### What the proxy watches

In each window of 10 seconds, the proxy counts for each function:

| Sign | Limit | Can lead to |
|---|---|---|
| Number of requests | Learned from good windows of the same NF type | Review |
| Refused requests | Learned in the same way | Isolation, if the type is on the operator's list |
| A service that the type never used in training | None allowed | Review |

The limit is the median plus 3.5 times the spread. The spread is the scaled median absolute deviation, but at least the square root of the median, which is the spread of random arrivals. These are three of the signs that TR 33.794 clause 8.1 names: high load, failed authorization, and unexpected calls. Malformed messages and unusual TLS sessions are not covered.

### How the Hub decides

| Report | Result |
|---|---|
| Trust of 0.90 or more, risk of at most 0.30 | Keep |
| Trust from 0.72 up to 0.90, or a higher risk | Review by a person |
| Trust below 0.72, type not on the operator's list | Review by a person |
| Trust below 0.72, type on the list, first bad report | Review by a person |
| The same, second bad report in a row, another function of the type available | Isolate |
| The same, but it is the last function of its type, or another function is already isolated | Review by a person |
| Scores that are not valid numbers | Review by a person |

These limits are lab values for the operator to set (Q2). The default list of types is empty.

**Why this differs from devices.** A device that loses trust is locked at once. A network function serves many devices, so isolating the wrong one can cause the outage that an attacker wants. The Hub therefore asks for confirmation, protects the last function of a type, and leaves the rest to a person.

**How fast access ends:**

| Path | Ends |
|---|---|
| New tokens, discovery, and registration | At once at the NRF |
| Requests with an existing token, producer hears the notice | At once |
| Packets on an open connection, with the eBPF filter | At once, when the filter's list has changed |
| Requests with an existing token, notice lost | When the token expires: at most 120 s in the lab |
| Requests to a partner network | When the token expires; the partner gets no notice |

The NRF stores each isolation and reads it again before it issues the first token, so a restart does not end one. A notice that a producer does not confirm is sent again until it does. A producer or proxy that registers again after a restart hears of every isolation again.

## 7. How this maps to zero trust

The tenets are those of NIST SP 800-207 section 2.1. The third column summarizes what TR 33.894 found for the 5G core.

| Tenet | Lab model | 3GPP |
|---|---|---|
| 1. Everything is a resource | Each service of each NF is one | Any NF and its services are resources |
| 2. Secure all communication, wherever it comes from | Every connection between the services uses mutual TLS 1.3. No request is allowed because of its origin. | TLS and IPsec are available |
| 3. Access per session | One token for one consumer, service, slice, and short time | Possible with TLS sessions and OAuth 2.0 |
| 4. Dynamic policy | Trust reports can lead to an isolation | OAuth 2.0 decisions do not consider behavior or reported attacks |
| 5. Measure the security of all assets | The proxy's reports, on synthetic traffic only | No explicit standardized security monitoring in the NWDAF or another NF |
| 6. Authenticate and authorize strictly before access | NRF and producer check independently | Supported, but without monitoring results |
| 7. Collect data and improve | Every decision is in the audit log | No standard procedures for security data collection |

## 8. Threats and what stops them

| Threat | Stopped by | What remains |
|---|---|---|
| Stolen token | The caller must be the token's subject | A thief that also has the NF's private key |
| Compromised consumer | Tokens for its own services and slices, and only the subscribers that it serves; isolation | Misuse at a normal rate through its usual services is not noticed at all ([section 9](#9-measured-latency-and-security)) |
| Attacker who causes false alarms | Request rate alone never isolates, and the last function of a type stays | Whoever controls a function can cause refusals that isolate it, if the type is on the list. A wrong setting has the same effect. |
| Compromised producer | Isolation removes it from discovery and from the filter's list | Without the filter, a consumer that remembers its address can still call it |
| Compromised SCP | The consumer's signed proof | It can read and change requests, and reuse a proof until it ends: 5 s by default, 10 s at most |
| Compromised NRF | The producer's own profile limits which types it serves. Audience, lifetime, and issuer are checked. | It can issue tokens for any allowed type and hide functions. It needs the strongest protection: keys in hardware, few administrators. |
| Compromised partner network | The producer's list of partners, the SEPP's network check | It can act as any of its own functions |
| Compromised Hub | It cannot issue tokens or read requests | It can isolate functions and cause an outage, or stay silent. The NRF accepts one automatic isolation at a time, but it cannot tell a false "operator decision" from a real one. |
| Hub outage | The NRF and the producers go on with their own checks | No new isolation until the Hub is back. An operator can configure the NRF directly. |

## 9. Measured latency and security

All numbers come from one laptop (Intel Core i5-8279U, macOS, Python 3.12, OpenSSL 3.0). They show what each check costs in relation to the others. They do not predict the latency of a real core, which uses compiled code and real networks.

### Latency of a request

2,000 requests for each row, one at a time over one open HTTP/2 connection, both sides in one Python process:

| Protection | Median | 95% | Added to the median |
|---|---|---|---|
| HTTP/2 without TLS or checks | 0.51 ms | 0.70 ms | - |
| Mutual TLS only | 0.58 ms | 0.77 ms | +0.07 ms |
| Mutual TLS and token | 0.83 ms | 1.12 ms | +0.32 ms |
| All checks and audit log | 1.14 ms | 1.54 ms | +0.63 ms |
| All checks, through the watching proxy | 3.03 ms | 3.83 ms | +2.52 ms |

The setup of a connection is not included. Most of the proxy's cost is the second HTTP/2 hop and the check of the consumer's proof, which has three more signatures: its certificate, the revocation list, and the proof itself.

| One step alone, in Python | Median |
|---|---|
| Check a token (ES256) and its claims | 148 µs |
| Check a token and the consumer's proof | 732 µs |
| Check who serves the subscriber, among 100,000 | 1.3 µs |
| Create the consumer's proof | 112 µs |
| Write one audit record | 174 µs |
| Count one request in the proxy | 1 µs |
| Issue a token, with its audit record | 324 µs |
| Get a token from the NRF over HTTP/2 | 1.24 ms |

### Python and C++

The same C++ client sent the same requests to both versions, so only the server differs. Medians of 5 runs:

| Version | Median, one at a time | 99% | Requests per second, 32 at once |
|---|---|---|---|
| Python, all checks | 1.04 ms | 1.81 ms | 1,042 |
| C++, all checks | 0.25 ms | 0.53 ms | 5,237 |
| Python, through the proxy | 3.11 ms | 4.62 ms | 325 |
| C++, through the proxy | 0.75 ms | 1.26 ms | 1,465 |
| Python, a token from the NRF | 0.88 ms | 1.61 ms | 1,402 |
| C++, a token from the NRF | 0.21 ms | 0.45 ms | 6,498 |

C++ answers about four times as fast. Behind the C++ proxy stands the C++ producer, so its row shows both together. Signatures take the same time in both languages, because OpenSSL checks them; the difference comes from everything around them.

### Attacks

Each attack was sent over the network at each level. The benchmark stops with an error if an attack is refused for another reason than the expected one.

| Attack | No TLS | Mutual TLS only | Mutual TLS and token | All checks | Through the proxy |
|---|---|---|---|---|---|
| Certificate from another authority | Gets through | Stopped | Stopped | Stopped | Stopped |
| No token | Gets through | Gets through | Stopped | Stopped | Stopped |
| Changed token | Gets through | Gets through | Stopped | Stopped | Stopped |
| Expired token | Gets through | Gets through | Stopped | Stopped | Stopped |
| Stolen token, and stolen proof at the proxy | Gets through | Gets through | Stopped | Stopped | Stopped |
| Service that the token does not cover | Gets through | Gets through | Stopped | Stopped | Stopped |
| Token that the NRF issued by mistake | Gets through | Gets through | Gets through | Stopped | Stopped |
| A valid AMF reads a subscriber of another AMF | Gets through | Gets through | Gets through | Stopped | Stopped |
| A valid SMF reads data that only an AMF needs | Gets through | Gets through | Gets through | Stopped | Stopped |
| A valid AMF takes over a subscriber of another AMF | Gets through | Gets through | Gets through | Stopped | Stopped |
| **Known gap:** a valid AMF takes over a subscriber just after an authentication | Gets through | Gets through | Gets through | Gets through | Gets through |
| Isolated function with a valid token | Gets through | Gets through | Gets through | Stopped | Stopped |

The C++ versions gave the same result for all twelve. These attacks were chosen to test the checks, so 11 of 12 is not a measure of security in general.

### Detection of unusual behavior

100 simulated runs for each row, with random (Poisson) arrivals. Training used 60 windows at 20 requests per second. For these runs, the operator allowed automatic isolation of AMFs.

| Traffic | Windows sent to review | Runs that end in isolation |
|---|---|---|
| Normal | 0 of 600 | 0 of 100 |
| **Harmless:** half more traffic than in training | 597 of 600 | 0 of 100 |
| **Harmless:** all devices register again, 3 times the rate | 600 of 600 | 0 of 100 |
| **Harmless:** a wrong setting, every request is refused | 200 of 200 | 100 of 100 |
| Burst, 1.25 times the rate | 285 of 600 | 0 of 100 |
| Burst, 2 or 5 times the rate | 1,200 of 1,200 | 0 of 200 |
| Forbidden services, 1 attempt per second | 207 of 211 | 100 of 100, after 2 windows |
| Forbidden services, 1 attempt in 10 seconds | 10 of 600 | 0 of 100 |
| An allowed service for the first time | 600 of 600 | 0 of 100 |
| Data theft at the normal rate | 0 of 600 | 0 of 100 |

What this shows:

- **Rate is a weak sign.** In the first version, the harmless wave of registrations isolated the AMF in 100 of 100 runs. Since then, a high rate only asks for a review.
- **The baseline must follow the load.** Ordinary growth of 50% sends almost every window to review. The telemetry model already follows the time of day; this proxy baseline does not yet.
- **One window is not enough for patient attackers.** The [agents](../evidence/measurements.md#agents) therefore add up refusals over many windows. They notice 6 attempts a minute in every run, after 1.7 minutes (median). Theft at a normal rate still looks normal; there, narrow tokens limit the damage.
- **A wrong setting can isolate a healthy function.** This is why the list of automatic types is empty by default.
- **Real traffic is burstier** than random arrivals, so real false-alarm rates will be higher.

### eBPF filter

Measured in Linux 7.3.9 in a virtual machine with 2 processors on the same laptop, between network namespaces:

| Measurement | Result |
|---|---|
| One frame of an allowed pair, median of 5 times a million runs | 27 to 31 ns |
| One dropped frame | 25 to 27 ns |
| TCP round trip without the filter, median of 10,000 | 95 to 101 µs |
| Added to a round trip by the filter on both sides | 0.6 to 3.3 µs |

The ranges cover three runs. The list held two allowed pairs. No network card was involved, so the cost on a real interface is not known.

## 10. Try it

```sh
python examples/demos/run_zero_trust_sba_demo.py
python -m unittest tests.hub.network_functions.test_sba tests.hub.network_functions.test_jws
```

The services and the benchmark need the `sba` extra. The filter test needs Linux, root, `clang`, `bpftool`, and the `libbpf` headers:

```sh
python -m pip install '.[sba]'
python -m unittest tests.hub.network_functions.test_sba_service tests.hub.network_functions.test_subscribers
python scripts/measure/measure_sba.py  # with --native native/build also in C++
sudo python3 bpf/test_segments.py
```

The [C++ page](../../native/README.md) explains how to build and test the C++ version.

The demo needs no other packages. It shows an allowed request, a stolen token, a proxy with and without proof, who may read a subscriber, and the isolation of one AMF while the last one stays available.

| Behavior | Test |
|---|---|
| A function reaches only its service, slice, and time | `test_a_function_reaches_only_its_service_slice_and_time` |
| A stolen token fails | `test_a_stolen_token_is_useless_to_another_function` |
| A producer does not rely on the NRF alone | `test_the_producer_does_not_rely_on_the_nrf_alone` |
| A proxy needs the consumer's proof | `test_a_proxy_needs_the_consumers_own_proof` |
| A partner comes in only through the edge | `test_a_partner_reaches_a_producer_only_through_the_edge` |
| The proxy passes on only the sender's own proof | `test_the_proxy_does_not_replace_the_consumers_proof` |
| Many requests alone never isolate | `test_many_requests_alone_never_isolate` |
| Quiet misuse looks normal (known gap) | `test_known_gap_quiet_misuse_looks_normal` |
| The filter's list follows the NRF | `test_the_kernel_list_follows_the_nrf` |
| Isolation works in both directions | `test_an_isolated_function_is_cut_off_in_both_directions` |
| Without a notice, access ends with the token | `test_without_a_notice_access_ends_with_the_token` |
| Tokens match the published examples of RFC 7515 | `test_the_published_es256_example` |
| Refusals have the form of 3GPP | `test_refusals_have_the_form_of_the_specification` |
| A proof needs a valid certificate that is not revoked | `test_stolen_and_forged_proofs_are_refused` |
| An AMF reads only the subscribers that it serves | `test_a_valid_function_cannot_read_other_subscribers` |
| An SMF cannot collect subscribers | `test_an_smf_cannot_collect_subscribers` |
| Nobody can invent an authentication | `test_nobody_can_invent_an_authentication` |
| A faster AMF gets the subscriber (known gap) | `test_known_gap_an_amf_can_be_faster_than_the_right_one` |
| A restarted producer hears of isolations again | `test_a_restarted_receiver_hears_of_isolations_again` |
| Isolation over the network, from the proxy to the producer | `test_forbidden_attempts_isolate_a_function_everywhere` |
| An isolation survives a restart | `test_an_isolation_survives_a_restart` |
| One function cannot take every connection | `test_one_function_cannot_take_every_connection` |
| The C++ version refuses for the same reasons as the Python version | [test_sba_native.py](../../tests/native/test_sba_native.py) |
| The last function of a type needs an operator | `test_the_last_function_of_a_type_needs_an_operator` |

## 11. Done, not done, and further improvements

"Done" means built and tested in this repository, on synthetic data. It does not mean ready for production. The [status page](../project/status.md) tracks this work as item N16.

### Done

| Item | How it was checked |
|---|---|
| Signed tokens (ES256) with the claims of TS 29.510 | Published examples of RFC 7515, and a second library, PyJWT, in both directions |
| Certificates of network functions as in TS 33.310 | Tests of each field, and of certificates that lack one |
| Consumer's proof behind a proxy, with its certificate and the revocation list | Stolen, forged, expired, and revoked proofs over the network |
| NRF, producer, and proxy over HTTP/2 and mutual TLS 1.3 | Tests over real connections on one computer |
| Refusals in the form of TS 29.500 | Tests of status, header, and cause |
| Limits for connections, open requests, sizes, time, and the rate at the proxy | Tests that break each limit |
| Isolation from the proxy's report to the refusal at the producer | One test over the network, including the release |
| Isolations that survive a restart | Tests with a store, also with one that fails for a while |
| Limit on what the Hub may isolate by itself | Tests |
| Object-level authorization: which AMF may read which subscriber, in Python and C++ | Tests of each rule, over the network, and in the benchmark |
| Earlier isolations reach a restarted producer or proxy | Tests in both languages |
| NRF, UDM, and proxy in C++ (HTTP/2, TLS 1.3, tokens, proofs, limits, audit log) | The same attack tests as in Python, memory and undefined-behavior checks, and about 0.7 million random inputs on the newest version, without a fault |
| Certificates with an unknown critical extension are refused | Found by comparing the two versions; tested in both |
| Micro-segmentation with an XDP filter | Test in Linux kernel 7.3, between network namespaces |
| Slow attempts are noticed over many windows, and a person decides about an incident | [Measurement](../../scripts/measure/measure_agents.py) of the agents, and tests |
| Latency, attacks, and detection | [Benchmark](../../scripts/measure/measure_sba.py), [section 9](#9-measured-latency-and-security) |

To check the tests themselves, protections were removed from the code, one at a time. Of 51 for tokens and proxies in Python, the tests noticed 49, and of 61 for subscribers, 59. The other four change nothing, because another check gives the same result. In C++, 140 were removed. The tests missed some at first, so tests were added. Three turned out to repeat another check and were deleted, and the tests now notice the other 137.

### Not done

| Item | What is missing | Waits for |
|---|---|---|
| Real network functions | The services were tested only with each other | An operator's or open-source core (Q1) |
| Complete 3GPP interfaces | Subscriptions, heartbeat, updates of a profile, and several slices or services in one request | - |
| N32 between networks | Roaming requests are checked, but passed on inside one program | - |
| Object-level authorization at other functions than the UDM | Each one needs its own rule, for example "which SMF owns this session" | - |
| Handover to another AMF without a new authentication, and an SMF in a visited network | Both are refused | A source that the UDM can trust |
| The rest in C++ | The edge to other networks exists in Python only. The C++ version is described in [native/README.md](../../native/README.md). | - |
| HTTP/3 | Not built or tested. TS 29.500 v20.0.0 specifies HTTP/2 and does not mention HTTP/3 | A 3GPP decision |
| The filter in a real cluster | It needs fixed addresses, all IPv4 or all IPv6. It was not tested in a container network or with a real network card | A test cluster |
| Detection on real signaling | All traffic is synthetic | Recorded signaling (Q11) |
| Which types the Hub may isolate | The list is empty by default | The operator (Q13) |

Two choices are deliberate. The Hub's interface to the NRF is this project's own, because 3GPP does not define one. The demo uses a shared key to avoid other packages, although every producer with that key could create tokens; the services use ES256.

### Further improvements

In the suggested order:

| Improvement | Why | How to know that it works |
|---|---|---|
| 1. Connect more functions of open-source cores | One AUSF was tested ([section 12](#12-test-with-an-open-source-5g-core)). The lab has an own AMF and NSSAAF for the [signaling](security-hub-design.md#each-network-element-and-the-hub), but those of another project may differ | Each gets a token here and uses a service, without an adapter if possible |
| 2. Bind an authentication to the AMF that asked for it | A faster AMF can take over a subscriber | The faster AMF is refused |
| 3. Remember certificates that were already checked | Checking a proof takes about 0.58 ms more than a token alone | Lower latency, and a revoked certificate is still refused at once |
| 4. A proxy baseline that follows the time of day, like the telemetry model | Growth of 50% sends almost every window to review | Fewer reviews on recorded traffic, with the same detection |
| 5. Container networks in the filter | In a cluster, addresses change | The kernel test, repeated in a cluster |
| 6. Keys in secure hardware, and regular replacement of the NRF's key | The NRF's key can create any token | A producer accepts the old and the new key during the change, and then only the new one |
| 7. N32 with a second network | Roaming is only modeled | Two separate networks exchange requests through their SEPPs |

A producer accepts tokens up to 2 seconds ahead of its clock, so a real deployment also needs synchronized clocks.

## 12. Test with an open-source 5G core

The AUSF of [free5GC](https://github.com/free5gc/free5gc) was built from its source without a change (commit `dfd75e53adbe`, 24 December 2026) and connected to the lab NRF and the lab UDM. The NRF ran once in Python and once in C++, with the same results. The [output](../evidence/raw/core.txt) of the [script](../../scripts/measure/measure_core.py) shows every request.

```mermaid
flowchart LR
    accTitle: How the AUSF of free5GC was connected to the lab
    AMF["Script<br/>plays the AMF<br/>and the phone"] --> AUSF["AUSF of free5GC<br/>unchanged"]
    AUSF -->|"no certificate"| Ad["Adapter<br/>shows the certificate"]
    Ad -->|"mutual TLS"| NRF["Lab NRF<br/>Python or C++"]
    Ad -->|"mutual TLS, token"| UDM["Lab UDM"]
```

| Step | Result |
|---|---|
| The AUSF alone registers | Refused, because it shows no certificate |
| Through the adapter: registration, token, discovery | Accepted |
| It asks the UDM for authentication data with its token | Accepted |
| The phone gives a wrong answer, and an AMF takes the subscriber anyway | The UDM refuses the AMF: 403 |
| The phone gives the right answer | The AUSF confirms it at the UDM, and the AMF may take the subscriber |
| Another function uses the AUSF's valid token | 403, `token_of_another_function` |
| The Hub isolates the AUSF | The NRF refuses its next request, and the AUSF answers 503 |

**What the adapter does.** It shows the AUSF's certificate, passes the UDM's address on without TLS on the same computer, and adds `customInfo.oauth2` to the answer, which is free5GC's own sign that tokens are needed. A service mesh often does the first two. It decides nothing.

### Differences that the test found

| Difference | Whose | What follows |
|---|---|---|
| The NRF demanded a slice in every request. In TS 29.510 it is optional | Ours, corrected | Without a slice, the token lists only the slices that both sides share in the operator's profiles. No function gets more than before. A request to a partner network must still name one |
| Discovery gave no address of a producer | Ours, corrected | The operator's profile can state a name and a port. A function cannot state them itself, or a compromised one could redirect others |
| No token for the NRF's own services | Ours, corrected | The NRF issues one, but decides by the certificate alone |
| No heartbeat | Ours, open | The NRF does not notice by itself when a function is gone. The AUSF works without it |
| The AUSF shows no client certificate | free5GC | TS 33.501 asks for mutual TLS. An adapter or a change is needed |
| As a producer, the AUSF accepts only tokens signed with RS512 | free5GC | It refuses the tokens of this NRF. TS 33.210 demands support of ES256 and advises against RS512, so ours stays. The script signs a token of its own to go on |
| After a wrong answer, the report to the UDM lacks the member `success`, and one goes to the concealed identity | free5GC | The UDM refuses the report. This is safe, because a failure changes nothing there |

### What this test does not show

The authentication data was random, so no cryptography of 5G AKA was tested. The UDM of the lab has no such data; the script adds that one answer after the UDM's own check of the token. No other function of free5GC, no radio, and no phone took part. One version was tested on one computer.

### Other open-source cores

These were only read, not run:

| Project | Finding | Use |
|---|---|---|
| [Open5GS](https://github.com/open5gs/open5gs) (commit `e89524fd2023`) | Mutual TLS, but we found no access tokens between its functions | It cannot use an NRF that demands tokens |
| [core5gaBssOss](https://github.com/core5gaBssOss/core5gaBssOss) | Not only OSS and BSS: also a complete 5G core. Mutual TLS, ES256 tokens, and scopes are in its code. By its own notes, a token is not tied to the caller's certificate, and slices in tokens are not checked | A candidate for the second test, because it has an NSSAAF, an SCP, and a SEPP. It is very young and says that it was built by AI. Its code should not be copied here without a review |

## 13. Sources

Clause numbers refer to these versions:

1. 3GPP TS 33.501 v20.3.0, *Security architecture and procedures for 5G System*: clauses 5.9.3, 6.1.4, 13.1, 13.3, and 13.4.
2. 3GPP TR 33.894 v18.0.0, *Study on applicability of the zero trust security principles in mobile networks*: clause 5.
3. 3GPP TR 33.794 v19.1.0, *Study on enablers for zero trust security*: clauses 6.2, 7.10, 7.12, and 8.2.
4. 3GPP TS 29.500 v20.0.0, *Technical Realization of Service Based Architecture*: clauses 5.2, 6.4, and 6.7.
5. 3GPP TS 29.510 v20.1.0, *Network Function Repository Services*: clauses 6.1 to 6.3.
6. 3GPP TS 29.503 v20.1.0, *Unified Data Management Services*: the UEAU, UECM, and SDM services.
7. 3GPP TS 33.210 v20.0.0, *Network Domain Security; IP network layer security*: clause 6.3.3.
8. 3GPP TS 33.310 v19.5.0, *Authentication Framework*: clause 6.1.3c.
9. RFC 7515, *JSON Web Signature*, and RFC 9310, *X.509 Certificate Extension for 5G Network Function Types*.
10. NIST SP 800-207, *Zero Trust Architecture*: sections 2.1 and 3.
11. 3GPP TS 23.502 v20.4.0, *Procedures for the 5G System*: clauses 4.2.2.2 and 4.3.2.2.1.
