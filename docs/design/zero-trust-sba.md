# Zero Trust for the Service-Based Architecture

This document covers trust between the network functions (NFs) of a 5G core: who may call which service, how each request is checked, and how a compromised function is cut off. It is the counterpart of [Defense in depth](defense-in-depth.md), which covers devices and AI agents.

**What exists:**

- A [lab model](../../src/security_hub/hub/sba.py) of an NRF, a service producer, an edge proxy, and the Hub's decisions about network functions, with a [demo](../../examples/run_zero_trust_sba_demo.py) and [tests](../../tests/test_sba.py).
- A [proxy that watches signaling](../../src/security_hub/hub/sba_proxy.py) and reports unusual behavior to the Hub.
- An [eBPF/XDP filter](../../bpf/sba_segments.bpf.c) that lets network functions communicate only in allowed pairs, and its [controller](../../src/security_hub/hub/segment_filter.py). It was [tested](../../bpf/test_segments.py) in a Linux kernel.
- A [benchmark](../../scripts/measure_sba.py) of latency against security over real HTTP/2 and TLS 1.3 connections ([section 9](#9-measured-latency-and-security)).

The network functions, the traffic, and the attacks are synthetic. No real network function is connected (status item N16).

## 1. Short answer

- **3GPP already supplies most of the building blocks:** mutual TLS, OAuth 2.0 tokens from the NRF, and edge proxies between networks. An operator can still run with weaker settings, for example without TLS inside a network that it protects by other means.
- **What the standard does not do** is let observed behavior change a decision. TR 33.894 finds that access control looks at identity and credentials, not at security monitoring.
- **The Hub fills that gap as an advisor.** It judges network functions, and the NRF and the producers enforce. It stays outside the signaling path, so the core keeps working when the Hub is down.
- **Nothing is isolated automatically by default.** The operator names the NF types for which the Hub may act alone. Even then, it never cuts off the last function of a type.
- **Many requests alone never lead to an isolation.** In the simulation, a harmless wave of registrations looked the same as an attack.
- **The checks cost time:** 0.66 ms for each request in this Python model, and 2.4 ms with the watching proxy. The eBPF filter adds about 3 µs to a round trip.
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

**What the XDP filter lets through:** ARP, TCP to a service port of an allowed pair, and TCP back from that port, unless the packet tries to open a connection. It drops everything else, including IPv6, UDP, fragments, and tagged frames. A new list applies to connections that are already open. If its controller stops, the filter keeps the last list, so that the core goes on working. The filter needs a network that keeps a function from using another one's address.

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
    C->>N: Token for UDM, service nudm-sdm, slice ps
    Note over N: Isolated? Slice served? Any producer that may serve an AMF?
    N-->>C: Token: one consumer, one service, one slice, 120 s
    C->>P: Request and token over mutual TLS
    Note over P: Checks token, caller, profile, and isolation
    P-->>C: Answer, or a refusal with a recorded reason
```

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
    C->>S: Request and signed assertion for NRF and UDM
    S->>N: Token request and the assertion
    Note over N: Consumer = signer of the assertion, not the SCP
    N-->>S: Token for the AMF
    S->>P: Request, token, and the assertion
    Note over S: Subject of the assertion = the function that TLS identified?
    Note over P: Signer of the assertion = subject of the token?
    P-->>S: Answer
    S-->>C: Answer
```

The assertion is the client credentials assertion (CCA) of clause 13.3.8. 3GPP leaves its use to the operator. The lab always requires it behind a proxy.

The proxy also compares the assertion with the function that TLS identified. The first version did not, and the benchmark showed the gap: a function with a stolen token and a stolen assertion got through, because the producer sees only the proxy.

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

The checks run in this order, and the first failure ends the request. Each decision is written to the [audit log](../../src/security_hub/hub/audit.py) before the answer leaves, and without a record there is no access.

| Check | Stops | Reason in the log | TS 33.501 |
|---|---|---|---|
| Seal of the token | A forged or changed token | `token_not_authentic` | 13.4.1.1.2 |
| Issuer | A token from another NRF | `token_from_another_issuer` | 13.4.1.1.2 |
| Time | An expired token, or one from the future | `token_expired`, `token_time_not_valid` | 13.4.1.1.2 |
| Longest lifetime | A token that an NRF made too long-lived | `token_lasts_too_long` | Lab rule; local policy may use the issue time |
| Producer's network | A token for another network | `token_for_another_network` | 13.4.1.2.2 (roaming) |
| Audience | A token for another NF type or instance | `token_for_another_audience` | 13.4.1.1.2 |
| Service | Use of another service | `service_not_allowed` | 13.4.1.1.2 |
| Slice | Use in another slice | `slice_not_allowed` | 13.4.1.1.2, stricter here: every token and request names a slice |
| Caller = subject | A stolen token | `token_of_another_function` | 13.4.1.1.2 |
| Assertion behind a proxy | A proxy that invents a consumer | `assertion_missing` and others | 13.3.8.3, optional there |
| Consumer's type in the producer's own profile | A wrong decision of the NRF, within one network | `consumer_type_not_allowed` | Lab rule |
| Isolation | A function that the Hub or an operator cut off | `function_isolated` | Not in TS 33.501; see section 6 |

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
| The same, but it is the last function of its type | Review by a person |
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

## 7. How this maps to zero trust

The tenets are those of NIST SP 800-207 section 2.1. The third column summarizes what TR 33.894 found for the 5G core.

| Tenet | Lab model | 3GPP |
|---|---|---|
| 1. Everything is a resource | Each service of each NF is one | Any NF and its services are resources |
| 2. Secure all communication, wherever it comes from | The model assumes identities from mutual TLS. No request is allowed because of its origin. | TLS and IPsec are available |
| 3. Access per session | One token for one consumer, service, slice, and short time | Possible with TLS sessions and OAuth 2.0 |
| 4. Dynamic policy | Trust reports can lead to an isolation | OAuth 2.0 decisions do not consider behavior or reported attacks |
| 5. Measure the security of all assets | The proxy's reports, on synthetic traffic only | No explicit standardized security monitoring in the NWDAF or another NF |
| 6. Authenticate and authorize strictly before access | NRF and producer check independently | Supported, but without monitoring results |
| 7. Collect data and improve | Every decision is in the audit log | No standard procedures for security data collection |

## 8. Threats and what stops them

| Threat | Stopped by | What remains |
|---|---|---|
| Stolen token | The caller must be the token's subject | A thief that also has the NF's private key |
| Compromised consumer | Tokens for its own services and slices only; isolation | Misuse at a normal rate through its usual services is not noticed at all ([section 9](#9-measured-latency-and-security)) |
| Attacker who causes false alarms | Request rate alone never isolates, and the last function of a type stays | Refused requests in a function's name can isolate it, if the type is on the list. A wrong setting has the same effect. |
| Compromised producer | Isolation removes it from discovery and from the filter's list | Without the filter, a consumer that remembers its address can still call it |
| Compromised SCP | The consumer's signed assertion | It can read and change requests, and reuse an assertion until it ends: 5 s by default, 10 s at most |
| Compromised NRF | The producer's own profile limits which types it serves. Audience, lifetime, and issuer are checked. | It can issue tokens for any allowed type and hide functions. It needs the strongest protection: keys in hardware, few administrators. |
| Compromised partner network | The producer's list of partners, the SEPP's network check | It can act as any of its own functions |
| Compromised Hub | It cannot issue tokens or read requests | It can isolate functions and cause an outage, or stay silent. A real NRF needs a limit on how much the Hub may isolate. |
| Hub outage | The NRF and the producers go on with their own checks | No new isolation until the Hub is back. An operator can configure the NRF directly. |

## 9. Measured latency and security

All numbers come from one laptop (Intel Core i5-8279U, macOS, Python 3.12, OpenSSL 3.0). They show what each check costs in relation to the others. They do not predict the latency of a real core, which uses compiled code and real networks.

### Latency of a request

2,000 requests for each row, one at a time over one open HTTP/2 connection, both sides in one process:

| Protection | Median | 95% | Added to the median |
|---|---|---|---|
| HTTP/2 without TLS or checks | 0.72 ms | 0.94 ms | - |
| Mutual TLS only | 0.75 ms | 1.01 ms | +0.04 ms |
| Mutual TLS and token | 1.09 ms | 1.51 ms | +0.37 ms |
| All checks and audit log | 1.38 ms | 2.10 ms | +0.66 ms |
| All checks, through the watching proxy | 3.13 ms | 3.64 ms | +2.41 ms |

The setup of a connection is not included. The slowest 1% varied too much between runs to compare. Most of the proxy's cost is the second HTTP/2 hop and two more signatures:

| One step alone | Median |
|---|---|
| Check a token (Ed25519) and its claims | 254 µs |
| Check a token and the consumer's proof | 505 µs |
| Create the consumer's proof | 131 µs |
| Write one audit record | 166 µs |
| Count one request in the proxy | 1.2 µs |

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
| Isolated function with a valid token | Gets through | Gets through | Gets through | Stopped | Stopped |

These eight attacks were chosen to test the checks, so "all stopped" is not a measure of security in general.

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
- **The baseline must follow the load.** Ordinary growth of 50% sends almost every window to review. A real baseline needs the time of day and regular training.
- **Patient attackers are missed.** Slow attempts and theft at a normal rate look normal. Narrow tokens limit the damage there, not detection.
- **A wrong setting can isolate a healthy function.** This is why the list of automatic types is empty by default.
- **Real traffic is burstier** than random arrivals, so real false-alarm rates will be higher.

### eBPF filter

Measured in Linux 7.3.9 in a virtual machine with 2 processors on the same laptop, between network namespaces:

| Measurement | Result |
|---|---|
| One frame of an allowed pair, median of 5 times a million runs | 27 ns |
| One dropped frame | 25 ns |
| TCP round trip without the filter, median of 10,000 | 95.3 µs |
| TCP round trip with the filter on both sides | 98.6 µs |

The list held two allowed pairs. A second run gave similar results (31 ns, 27 ns, and 2.5 µs more for a round trip). No network card was involved, so the cost on a real interface is not known.

## 10. Try it

```sh
python examples/run_zero_trust_sba_demo.py
python -m unittest tests.test_sba
```

The benchmark needs two more packages, and the filter test needs Linux, root, `clang`, `bpftool`, and the `libbpf` headers:

```sh
python -m pip install '.[clearance]' h2
python scripts/measure_sba.py
sudo python3 bpf/test_segments.py
```

The demo needs no other packages. It shows an allowed request, a stolen token, a proxy with and without proof, and the isolation of one AMF while the last one stays available.

| Behavior | Test |
|---|---|
| A function reaches only its service, slice, and time | `test_a_function_reaches_only_its_service_slice_and_time` |
| A stolen token fails | `test_a_stolen_token_is_useless_to_another_function` |
| A producer does not rely on the NRF alone | `test_the_producer_does_not_rely_on_the_nrf_alone` |
| A proxy needs the consumer's assertion | `test_a_proxy_needs_the_consumers_own_assertion` |
| A partner comes in only through the edge | `test_a_partner_reaches_a_producer_only_through_the_edge` |
| The proxy passes on only the sender's own proof | `test_the_proxy_does_not_replace_the_consumers_proof` |
| Many requests alone never isolate | `test_many_requests_alone_never_isolate` |
| Quiet misuse looks normal (known gap) | `test_known_gap_quiet_misuse_looks_normal` |
| The filter's list follows the NRF | `test_the_kernel_list_follows_the_nrf` |
| Isolation works in both directions | `test_an_isolated_function_is_cut_off_in_both_directions` |
| Without a notice, access ends with the token | `test_without_a_notice_access_ends_with_the_token` |
| The last function of a type needs an operator | `test_the_last_function_of_a_type_needs_an_operator` |

## 11. What stays open

- **No real network function:** the benchmark uses HTTP/2 and mutual TLS, but its messages only resemble the real ones. N32 between networks is not implemented.
- **HTTP/3:** TS 29.500 v20.0.0 specifies HTTP/2 for the service-based interfaces and does not mention HTTP/3. The checks do not depend on the version, but nothing here was tested with HTTP/3.
- **Token format:** 3GPP uses JSON Web Tokens with a JWS signature. The lab seals the same kind of claims with the repository's own [keys](../../src/security_hub/keys.py), so a real NF cannot read its tokens.
- **Shared keys:** with a shared key, every producer could create tokens. The demo uses one to avoid other packages. Use an Ed25519 key pair, as one of the tests does.
- **Isolations are kept in memory:** a restarted lab NRF forgets them. A real one has to store them, and read them before it issues the first token.
- **Other API protection is not modeled:** request size and rate limits, checks of the message content, and object-level authorization, such as whether this AMF may read this subscriber.
- **The filter in a real cluster:** it handles IPv4 on one interface, needs fixed addresses, and was not tested with a container network, a real network card, or IPv6.
- **Who may isolate what (Q13):** the operator has to choose the NF types, the limits, and who is on call for a review.
- **Clocks:** a token from a moment ahead of the producer's clock is refused. A real deployment needs synchronized clocks and a small tolerance.

## 12. Sources

Clause numbers refer to these versions:

1. 3GPP TS 33.501 v20.3.0, *Security architecture and procedures for 5G System*: clauses 5.9.3, 13.1, 13.3, and 13.4.
2. 3GPP TR 33.894 v18.0.0, *Study on applicability of the zero trust security principles in mobile networks*: clause 5.
3. 3GPP TR 33.794 v19.1.0, *Study on enablers for zero trust security*: clauses 6.2, 7.10, 7.12, and 8.2.
4. 3GPP TS 29.500 v20.0.0, *Technical Realization of Service Based Architecture*: clause 5.2.
5. NIST SP 800-207, *Zero Trust Architecture*: sections 2.1 and 3.
