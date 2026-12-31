<h1 align="center">Security algorithms for on-device AI agents and the 5G SA core</h1>

This document lists every security algorithm that the Security Hub prototype uses, the algorithms that a 5G standalone (SA) network uses around it, and the newer methods being tested for AI agents that run on a device.

**Read "verified" carefully.** Here it means that an automated test in this repository passes. It does not mean certified, independently reviewed, or tested in a live network.

## 1. Short answer

- **In use today:** TLS 1.3 with certificates on both sides, ECDSA P-256, Ed25519, SHA-256, and HMAC-SHA-256.
- **New methods verified in the lab:** ML-DSA-65 signatures next to the classical ones, and a TLS key exchange that combines X25519 with ML-KEM-768.
- **5G radio algorithms verified in the lab:** 128-NEA2 and 128-NIA2, the AES-based pair, checked against published 3GPP test vectors.
- **Main finding:** encryption alone does not protect an agent's data against changes. With encryption only, 49 of 100 altered packets were accepted. With integrity protection, none were.
- **Only with a recent library:** post-quantum certificates (ML-DSA-65).
- **Not ready yet:** 256-bit radio algorithms, and post-quantum protection of the subscriber identity.

## 2. Where each algorithm protects an on-device agent

```mermaid
flowchart TB
    accTitle: Algorithms between an on-device agent, the 5G SA network, and the Security Hub
    subgraph DEV["Device"]
        AG["AI agent<br/>code checked with SHA-256"]
        BA["Bootstrap agent<br/>eBPF socket filter"]
        AG --> BA
    end
    subgraph NET["5G SA network (operator)"]
        GNB["Base station"]
        AMF["AMF"]
        AAA["NSSAAF"]
        UPF["UPF"]
        GNB --> UPF
        AMF --- AAA
    end
    HUB["Security Hub"]
    WIT["Audit witness<br/>on another host"]
    BA -->|"Radio: NEA encryption<br/>and NIA integrity"| GNB
    BA -.->|"NAS signaling:<br/>NEA and NIA"| AMF
    BA ==>|"TLS 1.3, certificates on both sides<br/>X25519 + ML-KEM-768"| HUB
    HUB -.->|"Slice allowed or revoked<br/>(lab model only)"| AAA
    HUB ==>|"Newest audit hash<br/>over TLS 1.3"| WIT
```

The Hub adds a layer on top of 5G security. It does not replace the subscriber authentication, radio protection, or signaling protection of the network.

| Step | What must be proved | Algorithm | State |
| --- | --- | --- | --- |
| 1. The device connects to the Hub | Both sides are genuine, and nobody can read or change the traffic | TLS 1.3 with ECDSA P-256 certificates. The key exchange can be required to be X25519 with ML-KEM-768. | Verified in the lab |
| 2. The device proves its software | The result is fresh and names this device, request, and software | Ed25519 signature, optionally with ML-DSA-65; SHA-256 digest of the software | Verified with a lab verifier; no hardware evidence |
| 3. The Hub clears the device | Only a cleared device gets the production slice | Access policy, then slice authorization | Verified on a lab model of the core |
| 4. An agent starts | Its code is the approved code | SHA-256, compared in constant time | Verified |
| 5. The agent asks for access | It holds a valid, narrow, short-lived grant | Ed25519 signature, optionally with ML-DSA-65; at most 300 seconds | Verified |
| 6. The agent sends data | Nobody can read or change the data on the radio link | 128-NEA2 and 128-NIA2 | Verified on single packets in the simulation |
| 7. The Hub records the decision | Records cannot be changed unnoticed | HMAC-SHA-256 chain, and a witness on another host | Verified |

## 3. Algorithms used in this repository

This is also the inventory that a move to post-quantum algorithms starts from. "At risk" refers to a future large quantum computer.

| Purpose | Algorithm | Standard | Quantum risk | Where |
| --- | --- | --- | --- | --- |
| Connection encryption | AES-256-GCM first; ChaCha20-Poly1305 or AES-128-GCM if the other side needs it | RFC 8446 | Low | [service.py](../../src/security_hub/hub/service.py) |
| Connection key exchange | Chosen by OpenSSL, or X25519 with ML-KEM-768 if required | RFC 7748, FIPS 203 | At risk unless ML-KEM is required | [service.py](../../src/security_hub/hub/service.py) |
| Certificates and revocation lists | ECDSA P-256 with SHA-256, or ML-DSA-65 | FIPS 186-5, FIPS 204 | At risk unless ML-DSA is used | [certificates.py](../../src/security_hub/clearance/certificates.py) |
| Clearance requests | ECDSA P-256, optionally with ML-DSA-65 | FIPS 186-5, FIPS 204 | At risk unless ML-DSA is enrolled | [device_agent.py](../../src/security_hub/clearance/device_agent.py) |
| Agent grants and attestation results | Ed25519, optionally with ML-DSA-65 | RFC 8032, FIPS 204 | At risk unless the hybrid key is used | [keys.py](../../src/security_hub/keys.py) |
| Audit records | HMAC-SHA-256 chain | RFC 2104, FIPS 180-4 | Low | [audit_log.py](../../src/security_hub/hub/audit/audit_log.py) |
| Software and agent code | SHA-256 | FIPS 180-4 | Low | [on_device.py](../../src/security_hub/hub/device/on_device.py) |
| Simulated radio encryption | 128-NEA2 (AES-128 in counter mode), or an HMAC-based stand-in | TS 33.501 Annex D | Lower margin with a 128-bit key | [nr_aes.py](../../src/security_hub/simulation/ota/nr_aes.py) |
| Simulated radio integrity | 128-NIA2 (AES-128 in CMAC mode), or an HMAC-based stand-in | TS 33.501 Annex D | Lower margin; the tag has 32 bits | [nr_aes.py](../../src/security_hub/simulation/ota/nr_aes.py) |

Two rules apply everywhere:

- **Hybrid means both.** Where a classical and a post-quantum signature are used together, both must be valid. A device enrolled with a post-quantum key cannot fall back to the classical signature.
- **Every role has its own key.** The simulation refuses a session that uses one key for two roles.

## 4. Algorithms of the 5G SA core

The operator's network provides these. The Hub relies on them and does not implement them, apart from the two AES algorithms in the simulation. The table follows TS 33.501 version 20.3.0 (September 2026).

| Purpose | Algorithm | What matters for an on-device agent |
| --- | --- | --- |
| Encryption on the radio link and of NAS signaling | 128-NEA1 (SNOW 3G), 128-NEA2 (AES), 128-NEA3 (ZUC); NEA0 means no encryption | The network chooses. NEA0 must not be used for agent traffic. |
| Integrity on the radio link and of NAS signaling | 128-NIA1, 128-NIA2, 128-NIA3; NIA0 means no protection | It is mandatory for signaling, with a few exceptions, but **optional to use for user data**. |
| Hiding the subscriber identity (SUCI) | ECIES Profile A (X25519) or Profile B (P-256), with AES-128 in counter mode and HMAC-SHA-256 | At risk from a quantum computer. |
| Between core network functions | TLS with certificates on both sides | A Hub connection to the core would have to follow the same profile. |
| Access to a slice | Slice-specific authentication (NSSAA) with EAP, through the NSSAAF | This is where the Hub's decision belongs. See [section 6](#6-how-a-hub-decision-changes-the-slice). |

**What to ask the operator for:** integrity protection of user data on every slice that carries agent traffic. Devices must support it at any data rate, but the network decides whether to switch it on.

## 5. New methods being verified

| Method | Protects against | Result | State |
| --- | --- | --- | --- |
| **X25519 with ML-KEM-768 in TLS 1.3** | Traffic recorded today and decrypted later | When it is required, a client that offers only classical key exchange is refused. There is no silent fallback. | Verified; needs Python 3.15 and OpenSSL 3.5 |
| **ML-DSA-65 next to ECDSA or Ed25519** | Forged requests, grants, and attestation results | Both signatures are required. Removing or changing either one is refused. | Verified |
| **128-NEA2 with 128-NIA2 on agent data** | Data changed on the radio link | Matches the published test vectors. Every single flipped bit in a protected packet is detected. | Verified on single packets |
| **128-NEA2 alone** | Reading, but not changing | 49 of 100 altered packets accepted, the same as with the stand-in cipher | Shown to be insufficient |
| **Audit witness on another host** | A Hub host that rewrites its own history | A shortened or rewritten log is detected, even by someone who has the audit key | Verified |
| **Keyed bit shuffling** | Targeted bit flips | Fewer altered packets get through, but some still do | Experiment only; never a replacement for integrity protection |
| **256-NEA and 256-NIA (SNOW 5G, AES-256, ZUC-256)** | Lower long-term margin of 128-bit keys | The algorithms are specified, but TS 33.501 version 20.3.0 has no identifiers for them, so a 5G SA network cannot select them by that specification | Not implemented |
| **Post-quantum certificates** | A forged device or Hub identity | The lab authority can issue and revoke ML-DSA-65 certificates, and TLS 1.3 accepts them. Needs OpenSSL 3.5 and a recent `cryptography` version; 48.0.1 refuses, and 51.0.1 works. | Verified in CI; not on the computer used for the costs below |
| **Post-quantum SUCI** | Tracking of subscribers | 3GPP recommends one hybrid and one purely post-quantum profile but has not fixed the algorithms | Waiting for 3GPP |

The direction matches the 3GPP study on post-quantum cryptography, TR 33.703 version 20.1.0 (September 2026). It names hybrid key exchange for TLS 1.3, and ML-DSA certificates, among the documents to consider for the specifications.

### What the new methods cost

Measured on 29 December 2026 on one Intel computer with Python 3.15 and OpenSSL 3.5.9. The sizes apply everywhere. The times do not carry over to a small device; measure them there.

| Signature | Public key | Signature size | Sign | Verify |
| --- | --- | --- | --- | --- |
| ECDSA P-256 | 65 bytes | about 71 bytes | 0.04 ms | 0.10 ms |
| Ed25519 | 32 bytes | 64 bytes | 0.12 ms | 0.24 ms |
| ML-DSA-65 | 1,952 bytes | 3,309 bytes | 5.5 ms | 1.0 ms |

| TLS 1.3 handshake, ECDSA certificates on both sides | Device sends | Hub sends | Time |
| --- | --- | --- | --- |
| X25519 | 1,325 bytes | 1,362 bytes | 1.5 ms |
| X25519 with ML-KEM-768 | 2,503 bytes | 2,450 bytes | 1.7 ms |

- **The hybrid key exchange is cheap.** It adds about 2.3 KB to each new connection and little time. Start with it, because recorded traffic is the threat that exists today.
- **Post-quantum signatures are large.** Each ML-DSA-65 signature adds 3.3 KB. Use it for clearance, grants, and attestation, not for every message.
- **Radio protection is fast.** For a packet of 1,400 bytes, 128-NEA2 took about 14 microseconds and 128-NIA2 about 7.

## 6. How a Hub decision changes the slice

An earlier version of the design used `Npcf_PolicyAuthorization` for this step. That was wrong: TS 29.514, which defines the service, does not mention the allowed slices. The right procedure is slice-specific authentication and authorization in TS 23.502 clause 4.2.9. The Hub acts as the AAA server.

| Hub decision | 3GPP procedure | Effect |
| --- | --- | --- |
| Device cleared | Slice authentication succeeds (clause 4.2.9.2), then UE Configuration Update | The production slice becomes allowed |
| Evidence needed again | Re-authentication started by the AAA server (4.2.9.3). Not built: the Hub revokes instead | The core asks the device again |
| Trust lost | Revocation started by the AAA server (4.2.9.4) | The slice is removed and its data sessions are released |

The Hub talks to the NSSAAF, never straight to the AMF. [`slices.py`](../../src/security_hub/hub/access/slices.py) defines this connection and includes a small model of the core's rules. [`slice_authentication.py`](../../src/security_hub/hub/core_network/slice_authentication.py) decides about the EAP dialogue itself, which uses these algorithms:

| Step | Algorithm | Standard |
| --- | --- | --- |
| Device and Hub prove who they are | EAP-TLS with TLS 1.3 and a certificate on both sides (P-256 in the lab) | RFC 9190, RFC 5216 |
| The name of the device stays hidden | The EAP identity is only `@hub.example`. The certificate is encrypted | RFC 9190 |
| NSSAAF and Hub | RADIUS inside TLS 1.3, with a certificate on both sides | RFC 6614 |
| Each RADIUS packet | HMAC-MD5 as Message-Authenticator. RADIUS asks for it. MD5 is too weak to be the only protection, so it counts only inside TLS | RFC 3579, RFC 5176 |

Every message is shown in the [main design](security-hub-design.md#message-contents). If the core does not confirm a withdrawal, the Hub repeats it at every later call and does not clear the device again until it succeeds.

## 7. Repeat the checks

```sh
python -m pip install -e '.[clearance]'
python -m unittest tests.simulation.test_nr_aes tests.hub.audit.test_audit tests.hub.test_service tests.agents.test_grants
python scripts/measure/measure_crypto.py
security-hub-run-ota examples/data/ota_packet_scenario.json --demo-context --no-pacing --algorithms nr-aes
```

To require the hybrid key exchange, pass `post_quantum=True` to `tls_context`. On an older Python version this raises an error and does not fall back.

## 8. What is still open

| Open point | Needs | Tracker |
| --- | --- | --- |
| Post-quantum certificates | A decision on what moves first and on the certificate format | N13, Q10 |
| Keys in the device's secure hardware | A target device | P1, Q3 |
| A test with the NSSAAF of a vendor | An operator's test network | N4, N5, Q1 |
| Cost on a small device and over a radio link | A target device and a radio lab | I8 |
| 256-bit radio algorithms | Identifiers in TS 33.501, or the 6G specifications | N12 |
| Independent review | An outside reviewer | I9 |

The [status tracker](../project/status.md) has the details of each item.

## Sources

All 3GPP documents were read in the versions published in September 2026.

1. 3GPP TS 33.501 v20.3.0, *Security architecture and procedures for 5G System*: clauses 5.2.3, 5.11.1, 13.1, and 16.3, and Annexes C and D.
2. 3GPP TS 23.502 v20.3.0, *Procedures for the 5G System*: clause 4.2.9.
3. 3GPP TS 29.514 v20.1.0, *Policy Authorization Service*.
4. 3GPP TR 33.703 v20.1.0, study on the transition to post-quantum cryptography: clause 8.
5. 3GPP TS 35.240 v20.1.0, *SNOW 5G based 256-bits algorithm set*.
6. NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 180-4 (SHA-2), and FIPS 186-5 (signatures).
7. IETF RFC 8446 (TLS 1.3), RFC 9954 (hybrid key exchange in TLS 1.3), RFC 8032 (Ed25519), RFC 7748 (X25519), and RFC 2104 (HMAC).
