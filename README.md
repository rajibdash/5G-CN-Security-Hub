<h1 align="center">Security Hub Framework Design for 5G Core Networks</h1>

<p align="center">
  <a href="https://github.com/rajibdash/5G-CN-Security-Hub/actions/workflows/ci.yml"><img src="https://github.com/rajibdash/5G-CN-Security-Hub/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/rajibdash/5G-CN-Security-Hub/actions/workflows/release.yml"><img src="https://github.com/rajibdash/5G-CN-Security-Hub/actions/workflows/release.yml/badge.svg" alt="Release build"></a>
  <a href="https://github.com/rajibdash/5G-CN-Security-Hub/releases/latest"><img src="https://img.shields.io/github/v/release/rajibdash/5G-CN-Security-Hub?label=download&color=0ab887" alt="Download the latest released version"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-blue?logo=python&logoColor=white" alt="Python 3.10+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPLv3-blue" alt="License: GPL v3"></a>
  <a href="docs/design/security-hub-design.md"><img src="https://img.shields.io/badge/docs-design%20document-informational" alt="Docs"></a>
  <a href="DELIVERY.md"><img src="https://img.shields.io/badge/status-research%20prototype-orange" alt="Status: Research Prototype"></a>
</p>

<p align="center">
  <a href="#getting-started"><strong>Install</strong></a> ·
  <a href="docs/design/security-hub-design.md">Design</a> ·
  <a href="docs/project/use-cases.md">Use cases</a> ·
  <a href="docs/evidence/measurements.md">Claims</a> ·
  <a href="docs/project/status.md">Status</a> ·
  <a href="docs/project/scope.md">Limits</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="#citation">Cite</a>
</p>

<p align="center"><strong>Author:</strong> Rajib Dash</p>

<p align="center"><a href="docs/poster/poster.md"><img src="docs/poster/poster.svg" width="900" alt="Project poster. The Security Hub advises the 5G core and stays outside the user-data path. Devices connect over a ground cell or a satellite. A device starts in quarantine, shows evidence, and reaches production when every check passes; it loses access when trust drops. Network functions need a token for each service, and a producer checks the subscriber too. Another diagram shows the ten connections of a proposed 6G AI domain, and one more how a gate checks what AI agents ask of the network. With encryption only, 49 of 100 altered packets were accepted in simulation; with integrity protection, none were."></a></p>

<p align="center"><em>Select the poster for the detailed version.</em></p>

## Table of Contents

- [Overview](#overview)
  - [Purpose and Scope](#purpose-and-scope)
  - [Vision, Objectives, and Goals](#vision-objectives-and-goals)
  - [Operational Resilience](#operational-resilience)
  - [AI and Cryptographic Risk](#ai-and-cryptographic-risk)
  - [RSA-2048 Risk](#rsa-2048-risk)
  - [Cryptographic Agility](#cryptographic-agility)
  - [PQC Migration](#pqc-migration)
- [Background](#background)
  - [Core Standardization Frameworks](#core-standardization-frameworks)
  - [Security Needs by Layer](#security-needs-by-layer)
- [Getting Started](#getting-started)
  - [Install a Released Version](#install-a-released-version)
  - [Work From the Repository](#work-from-the-repository)
- [How the Code Fits Together](#how-the-code-fits-together)
- [Ground and Satellite Networks (TN-NTN)](#ground-and-satellite-networks-tn-ntn)
  - [What the Hub Checks](#what-the-hub-checks)
  - [Open Debt](#open-debt)
  - [Simulations](#simulations)
- [When the Hub Is Down or Overloaded](#when-the-hub-is-down-or-overloaded)
- [Defense in Depth](#defense-in-depth)
- [Project Status](#project-status)
- [Security](#security)
- [Documentation](#documentation)
  - [Main Documents](#main-documents)
  - [Design Documents](#design-documents)
  - [Key Sections of the Design Document](#key-sections-of-the-design-document)
- [Repository Structure](#repository-structure)
- [Mission-Critical Standards](#mission-critical-standards)
  - [Security Specifications](#security-specifications)
  - [Specialized Infrastructure and Interworking](#specialized-infrastructure-and-interworking)
  - [Management and Signaling Protocols (Stage 3)](#management-and-signaling-protocols-stage-3)
- [Reference Material](#reference-material)
  - [Repository References](#repository-references)
  - [External References](#external-references)
  - [Additional Industry and AI Security Resources](#additional-industry-and-ai-security-resources)
- [Conclusion](#conclusion)
- [Disclaimer](#disclaimer)
- [Author and License](#author-and-license)
- [Citation](#citation)

## Overview

### Purpose and Scope

This repository proposes a __Network Security Hub__ for assessing and clearing devices before they access a 5G Core network. The
Hub is intended for environments such as a __Mission Critical Communication Network Hub (MCCNH)__.

__Cryptographic identification of the device or its agent__ is one input to each access decision. It adds to, and does not replace,
baseline subscriber authentication, authorization, and ongoing security monitoring.

| In scope | Out of scope |
| --- | --- |
| Which devices, on-device AI agents, and network functions get access, and how access ends | Subscriber authentication, subscriber keys, and user traffic |
| A design, a lab prototype, tests, simulations, and measurements on synthetic data | A 5G core, a radio, or a product for a live network |
| Alignment with 3GPP and NIST as a design aim | Certification or a statement of compliance |

The [scope page](docs/project/scope.md) defines the limits in detail, with the consequence of each limitation.

### Vision, Objectives, and Goals

**Vision:** only devices and AI agents that prove who they are, and that behave as expected, reach a mission-critical 5G network, and
people stay in control of every decision that AI supports.

**Objectives:** what the project works toward

1. Add a security layer to 5G Core networks that supports the 3GPP security controls and does not replace them.
2. Stay outside the user-data path, so that a fault in the Hub does not stop the network's own data, nor emergency calls. A network that uses the voice guard cannot start normal calls meanwhile. AI agents on a device are the exception: without the Hub they lose access within seconds ([Q5](docs/project/status.md#needs-more-design-information)).
3. Give each device and AI agent only the access it needs, for a short time, and withdraw it when trust is lost.
4. Keep AI advisory: it supplies evidence, and the responsible network function or operator decides.
5. Prepare for post-quantum cryptography and 6G without a redesign.

**Goals:** results that can be checked

| Goal | State |
| --- | --- |
| Refuse every device without a verified identity, fresh evidence, and enough trust | Works in the lab |
| Keep on-device agents off the PS domain until their device is cleared | Works in a Linux kernel; not tested on a device |
| Measure how well each kind of protection stops altered packets | Done in simulation; see the [results](docs/evidence/results.md) |
| Record every access decision so that later changes are noticed | Works in the lab |
| Keep an AI agent that turns against the network within narrow limits | Works in the lab, for [31 attacks](docs/design/ps-and-ai-domain-security.md); not connected to an AI domain |
| Protect voice calls over 5G (VoNR), and prepare for 6G | Works in the lab for [the steps of a call](docs/design/voice-security.md); data hidden in the shape of speech is not noticed; not connected to an IMS |
| Let software of another project use the network functions | The AUSF of free5GC, unchanged, works with the lab NRF and UDM through an [adapter](docs/design/zero-trust-sba.md#12-test-with-an-open-source-5g-core) |
| Notice attacks with agents, and let a person decide | Works in simulation for forbidden attempts, not for quiet theft; see the [measurements](docs/evidence/measurements.md) |
| Keep the protection when a device moves between ground and satellite networks | Works on simulated orbits; [open-source tests](docs/design/ntn-security.md#tasks) are planned |
| Connect the Hub to a 5G Core and test it with an operator | Not started; needs [outside decisions](docs/project/status.md#needs-more-design-information) |

### Operational Resilience

The network must keep teams safe and support automated processes, which raises one recurring question: are we ready for the next
outage? Readiness starts with real-time visibility, resilient and secure connectivity, and the ability to keep people and critical
operations connected when it matters most.

### AI and Cryptographic Risk

AI affects the security of a network in two separate ways. It can help attackers and defenders to find software errors faster, and
AI agents are themselves new users that need limited rights. Neither one breaks encryption.

The known risk for today's public-key algorithms is a large quantum computer. Data that is recorded today can be decrypted later, so
data that must stay secret for many years needs post-quantum algorithms first.

### RSA-2048 Risk

This project does not rely on any claim that __RSA-2048__ has been broken. The established facts are enough to act:

- Shor's algorithm breaks RSA and elliptic curves on a sufficiently large quantum computer.
- NIST published the replacements in August 2024: ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205).
- NIST's transition plan, [IR 8547 of October 2026](https://csrc.nist.gov/pubs/ir/8547/final), deprecates RSA and elliptic curves after 2030 and disallows them after 2035.

The code here does not use RSA. It uses elliptic curves, which have the same weakness against a quantum computer.

### Cryptographic Agility

__Cryptographic agility__ is the ability to adopt new cryptographic algorithms, and to stop using weaker or deprecated ones, without
disrupting operations. This includes changing to algorithms that were not considered at the time of deployment.

Agility can be a property of an environment, layer, system, product, or protocol. It allows the cryptographic architecture to be
maintained and improved in line with the rest of the system, which makes it an important part of the transition to post-quantum
cryptography (PQC).

### PQC Migration

Migration takes years, because devices, certificates, and protocols have to change together. Agility makes it possible to do this step
by step. In this repository, ML-DSA-65 signatures and an ML-KEM-768 key exchange can already be required next to the classical ones. The
[algorithm inventory](docs/design/security-algorithms.md) shows what is still classical.

## Background

A Mission Critical Communications Hub serves public safety, government, and high-resilience infrastructure, so its cybersecurity
specifications follow strict telecom and cloud-native frameworks. In a modern architecture (specifically 3GPP 5G SA, which forms the
backbone of critical hubs), security is split between the distributed Radio Access Network (RAN) and the cloud-native Core Network (5GC).

The main technical specifications and security standards for both domains are outlined below.

### Core Standardization Frameworks

Before going into domain-specific rules, a cybersecurity architect should design against these foundational specifications:

- 3GPP TS 33.501: The baseline specification for 5G security architecture and procedures.
- GSMA/3GPP NESAS (Network Equipment Security Assurance Scheme): Defines security across the equipment lifecycle, secure coding practices, and independent lab level auditing for telecom hardware/software.
- O-RAN ALLIANCE WG11: Governs cybersecurity specifications specifically for Open RAN components (CU, DU, RIC), including AI/ML security.
- ETSI ISG NFV SEC: Establishes security architecture specs for virtualized network functions (VNFs/CNFs).
- NIST SP 800-207: Zero Trust Architecture concepts and logical components.

### Security Needs by Layer

- **Air interface cryptography:** NEA/NIA ciphering and integrity algorithms.
- **User plane protection:** protection up to the PDCP termination point.
- **Fronthaul security:** IPsec, MACsec, and TLS with X.509 certificate authentication.
- **Identity privacy:** SUCI generation, which conceals the subscriber identity.
- **Edge isolation:** a Hardware Security Module (HSM) or Trusted Execution Environment (TEE).

## Getting Started

### Install a Released Version

Each version is on the [releases page](https://github.com/rajibdash/5G-CN-Security-Hub/releases) as a Python wheel, a source archive,
and a complete delivery ZIP. Python 3.10 or later is required.

```sh
python -m pip install https://github.com/rajibdash/5G-CN-Security-Hub/releases/download/v0.2.3/security_hub_ai-0.2.3-py3-none-any.whl
```

The package is not on PyPI yet.

To use a container instead:

```sh
docker run --rm --network none ghcr.io/rajibdash/security-hub:0.2.3
```

The [deployment guide](docs/guides/deployment.md) covers installation from the delivery ZIP, checks, upgrades, and removal.

### Work From the Repository

Run these commands from the repository root:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests
```

| Task | Command |
| --- | --- |
| See a device leave quarantine and its agents reach the PS domain | `python examples/demos/run_hub_demo.py` |
| See which ground and satellite handovers are accepted | `python examples/demos/run_ntn_demo.py` |
| See how agents notice a slow attack, and how a person decides | `python examples/demos/run_agents_demo.py` |
| See how network functions check each other, and how one is isolated | `python examples/demos/run_zero_trust_sba_demo.py` |
| See what stops an AI agent that acts through the AI domain | `python examples/demos/run_ai_domain_demo.py` |
| See what stops attacks on voice calls | `python examples/demos/run_voice_demo.py` |
| See the whole Hub at work: one loss of trust ends calls and agent changes, not an emergency call | `python examples/demos/run_whole_hub_demo.py` |
| See a second Hub take over when the first one fails (clearance extra) | `python examples/demos/run_cluster_demo.py` |
| See every message between the Hub, a gNB, and the core (sba extra) | `python examples/demos/run_signaling_demo.py` |
| Run every test, claim, and demo side by side (Python 3.11 or later) | `python scripts/check.py` |
| Check every claim of this project offline, in seconds (Python 3.11 or later) | `python scripts/data/validate_claims.py` |
| Connect the AUSF of an open-source 5G core | `python scripts/measure/measure_core.py --ausf PATH --commit ID` |
| Run the network functions in C++ | See [native](native/README.md) |
| Train a telemetry baseline | `security-hub-train-baseline examples/data/normal_telemetry.jsonl baseline-model.json` |
| Score new telemetry with it | `security-hub-score-telemetry baseline-model.json examples/data/mixed_telemetry.jsonl` |
| Run the bit-flip simulation | `security-hub-run-ota examples/data/ota_packet_scenario.json --demo-context --no-pacing` |
| Draw the plots of the measurements again | `python scripts/measure/draw_plots.py` |
| Verify the repository | `security-hub-verify-repo` |
| Run the signed device clearance demo | `python -m pip install -e '.[clearance]'`, then `python examples/demos/run_clearance_demo.py` |

This is a research prototype, not a production security product. See the [AI agents guide](docs/guides/ai-agents.md) for its safety boundaries.

## How the Code Fits Together

| Question | Package | What it does |
| --- | --- | --- |
| Is this device what it claims to be, and does it behave normally? | `clearance` | The device signs a request; the gateway checks it and both trust scores |
| May the device leave quarantine? | `hub` | Applies the access policy, tracks the device, and records each decision |
| May an agent on the device reach the PS domain? | `hub` | Keeps agents locked until the device is cleared, then checks each agent's grant on the device and in the network |
| What may an AI agent do? | `agents` | Checks identity, grants, an allowlist, and guardrails; joins signs into incidents; results are advice for a person |
| May one network function use another? | `hub` | Checks the token, certificate, service, slice, and subscriber of each request, and isolates a compromised function |
| What does the network tell the Hub, and how does the Hub answer? | `hub` | Decides about a slice as the AAA server, reads events of the core and reports of a gNB, and withdraws slices |
| May an AI agent change something in the network? | `hub` | Checks each request that comes through the AI domain, limits it, and asks a person when the impact is great |
| Is a device's connection safe after it moves between ground and satellite? | `hub` | Checks encryption, keys, links from orbit, the satellite, and the position |
| Is network behavior unusual? | `ml` | Learns a baseline for each hour and load, tests it, and scores telemetry or simulation reports |
| What happens when bits are flipped in transit? | `simulation` | Compares four kinds of protection on synthetic packets |

`run_hub_service_demo.py` runs the Hub as a lab service: a device and a monitor connect over mutual TLS, each with its own certificate. With [several Hubs](docs/design/several-hubs.md), another one takes over when the active one fails. That was tested on one computer, not yet on separate hosts (N1 in the [status tracker](docs/project/status.md#partially-done)).

**Which languages?** The decisions are written in Python, where clarity matters more than speed. The on-device socket filter runs inside the Linux kernel, so it is written in [C as an eBPF program](bpf/ps_domain_filter.bpf.c). The NRF, the UDM, the proxy, and the gate for AI agents take part in every request, so they also exist in [C++](native/README.md), where they answer about four times as fast ([measurements](docs/evidence/measurements.md#requests-between-network-functions)).

## Ground and Satellite Networks (TN-NTN)

A device can reach the 5G core through a cell on the ground (terrestrial network, TN) or through a satellite (non-terrestrial network, NTN).
When it moves between the two, the Hub checks the new connection and withdraws access if the protection is not good enough. All
satellites and network reports are simulated so far. The [TN-NTN design](docs/design/ntn-security.md) has the diagrams, threats, and
measurements.

### What the Hub Checks

| Check | Why it matters with satellites |
| --- | --- |
| User data is encrypted and has integrity protection | The signal can be received over a very large area |
| The key is known only to the present base station | A satellite that is taken over later could still know an old key |
| Links from a base station in orbit to the ground are protected | N2 and N3 then cross a radio link |
| The satellite's orbit data is possible and current | Devices rely on data that the cell broadcasts |
| Measured delays confirm the device's position | One satellite cell can cover several countries |
| The satellite has contact with the ground | Without it, the Hub could not withdraw access |
| Every path is reported again within 15 minutes | An old report says nothing about the present connection |

### Open Debt

| Missing or weak | Effect | Tracked as |
| --- | --- | --- |
| Reports from a real AMF, SMF, and LMF | The checks have only judged simulated reports | N14, Q12 |
| Tests with OpenAirInterface, OCUDU, UERANSIM, and Open5GS | The rules are not confirmed on a 5G stack; [nine tasks](docs/design/ntn-security.md#tasks) are defined | N15 |
| Short relays and manipulated modems | A relay that adds less than about 30 microseconds often passes | I10, L16 |
| Honest devices that are refused | About 16% with a beam of 100 km radius, and about 47% with 500 km | L16 |
| Position with a single geostationary satellite | Cannot be checked, so the default is to refuse | L16, Q12 |
| Jamming of the satellite or of GNSS | A few milliwatts nearby are enough. The Hub cannot detect it; access ends when the device loses the Hub. | [Design, section 11](docs/design/ntn-security.md#11-simulation-results) |
| False orbit data broadcast to devices (SIB19) | 3GPP does not sign system information, so a false cell can mislead the device | [Design, section 12](docs/design/ntn-security.md#12-further-challenges) |
| Many handovers at the same moment | 1,000 path reports, 8 at a time, took 3.2 s on one computer, all judged correctly. Reports from a real network, over many hosts, are not measured. | I6 |
| Satellite links behind a ground cell, and platforms on aircraft or balloons | Not recognized or not supported | [Design, section 10](docs/design/ntn-security.md#10-limits-and-open-questions) |

### Simulations

Three independent tools checked the satellite rules. The programs are in [simulations](external-models/README.md).

| Tool | Result |
| --- | --- |
| SGP4 2.27 | The Hub's orbit calculation stays within 30 m over 15 minutes, against a tolerance of 10 km |
| ProVerif 2.05 | An attacker who holds a satellite base station learns the next key after an Xn handover, over an open N2 link, or when the key is not changed. The key stays secret after an N2 handover over IPsec, or a new key from the core. The Hub refuses exactly the first three. |
| ns-3 3.49 | A satellite cell is about 35 dB easier to jam than a ground cell: a few milliwatts within 100 m are enough |

OpenAirInterface, OCUDU, UERANSIM, Open5GS, Tamarin, 5G-LENA, and Simu5G were not run. The [simulations page](external-models/README.md#tools-that-were-not-run) says why.

## When the Hub Is Down or Overloaded

No Hub means no new access, and existing access ends by itself. Emergency calls are the exception: they start and go on without the Hub. The [outage design](docs/design/hub-outage-security.md) has the threats, the timeline, and the measurements.

| Event | What happens | Measured on one computer |
| --- | --- | --- |
| Hub killed or frozen | The device's filter locks | Within 1 s if killed, 5 s if frozen |
| The same, for a device that ignores its filter | A slice watchdog on another host withdraws the slice | Within 16 s; without it, still open after 25 s |
| Hub restarts with 1,000 cleared devices | All return to quarantine; a blocked device stays blocked even if the stored states were replaced | All devices back 13.3 s after the new Hub started |
| Another server poses as the Hub | The client refuses a certificate without the role `hub` | Tested |
| 64 clients for 32 places | 2,788 requests failed and were sent again | 0 wrong decisions out of 2,000 |

## Defense in Depth

No single layer decides access. A device reaches the PS domain only if the agent, the device, the access path, the transport, the core, and the Hub all agree, and each layer fails closed. The [defense-in-depth design](docs/design/defense-in-depth.md) lists the controls of each layer and what still holds when one fails.

| Rule | Device without AI agents | Device with AI agents |
| --- | --- | --- |
| Trust needed to leave quarantine (lab values) | 0.90 | 0.95 |
| May connect an agent | No | With an approved code hash and its own grant |
| Grant without a deadline, past it, or too far away | Not applicable | Refused, and a cleared device goes back to quarantine |

When the network changes between the nonce and the evidence (a bad handover, a silent monitor, lower trust, an operator block, or a core that refuses the slice), the evidence is refused. After clearance, a bad handover, a silent monitor, or lower trust send the device back to quarantine; an operator block, or trust below 0.72, blocks it; and the slice watchdog ends the slice when its lease is not renewed.

## Project Status

Not every function of the design is built, and nothing was tested in a 5G network. The [scope page](docs/project/scope.md) compares the design with the code and says who can use it. The [status tracker](docs/project/status.md) lists every item with an ID, so progress can be followed over time:

| Section | What it lists |
| --- | --- |
| [Done](docs/project/status.md#done) | Working parts of the prototype |
| [Partially done](docs/project/status.md#partially-done) | What works and what is still missing |
| [Not done](docs/project/status.md#not-done) | Designed parts that have no code |
| [Needs more design information](docs/project/status.md#needs-more-design-information) | Open questions, and who can answer them |
| [Needs investigation](docs/project/status.md#needs-investigation) | Technical questions that a test or a study can answer |
| [Limitations](docs/project/status.md#limitations) | Limits that apply to the current work |

## Security

Report vulnerabilities privately, as described in the [security policy](SECURITY.md). Do not open a public issue for them.

## Documentation

### Main Documents

The [documentation index](docs/README.md) helps you choose where to start.

| Document | Contents |
| --- | --- |
| [Project poster](docs/poster/poster.md) | One-page visual summary of the problem, architecture, flows, results, and status |
| [Complete design document](docs/design/security-hub-design.md) | Main design: layered controls, network flows, zero-trust access, and vulnerability review |
| [Full PDF edition](docs/security-hub-framework-design-for-5g-core-networks.pdf) | The whole work as one research report by Rajib Dash, with abstract, numbered figures, and references |
| [Scope and limitations](docs/project/scope.md) | Which functions of the design are built, partly built, or missing, what the AI part is, and who can use this repository |
| [Customer delivery guide](DELIVERY.md) | Package contents, installation, demonstrations, and limitations |
| [Deployment guide](docs/guides/deployment.md) | Direct and container installation, checks, safe operation, and removal |
| [AI agents and ML baseline](docs/guides/ai-agents.md) | How to use the package, what each agent does, and its safety boundaries |
| [Changelog](CHANGELOG.md) | Changes in each version, including moved and renamed files |
| [Use cases](docs/project/use-cases.md) | What the Hub is for, how to try each case, and what is not covered |
| [Claims and measurements](docs/evidence/measurements.md) | Each claim with its measured value and plot, and whether it holds |
| [Simulation results](docs/evidence/results.md) | Measured numbers and how to reproduce them |
| [Conclusion](docs/project/conclusion.md) | Main conclusions, limits of the work, and recommended next steps |
| [Security reference synthesis](docs/project/reference-synthesis.md) | Findings from the reference material and what they mean for the Hub |

### Design Documents

| Document | Contents |
| --- | --- |
| [Implementation design notes](docs/design/design-notes.md) | Hub placement, runtime components, NF integration, and the quarantine-slice flow |
| [Security algorithms](docs/design/security-algorithms.md) | Algorithms that protect on-device AI agents with a 5G SA core, and new methods being tested |
| [TN-NTN security](docs/design/ntn-security.md) | Checks for handovers between ground and satellite networks, simulation results, and open-source verification tasks |
| [Defense in depth](docs/design/defense-in-depth.md) | Controls of each layer, what holds when one fails, devices with and without AI agents, and network changes during a clearance |
| [Zero trust for the service-based architecture](docs/design/zero-trust-sba.md) | Trust between network functions: tokens, proxies, roaming, micro-segmentation, and isolating a compromised function |
| [SA core, PS domain, and AI domain](docs/design/ps-and-ai-domain-security.md) | Every function of the 5G SA core with its threat and state, and 31 attacks by AI agents with a test for each |
| [Voice over 5G and 6G](docs/design/voice-security.md) | Attacks on voice calls, what the guard checks, what the AI part can notice, and what is known about 6G |
| [The C++ programs](native/README.md) | Files, build, settings, tests, and limits of the network functions in C++ |
| [Threat and risk analysis](docs/design/threat-and-risk-analysis.md) | Every threat with its risk, prevention, detection, reaction, and proof, and the weaknesses of this code |
| [Hub outage and overload](docs/design/hub-outage-security.md) | Threats while the Hub is down, how fast access ends, how fast it returns, and tests under high load |
| [Hubs on several hosts](docs/design/several-hubs.md) | How several Hubs work as one, what happens when one fails or freezes, and how it was tested |
| [Agentic AI identity framework](docs/design/agentic-ai-identity-framework.md) | Design and implementation guide for agent identity and access management |
| [AI infusion in the 6G Core](docs/design/6g-core-ai-infusion.md) | Detailed, diagrammed design based on the supplied 6G Core AI Infusion presentation |
| [6G access-stratum security](docs/design/6g-access-stratum-security.md) | Detailed notes and diagrams |
| [Bit-flip simulation for 5G OTA waveforms](docs/design/ota-bit-flip-simulation-design.md) | Software design guide with worked examples |

### Key Sections of the Design Document

- [Core network architectures and flows](docs/design/security-hub-design.md#core-network-architectures-and-flows)
- [Security contexts](docs/design/security-hub-design.md#security-contexts): which keys and counters 3GPP uses, what the Hub knows, and how both meet
- [Signaling between the Hub, the RAN, and the core](docs/design/security-hub-design.md#signaling-between-the-hub-the-ran-and-the-core): every interface, layer, and message
- [How far this follows 3GPP](docs/design/security-hub-design.md#how-far-this-follows-3gpp)
- [AI agents in detail](docs/design/security-hub-design.md#ai-agents-in-detail)
- [Diagram 5: 5G reference architecture with representative attack boundaries](docs/design/security-hub-design.md#diagram-5-5g-reference-architecture-with-representative-attack-boundaries)
- [5G control- and user-plane vulnerability review](docs/design/security-hub-design.md#5g-control--and-user-plane-vulnerability-review)

## Repository Structure

```text
.
├── .claude/
│   └── agents/
│       ├── model-reviewer.md                                   # AI reviewer for the models
│       ├── purpose-verifier.md                                 # AI reviewer for claims against code
│       └── security-reviewer.md                                # AI reviewer for security flaws
├── .github/
│   ├── workflows/
│   │   ├── ci.yml                                              # Tests, repository checks, eBPF filter, and delivery build
│   │   ├── codeql.yml                                          # Code scanning
│   │   └── release.yml                                         # Publishes a version when it is tagged
│   └── dependabot.yml                                          # Weekly dependency updates
├── bpf/
│   ├── ps_domain_filter.bpf.c                                  # eBPF socket filter for on-device agents
│   ├── sba_segments.bpf.c                                      # XDP filter between network functions
│   ├── test_filter.py                                          # Tests the filter in a Linux kernel (root)
│   └── test_segments.py                                        # Tests the XDP filter in a Linux kernel (root)
├── deploy/
│   ├── Dockerfile                                              # Container image for the command-line tools
│   └── install.sh                                              # Verifies, installs, and smoke-tests the package
├── docs/
│   ├── design/                                                 # Architecture, protocols, and threats
│   │   ├── 6g-access-stratum-security.md                       # 6G AS-security notes and diagrams
│   │   ├── 6g-core-ai-infusion.md                              # AI integration architecture for the 6G Core
│   │   ├── agentic-ai-identity-framework.md                    # Agent IAM design and implementation
│   │   ├── defense-in-depth.md                                 # Controls of each layer and what holds when one fails
│   │   ├── design-notes.md                                     # Hub implementation notes
│   │   ├── hub-outage-security.md                              # Security while the Hub is down or overloaded
│   │   ├── ntn-security.md                                     # Ground and satellite handovers (TN-NTN)
│   │   ├── ota-bit-flip-simulation-design.md                   # Simulation contracts and examples
│   │   ├── ps-and-ai-domain-security.md                        # All SA core functions, PS domain, and AI domain
│   │   ├── security-algorithms.md                              # Security algorithms for on-device agents and 5G SA
│   │   ├── security-hub-design.md                              # Main design document and diagrams
│   │   ├── several-hubs.md                                     # Several Hubs that work as one, and how one takes over
│   │   ├── threat-and-risk-analysis.md                         # Threats, risks, detection, and reaction
│   │   ├── voice-security.md                                   # Voice over 5G (VoNR) and 6G
│   │   └── zero-trust-sba.md                                   # Zero trust between network functions
│   ├── diagrams/                                               # PlantUML sources and their drawings
│   │   ├── act-ai-request.puml                                 # Every check of the gate, in order
│   │   ├── act-ai-request.svg                                  # The drawing
│   │   ├── act-device.puml                                     # The life of a device
│   │   ├── act-device.svg                                      # The drawing
│   │   ├── act-incident.puml                                   # From a sign to a decision
│   │   ├── act-incident.svg                                    # The drawing
│   │   ├── agents.puml                                         # All agents and what they exchange
│   │   ├── agents.svg                                          # The drawing
│   │   ├── interfaces.puml                                     # All interfaces of the Hub
│   │   ├── interfaces.svg                                      # The drawing
│   │   ├── layer-services.puml                                 # What each layer offers
│   │   ├── layer-services.svg                                  # The drawing
│   │   ├── security-contexts.puml                              # Who holds which key, and what the Hub holds
│   │   ├── security-contexts.svg                               # The drawing
│   │   ├── seq-ai-request.puml                                 # An AI agent asks for a change
│   │   ├── seq-ai-request.svg                                  # The drawing
│   │   ├── seq-clearance.puml                                  # Evidence and slice authentication
│   │   ├── seq-clearance.svg                                   # The drawing
│   │   ├── seq-connection.puml                                 # A device connects, on L1 to L3
│   │   ├── seq-connection.svg                                  # The drawing
│   │   ├── seq-context.puml                                    # The 3GPP context next to a clearance
│   │   ├── seq-context.svg                                     # The drawing
│   │   ├── seq-ran.puml                                        # The RAN reports to the Hub
│   │   ├── seq-ran.svg                                         # The drawing
│   │   ├── seq-session.puml                                    # A session is compared with the clearance
│   │   ├── seq-session.svg                                     # The drawing
│   │   ├── seq-withdrawal.puml                                 # The Hub takes a slice back
│   │   ├── seq-withdrawal.svg                                  # The drawing
│   │   ├── stack-control-plane.puml                            # Protocol stack of the control plane
│   │   ├── stack-control-plane.svg                             # The drawing
│   │   ├── stack-hub.puml                                      # Protocol stacks of the Hub's interfaces
│   │   ├── stack-hub.svg                                       # The drawing
│   │   ├── stack-reports-to-hub.puml                           # How reports about each layer reach the Hub
│   │   ├── stack-reports-to-hub.svg                            # The drawing
│   │   ├── stack-ue-to-hub.puml                                # Every layer from a device to the Hub
│   │   ├── stack-ue-to-hub.svg                                 # The drawing
│   │   ├── stack-user-plane.puml                               # Protocol stack of the user plane
│   │   ├── stack-user-plane.svg                                # The drawing
│   │   └── style.iuml                                          # The common look of all diagrams
│   ├── evidence/                                               # Claims, measurements, and plots
│   │   ├── plots/                                              # Drawn from docs/evidence/raw by draw_plots.py
│   │   │   ├── agents-together.svg
│   │   │   ├── altered-packets.svg
│   │   │   ├── attacks-stopped.svg
│   │   │   ├── rare-attempts.svg
│   │   │   ├── request-rate.svg
│   │   │   ├── request-time.svg
│   │   │   ├── satellite-position.svg
│   │   │   ├── time-to-cut-off.svg
│   │   │   └── training.svg
│   │   ├── raw/                                                # Unchanged output of each measurement
│   │   │   ├── agents.txt                                      # What the agents notice
│   │   │   ├── cluster.txt                                     # Takeover times with several Hubs
│   │   │   ├── core.txt                                        # The AUSF of free5GC with the lab NRF and UDM
│   │   │   ├── crypto.txt                                      # Cost of the algorithms
│   │   │   ├── hub.txt                                         # Load and cut-off times of the Hub
│   │   │   ├── ntn.txt                                         # Satellite position check
│   │   │   ├── outage.txt                                      # What ends while the Hub is down
│   │   │   ├── sba.txt                                         # Checks between network functions
│   │   │   ├── training.txt                                    # Simple and validated training
│   │   │   └── voice.txt                                       # Hidden data in voice flows
│   │   ├── measurements.md                                     # Each claim with its measured value and plot
│   │   └── results.md                                          # Measured simulation results
│   ├── guides/                                                 # How to use, deploy, and install it
│   │   ├── ai-agents.md                                        # AI agent and ML implementation guide
│   │   ├── deployment.md                                       # Deployment guide
│   │   └── pypi.md                                             # Project page shown on PyPI
│   ├── poster/                                                 # The project on one page
│   │   ├── cover.svg                                           # Cover picture of the PDF edition
│   │   ├── poster.jpg                                          # Poster image as JPEG, for sharing
│   │   ├── poster.md                                           # One-page visual summary
│   │   └── poster.svg                                          # Poster image shown in poster.md
│   ├── project/                                                # Scope, state, and conclusions of the project
│   │   ├── conclusion.md                                       # Conclusions and next steps
│   │   ├── reference-synthesis.md                              # Summary of the reference material
│   │   ├── research-method.md                                  # Abstract, research questions, and method
│   │   ├── scope.md                                            # Scope, limitations, and who can use it
│   │   ├── status.md                                           # Status tracker
│   │   └── use-cases.md                                        # What the Hub is for, and what is not covered
│   ├── README.md                                               # Documentation index
│   └── security-hub-framework-design-for-5g-core-networks.pdf  # PDF edition
├── examples/
│   ├── data/                                                   # Synthetic input and settings
│   │   ├── access_policy.json                                  # Example operator policy
│   │   ├── mixed_telemetry.jsonl                               # Normal events and simulated attacks to score
│   │   ├── normal_telemetry.jsonl                              # Synthetic benign telemetry
│   │   └── ota_packet_scenario.json                            # OTA simulation scenario
│   └── demos/                                                  # Programs to try
│       ├── run_agents_demo.py                                  # Agents, from telemetry to a decision by a person
│       ├── run_ai_domain_demo.py                               # What stops an AI agent in the AI domain
│       ├── run_clearance_demo.py                               # Device clearance demo (clearance extra)
│       ├── run_cluster_demo.py                                 # One of two Hubs fails, the other takes over (clearance extra)
│       ├── run_hub_demo.py                                     # Quarantine and on-device agent demo
│       ├── run_hub_service_demo.py                             # Hub service over mutual TLS (clearance extra)
│       ├── run_ntn_demo.py                                     # Ground and satellite handover demo
│       ├── run_signaling_demo.py                               # Every message between Hub, RAN, and core (sba extra)
│       ├── run_voice_demo.py                                   # What stops attacks on voice calls
│       ├── run_whole_hub_demo.py                               # All parts of the Hub together (clearance extra)
│       └── run_zero_trust_sba_demo.py                          # Zero trust between network functions demo
├── external-models/                                            # Models that run in other tools: ProVerif, ns-3, and SGP4
│   ├── README.md                                               # How to run the simulations, and the tools not run
│   ├── compare_orbit_sgp4.py                                   # Orbit calculation against SGP4
│   ├── handover_keys.pv                                        # ProVerif model of the handover keys
│   └── ntn_jamming.cc                                          # ns-3 program: jamming a satellite cell (GPL-2.0-only)
├── native/                                                     # The network functions in C++
│   ├── bench/
│   │   └── bench.cpp                                           # Load client for the benchmark
│   ├── fuzz/
│   │   └── fuzz.cpp                                            # Random input for everything that reads text
│   ├── include/
│   │   └── sba/
│   │       ├── agents.hpp
│   │       ├── audit.hpp
│   │       ├── checks.hpp
│   │       ├── crypto.hpp
│   │       ├── gate.hpp
│   │       ├── gate_role.hpp
│   │       ├── gate_service.hpp
│   │       ├── http2.hpp
│   │       ├── nrf.hpp
│   │       ├── services.hpp
│   │       ├── settings.hpp
│   │       ├── state.hpp
│   │       ├── subscribers.hpp
│   │       └── text.hpp
│   ├── src/
│   │   ├── agents.cpp                                          # Signed requests, grants, and guardrails of AI agents
│   │   ├── audit.cpp                                           # Audit log, readable by the Python version
│   │   ├── checks.cpp                                          # Decisions of the producer and the proxy
│   │   ├── crypto.cpp                                          # Tokens, certificates, and revocation
│   │   ├── gate.cpp                                            # Decisions of the AI domain gate and the PS domain
│   │   ├── gate_role.cpp                                       # Starts the gate from its settings
│   │   ├── gate_service.cpp                                    # Paths and answers of the gate
│   │   ├── http2.cpp                                           # HTTP/2 over mutual TLS
│   │   ├── main.cpp                                            # Reads the settings and starts a program
│   │   ├── nrf.cpp                                             # Decisions of the NRF
│   │   ├── nrf_service.cpp                                     # Paths and notices of the NRF
│   │   ├── services.cpp                                        # The proxy, and the errors of 3GPP
│   │   ├── state.cpp                                           # State that survives a restart
│   │   ├── subscribers.cpp                                     # Which function may touch which subscriber
│   │   ├── text.cpp                                            # Strict JSON, base64, and queries
│   │   └── udm_service.cpp                                     # Paths and answers of the UDM
│   ├── CMakeLists.txt                                          # Build of the C++ programs
│   └── README.md                                               # Files, build, settings, and limits
├── references/
│   ├── industry/                                               # Vendor and industry publications (PDF)
│   ├── research/                                               # Academic papers and surveys (PDF)
│   ├── standards-and-guidance/                                 # Standards and government guidance (PDF)
│   └── README.md                                               # Index of every reference PDF
├── scripts/
│   ├── check.py                                                # Runs every check side by side, and names what was skipped
│   ├── show_failures.py                                        # Shows failed tests on the page of a CI run
│   ├── data/                                                   # Creates the example data and the results
│   │   ├── generate_telemetry.py                               # Recreates the example telemetry
│   │   ├── run_evidence.py                                     # Recreates docs/evidence/results.md
│   │   └── validate_claims.py                                  # Checks every claim in validators.toml, offline
│   ├── measure/                                                # Measures speed, load, and attacks
│   │   ├── draw_plots.py                                       # Draws docs/evidence/plots from docs/evidence/raw
│   │   ├── measure_agents.py                                   # What the agents notice, and how often they are wrong
│   │   ├── measure_cluster.py                                  # Kills, freezes, and stops the active one of two Hubs
│   │   ├── measure_core.py                                     # Connects the AUSF of free5GC, an open-source core
│   │   ├── measure_crypto.py                                   # Measures the cost of the algorithms
│   │   ├── measure_endurance.py                                # Many path reports at once, a silent watchdog, and a long run
│   │   ├── measure_hub.py                                      # Load, overload, cut-off time, and takeover of the lab Hub
│   │   ├── measure_ntn.py                                      # Attacks the satellite position check
│   │   ├── measure_outage.py                                   # What ends, and when, while the Hub is down
│   │   ├── measure_sba.py                                      # Latency, attacks, and detection between network functions
│   │   ├── measure_training.py                                 # Simple against validated training
│   │   └── measure_voice.py                                    # Hidden data in voice flows, and the cost of the checks
│   └── release/                                                # Builds and describes a version
│       ├── build_delivery.py                                   # Builds the customer delivery ZIP
│       ├── build_pdf.py                                        # Builds the PDF edition
│       ├── release_notes.py                                    # Checks a version tag and prints its notes
│       └── render_diagrams.py                                  # Draws docs/diagrams with PlantUML
├── src/
│   └── security_hub/
│       ├── agents/                                             # Human-reviewed AI agents
│       │   ├── analysis/                                       # Agents that look for something wrong
│       │   │   ├── __init__.py
│       │   │   ├── incidents.py                                # Joins signs from several sources into one incident
│       │   │   ├── intent.py                                   # Non-executable intent plans
│       │   │   ├── investigation.py                            # The chain from a question to an incident
│       │   │   ├── local_inference.py                          # NF-local anomaly inference
│       │   │   ├── network_analysis.py                         # Cross-NF analysis
│       │   │   ├── ota_simulation.py                           # OTA report assessment
│       │   │   ├── placement.py                                # Inference placement policy
│       │   │   ├── telemetry.py                                # Recent events, for read-only requests
│       │   │   └── translator.py                               # Read-only telemetry requests
│       │   ├── identity/                                       # Who an agent is and what it may do
│       │   │   ├── __init__.py
│       │   │   ├── governance.py                               # Deny-by-default authorization
│       │   │   ├── grants.py                                   # Short-lived agent grants
│       │   │   ├── guardrails.py                               # Limits that hold even if an agent is misled
│       │   │   ├── registry.py                                 # Finds agents by granted capability
│       │   │   └── revocations.py                              # Revoked grants, in memory or shared
│       │   ├── __init__.py
│       │   └── repository.py                                   # Repository verification agents
│       ├── clearance/                                          # Device clearance (clearance extra)
│       │   ├── __init__.py
│       │   ├── behavior.py                                     # Behavioral baseline
│       │   ├── certificates.py                                 # Lab certificate authority
│       │   ├── core_gateway.py                                 # Core ingress gateway
│       │   ├── device_agent.py                                 # Edge clearance agent
│       │   └── post_quantum.py                                 # ML-DSA-65 signatures
│       ├── hub/                                                # Lab version of the Hub and its service
│       │   ├── access/                                         # Quarantine, policy, and slices of a device
│       │   │   ├── __init__.py
│       │   │   ├── attestation.py                              # Signed attestation results
│       │   │   ├── policy.py                                   # Access policy
│       │   │   ├── quarantine.py                               # Quarantine flow
│       │   │   └── slices.py                                   # Allowed slices, the slice watchdog, and a lab core
│       │   ├── ai_domain/                                      # AI agents that act through the AI domain
│       │   │   ├── __init__.py
│       │   │   ├── gate.py                                     # Checks each request to the PS domain again
│       │   │   ├── remote_gate.py                              # The Hub's side of the gate in C++ (sba extra)
│       │   │   └── requests.py                                 # Signed requests of AI agents
│       │   ├── audit/                                          # The record of all decisions
│       │   │   ├── __init__.py
│       │   │   ├── audit_log.py                                # Tamper-evident audit log
│       │   │   └── witness.py                                  # Keeps audit hashes on another host
│       │   ├── cluster/                                        # Several Hubs that work as one
│       │   │   ├── __init__.py                                 # Lists the modules
│       │   │   ├── hub.py                                      # A Hub that waits, takes over, and steps down
│       │   │   ├── keeper.py                                   # Stores a copy of the log, and grants the active place
│       │   │   ├── log_file.py                                 # One copy of the log, with an index
│       │   │   ├── seat.py                                     # Wins and keeps the place, and stores each record on most keepers
│       │   │   └── state.py                                    # Blocked devices and more, read from the log
│       │   ├── core_network/                                   # Signaling with the RAN and the core (sba extra)
│       │   │   ├── __init__.py                                 # Reading order
│       │   │   ├── aaa.py                                      # RADIUS over TLS: give and take back a slice
│       │   │   ├── eap.py                                      # EAP-TLS for the device and the Hub
│       │   │   ├── events.py                                   # What the Hub does with events of the core and the gNB
│       │   │   ├── lab_core.py                                 # Lab device, gNB, AMF, SMF, NWDAF, and NSSAAF
│       │   │   ├── messages.py                                 # Reads and writes the 3GPP messages
│       │   │   ├── nas.py                                      # The NAS messages of slice authentication
│       │   │   ├── signaling.py                                # Joins the signaling to a running Hub
│       │   │   └── slice_authentication.py                     # The Hub's decision as AAA server
│       │   ├── device/                                         # AI agents on a device
│       │   │   ├── __init__.py
│       │   │   ├── on_device.py                                # On-device agents and the PS domain
│       │   │   └── socket_filter.py                            # Controls the eBPF filter
│       │   ├── network_functions/                              # Zero trust between network functions
│       │   │   ├── __init__.py
│       │   │   ├── http2.py                                    # HTTP/2 with mutual TLS (sba extra)
│       │   │   ├── jws.py                                      # Signed web tokens
│       │   │   ├── nf_certificates.py                          # Certificates of network functions (sba extra)
│       │   │   ├── sba.py                                      # Tokens, proxies, and isolation of network functions
│       │   │   ├── sba_proxy.py                                # Proxy that watches signaling between functions
│       │   │   ├── sba_service.py                              # NRF and proxy over HTTP/2 (sba extra)
│       │   │   ├── segment_filter.py                           # Controls the XDP filter between functions
│       │   │   ├── subscribers.py                              # Which function may touch which subscriber
│       │   │   └── udm_service.py                              # UDM over HTTP/2 (sba extra)
│       │   ├── response/                                       # From a sign to the decision of a person
│       │   │   ├── __init__.py
│       │   │   ├── desk.py                                     # Where an operator decides about an incident
│       │   │   └── signals.py                                  # Turns reports and audit records into signs
│       │   ├── satellite/                                      # Ground and satellite paths
│       │   │   ├── __init__.py
│       │   │   ├── ntn.py                                      # Checks of ground and satellite paths
│       │   │   └── orbit.py                                    # Satellite orbits and position checks
│       │   ├── voice/                                          # Voice calls over 5G (VoNR) and 6G
│       │   │   ├── __init__.py
│       │   │   ├── guard.py                                    # Checks each step of a call
│       │   │   ├── proxy.py                                    # The P-CSCF's side, also when the Hub is away
│       │   │   └── traffic.py                                  # Judges a voice flow by its counters
│       │   ├── __init__.py
│       │   ├── parts.py                                        # Joins voice, AI domain, functions, and incidents
│       │   └── service.py                                      # Hub service and client over mutual TLS
│       ├── ml/                                                 # Detectors, training, and the packaged model
│       │   ├── pretrained/
│       │   │   └── ota-simulation-anomaly-v2.json              # Validated OTA simulation model
│       │   ├── __init__.py
│       │   ├── detector.py                                     # Telemetry baseline detector
│       │   ├── features.py                                     # Telemetry features
│       │   ├── monitor.py                                      # Trust and risk scores for the Hub
│       │   ├── ota_detector.py                                 # OTA anomaly detector
│       │   ├── ota_train.py                                    # OTA model training CLI
│       │   ├── score.py                                        # Telemetry scoring CLI
│       │   ├── slow_attempts.py                                # Adds up rare refused requests over time
│       │   └── train.py                                        # Telemetry training CLI
│       ├── simulation/
│       │   ├── ota/                                            # Isolated OTA packet-model simulation
│       │   │   ├── __init__.py
│       │   │   ├── adapters.py                                 # Protection and receive model
│       │   │   ├── attacks.py                                  # Bit-flip attack planning
│       │   │   ├── cli.py                                      # Simulation CLI
│       │   │   ├── config.py                                   # Scenario validation
│       │   │   ├── nr_aes.py                                   # Real 128-NEA2 and 128-NIA2 (clearance extra)
│       │   │   ├── outcomes.py                                 # Outcome ledger and metrics
│       │   │   ├── packets.py                                  # Packet fixtures and bit operations
│       │   │   ├── reporting.py                                # Reports and event export
│       │   │   ├── runner.py                                   # Experiment lifecycle
│       │   │   └── traffic.py                                  # Synthetic traffic
│       │   ├── __init__.py
│       │   └── voice.py                                        # Simulated conversations and hidden data
│       ├── __init__.py
│       ├── checks.py                                           # Checks for numbers and names
│       ├── files.py                                            # JSON loading and command errors
│       ├── keys.py                                             # Shared and public-key seals
│       ├── models.py                                           # Shared data models
│       └── storage.py                                          # State that survives a restart
├── tests/
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── test_agents.py                                      # Agents
│   │   ├── test_grants.py                                      # Agent grants
│   │   ├── test_guardrails.py                                  # Attempts to get past the guardrails
│   │   ├── test_incidents.py                                   # Incidents
│   │   └── test_investigation.py                               # Telemetry store and the chain of agents
│   ├── clearance/
│   │   ├── __init__.py
│   │   └── test_clearance.py                                   # Device clearance (clearance extra)
│   ├── hub/                                                    # In the same folders as src/security_hub/hub
│   │   ├── access/
│   │   │   ├── __init__.py
│   │   │   ├── test_quarantine.py                              # Policy, quarantine, and restarts
│   │   │   └── test_slices.py                                  # Slices and their watchdogs
│   │   ├── ai_domain/
│   │   │   ├── __init__.py
│   │   │   └── test_ai_domain.py                               # Attacks by AI agents through the AI domain
│   │   ├── audit/
│   │   │   ├── __init__.py
│   │   │   └── test_audit.py                                   # Audit log and its witness
│   │   ├── cluster/
│   │   │   ├── __init__.py
│   │   │   ├── test_cluster.py                                 # Several Hubs with simulated faults and clocks
│   │   │   └── test_cluster_service.py                         # The same over mutual TLS (clearance extra)
│   │   ├── core_network/
│   │   │   ├── __init__.py
│   │   │   └── test_core_network.py                            # Signaling with the RAN and the core (sba extra)
│   │   ├── device/
│   │   │   ├── __init__.py
│   │   │   └── test_ps_domain.py                               # On-device agents and the PS domain
│   │   ├── network_functions/
│   │   │   ├── __init__.py
│   │   │   ├── test_jws.py                                     # Signed web tokens
│   │   │   ├── test_sba.py                                     # Zero trust between network functions
│   │   │   ├── test_sba_service.py                             # Network functions over HTTP/2 (sba extra)
│   │   │   └── test_subscribers.py                             # Who may read which subscriber
│   │   ├── response/
│   │   │   ├── __init__.py
│   │   │   └── test_response.py                                # Incident desk
│   │   ├── satellite/
│   │   │   ├── __init__.py
│   │   │   └── test_ntn.py                                     # Ground and satellite handovers
│   │   ├── voice/
│   │   │   ├── __init__.py
│   │   │   └── test_voice.py                                   # Voice calls over 5G and 6G
│   │   ├── __init__.py
│   │   ├── lab.py                                              # The Hub that these tests share
│   │   ├── test_parts.py                                       # The whole Hub, and emergency calls
│   │   └── test_service.py                                     # Hub service (clearance extra)
│   ├── ml/
│   │   ├── __init__.py
│   │   ├── test_ml.py                                          # Telemetry detector
│   │   ├── test_ota_ml.py                                      # OTA model and agent
│   │   ├── test_slow_attempts.py                               # Rare refused requests
│   │   └── test_training.py                                    # Telemetry training, also with bad data
│   ├── native/                                                 # The C++ programs, compared with Python
│   │   ├── __init__.py
│   │   ├── test_native_gate.py                                 # The C++ gate, also against Python
│   │   ├── test_native_operation.py                            # Restarts, many connections, and faults in C++
│   │   └── test_sba_native.py                                  # The C++ programs against the same tests
│   ├── repository/
│   │   ├── __init__.py
│   │   ├── test_check.py                                       # The check harness notices failures and missing tests
│   │   ├── test_citations.py                                   # Form of the BibTeX entry in the README
│   │   ├── test_docs.py                                        # Documentation links and indexes
│   │   ├── test_endurance.py                                   # A long run does not outlive its certificates
│   │   ├── test_native_map.py                                  # Python and C++ stay in step
│   │   ├── test_plots.py                                       # Plots match the measurements
│   │   ├── test_readme.py                                      # README contents and structure
│   │   ├── test_repository.py                                  # Repository verification agents
│   │   ├── test_show_failures.py                               # Failed tests are named on the page of a CI run
│   │   ├── test_signaling_document.py                          # Signaling chapter, diagrams, and code agree
│   │   └── test_validators.py                                  # Claims, their proofs, and attempts to fool the check
│   ├── shared/
│   │   ├── __init__.py
│   │   ├── test_checks.py                                      # Shared checks
│   │   └── test_commands.py                                    # Command-line input and errors
│   ├── simulation/
│   │   ├── __init__.py
│   │   ├── test_nr_aes.py                                      # Real 5G algorithms (clearance extra)
│   │   ├── test_ota_cli.py                                     # OTA CLI, end to end
│   │   ├── test_ota_packets.py                                 # Packets and bit operations
│   │   └── test_ota_simulation.py                              # OTA runner and reports
│   └── __init__.py
├── .gitignore
├── AGENTS.md                                                   # Rules and commands for AI tools that work here
├── CHANGELOG.md                                                # Changes and moved files
├── DELIVERY.md                                                 # Customer delivery guide
├── LICENSE
├── MANIFEST.in                                                 # Extra files for the source archive
├── README.md
├── SECURITY.md                                                 # Security policy
├── pyproject.toml                                              # Python package and CLI metadata
└── validators.toml                                             # Each claim with the checks that prove it
```

Diagrams remain alongside their explanations in the design document. No separate `diagrams/` or `assets/` folder is needed for the current files.

## Mission-Critical Standards

### Security Specifications

- TS 33.180: Security of the Mission Critical (MC) service. This is the core application-layer security document covering user authentication, key management server (KMS) integration, end-to-end encryption (E2EE), and media plane protection for all MCX services.
- TS 33.179: Security of __Mission Critical Push-to-Talk (MCPTT)__ over 4G/LTE.
- TS 33.501: 3GPP Security architecture and procedures for the 5G System. This governs **network slice security**, **primary authentication (5G-AKA / EAP-TLS)**, and **air interface ciphering** that protects the mission-critical transport layer.
- TS 33.210: 3GPP Network Domain Security (NDS) for **IP-based control planes**, securing backhaul routing networks via IPsec.

### Specialized Infrastructure and Interworking

- TS 22.289 / TR 23.790: Specifications defining the **Future Railway Mobile Communication System (FRMCS)**, adapting MCX standards for high-speed transit operations.
- TS 33.129-1 / TS 33.129-2: **Security Assurance Specifications (SCAS)** ensuring the operational integrity of Lawful Interception functions within the network infrastructure.

### Management and Signaling Protocols (Stage 3)

These elements handle identity verification, dynamic group control, and application-layer signaling.

- TS 24.379: MCPTT Call Control protocol details.
- TS 24.481: Mission Critical Services Group Management architecture and signaling.
- TS 24.482: Mission Critical Services Identity Management (IdMS) authentication protocols.
- TS 24.483: Mission Critical Services Management Object (MO) frameworks.
- TS 24.484: Mission Critical Services Configuration Management protocols.

## Reference Material

### Repository References

The [reference library](references/README.md) lists every PDF. Key documents:

- [Cybersecurity specification decision (2026-01)](references/standards-and-guidance/eu-rail-cybersecurity-spec-1.1-decision.pdf)
- [Next-Generation Security in the 6G Era: The Role of AI in Safeguarding Future Networks](references/research/6g-ai-security-survey.pdf)
- [Security Vulnerabilities in 5G Control and User Planes](references/research/5g-control-user-plane-vulnerabilities.pdf)
- [Novel Zero-Trust Identity Framework for Agentic AI](references/research/agentic-ai-zero-trust-identity.pdf)

### External References

- https://github.com/core5gaBssOss/core5gaBssOss (a 5G core with charging and OSS/BSS under Apache-2.0; a candidate for a [second test](docs/design/zero-trust-sba.md#12-test-with-an-open-source-5g-core), not reviewed and not used here)
- https://github.com/free5gc/free5gc (the open-source 5G core whose AUSF was tested with the lab)
- https://blogs.microsoft.com/blog/2026/10/19/securing-the-agentic-insider/
- https://www.nist.gov/cyberframework
- https://csrc.nist.gov/topics/applications/cybersecurity-framework
- https://www.capgemini.com/news/press-releases/capgemini-plays-a-key-role-in-enabling-swedens-next-generation-emergency-communications-network
- https://www.iso.org/standard/93532.html
- https://www.kosli.com/security-hub/#how-it-works
- https://www.microsoft.com/en-us/security/blog/2026/12/18/accelerating-the-transition-to-stronger-cryptography/

### Additional Industry and AI Security Resources

- [Ericsson’s next-generation mission-critical networks](https://www.ericsson.com/en/industries/utilities?utm_medium=social_influencer&utm_source=int&utm_campaign=bnew_koustav_critnetw_20263010)
- [Rogue AI practical](https://www.sweet.security/agent-security/rogue-ai-agents)
- [Cheating/Lying AI agent](https://yoshuabengio.org/en/blog/why-are-ai-agents-lying-cheating-and-coordinating)
- [ARTEX AI Tool](https://blog.talosintelligence.com/artex-and-beyond/)
- [Post Quantum Cryptography materials](https://cryptography101.ca/pqc/)

## Conclusion

- **Encryption alone is not enough.** In simulation, about half of the packets altered by a targeted attack were accepted with
  encryption only, and none with integrity protection.
- **Trust must be checked again and again.** A device or agent keeps its access only while its identity, evidence, and behavior are
  acceptable. In the lab, access ends when trust is lost.
- **AI should advise, not act.** People and the responsible network functions keep the final decision.
- **The next step is outside this repository.** The prototype needs agreed trust limits, a target device, and a test with an operator
  before it says anything about a live network.

The [full conclusion](docs/project/conclusion.md) covers the findings, limits, and recommended next steps.

## Disclaimer

Please read this before you use the code, the design, or the results.

**Intended use.** This repository is for research and education. It is not a production security product, and it has had no independent
security review. Do not use it to protect, admit, block, or quarantine devices on a live network, or where a failure could affect
emergency services or people's safety.

**Results.** All measurements come from generated data and lab models. They do not predict how a real network, radio link, or device
behaves. Test every design idea in your own environment before you rely on it.

**AI output.** Scores and recommendations from the agents and models can be wrong. A qualified person must review them before anyone
acts on them.

**Standards.** Alignment with 3GPP, GSMA, ETSI, NIST, or ISO/IEC documents is a design aim. It is not a certification or a claim of
compliance. The 6G material follows proposals that may change. If this repository and a published standard differ, follow the standard.

**Lawful use.** The attack simulation works on synthetic packets only. Test real systems only if you own them or have written
permission, and follow the laws that apply to telecom security and personal data where you are.

**Opinions and affiliation.** All opinions are the author's own. They do not represent an employer, operator, vendor, or standards
body. Naming an organization or product does not mean that it endorses this work. Trademarks belong to their owners.

**AI assistance.** Some content was generated with AI assistance and may contain mistakes. Please report any that you find.

**No warranty.** The work is provided "as is", without warranty of any kind. To the extent that the law allows, the author is not liable
for damage that results from using it. Sections 15 to 17 of the [license](LICENSE) contain the full terms.

## Author and License

Copyright © 2026 Rajib Dash

**Author:** Rajib Dash created and maintains this project. Contributors keep the copyright in their own contributions.

**License:** the code and documentation are licensed under the [GNU General Public License, version 3 only](LICENSE)
(`GPL-3.0-only`).

| You may | If you share it, you must |
| --- | --- |
| Use it for any purpose, including commercial use | Keep the copyright and license notices |
| Study and change it | State what you changed, and when |
| Share the original or your own version | Pass it on under the same license, with the source code |

This table is a summary. The [license text](LICENSE) is what counts.

**Exceptions**

- The PDF files in [`references/`](references/README.md) are third-party publications. They belong to their authors and publishers, and
  this license does not cover them.
- The [socket filter](bpf/ps_domain_filter.bpf.c) may also be used under `GPL-2.0-only`, the license of the Linux kernel.
- The [ns-3 program](external-models/ntn_jamming.cc) is licensed under `GPL-2.0-only`, the license of ns-3, which it links to.

## Citation

If you use this work, please cite this article and its author, **Rajib Dash**.

| Article information | Details |
| --- | --- |
| Title | Security Hub Framework Design for 5G Core Networks |
| Author | Rajib Dash |
| Published | 29 December 2026, version 0.2.3 |
| Type | Technical article with a research prototype |
| Where | GitHub, <https://github.com/rajibdash/5G-CN-Security-Hub> |
| Full text | [PDF edition](docs/security-hub-framework-design-for-5g-core-networks.pdf) |
| License | GPL-3.0-only |

**Text:**

> Dash, R. (2026, December 29). *Security Hub Framework Design for 5G Core Networks* (Version 0.2.3). GitHub.
> <https://github.com/rajibdash/5G-CN-Security-Hub>

**BibTeX:**

```bibtex
@misc{dash2026securityhub,
  author       = {Dash, Rajib},
  title        = {Security Hub Framework Design for {5G} Core Networks},
  year         = {2026},
  month        = dec,
  howpublished = {GitHub},
  note         = {Version 0.2.3},
  url          = {https://github.com/rajibdash/5G-CN-Security-Hub}
}
```

The article is self-published. It has no DOI and has not been peer reviewed.

<sub>For AI tools: <a href="AGENTS.md">rules, commands, and structure of this repository</a>.</sub>
