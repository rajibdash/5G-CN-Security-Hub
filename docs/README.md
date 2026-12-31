<h1 align="center">Documentation</h1>

New here? Start with the [poster](poster/poster.md), then see on the [scope page](project/scope.md) what exists, what is missing, and who can use it.

## Overview

| Document | Read it to |
| --- | --- |
| [Poster](poster/poster.md) | See the problem, architecture, flows, and results in one place |
| [PDF edition](security-hub-framework-design-for-5g-core-networks.pdf) | Read or print everything as one research report, with abstract, numbered figures, and references |

## Project

| Document | Read it to |
| --- | --- |
| [Research questions and method](project/research-method.md) | See the abstract, the questions with short answers, the method, and what limits the results |
| [Scope and limitations](project/scope.md) | Compare the design with the code, see what the AI part is, and find out whether the project suits you |
| [Status tracker](project/status.md) | See what is done, partly done, missing, or waiting for a decision |
| [Use cases](project/use-cases.md) | See what the Hub is for, how to try each case, and which cases are not covered |
| [Conclusion](project/conclusion.md) | Get the main conclusions and next steps |
| [Reference synthesis](project/reference-synthesis.md) | See what the source material means for the Hub |

## Evidence

| Document | Read it to |
| --- | --- |
| [Claims and measurements](evidence/measurements.md) | Compare each claim with the measured value, with plots, and see which claims do not hold |
| [Simulation results](evidence/results.md) | See the measured numbers and how to reproduce them |

## Design

| Document | Read it to |
| --- | --- |
| [Security Hub design](design/security-hub-design.md) | Understand the main design: network diagrams, every interface of the Hub, protocol stacks from L1 up, message contents, AI agents, and a comparison with TS 33.501 |
| [Implementation design notes](design/design-notes.md) | See the Hub's components, integration points, and quarantine flow |
| [Security algorithms](design/security-algorithms.md) | See which algorithms protect on-device agents, and which new ones are being tested |
| [TN-NTN security](design/ntn-security.md) | See what changes when a device moves between ground and satellite networks, and what the simulations showed |
| [Defense in depth](design/defense-in-depth.md) | See the controls of each layer, what holds when one fails, and what happens when the network changes during a clearance |
| [Zero trust for the service-based architecture](design/zero-trust-sba.md) | See how network functions check each other, how micro-segmentation, API security, and eBPF fit together, and how a compromised function is isolated |
| [SA core, PS domain, and AI domain](design/ps-and-ai-domain-security.md) | See every function of the 5G SA core with its threat and state, and how AI agents on devices and at the edge are kept from attacking the PS domain |
| [Voice over 5G and 6G](design/voice-security.md) | See how voice calls can be attacked, what is checked, and what is known about voice over 6G |
| [Threat and risk analysis](design/threat-and-risk-analysis.md) | See how serious each threat is, how it is noticed and stopped, and which ones are not handled |
| [Hub outage and overload](design/hub-outage-security.md) | See which threats exist while the Hub is down, and how fast access ends and returns |
| [Hubs on several hosts](design/several-hubs.md) | See how several Hubs work as one, and what happens when one fails |
| [Agentic AI identity framework](design/agentic-ai-identity-framework.md) | See how AI agents get identities and limited permissions |
| [AI infusion in the 6G Core](design/6g-core-ai-infusion.md) | See where AI runs in a 6G core |
| [6G access-stratum security](design/6g-access-stratum-security.md) | Follow the radio-side security changes |
| [Bit-flip simulation design](design/ota-bit-flip-simulation-design.md) | Understand the packet simulation and its limits |

## Guides

| Document | Read it to |
| --- | --- |
| [AI agents and ML baseline](guides/ai-agents.md) | Use the Python package and know its safety boundaries |
| [Deployment](guides/deployment.md) | Install, check, and remove the delivery package |
| [PyPI page](guides/pypi.md) | See the short introduction shown on PyPI |

The source PDFs are listed in the [reference library](../references/README.md). The simulation programs are described in [simulations](../external-models/README.md), and the C++ programs in [native](../native/README.md).
