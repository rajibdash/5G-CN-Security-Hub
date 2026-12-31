<h1 align="center">Research questions and method</h1>

This page describes the project as research: what it asks, how it looked for answers, what it found, and how far the results can be trusted. The [PDF edition](../security-hub-framework-design-for-5g-core-networks.pdf) starts with the abstract below.

## Abstract

A 5G core authenticates the subscriber. It does not check whether the device behind the SIM runs accepted software, behaves normally, or carries AI agents that act on their own. This report proposes a Security Hub: a separate layer that assesses devices, AI agents, and network functions before they get access, and withdraws access when trust is lost. The Hub uses roles that 3GPP already defines, stays outside the path of user data, and leaves decisions with great impact to a person.

The design was built as a research prototype in Python, C++, and eBPF, and tested with synthetic data on one computer. In the packet simulation, a receiver accepted 50.66% of altered packets when they were only encrypted, and none of 25,000 with integrity protection. Checks of each request stopped 11 of 12 kinds of attack between network functions, against 1 of 12 with TLS alone. When the Hub failed, access ended within 4.5 seconds at the device and 15.4 seconds for the slice. The AI agents noticed frequent forbidden attempts, but not quiet data theft, and they proposed to isolate a harmless function as often as a harmful one. A person therefore has to decide.

The prototype was not connected to a commercial core or a radio. The results compare methods and do not predict the behavior of a real network.

## Keywords

5G core; 6G; AI agents; device attestation; micro-segmentation; mission-critical communication; network slicing; non-terrestrial networks; security context; zero trust

## Research questions

| | Question | Short answer | Evidence |
| --- | --- | --- | --- |
| **A** | Can a separate layer decide about access without replacing the security of 3GPP? | Yes, in the lab: as the AAA server of slice authentication, and as a consumer of events | [Signaling](../design/security-hub-design.md#signaling-between-the-hub-the-ran-and-the-core) |
| **B** | Does encryption alone protect user data against changes? | No. Integrity protection does | [Simulation results](../evidence/results.md) |
| **C** | Do checks of each request stop a network function that was taken over? | Mostly: 11 of 12 kinds of attack | [Claims](../evidence/measurements.md) |
| **D** | Can AI agents be allowed to act on the network safely? | Only inside narrow limits, with a gate and a person. A bad intention inside the limits is not noticed | [AI domain](../design/ps-and-ai-domain-security.md) |
| **E** | Can AI agents find attacks reliably enough to act alone? | **No** | [Claims](../evidence/measurements.md#agents) |
| **F** | Does access end when the Hub itself fails? | Yes, in seconds. An emergency call still works | [Outage](../design/hub-outage-security.md) |
| **G** | Does the protection hold when a device moves to a satellite? | Partly: keys and links yes, but false positions below about 10 km are missed, and too many honest devices are refused | [TN-NTN security](../design/ntn-security.md) |

## Contributions

- A design of a Security Hub with eleven interfaces, each described from the radio layers up to the message.
- A comparison of the [security context of 3GPP](../design/security-hub-design.md#security-contexts) with the context that the Hub decides with.
- A gate that limits what AI agents on devices and at the edge can change, with 31 attacks as tests.
- A running prototype, with the network functions in Python and C++ that must give the same answers.
- A list of [claims with their proofs](../evidence/measurements.md), including those that do not hold.

## Method

1. **Read.** Standards, papers, and guidance were read first. A clause is named only if it was read. The [reference synthesis](reference-synthesis.md) states what each source means for the design.
2. **Model the threats.** Each asset and interface was examined for attacks. The [threat and risk analysis](../design/threat-and-risk-analysis.md) rates them, and names those that are not handled.
3. **Design.** Rules that hold everywhere came first: refuse when in doubt, record before acting, and let a person decide.
4. **Build.** Each part was built with tests for wrong input and for attacks. The C++ version runs the same tests as the Python version.
5. **Measure.** Scripts attack the prototype, load it, and switch parts off. Their output is stored unchanged.
6. **Check the claims.** A [program](../../scripts/data/validate_claims.py) compares each published claim with its stored number or its tests.

Three independent tools checked parts of the satellite rules: SGP4 the orbits, ProVerif the keys, and ns-3 the jamming. The AUSF of free5GC, an open-source core, was used to test the network functions with software of others.

## Threats to validity

| Threat | Consequence |
| --- | --- |
| All data is synthetic | Rates of detection and false alarms can differ greatly in a real network |
| One computer, no real network between the parts | Times show the cost of the checks, not the delay in an operator's network |
| The same person designed the system, the attacks, and the tests | Attacks that nobody thought of are missing. No outside review took place |
| The lab versions of the core follow the author's reading of the standards | A commercial core can behave differently |
| The simulation has packets, not radio waves | It does not show how likely an attack over the air is |
| Not peer reviewed | The conclusions need confirmation by others |
