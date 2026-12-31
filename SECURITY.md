<h1 align="center">Security policy</h1>

This project is a research prototype. It is not a production security product, so do not use it to protect a live network.

## Supported versions

Security fixes go to the `main` branch only. Earlier versions and delivery packages are not updated.

## Report a vulnerability

**Do not open a public issue, discussion, or pull request for a vulnerability.**

Report it privately through [GitHub's vulnerability form](https://github.com/rajibdash/5G-CN-Security-Hub/security/advisories/new). If the form is not available, open an issue that asks for a private contact and leaves out all technical details.

Please include:

- the affected file, command, or version;
- the steps to reproduce the problem, using synthetic data only;
- what an attacker could gain.

Never send subscriber data, real keys, credentials, or live network telemetry.

One person maintains this project, so there is no guaranteed response time. Please allow time for a fix before you publish details.

## What counts as a vulnerability

| In scope | Example |
| --- | --- |
| Device clearance | A tampered, replayed, or expired token is accepted |
| Hub service | A client acts outside its certificate's name or role, or a device enters production without valid evidence |
| Between network functions | A stolen, changed, or expired token is accepted, or an isolated function still gets an answer |
| Subscriber data | An AMF reads or takes over a subscriber that it does not serve, other than by the [known gap](docs/project/status.md#limitations) L25 |
| AI domain | An AI agent changes something outside its rights, its host, or its limits |
| C++ programs | A request makes the NRF, the UDM, or the proxy crash, or read or write outside its memory |
| Agents | A request outside the allowlist is approved, or a plan becomes executable |
| Command-line tools | A crafted input file writes outside the output folder or runs code |
| Delivery package | The installer or container does something the deployment guide does not describe |
| Design documents | A recommended control would weaken a real network |

These are known limits, not vulnerabilities:

- `--demo-context` uses fixed, public keys.
- The packet simulation uses stand-in cryptography by default. Its optional 5G algorithms are for tests only.
- A gateway restart clears the list of used tokens, unless it is kept in a file.

The [status tracker](docs/project/status.md#limitations) lists the other limits.

Report flaws in 3GPP specifications or vendor equipment to their owners, not here.
