<h1 align="center">The network functions in C++</h1>

Two kinds of requests come so often, or so close to the core, that their checks also exist in C++: requests between network functions, and requests of AI agents to the AI domain and the PS domain. The [zero-trust design](../docs/design/zero-trust-sba.md) and the [design for both domains](../docs/design/ps-and-ai-domain-security.md) explain the checks. This page explains the program.

> **Lab code.** It has had no independent review and was never connected to a real network function.

`sba-native` plays one of four roles, which its settings file chooses:

| Role | What it decides | Where it stands |
| --- | --- | --- |
| `producer` | Which function may read or change which subscriber (a UDM) | In front of the subscriber data |
| `proxy` | Which function may send how much (an SCP) | Between the functions |
| `nrf` | Which function exists, may get a token, or is isolated | Asked by every function |
| `gate` | What an AI agent may change through the **AI domain**, and whether an agent on a device may connect to the **PS domain** | Between the translator, the access function, and the core |

## Python and C++

The Python version is the reference. This table names every file of the Hub and of its agents, and a test fails when one is missing. **Both** means that the same tests run against both versions.

| Python | C++ | Same tests, or why only Python |
| --- | --- | --- |
| `hub/ai_domain/gate.py` | `gate.cpp`, `gate_service.cpp`, `gate_role.cpp` | Both, and 700 random requests that must get the same answer |
| `hub/ai_domain/requests.py` | `agents.cpp` | Both |
| `hub/ai_domain/remote_gate.py` | `gate_service.cpp` | The two ends of one interface |
| `hub/device/on_device.py` | `gate.cpp` | Both for the gateway. The part on the device is Python only |
| `agents/identity/grants.py` | `agents.cpp` | Both for checking. Only the issuer in Python can create a grant |
| `agents/identity/governance.py` | `agents.cpp` | Both |
| `agents/identity/guardrails.py` | `agents.cpp` | Both |
| `agents/identity/revocations.py` | `gate.cpp` | The Hub sends the list to the gate |
| `hub/network_functions/sba.py` | `checks.cpp`, `nrf.cpp` | Both |
| `hub/network_functions/sba_service.py` | `services.cpp`, `nrf_service.cpp` | Both |
| `hub/network_functions/sba_proxy.py` | `checks.cpp`, `services.cpp` | Both. The Hub in Python judges the counts |
| `hub/network_functions/subscribers.py` | `subscribers.cpp` | Both |
| `hub/network_functions/udm_service.py` | `udm_service.cpp` | Both |
| `hub/network_functions/http2.py` | `http2.cpp` | Both |
| `hub/network_functions/jws.py` | `crypto.cpp`, `text.cpp` | Both |
| `hub/network_functions/nf_certificates.py` | `crypto.cpp` | Both for checking. Only the authority in Python issues certificates |
| `hub/audit/audit_log.py` | `audit.cpp` | One format: Python verifies and continues a log of C++ |
| `hub/network_functions/segment_filter.py` | - | It only loads a filter, which is C code in `bpf/` |
| `hub/device/socket_filter.py` | - | The same |
| `hub/audit/witness.py` | - | Once a second |
| `hub/access/quarantine.py` | - | A few decisions for each device. The gate gets the result |
| `hub/access/policy.py` | - | The same |
| `hub/access/attestation.py` | - | The same |
| `hub/access/slices.py` | - | The same |
| `hub/core_network/messages.py` | - | One message for each event, not for each packet |
| `hub/core_network/events.py` | - | The same |
| `hub/core_network/aaa.py` | - | The same |
| `hub/core_network/nas.py` | - | Once for each device that asks for a slice |
| `hub/core_network/eap.py` | - | The same. The TLS handshake inside is OpenSSL, which is written in C |
| `hub/core_network/slice_authentication.py` | - | The same |
| `hub/core_network/signaling.py` | - | Joins the five files above to the running Hub |
| `hub/core_network/lab_core.py` | - | A stand-in for the core, for tests |
| `hub/response/desk.py` | - | A person decides, so speed does not matter |
| `hub/response/signals.py` | - | The same |
| `hub/satellite/ntn.py` | - | Once for each change of the path |
| `hub/satellite/orbit.py` | - | The same |
| `hub/voice/guard.py` | - | Once for each call |
| `hub/voice/proxy.py` | - | The same |
| `hub/voice/traffic.py` | - | Reports of counters, not packets |
| `hub/service.py` | - | The server of the Hub itself |
| `hub/parts.py` | - | The same |
| `hub/cluster/hub.py` | - | Several Hubs, which agree about once a second |
| `hub/cluster/keeper.py` | - | The same |
| `hub/cluster/log_file.py` | - | The same |
| `hub/cluster/seat.py` | - | The same |
| `hub/cluster/state.py` | - | The same |
| `agents/analysis/incidents.py` | - | 76,000 events a second in Python, more than the lab ever needs |
| `agents/analysis/intent.py` | - | Once for each wish of a person |
| `agents/analysis/investigation.py` | - | Once for each incident |
| `agents/analysis/local_inference.py` | - | Once for each window of telemetry |
| `agents/analysis/network_analysis.py` | - | The same |
| `agents/analysis/ota_simulation.py` | - | A simulation |
| `agents/analysis/placement.py` | - | Once for each plan |
| `agents/identity/registry.py` | - | At the start |
| `agents/repository.py` | - | Checks this repository |
| `agents/analysis/telemetry.py` | - | Once for each window |
| `agents/analysis/translator.py` | - | Untrusted by design: the gate checks what it sends |

What the C++ version lacks in the roles that it has: tokens with a shared key (the small demo only), requests from another network (SEPP), and hybrid keys with ML-DSA for agents and grants.

## Parts

Headers say what a part offers, and sources say how it works. Read them in this order:

| Header in `include/sba/` | Source in `src/` | Responsible for |
| --- | --- | --- |
| `text.hpp` | `text.cpp` | Strict reading of base64, JSON, queries, and ids |
| `state.hpp` | `state.cpp` | Files that survive a restart or a crash |
| `crypto.hpp` | `crypto.cpp` | Tokens, certificates, proofs, and the revocation list |
| `audit.hpp` | `audit.cpp` | The audit log, in the format of the Python version |
| `checks.hpp` | `checks.cpp` | The decisions of a producer and a proxy, without network code |
| `subscribers.hpp` | `subscribers.cpp` | Which function may touch which subscriber, without network code |
| `nrf.hpp` | `nrf.cpp` | The decisions of the NRF, without network code |
| `agents.hpp` | `agents.cpp` | Who an AI agent is: seals, grants, signed requests, and guardrails |
| `gate.hpp` | `gate.cpp` | The decisions for the AI domain and the PS domain, without network code |
| `http2.hpp` | `http2.cpp` | HTTP/2 over mutual TLS 1.3, with limits, timeouts, and threads |
| `services.hpp` | `services.cpp` | The proxy, and the errors of 3GPP |
| | `udm_service.cpp` | Paths and answers of the UDM |
| | `nrf_service.cpp` | Paths and answers of the NRF, and its notices |
| `gate_service.hpp` | `gate_service.cpp` | Paths and answers of the gate, and its exchange with the core |
| `gate_role.hpp` | `gate_role.cpp` | The gate from its settings, and the commands of its tests |
| `settings.hpp` | `main.cpp` | Settings, start, and stop |

```mermaid
flowchart LR
    accTitle: Path of a request through the C++ parts
    Net["Connection"] --> H["http2<br/>TLS, limits"]
    H --> S["services<br/>paths, errors"]
    S --> C["checks, nrf, gate<br/>allow or refuse"]
    C --> K["crypto<br/>signatures, certificates"]
    K --> T["text<br/>strict reading"]
    C --> D["state<br/>what survives a restart"]
    S --> A["audit<br/>record before the answer"]
```

## Build and test

It needs a compiler for C++20, CMake 3.22, OpenSSL 3, nghttp2, and nlohmann/json. On Ubuntu:

```sh
sudo apt-get install g++ cmake libssl-dev libnghttp2-dev nlohmann-json3-dev
cmake -S native -B native/build
cmake --build native/build --parallel 4
```

The tests start the program and attack it over the network. Without the program they are skipped:

```sh
python -m pip install '.[sba]'
python -m unittest tests.native.test_sba_native tests.native.test_native_operation tests.native.test_native_gate
python scripts/measure/measure_sba.py --native native/build
```

`SBA_NATIVE` names a program in another folder, and `SBA_THREADS` the number of its threads. `-DSANITIZE=ON` stops the program at memory errors and undefined behavior, and `-DSANITIZE_THREADS=ON` when two threads use the same data without a lock. On Linux, the latter also needs `TSAN_OPTIONS=ignore_noninstrumented_modules=1`, because it reports false races inside OpenSSL otherwise. `-DFUZZ=ON` builds the fuzz test, which needs Clang with libFuzzer:

```sh
cmake -S native -B native/build/fuzz -DCMAKE_CXX_COMPILER=clang++ -DFUZZ=ON -DSANITIZE=ON
cmake --build native/build/fuzz --parallel 4 --target sba-fuzz
native/build/fuzz/sba-fuzz -max_total_time=60
```

On Alpine Linux, libFuzzer itself reports a leak of 56 bytes, also for an empty test.

## Settings

`sba-native settings.json` runs one of the four roles. It prints `listening on port N`, and ends with status 0 after SIGTERM. A setting that it does not know is an error, so that a spelling mistake cannot switch off a check.

| Setting | Meaning |
| --- | --- |
| `tls` | Files for `certificate`, `key`, `authority`, and optionally the `revoked` list |
| `listen` | `host` (IPv4 or IPv6, by default 127.0.0.1) and `port` (0 chooses a free one) |
| `threads` | How many threads serve connections, from 1 to 16 (by default 1) |
| `idle_ms`, `request_ms` | Time limits for a quiet connection and for one request |
| `producer` | `nrf_id`, `nrf_keys`, `slices`, `services`, `proxies`, `longest_token_s`, `audit`, `contents`, `isolations` (a file), and `subscribers` (`confirmation_s`, `sessions_per_period`, `period_s`, `maximum`, and a `file`) |
| `nrf` | `hub_id`, `key`, `kid`, `profiles`, `proxies`, `token_lifetime_s`, `maximum_automatic`, `isolations` (a file), `receivers`, and `audit` |
| `proxy` | `nrf_id`, `hub_id`, `routes`, `rate` (`per_second`, `burst`), `usual`, and `isolations` (a file) |
| `gate` | `hub_id`, `translators`, `access`, `operators`, `core` (`host`, `port`, `id`), `issuer`, `grant_keys`, `capabilities`, `networks` (the address ranges of each), `rules`, `audit`, and optionally `longest_grant_s`, `valid_s`, `review_s`, `reviews_per_host`, `requests_per_minute`, `refusals_until_stop`, and `stopped` (a file) |

Each entry of `profiles` has an `id`, a `type`, its `slices`, and optionally `services` and an `address` (`host`, `port`, and `versions`), which a consumer learns from discovery.

The gate starts empty. The Hub tells it every second which devices are cleared and which agents exist, with `RemoteGate` in Python. Without these messages, it allows nothing and takes its changes back. The addresses of the gate are at the top of [gate_service.hpp](include/sba/gate_service.hpp).

With `--check`, a producer, an NRF, or a gate reads one request in each line of its input and prints the answer to each. No network is used. `Native` in [measure_sba.py](../scripts/measure/measure_sba.py) shows complete settings.

## Limits

- The UDM answers with fixed contents from its settings, the same for every subscriber.
- Requests from another network are refused, because the SEPP exists in Python only.
- What must survive a restart is kept only if a file for it is set. The last changes of subscribers can be lost in a power failure, but not in a crash of the program.
- The state of all devices reaches the gate in one message of at most 1 MiB. That is enough for a lab, not for millions of devices.
- After a restart, the gate has forgotten which changes are in force, so it asks the core to remove all of them first.
- One lock covers all decisions of one role. More threads speed up TLS and signatures, not the decision itself.
