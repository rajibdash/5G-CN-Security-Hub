<h1 align="center">The network functions in C++</h1>

Every request between network functions passes the producer's checks, and often a proxy, and needs a token from the NRF. These three parts therefore also exist in C++. The [zero-trust design](../docs/design/zero-trust-sba.md) explains the checks; this page explains the program.

> **Lab code.** It has had no independent review and was never connected to a real network function.

## Which language does what

| Part | Python | C++ |
| --- | --- | --- |
| Producer: token, proof, slice, service, isolation, audit log | Yes | Yes |
| Proxy (SCP): proof, rate limit, forwarding, counting | Yes | Yes |
| UDM: who may read or take over which subscriber | Yes | Yes |
| NRF: profiles, discovery, tokens, isolations, and notices | Yes | Yes |
| Gate for AI agents | Yes | No |
| Judging the counts, and deciding about isolation | Yes, in the Hub | No, the proxy only counts |
| Requests from another network (SEPP) | Yes, inside one program | No |
| Shared-key tokens of the small demo | Yes | No, only ES256 |

The Python version is the reference. Both versions run the same tests, and a test compares the reason of each refusal.

**Is the C++ version complete?** Not for the whole Hub. It covers the parts that every request passes, because speed matters there. The rest decides rarely, for example once for each device, and the agents judge 76,000 events a second in Python. Writing those parts twice would double the code that a reviewer has to check, without a gain that was measured.

## Files

Headers say what a part offers, and sources say how it works. Read them in this order:

| Header in `include/sba/` | Source in `src/` | Responsible for |
| --- | --- | --- |
| `text.hpp` | `text.cpp` | Strict reading of base64, JSON, queries, and ids |
| `crypto.hpp` | `crypto.cpp` | Tokens, certificates, proofs, and the revocation list |
| `checks.hpp` | `checks.cpp` | The decisions, without network code |
| `subscribers.hpp` | `subscribers.cpp` | Which function may touch which subscriber, without network code |
| `nrf.hpp` | `nrf.cpp` | The decisions of the NRF, without network code |
| `audit.hpp` | `audit.cpp` | The audit log, in the format of the Python version |
| `http2.hpp` | `http2.cpp` | HTTP/2 over mutual TLS 1.3, with limits and timeouts |
| `services.hpp` | `services.cpp` | The proxy, and the errors of 3GPP |
| | `udm_service.cpp` | Paths and answers of the UDM |
| | `nrf_service.cpp` | Paths and answers of the NRF, and its notices |
| - | `main.cpp` | Settings, start, and stop |

```mermaid
flowchart LR
    accTitle: Path of a request through the C++ parts
    Net["Connection"] --> H["http2<br/>TLS, limits"]
    H --> S["services<br/>paths, errors"]
    S --> C["checks<br/>allow or refuse"]
    C --> K["crypto<br/>signatures, certificates"]
    K --> T["text<br/>strict reading"]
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
python -m unittest tests.network_functions.test_sba_native tests.network_functions.test_subscribers
python scripts/measure/measure_sba.py --native native/build
```

`SBA_NATIVE` names a program in another folder. `-DSANITIZE=ON` stops the program at memory errors and undefined behavior. `-DFUZZ=ON` builds the fuzz test, which needs Clang with libFuzzer:

```sh
cmake -S native -B native/build/fuzz -DCMAKE_CXX_COMPILER=clang++ -DFUZZ=ON -DSANITIZE=ON
cmake --build native/build/fuzz --parallel 4 --target sba-fuzz
native/build/fuzz/sba-fuzz -max_total_time=60
```

On Alpine Linux, libFuzzer itself reports a leak of 56 bytes, also for an empty test.

## Settings

`sba-native settings.json` runs one producer (the UDM), one NRF, or one proxy. It prints `listening on port N`, and ends with status 0 after SIGTERM. A setting that it does not know is an error, so that a spelling mistake cannot switch off a check.

| Setting | Meaning |
| --- | --- |
| `tls` | Files for `certificate`, `key`, `authority`, and optionally the `revoked` list |
| `listen` | `host` (IPv4, by default 127.0.0.1) and `port` (0 chooses a free one) |
| `idle_ms`, `request_ms` | Time limits for a quiet connection and for one request |
| `producer` | `nrf_id`, `nrf_keys`, `slices`, `services`, `proxies`, `longest_token_s`, `audit`, `contents`, and `subscribers` (`confirmation_s`, `sessions_per_period`, `period_s`, `maximum`) |
| `nrf` | `hub_id`, `key`, `kid`, `profiles`, `proxies`, `token_lifetime_s`, `maximum_automatic`, `isolations` (a file), `receivers`, and `audit` |
| `proxy` | `nrf_id`, `hub_id`, `routes`, `rate` (`per_second`, `burst`), and `usual` |

Each entry of `profiles` has an `id`, a `type`, its `slices`, and optionally `services` and an `address` (`host`, `port`, and `versions`), which a consumer learns from discovery.

With `--check`, a producer or an NRF reads one request in each line of its input and prints the reason for each. No network is used. `Native` in [measure_sba.py](../scripts/measure/measure_sba.py) shows complete settings.

## Limits

- One thread serves all connections, over IPv4 only.
- The UDM answers with fixed contents from its settings, the same for every subscriber. Who serves whom is forgotten at a restart.
- Requests from another network are refused, because the SEPP exists in Python only.
- Keys and certificates are read at the start only. A new revocation list is loaded while the program runs.
- A restarted producer or proxy forgets isolations until it registers at the NRF, which then sends them again. The NRF keeps them in a file, if one is set.
