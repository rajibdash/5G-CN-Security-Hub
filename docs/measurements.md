<h1 align="center">Claims and measurements</h1>

This page checks what the project claims against what was measured. Each plot is drawn from stored results, and a test fails if a plot and its numbers differ.

> **What the numbers mean.** All traffic, devices, and satellites are simulated or synthetic, and everything ran on one laptop with an Intel processor on 30 December 2026. The numbers compare methods with each other. They do not predict results in a real network.

## Summary

| Claim | Measured | Holds? |
| --- | --- | --- |
| Encryption alone does not stop altered packets, integrity protection does | 50.66% accepted, against 0 of 25,000 | Yes, in the simulation |
| Checks of each request stop attacks that TLS lets through | 11 of 12 kinds stopped, with TLS alone 1 of 12 | Yes, except for one known gap |
| The checks cost little time | 0.63 ms more for each request in Python, and 2.5 ms with the proxy | Depends on the time limit of the service |
| C++ is faster | 246 µs against 1,039 µs, and 5,237 against 1,042 requests per second | Yes |
| One function cannot read every subscriber | An AMF got no subscriber of another AMF. The check costs 1.3 µs with 100,000 subscribers. | Yes, except just after an authentication |
| Access ends quickly when trust is lost | Within the interval at which the device asks, at most 0.91 s when it asks every second | Yes |
| Access ends when the Hub fails | 4.5 s at the device and 15.4 s for the slice at most; the limits are 5 s and 16 s | Yes |
| The Hub makes no wrong decision under overload | 0 wrong decisions for 1,000 devices, with 10,192 requests sent again | Yes |
| The agents notice rare forbidden attempts | 6 in a minute: all of 200 runs. 1.5 in a minute: 35.5% | Partly |
| The agents propose isolation only for the right function | 99% for forbidden attempts, but also 99% for a harmless wrong setting | **No.** A person has to decide. |
| The agents notice data theft at a normal rate | 7% of the runs, while normal traffic gives 10% | **No** |
| False alarms are rare | 0.16 a day for each function if refusals come at random, 25.68 if they come in groups of three | **No**, not for grouped refusals |
| Training keeps the wanted false alarm rate | 1.7 a day, wanted 1.4 | Nearly |
| Training finds an attack hidden in its data | It stopped for a person in 10 of 10 runs from 1% bad events, and in 7 of 10 at 0.1% | Mostly |
| The satellite check finds false positions | 0.2% accepted at 11 km, but 84.4% at 9 km | Only above about 10 km |
| The satellite check accepts honest devices | 84.2%, and 53.4% with a wide beam | **No**, too many are refused |

## Altered packets

![Share of altered packets that the receiver accepted, for four kinds of protection](plots/altered-packets.svg)

The attack flips two matching bits, so that the checksum stays correct. The [results page](results.md) has two more attacks and the 95% intervals.

## Requests between network functions

![Number of attacks stopped for seven kinds of protection](plots/attacks-stopped.svg)

The twelve attacks were chosen to test the checks, so their number is not a measure of security in general. Nothing stops one of them: a compromised AMF that takes over a subscriber just after an authentication, before the right AMF does (T11 in the [threat analysis](design/threat-and-risk-analysis.md)). The standard has the same gap.

![Median time of a request in Python and C++](plots/request-time.svg)

![Requests per second in Python and C++](plots/request-rate.svg)

In both plots, one C++ client sends the same requests to both versions. "A token from the NRF" includes the signature for the new token.

## Time until access ends

![Longest time until access ended in seven situations](plots/time-to-cut-off.svg)

While the Hub was frozen, its standby did not take over. The filter and the watchdog ended access without it.

## Agents

![Share of attacks noticed for different numbers of forbidden attempts per minute](plots/rare-attempts.svg)

Looking at each 10-second window alone misses rare attempts. Adding up the evidence over many windows finds them earlier. The price: if normal refusals come in groups, for example because a client tries three times, this method raises 25.68 false alarms a day, against 18.59 for the windows alone.

![Share of runs in which a person was told and isolation was proposed](plots/agents-together.svg)

A wrong setting at one function looks exactly like an attack. This is why the agents only propose, and a person decides.

## Training

![Share of events that raise an alarm, for simple and validated training](plots/training.svg)

The simple training knows one normal value for the whole day. At night, even three times the usual traffic is still below the evening's, so it raises no alarm. The validated training knows the hour and the load. It is weaker in one case: 3 more failed logins in a minute, because its limit follows the data and is a little higher.

| Events | Simple training | Validated training |
| --- | --- | --- |
| 20,160 | 0.10 s | 0.33 s |
| 40,320 | 0.21 s | 0.65 s |
| 120,960 | 0.64 s | 2.01 s |

This is on one processor core. No GPU is used, and none would help with work this small. The model of the packet simulation takes 33 s with seven worker processes, almost all of it for the simulation itself. Before the simulation was made faster, it took 64 s. The model file is the same to the last byte.

## Voice calls

| Flow | Ended by the guard |
| --- | --- |
| Good calls | 0.14% |
| Good calls over a geostationary satellite | 0.14% |
| Large packets, or speech-sized packets both ways all the time | 100% |
| Speech-sized packets all the time, while the other side speaks | 80.7% |
| Speech-sized packets one way, or in turns like speech | 0% |

All calls are simulated. The [voice design](design/voice-security.md#4-the-ai-part-hidden-data-in-a-voice-flow) explains why the last row cannot be better with counters alone.

## An open-source 5G core

The AUSF of free5GC, unchanged, worked with the lab NRF in Python and in C++ through an adapter. The [zero-trust design](design/zero-trust-sba.md#12-test-with-an-open-source-5g-core) lists each step and seven differences: four on our side, of which three are corrected, and three on the other.

## Satellite position

![Share of honest and false position reports that were accepted](plots/satellite-position.svg)

The [satellite design](design/ntn-security.md) explains the reasons for refusals and what a second satellite could add.

## Repeat the measurements

Each file in [measurements](measurements/) is the unchanged output of one script. Run them one after the other, while the computer does nothing else:

```sh
python -m pip install '.[clearance,sba]'
python scripts/measure/measure_agents.py > docs/measurements/agents.txt
python scripts/measure/measure_training.py > docs/measurements/training.txt
python scripts/measure/measure_hub.py > docs/measurements/hub.txt
python scripts/measure/measure_outage.py > docs/measurements/outage.txt
python scripts/measure/measure_ntn.py > docs/measurements/ntn.txt
python scripts/measure/measure_crypto.py > docs/measurements/crypto.txt
python scripts/measure/measure_sba.py --native native/build > docs/measurements/sba.txt
python scripts/measure/measure_voice.py > docs/measurements/voice.txt
python scripts/measure/draw_plots.py
```

`measure_hub.py` takes about 2.5 minutes, the others up to 1.7 minutes each. The times depend on the computer, so other numbers are expected there. Then this page has to be updated too: the plots follow the files, but the text does not.

`core.txt` holds two runs of `measure_core.py`, with the NRF in Python and in C++. They need the AUSF of free5GC; the script says how to build it.

The long run of `measure_endurance.py` and the tests of the kernel filters are not repeated here. Their last results are in the [outage design](design/hub-outage-security.md) and the [zero-trust design](design/zero-trust-sba.md#9-measured-latency-and-security).
