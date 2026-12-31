<h1 align="center">Security when the Hub is down or overloaded</h1>

The Security Hub decides who may use the PS domain. This document describes what happens while it is down, frozen, or overloaded, which threats exist in that time, how fast access ends, and how fast devices get it back. Every number was measured on one computer with a lab model of the core.

**What exists:** a [slice watchdog](../../src/security_hub/hub/access/slices.py) on another host, checks at restart in the [quarantine controller](../../src/security_hub/hub/access/quarantine.py), a role check in the [Hub client](../../src/security_hub/hub/service.py), tests, and three measuring scripts: [measure_outage.py](../../scripts/measure/measure_outage.py), [measure_hub.py](../../scripts/measure/measure_hub.py), and [measure_endurance.py](../../scripts/measure/measure_endurance.py).

## 1. Short answer

- **No Hub means no new access.** A device cannot be cleared, an agent cannot connect, and a service that asks the Hub about revoked grants cannot check one.
- **Existing access ends by itself.** The device's socket filter locks within 5 seconds. The network slice is withdrawn within about 16 seconds, the 15 s lease plus one maintenance pass, by a watchdog outside the Hub, also for a device that ignores its own filter.
- **Before this work, the slice stayed open.** In the same measurement with a lease that never ends, as without a watchdog, the slice of a killed Hub's device was still open after 25 seconds, and it would have stayed open until the Hub returned.
- **A restart cannot undo a block.** The audit log, protected by a key, decides, even if the stored device states were replaced with older ones.
- **Emergency calls are the exception.** They start and go on without the Hub ([section 9](#9-emergency-calls)). Normal calls that need the voice guard do not start.
- **No other server of the same authority can pose as the Hub.** A client accepts only a server whose certificate states the role `hub`.
- **Overload does not skip a check.** With twice as many clients as the Hub accepts, 2,788 requests failed and were sent again, and none of 2,000 decisions was wrong.

## 2. Timeline

```mermaid
sequenceDiagram
    accTitle: What happens when the Hub stops and comes back
    participant D as Device and its filter
    participant H as Security Hub
    participant W as Slice watchdog
    participant C as 5G core
    H->>W: Renew every cleared device (every 5 s)
    D->>H: Am I still cleared? (every second)
    Note over H: The Hub is killed or frozen
    D--xH: No answer
    Note over D: Filter locks: at once if refused, after its 5 s lease otherwise
    Note over W: No renewal for 15 s
    W->>C: Withdraw the slice (slice revocation, TS 23.502 clause 4.2.9.4)
    Note over H: The Hub restarts, or a standby takes over
    H->>H: Read the audit log: a blocked device stays blocked
    H->>W: Withdraw every slice that it had allowed
    D->>H: Evidence again, from quarantine
    H->>W: Allow the slice for one lease
```

## 3. Threats while the Hub is down

| Threat | What could happen | What protects | State |
| --- | --- | --- | --- |
| A compromised device ignores its own filter | It keeps its slice for the whole outage | The watchdog withdraws it when the lease ends | Tested and measured |
| Open connections of an agent | Data keeps flowing | The filter in the kernel ends them when its lease ends | Tested on Linux in CI |
| Someone else poses as the Hub | Devices accept a false "cleared" | The client checks the role `hub` in the server's certificate | Tested with a device and a witness certificate |
| The stored states are replaced with older ones | A blocked device is released | The audit log, protected by a key, is read at every start. A start that is cut short cannot undo a block. | Tested |
| Records are removed from the end of the audit log | Blocks disappear from the log | A copy of the last hash, or the witness on another host | Tested |
| A crash is caused on purpose | Failed attempts and time limits are reset | Failed attempts are stored, and every cleared device returns to quarantine. The 300 s limit in quarantine starts again at each restart, but a device in quarantine has no access. | Tested for failed attempts |
| The monitor's reports are lost | The Hub restarts without trust scores | No device can be cleared before the monitor reports again | By design |
| A grant is revoked during the outage | The revocation is lost | Services that check grants through the Hub refuse every grant while it is down | Tested |
| All devices return at the same moment | The Hub is flooded after recovery | Devices wait a random 80 to 100% of their interval. Withdrawals go in batches. | Measured |
| The Hub is frozen, not stopped | It keeps the lock, so a standby on the same host cannot take over | A supervisor has to kill it. With [keepers](several-hubs.md), another Hub takes over by itself. Access ends all the same. | Measured |
| The watchdog or the core is slow | The Hub waits and stops renewing | The watchdog answers within about one second. One slow device does not hold up others. | Tested |
| The wall clock is changed | Leases end too early or too late | Every lease uses a monotonic clock on one host | By design |
| The Hub and one watchdog fail together | No one withdraws the slice | A second watchdog on another host. Without one, only the filter on the device locks. | Tested; open if all fail (L17) |
| A watchdog falls silent while the Hub runs | Requests to it hold up every device | Renewals and withdrawals are sent while the device states are unlocked. Only one new clearance can wait for the watchdog; later ones are refused at once. | Tested and measured |
| Many restarts of the watchdog | Each one grants every known device one more lease | Nothing | Open (L17) |

## 4. How fast access ends

Measured with `python scripts/measure/measure_outage.py`, five times each; the runs of all cases go at the same time, 12 at once. The device asked the Hub every second, and the Hub renewed slices every 5 seconds for a lease of 15 seconds.

| Hub | Filter locked, median and longest | Slice withdrawn, median and longest |
| --- | --- | --- |
| Killed: connections are refused | 0.3 s, 0.4 s | 13.4 s, 15.3 s |
| Frozen: connections hang | 4.6 s, 4.6 s | 13.3 s, 15.4 s |
| Killed, with a lease that never ends (as without the watchdog) | | still open after 25 s |

With 1,000 cleared devices and a core that needs 20 ms to withdraw one slice, the watchdog withdrew every slice within 17.0 seconds, because it withdraws up to 16 at a time.

**The rules for the limits:**

- The filter's lease must be longer than one request to the Hub plus the device's interval.
- The slice lease must be longer than two renewal periods plus one request. Over a geostationary satellite, one request takes about 1.7 seconds ([TN-NTN design](ntn-security.md#7-delay-and-loss-of-contact)), so 5 and 15 seconds leave room.
- A shorter lease ends access sooner, but a short interruption between Hub and watchdog then ends every device's access.

## 5. How fast devices get access back

The first Hub cleared 1,000 devices and was then killed.

| Return of the Hub | All slices withdrawn | Hub ready | First device back | All devices back |
| --- | --- | --- | --- | --- |
| Restart after all slices were withdrawn | 17.0 s after the kill | 1.9 s after its start | 2.2 s | 13.3 s |
| Standby on the same host, counted from the kill | 3.2 s | 1.5 s | 3.3 s | 14.1 s |

Every device has to show fresh evidence, so the time to bring all devices back grows with their number. Before withdrawals went in batches, an earlier version took 42 and 53 seconds in the same run; that version is no longer in the repository.

**With a lock file, a frozen Hub is not replaced by itself.** [Keepers](several-hubs.md) do not have this problem. The frozen Hub keeps the lock that the standby waits for. In the measurement, the standby took over only after the frozen Hub was killed. Access still ended in time, because the filter and the watchdog do not depend on the Hub.

## 6. Under high load

Measured with `python scripts/measure/measure_hub.py`: 1,000 devices and 64 clients at the same time, for 32 places in the Hub. One device in five was honest. The others had changed software, too little trust, too much risk, or a grant for another agent.

| Device | Allowed | Denied | Refused before a decision |
| --- | --- | --- | --- |
| Honest | 400 | 0 | 0 |
| Changed software | 0 | 400 | 0 |
| Low trust | 0 | 400 | 0 |
| High risk | 0 | 400 | 0 |
| Grant for another agent | 0 | 400 | 0 |

2,788 requests failed, because the Hub was full or answered too late. Each was sent again, and none led to access. A dropped connection never counts as a decision.

A [test](../../tests/hub/test_service.py) does the same with nine kinds of device, four places, about 90 clients, and the maintenance running all the time. It checks:

- the refusal reason and final state of every device;
- that a stand-in for the kernel filter never opened, for each device refused at its evidence;
- that every access in the audit log belongs to a cleared device.

During development, mutation testing changed each condition in the policy and the PS-domain checks, one at a time, and the full test suite noticed all 26 changes. The tool and its record are not in the repository, so this result cannot be repeated from it.

### Many path reports at once

When a low satellite takes over a cell, all its devices change at the same moment. Measured with `python scripts/measure/measure_endurance.py`: 1,000 cleared devices, 8 reports at a time, and every tenth report without integrity protection.

| Request | Median | 99 of 100 below | Longest |
| --- | --- | --- | --- |
| Path report | 14 ms | 24 ms | 1,017 ms |
| State of a device, asked meanwhile | 11 ms | 23 ms | 23 ms |

All 1,000 reports took 3.2 seconds. Exactly the 100 devices with an unsafe path lost their clearance.

### A silent watchdog

The watchdog stopped answering for 20 seconds while the Hub went on. The client's timeout was 2 seconds. The table shows how long an uninvolved device waited for its state.

| Meanwhile | 0.2.3: waits above 0.5 s | Now: waits above 0.5 s | Now: longest |
| --- | --- | --- | --- |
| Devices lose trust, so slices must be withdrawn | 1 | 0 | 0.1 s |
| New devices ask for a slice as well | 3 | 1 | 2.0 s |

### A long run

In 10 minutes, 1,000 devices were cleared, blocked, and released 64,017 times in total. No request failed. The Hub's memory stayed at or below 26 MB with about 50 open files, and the median request took 13 to 15 ms from beginning to end. To repeat it, add `--only long --minutes 10`.

**The audit log sets the time of a restart.** A new Hub needed 10.5 seconds to check the 193,051 records of that run. Archive the log regularly, or a standby takes that much longer to take over.

## 7. How the watchdog fits 3GPP

TS 23.502 clause 4.2.9 lets the AAA server, here the Hub, revoke a slice (clause 4.2.9.4). The same clause allows an AAA proxy between the NSSAAF and the AAA server. It has no rule for an AAA server that stops answering: an authorized slice then simply stays authorized.

The watchdog therefore sits in the position of the AAA proxy, on a host that the Hub does not control. It uses the normal revocation procedure, so the core needs no change. A real core does not know such a lease, and no 3GPP document describes one.

## 8. Several watchdogs

`SeveralWatchdogs` lets the Hub use slice watchdogs on different hosts at the same time. They do not talk to each other, and each one keeps its own leases.

| Situation | What happens |
| --- | --- |
| The Hub fails, with one of the watchdogs | Each remaining watchdog withdraws every slice when its lease ends |
| One watchdog does not answer | The Hub goes on while at least one answers |
| One watchdog refuses a change | The change has failed, whatever the others say |
| No watchdog answers | No new clearance |
| One watchdog loses only the Hub | It ends all its leases and withdraws the slices, although the others still renew them. This is the strict choice: a watchdog cannot know whether the Hub or only its own connection failed. |
| That watchdog comes back | It reports the devices that it does not know or has ended, and these need a new clearance |

More watchdogs therefore make it less likely that a slice stays open, and more likely that a network fault ends access that was allowed.

## 9. Emergency calls

Every rule above ends access when the Hub is silent. For a person who calls for help, that would be wrong. Four parts could end such a call, so each one has its own exception:

| Part | What it does in an outage | Why an emergency call goes on |
| --- | --- | --- |
| Filter on the device | Locks after 5 seconds | It covers only the control group of the AI agents. The phone's own calls must run outside of it. This is a rule for the installation; the filter cannot check it. |
| Slice watchdog | Withdraws the slices after about 16 seconds | The AMF takes the slice of an emergency session from its own settings, and does not deregister a device that has one (TS 23.502 clauses 4.3.2 and 4.2.2.3.3). The Hub has no say in that slice. |
| Voice guard in the Hub | Cannot answer | `VoiceProxy` at the P-CSCF waits for one time limit, about one second. Then it asks the policy function directly. |
| The Hub after its restart | Does not know the calls that were running | It asks the core before it closes an unknown flow. If that is an emergency flow, or the core does not answer, the flow stays open. |

```mermaid
sequenceDiagram
    accTitle: An emergency call while the Hub does not answer
    participant P as P-CSCF
    participant H as Security Hub
    participant C as Policy function
    P->>H: Emergency call
    Note over H: Hangs, or is stopped
    P->>C: Open the flow, marked as emergency
    Note over P,C: The call goes on without the Hub
    Note over H: Starts again, and knows nothing
    C->>H: Counters of an unknown flow
    H->>C: Is it an emergency?
    C-->>H: Yes
    Note over H: Records it, and leaves it open
    P->>H: Late report: served without the Hub
```

**An attacker gains little.** Only the P-CSCF can say that a call is an emergency, from the called number. The device gets no slice, no clearance, and no rights for its agents with it. A P-CSCF that was taken over could misuse the exception, which leaves records but is not prevented (L29).

Tests: `test_without_the_hub_only_an_emergency_call_starts`, `test_a_restart_of_the_hub_does_not_end_it`, `test_the_watchdog_ends_the_slice_and_not_the_emergency_session`, `test_it_is_only_the_call_that_goes_on`.

**Do not rely on this for real emergencies.** It was tested with models of the core and the IMS only.

## 10. What stays open

- **Which other access continues during an outage** (Q5). Emergency calls do. Normal calls, and the data of police, fire, or rescue services, end like everything else.
- **Hubs on separate hosts** (N1). [Several Hubs](several-hubs.md) work as one, but all tests ran on one computer.
- **The failure of every watchdog** (L17). A [second watchdog](#8-several-watchdogs) covers the failure of one. A restart of a watchdog still gives its known devices one more lease.
- **A real core** (L14). All slices are withdrawn in the lab model `LabCore`.
- **Runs over days, and several computers** (I6). The longest run so far took 10 minutes on one computer.
