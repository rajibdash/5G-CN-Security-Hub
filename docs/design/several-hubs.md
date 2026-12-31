<h1 align="center">Hubs on several hosts</h1>

One Hub on one host is a weak point: if the host fails, all access ends. This page shows how several Hubs work as one. One Hub decides, another takes over within seconds, and it knows everything that was decided.

**State:** works in the lab, with every Hub and keeper as a process of its own on **one computer**. It has not run on separate hosts (N1).

## 1. The two dangers

1. **Two Hubs decide at once.** One blocks a phone, and the other one still clears it.
2. **A decision is forgotten.** A Hub blocks a phone and fails. The next one lets it in again.

A short pause without a decision is not dangerous here. No Hub means no new access, and [emergency calls go on](hub-outage-security.md#9-emergency-calls). So the design prefers to stop when it is in doubt.

## 2. Who does what

```mermaid
flowchart LR
    C[Devices, monitors, operators] --> A[Hub 1: active]
    C -.->|"answers: not active"| B[Hub 2: waits]
    A -->|each record, and renewal| K1[(Keeper 1)]
    A --> K2[(Keeper 2)]
    A --> K3[(Keeper 3)]
    K2 -.->|confirmed records| B
    A -->|epoch 5| W[Slice watchdog]
```

| Part | Task |
| --- | --- |
| [Keeper](../../src/security_hub/hub/cluster/keeper.py) | Runs on a host of its own. Stores a full copy of the audit log on its disk. Grants the active place to one Hub for 3 seconds at a time. Three keepers allow one to fail, five allow two. |
| [Seat](../../src/security_hub/hub/cluster/seat.py) | The Hub's side: wins the place, renews it every 0.6 seconds, and stores each record on most keepers |
| [Cluster Hub](../../src/security_hub/hub/cluster/hub.py) | Waits, takes over, and steps down. Only the active one decides. |
| [State from the log](../../src/security_hub/hub/cluster/state.py) | Finds blocked devices, failed attempts, revoked grants, and stopped agents in the log |

The rules follow two known methods, Viewstamped Replication and Raft. The code is new, small, and made for this one use.

## 3. A decision, and a takeover

```mermaid
sequenceDiagram
    participant O as Operator
    participant A as Hub 1
    participant K as Keepers 1, 2, 3
    participant B as Hub 2
    O->>A: Block phone-1
    A->>K: Record 7, epoch 5
    K-->>A: Two of three have it on the disk
    A-->>O: Blocked
    Note over A: Hub 1 fails or freezes
    Note over K: No renewal for 3 s, so the place is free
    B->>K: I ask for the place, epoch 6
    K-->>B: Granted by a majority
    B->>K: Give me what I lack
    B->>K: Record 8: hub-2 is active, epoch 6
    B->>B: Build the service from the log
    A->>K: Record 8, epoch 5 (it woke up)
    K-->>A: Refused: epoch 6 is here
```

- **An epoch is a number that only grows.** Each takeover has a new one. A keeper refuses every record of an older epoch.
- **Two majorities always share a keeper.** So two Hubs cannot both win, and the winner always meets a keeper that knows the last confirmed record.
- **The Hub stops first.** It counts the 3 seconds from the moment it *sent* its renewal, and takes 10% off for clocks that run at different speeds. The keepers count from the moment the message *arrived*.
- **The first record of each epoch names the new Hub.** Older records count as confirmed only after it. Without this rule, a record could be confirmed and still get lost in a later takeover.
- **After a takeover**, devices in production go back to quarantine and show fresh evidence, normal calls end, and the changes of AI agents are taken back. It is the same as after a restart of one Hub.

## 4. Threats and faults

| Fault or attack | What happens | Test |
| --- | --- | --- |
| The active Hub is killed | The other one takes over after the lease | `test_the_second_hub_takes_over_with_everything_that_was_decided` |
| It freezes in the middle of a decision, and wakes up later | It cannot store the record, so it cannot decide | `test_a_frozen_hub_cannot_finish_its_decision` |
| It freezes after it has read something | The answer is held back | `test_an_answer_is_withheld_if_the_place_was_lost_meanwhile` |
| It still sends slice changes to the watchdog | The watchdog remembers the highest epoch and refuses | `test_an_old_hub_can_no_longer_change_a_slice` |
| One keeper fails, hangs, or gives broken answers | The others go on | `test_two_keepers_are_enough_and_one_is_not`, `test_one_broken_keeper_does_not_stop_the_others` |
| Two of three keepers fail | Nobody decides | `test_no_hub_decides_without_most_keepers` |
| A keeper gets a new, empty disk | It gives no vote until the active Hub has given it the log | `test_a_keeper_with_a_new_disk_does_not_vote_until_it_has_the_log` |
| An old Hub tries to teach such a keeper | The keeper asks for a random number back, which only a Hub that is active now returns | `test_a_newcomer_believes_only_a_hub_that_is_active_now` |
| Both Hubs ask for the place at once | The loser's request is undone, so all keepers follow the winner | `test_a_failed_attempt_leaves_every_keeper_to_the_active_hub` |
| Somebody changes a record on a keeper | The keyed hash does not fit, and the takeover stops | `test_a_record_changed_on_a_keeper_stops_the_takeover` |
| A device or an unknown Hub talks to a keeper | Refused by the name and role in the certificate | `test_a_keeper_accepts_only_the_hubs_of_its_group` |
| The next Hub's clock is behind | Its time starts at the last record, so an old AI request is not accepted again | `test_time_does_not_go_back_when_the_next_clock_is_slow` |
| A client reaches the waiting Hub | It answers "not active", and the client asks the next address | `test_only_one_hub_answers_and_the_other_says_so` |

## 5. How it was tested

**Simulated faults.** A [simulation](../../tests/hub/cluster/test_cluster.py) runs three Hubs and three keepers with clocks that are up to 4% wrong. Messages get lost, arrive late, or arrive twice. Programs crash, disks are replaced, and a Hub freezes while others go on. After each step it checks that at most one Hub is active. At each takeover it checks that no confirmed decision is missing. A larger run of 200 such lives had 2,028 takeovers and 17,666 confirmed decisions, without a fault. If the time margin is removed on purpose, the simulation finds two active Hubs. So it can notice the fault that it looks for.

**What the tests found.** Four errors in the first version, all corrected:

- A Hub that won the place too late never tried again.
- A keeper that restarted before the first Hub was active waited forever.
- After two Hubs had asked at once, one keeper could refuse the winner until the next takeover. The group then had no spare keeper, and nobody noticed. A measurement with frozen processes showed it, not the simulation.
- The simulation itself froze Hubs so often that few different situations fitted into a run.

**Real processes.** Measured on one computer ([output](../evidence/raw/cluster.txt)):

| Measurement | Result |
| --- | --- |
| One decision, one Hub without keepers | 3.9 ms (median) |
| One decision, two Hubs with three keepers | 9.7 ms |
| The same with one keeper frozen or killed | 8.9 and 9.7 ms |
| Active Hub killed: time without a decision | 3.4 s (3.1 to 3.6 s in 5 runs) |
| Active Hub frozen | 4.1 s (3.1 to 4.2 s) |
| Active Hub stopped as planned | 0.8 s (0.6 to 1.0 s) |
| Reading a log of 100,000 records at a takeover | 3.3 s more |

To repeat it, run `scripts/measure/measure_cluster.py`. To see a takeover, run `examples/demos/run_cluster_demo.py`.

## 6. How to run it

1. Start three `LogKeeper` objects on three hosts, each behind a `HubServer` with a certificate for the role `keeper`. Set `new_group=True` **only at the very first start**. A second start with it is refused.
2. Start a `ClusterHub` on each Hub host. All of them need the same audit key and the same `build` function. The [demo](../../examples/demos/run_cluster_demo.py) shows one.
3. Give the clients all Hub addresses: `HubClient(..., standby=[...])`.
4. Give each `RemoteSlices` the epoch: `RemoteSlices(client, epoch=start.epoch)`.
5. As an operator, ask each Hub for `/v1/hubs`. `keepers_behind` must be 0. Otherwise the group has no spare keeper.

**To replace a keeper,** stop it for at least a minute, give it an empty folder, and start it without `new_group`. Replace only one at a time, and wait until `keepers_behind` is 0 again.

## 7. Limits

- **Keepers must be honest about what they have.** One that is taken over cannot forge a record, but it can hide records or grant the place twice. Then both dangers of section 1 are back. Protect keepers like the Hub.
- **Every Hub host has the audit key.** Whoever takes over one host can write records.
- **Only the slice watchdog checks the epoch.** A real SMF or PCF does not. A Hub that freezes between storing a record and the change in the core can still make that change late.
- **A decision that was refused can still appear in the log.** The Hub answers "cannot decide" if too few keepers confirm in time, but one of them may have the record. The next Hub then finds it. This is safe, because every device needs a new clearance after a takeover. A block may count although the operator got an error.
- **The log cannot be archived while the group runs**, so a takeover gets slower as it grows.
- **The list of keepers is fixed.** To change it, stop the group.
- **Clocks may differ in speed by about 10%.** Outside Linux, a host that wakes from sleep can believe for up to one lease that it is still active. The keepers still refuse its records.
- **Not tested:** separate hosts, a real network between them, and weeks of operation.
