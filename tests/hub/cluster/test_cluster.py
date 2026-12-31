#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for Hubs on several hosts, without a network and with simulated time.

``World`` runs three keepers and three Hubs in one thread. Each has a clock of its own that
runs too fast or too slow. Messages get lost, arrive late, or arrive twice. While a Hub waits
for an answer, the others go on, so a Hub can be overtaken in the middle of a decision. A seed
decides everything, so every failure can be repeated.
"""

import json
import random
import shutil
import ssl
import tempfile
import unittest
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

from security_hub.agents.identity.guardrails import Guardrails
from security_hub.agents.analysis.incidents import IncidentAgent
from security_hub.agents.identity.grants import GrantAuthority
from security_hub.agents.identity.governance import GovernanceAgent
from security_hub.hub import (
    AccessContext,
    AccessPolicy,
    AuditLog,
    DeviceState,
    LabCore,
    QuarantineController,
    RemoteSlices,
    SliceWatchdog,
)
from security_hub.hub.audit.witness import Refused
from security_hub.hub.cluster.hub import ClusterHub, Start
from security_hub.hub.cluster.keeper import LogKeeper
from security_hub.hub.cluster.log_file import LogFile
from security_hub.hub.cluster.seat import PlaceLost, Seat
from security_hub.hub.cluster.state import (
    LogDevices,
    LogRevocations,
    LogState,
    guardrail_record,
)
from security_hub.hub.device.on_device import DEADLINE_REASON
from security_hub.hub.response.desk import IncidentDesk
from security_hub.hub.response.signals import from_audit_record
from security_hub.hub.service import HubClient
from security_hub.models import Principal

KEY = b"k" * 32
LEASE = 3.0
NAMES = ("hub-a", "hub-b", "hub-c")


class Notes:
    """The smallest service: it records what it is told, and says what the log holds."""

    def __init__(self, start: Start) -> None:
        self.start, self.stood_down = start, False

    def handle(self, name: str, role: str, path: str, body: object) -> tuple[int, dict]:
        """Record one decision."""
        try:
            self.start.audit.append(event="note", subject=str(path), target="t", outcome="allow",
                                    reason="r", policy_version="1")
        except OSError as error:
            return 503, {"error": str(error)}
        return 200, {}

    def maintain(self) -> None:
        """Do nothing."""

    def stand_down(self) -> None:
        """Remember that it was called."""
        self.stood_down = True


class World:
    """Three keepers, three Hubs, and everything that can go wrong between them."""

    def __init__(self, folder: Path, seed: int = 0, *, faults: float = 0.0,
                 drift: float = 0.0, build=Notes) -> None:
        self.folder, self.random, self.build = folder, random.Random(seed), build
        self.now, self.faults, self.busy = 1_000.0, faults, set()
        self.cut: set[tuple[str, int]] = set()
        self.late: list[tuple[str, int, str, str]] = []
        self.rates = {name: 1 + self.random.uniform(-drift, drift)
                      for name in (*NAMES, "0", "1", "2")}
        self.keepers: list[LogKeeper | None] = [None] * 3
        for index in range(3):
            self.start_keeper(index, new_group=True)
        self.hubs = {name: self.new_hub(name) for name in NAMES}
        self.confirmed: list[str] = []
        self.takeovers = self.number = 0
        self.watched = True

    def clock(self, name: str):
        """Return the clock of one host."""
        return lambda: self.now * self.rates[name]

    def start_keeper(self, index: int, new_group: bool = False) -> None:
        """Start a keeper from what its disk holds."""
        self.keepers[index] = LogKeeper(
            self.folder / f"keeper-{index}", NAMES, new_group=new_group, lease_s=LEASE,
            clock=self.clock(str(index)))

    def seat(self, name: str) -> Seat:
        """Return the seat of a Hub."""
        return Seat(self.folder / name / "log.jsonl", [Link(self, name, i) for i in range(3)],
                    lease_s=LEASE, wait_s=0.0, clock=self.clock(name), run=lambda work: work())

    def new_hub(self, name: str) -> ClusterHub:
        """Start a Hub from what its disk holds."""
        return ClusterHub(name, self.seat(name), KEY, self.build)

    def deliver(self, name: str, index: int, path: str, body: str) -> tuple[int, dict]:
        """Give a message to a keeper."""
        keeper = self.keepers[index]
        if keeper is None:
            raise OSError("this keeper is down")
        return keeper.handle(name, "hub", path, json.loads(body))

    def check(self) -> None:
        """At no time may two Hubs hold the place."""
        holding = [name for name, hub in self.hubs.items() if hub._seat.valid()]
        if self.watched and len(holding) > 1:
            raise AssertionError(f"two active Hubs: {holding}")

    def step(self, name: str) -> None:
        """Let one Hub do something."""
        if name in self.busy:
            return
        self.busy.add(name)
        try:
            hub = self.hubs[name]
            was, epoch = hub.active, hub._seat.epoch
            if was and self.random.random() < 0.5:
                hub._seat.renew()
            try:
                active = hub.attempt()
            except (OSError, ValueError):
                active = False
            if hub is not self.hubs[name]:
                return
            if active and hub._seat.epoch != epoch:
                self.takeovers += 1
                self.holds_everything(hub)
            if active:
                self.decide(hub)
        finally:
            self.busy.discard(name)
        self.check()

    def decide(self, hub: ClusterHub) -> bool:
        """Ask a Hub for a decision, and remember it if the Hub says that it counts."""
        self.number += 1
        label = f"n{self.number}"
        status, _ = hub.handle("c", "device", label, {})
        if status == 200:
            self.confirmed.append(label)
        return status == 200

    def holds_everything(self, hub: ClusterHub) -> None:
        """A new active Hub must know every decision that anybody was told about."""
        service, _ = hub._active or (None, None)
        if service is None:
            return
        found = [r["subject"] for r in AuditLog(hub._seat.path, KEY).records()
                 if r["event"] == "note"]
        known = set(found)
        missing = [label for label in self.before(hub) if label not in known]
        if missing or len(known) != len(found):
            raise AssertionError(f"lost or doubled decisions: {missing}")

    def before(self, hub: ClusterHub) -> list[str]:
        """Return what must be in the log of a Hub that has just taken over."""
        return list(self.confirmed)

    def interleave(self, name: str) -> None:
        """Let time pass, and now and then let the others go on."""
        self.now += self.random.uniform(0.0, 0.01)
        if len(self.busy) < 3 and self.random.random() < self.faults / 12:  # This Hub freezes
            self.now += self.random.choice((0.1, 1.0, LEASE, 2 * LEASE))
            for _ in range(self.random.randint(1, 6)):
                self.step(self.random.choice([other for other in NAMES if other != name]))

    def trouble(self) -> None:
        """Break something, or repair it."""
        what, index = self.random.random(), self.random.randrange(3)
        name = self.random.choice(NAMES)
        if what < 0.35:
            self.cut ^= {(name, index)}
        elif what < 0.45:
            self.cut.clear()
        elif what < 0.60 and self.late:
            sender, to, path, body = self.late.pop(self.random.randrange(len(self.late)))
            if self.keepers[to]:
                self.deliver(sender, to, path, body)  # Long after the Hub gave up on it
        elif what < 0.80:
            log = self.folder / f"keeper-{index}" / "log.jsonl"
            if self.keepers[index] is None:
                self.start_keeper(index)
            elif None not in self.keepers:
                self.keepers[index] = None
                if self.random.random() < 0.5:
                    with log.open("ab") as stream:
                        stream.write(b'{"event": "note", "mac')  # Half a record
        elif what < 0.85:
            if all(keeper and not keeper._challenge for keeper in self.keepers):
                shutil.rmtree(self.folder / f"keeper-{index}")
                self.start_keeper(index)
        elif name not in self.busy:
            path = self.folder / name / "log.jsonl"
            if self.random.random() < 0.5:  # A Hub does not wait for its own disk
                lines = path.read_bytes().splitlines(keepends=True)
                keep = self.random.randint(0, len(lines))
                path.write_bytes(b"".join(lines[:keep]))
            self.hubs[name] = self.new_hub(name)

    def run(self, steps: int, pause_s: float = 0.3) -> None:
        """Let the group live for a while. Each Hub acts about every third step."""
        for _ in range(steps):
            self.now += self.random.uniform(0.0, pause_s)
            self.step(self.random.choice(NAMES))
            if self.faults and self.random.random() < self.faults:
                self.trouble()

    def settle(self) -> ClusterHub:
        """Repair everything and return the Hub that is active in the end."""
        self.faults, self.cut = 0.0, set()
        for index in range(3):
            if self.keepers[index] is None:
                self.start_keeper(index)
        for _ in range(60):
            self.now += 0.4
            for name in NAMES:
                self.step(name)
        (active,) = [hub for hub in self.hubs.values() if hub.active]
        return active


class Link:
    """The way from one Hub to one keeper."""

    def __init__(self, world: World, name: str, index: int) -> None:
        self.world, self.name, self.index = world, name, index

    def post(self, path, body):
        """Send a message, which can get lost on the way there or back."""
        world, text = self.world, json.dumps(dict(body))
        world.interleave(self.name)
        if (self.name, self.index) in world.cut:
            raise OSError("no connection")
        luck = world.random.random()
        if luck < world.faults / 4:
            raise OSError("the message was lost")
        if luck < world.faults / 2:
            world.late.append((self.name, self.index, path, text))
            raise OSError("no answer in time")
        status, answer = world.deliver(self.name, self.index, path, text)
        if luck < world.faults * 3 / 4:
            world.deliver(self.name, self.index, path, text)  # Arrives twice
        world.interleave(self.name)
        if luck > 1 - world.faults / 4:
            raise OSError("the answer was lost")
        if status == 200:
            return json.loads(json.dumps(answer))
        raise {400: ValueError, 403: PermissionError}.get(status, Refused)(answer["error"])


class ClusterCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        # The tests stop no computer, so nothing has to reach the disk
        patcher = patch("os.fsync")
        patcher.start()
        self.addCleanup(patcher.stop)


class FaultTests(ClusterCase):
    def world(self, seed: int, **options) -> World:
        return World(self.folder / str(seed), seed, **options)

    def test_faults_never_lose_a_decision_and_never_let_two_hubs_decide(self) -> None:
        takeovers = decisions = 0
        for seed in range(16):
            with self.subTest(seed=seed):
                world = self.world(seed, faults=0.25, drift=0.04)
                world.run(150)
                active = world.settle()
                world.holds_everything(active)
                self.assertTrue(world.decide(active))
                takeovers, decisions = takeovers + world.takeovers, decisions + len(world.confirmed)
        # The simulation must really have changed the active Hub and decided something
        self.assertGreater(takeovers, 60)
        self.assertGreater(decisions, 300)

    def test_without_faults_the_first_hub_stays(self) -> None:
        world = self.world(1, drift=0.04)
        world.run(400, pause_s=0.1)
        self.assertEqual(world.takeovers, 1)
        self.assertGreater(len(world.confirmed), 50)

    def test_the_simulation_notices_clocks_beyond_the_margin(self) -> None:
        with patch("security_hub.hub.cluster.seat.CLOCK_MARGIN", -0.5):
            with self.assertRaisesRegex(AssertionError, "two active Hubs"):
                for seed in range(60):
                    self.world(seed, faults=0.25, drift=0.04).run(150)


class SeatCase(ClusterCase):
    """A group in which nothing is random. Each test chooses one situation by hand."""

    def setUp(self) -> None:
        super().setUp()
        self.world = World(self.folder)
        self.world.now += LEASE + 1  # The keepers wait for one lease after their start
        self.a, self.b = self.world.hubs["hub-a"], self.world.hubs["hub-b"]

    def post(self, index: int, path: str, name: str = "hub-a", role: str = "hub", **body):
        keeper = self.world.keepers[index]
        assert keeper
        return keeper.handle(name, role, f"/v1/keeper/{path}", body)

    def ask(self, hub: ClusterHub, label: str = "x") -> tuple[int, dict]:
        return hub.handle("c", "device", label, {})


class SeatTests(SeatCase):
    """How the Hubs and keepers behave in single situations."""

    def test_only_one_hub_answers_and_the_other_says_so(self) -> None:
        self.assertTrue(self.a.attempt())
        self.assertFalse(self.b.attempt())
        self.assertEqual(self.ask(self.a)[0], 200)
        self.assertEqual(self.ask(self.b), (
            503, {"error": "this Hub is not active", "active": False}))

    def test_another_hub_takes_over_only_after_the_lease(self) -> None:
        self.a.attempt()
        self.ask(self.a, "before")
        self.world.now += LEASE - 0.5
        self.assertFalse(self.b.attempt())
        self.world.now += 1
        self.assertTrue(self.b.attempt())
        self.assertEqual(self.ask(self.a)[1].get("active"), False)
        subjects = [r["subject"] for r in AuditLog(self.b._seat.path, KEY).records()]
        self.assertEqual(subjects, ["hub-a", "before", "hub-b"])

    def test_a_planned_stop_needs_no_wait(self) -> None:
        self.a.attempt()
        service = self.a._active[0]  # type: ignore[index]
        self.a.stop()
        self.assertTrue(self.b.attempt())
        self.assertTrue(service.stood_down)  # type: ignore[attr-defined]

    def test_a_frozen_hub_cannot_finish_its_decision(self) -> None:
        """It passed the first check. Then another Hub took over before it wrote its record."""
        self.a.attempt()
        audit = self.a._active[1]  # type: ignore[index]
        self.world.now += 2 * LEASE
        self.assertTrue(self.b.attempt())
        with self.assertRaises(PlaceLost):
            audit.append(event="note", subject="late", target="t", outcome="allow",
                         reason="r", policy_version="1")
        self.world.now += 2 * LEASE
        self.assertTrue(self.a.attempt())  # Its own unconfirmed record is gone
        self.assertNotIn("late", [r["subject"] for r in AuditLog(self.a._seat.path, KEY).records()])

    def test_an_answer_is_withheld_if_the_place_was_lost_meanwhile(self) -> None:
        self.a.attempt()
        service = self.a._active[0]  # type: ignore[index]

        def slow(*_: object) -> tuple[int, dict]:
            """Only read something, but take very long."""
            self.world.now += 2 * LEASE
            return 200, {"state": "production"}

        with patch.object(service, "handle", slow):
            status, answer = self.ask(self.a)
        self.assertEqual(status, 503)
        self.assertNotIn("active", answer)  # The client must not repeat it elsewhere

    def test_two_keepers_are_enough_and_one_is_not(self) -> None:
        self.a.attempt()
        self.world.keepers[0] = None
        self.assertEqual(self.ask(self.a)[0], 200)
        self.world.keepers[1] = None
        self.assertEqual(self.ask(self.a)[0], 503)
        self.world.now += LEASE
        self.assertFalse(self.a.active)
        with self.assertRaises(OSError):
            self.world.keepers[2] = None
            self.b._seat.follow()

    def test_one_keeper_without_contact_does_not_disturb_the_active_hub(self) -> None:
        self.a.attempt()
        self.world.cut = {("hub-a", 2)}  # Only the way from the active Hub is cut
        for _ in range(10):
            self.world.now += LEASE / 2
            self.assertTrue(self.a._seat.renew())
            self.assertFalse(self.b.attempt())
        self.assertEqual(self.a._seat.behind(), 1)
        self.world.cut = set()
        self.assertTrue(self.a._seat.renew())
        self.assertEqual(self.a._seat.behind(), 0)

    def test_a_failed_attempt_leaves_every_keeper_to_the_active_hub(self) -> None:
        """Both Hubs ask at once. The loser must not keep one keeper away from the winner."""
        self.assertIs(self.post(2, "claim", name="hub-b", epoch=1)[1]["granted"], True)
        self.assertFalse(self.a.attempt() and self.a._seat.behind() == 0)
        self.assertEqual(self.post(2, "release", name="hub-b", epoch=1, unused=True)[1]["epoch"], 0)
        self.assertTrue(self.a.attempt())
        for _ in range(3):
            self.world.now += LEASE / 3
            self.a._seat.renew()
        self.assertEqual(self.a._seat.behind(), 0)

    def test_an_epoch_that_was_used_is_not_undone(self) -> None:
        self.a.attempt()
        epoch = self.a._seat.epoch
        self.a.stop()
        self.assertEqual(self.post(0, "head", at=0)[1]["epoch"], epoch)
        # Nor by another Hub, nor for an older epoch
        for name, number in (("hub-b", epoch), ("hub-a", epoch + 1)):
            self.post(0, "release", name=name, epoch=number, unused=True)
            self.assertEqual(self.post(0, "head", at=0)[1]["epoch"], epoch)

    def test_a_keeper_that_missed_the_claim_joins_later(self) -> None:
        self.world.cut = {("hub-a", 2)}
        self.assertTrue(self.a.attempt())
        self.world.cut = set()
        for _ in range(3):
            self.a._seat.renew()
        self.assertEqual(self.a._seat.behind(), 0)

    def test_a_restarted_keeper_waits_for_one_lease(self) -> None:
        self.a.attempt()
        for index in range(3):
            self.world.start_keeper(index)
        self.assertFalse(self.b.attempt())  # They no longer know when the lease ends
        self.world.now += LEASE + 0.1
        self.assertTrue(self.b.attempt())

    def test_a_keeper_with_a_new_disk_does_not_vote_until_it_has_the_log(self) -> None:
        self.a.attempt()
        self.world.cut = {("hub-a", 1)}
        self.assertEqual(self.ask(self.a, "kept")[0], 200)  # On the keepers 0 and 2
        self.a.stop()
        shutil.rmtree(self.folder / "keeper-2")
        self.world.start_keeper(2)
        self.world.keepers[0] = None
        self.world.now += 3 * LEASE
        # The keepers 1 and 2 are a majority, but neither knows of the decision
        self.assertFalse(self.b.attempt())
        self.world.start_keeper(0)
        self.world.now += LEASE + 0.1
        self.assertTrue(self.b.attempt())
        self.world.holds_everything(self.b)
        self.assertIn("kept", [r["subject"] for r in AuditLog(self.b._seat.path, KEY).records()])
        self.assertTrue(self.b._seat.renew())
        self.assertEqual(self.post(2, "head", at=0)[1]["learning"], "")  # A member again

    def test_a_group_can_be_new_only_once(self) -> None:
        self.world.start_keeper(0)  # Before the first Hub was active
        self.assertEqual(self.post(0, "head", at=0)[1]["learning"], "")
        with self.assertRaisesRegex(ValueError, "not new"):
            self.world.start_keeper(0, new_group=True)

    def test_a_newcomer_believes_only_a_hub_that_is_active_now(self) -> None:
        self.world.start_keeper(0)
        shutil.rmtree(self.folder / "keeper-0")
        self.world.start_keeper(0)
        number = self.post(0, "head", at=0)[1]["learning"]
        body = {"epoch": 4, "after": 0, "after_head": "0" * 64, "records": [], "committed": 0}
        for challenge in (None, "0" * 32, number):
            answer = self.post(0, "append", **body, challenge=challenge)[1]
            self.assertEqual((answer["holds"], answer["learning"]), (False, number))
        self.assertIs(self.post(0, "claim", epoch=9)[1]["granted"], False)

    def test_an_old_epoch_can_neither_write_nor_renew(self) -> None:
        self.a.attempt()
        self.world.now += 2 * LEASE
        self.b.attempt()
        keeper = self.world.keepers[0]
        assert keeper
        old: dict[str, Any] = {"epoch": 1, "after": 0, "after_head": "0" * 64, "records": [], "committed": 0}
        answer = self.post(0, "append", **old)[1]
        self.assertEqual((answer["stored"], answer["holds"]), (False, False))
        # Nor may another Hub use the right epoch
        self.assertIs(self.post(0, "append", **{**old, "epoch": keeper._epoch})[1]["holds"], False)

    def test_a_confirmed_record_cannot_be_replaced(self) -> None:
        self.a.attempt()
        self.ask(self.a)
        self.a._seat.renew()  # Tells the keepers what is confirmed
        forged = json.dumps({"sequence": 1, "mac": "f" * 64, "event": "note"})
        status, answer = self.post(
            0, "append", epoch=1, after=0, after_head="0" * 64, records=[forged], committed=0)
        self.assertEqual((status, answer["error"]), (400, "a confirmed record cannot be replaced"))
        self.assertEqual(self.post(0, "head", at=0)[1]["count"], 2)

    def test_a_keeper_refuses_strangers_and_malformed_messages(self) -> None:
        good = {"epoch": 1, "after": 0, "after_head": "0" * 64, "records": [], "committed": 0}
        self.assertEqual(self.post(0, "claim", name="hub-x", epoch=1)[0], 403)
        self.assertEqual(self.post(0, "claim", role="device", epoch=1)[0], 403)
        self.assertEqual(self.post(0, "other")[0], 404)
        for epoch in (0, -1, True, 1.0, "1", None, 10**15):
            self.assertEqual(self.post(0, "claim", epoch=epoch)[0], 400, epoch)
        self.assertIs(self.post(0, "claim", epoch=1)[1]["granted"], True)
        gap = json.dumps({"sequence": 2, "mac": "a" * 64, "event": "note"})
        later = json.dumps({"sequence": 1, "mac": "a" * 64, "event": "hub_active",
                            "reason": "epoch-9"})
        for change in ({"after": -1}, {"records": "x"}, {"records": [1]}, {"records": ["{}"]},
                       {"records": [gap]}, {"records": [later]}, {"committed": None},
                       {"records": [gap.replace("2", "1", 1) + "\n"]}):
            self.assertEqual(self.post(0, "append", **{**good, **change})[0], 400, change)
        self.assertEqual(self.post(0, "head", at=1)[0], 400)
        self.assertEqual(self.post(0, "read", after=1)[0], 400)
        self.assertEqual(self.world.keepers[0].handle("hub-a", "hub", "/v1/keeper/head", [])[0], 400)  # type: ignore[union-attr]

    def test_a_keeper_that_cannot_write_promises_nothing(self) -> None:
        with patch("os.fsync", side_effect=OSError("disk full")):
            self.assertEqual(self.post(0, "claim", epoch=1)[0], 503)
        self.assertEqual(self.post(0, "head", at=0)[1]["epoch"], 0)
        self.a.attempt()
        with patch("os.fsync", side_effect=OSError("disk full")):
            self.assertEqual(self.ask(self.a)[0], 503)
        self.assertEqual(self.ask(self.a)[0], 200)

    def test_a_record_changed_on_a_keeper_stops_the_takeover(self) -> None:
        """A keeper cannot forge a record, because it does not have the key."""
        self.a.attempt()
        self.ask(self.a, "original")
        self.a.stop()
        for index in range(3):
            path = self.folder / f"keeper-{index}" / "log.jsonl"
            path.write_text(path.read_text().replace("original", "forgery!"))
        with self.assertRaisesRegex(ValueError, "fails verification"):
            self.b.attempt()
        self.assertFalse(self.b.active)
        self.assertEqual(self.b._seat.epoch, 0)  # The place is free for another one

    def test_one_broken_keeper_does_not_stop_the_others(self) -> None:
        with patch.object(self.world.keepers[0], "handle", return_value=(200, {"epoch": "?"})):
            self.assertTrue(self.a.attempt())
            self.assertEqual(self.ask(self.a)[0], 200)

    def test_a_failed_start_gives_the_place_back(self) -> None:
        def fail(_: Start) -> Notes:
            """Stand for a Hub with a wrong setting."""
            raise ValueError("wrong setting")

        broken = ClusterHub("hub-c", self.world.seat("hub-c"), KEY, fail)
        with self.assertRaisesRegex(ValueError, "wrong setting"):
            broken.attempt()
        self.assertTrue(self.b.attempt())  # Without waiting for the lease

    def test_the_log_of_a_group_cannot_be_archived(self) -> None:
        self.a.attempt()
        audit = self.a._active[1]  # type: ignore[index]
        with self.assertRaisesRegex(OSError, "cannot be archived"):
            audit.archive(self.folder / "archive")
        self.assertEqual(self.ask(self.a)[0], 200)

    def test_settings_that_cannot_be_safe_are_refused(self) -> None:
        for count in (0, 1, 2, 4):
            with self.assertRaisesRegex(ValueError, "odd number"):
                Seat(self.folder / "s", [Link(self.world, "hub-a", 0)] * count)
        with self.assertRaises(ValueError):
            Seat(self.folder / "s", [Link(self.world, "hub-a", 0)] * 3, lease_s=0)
        for hubs in ("hub-a", [], [""]):
            with self.assertRaises(ValueError):
                LogKeeper(self.folder / "k", hubs)

    def test_only_an_operator_sees_the_status(self) -> None:
        self.assertEqual(self.a.handle("d", "device", "/v1/hubs", {})[0], 403)
        self.assertIs(self.a.handle("o", "operator", "/v1/hubs", {})[1]["active"], False)
        self.a.attempt()
        answer = self.a.handle("o", "operator", "/v1/hubs", {})[1]
        self.assertEqual((answer["active"], answer["epoch"], answer["keepers_behind"]), (True, 1, 0))


class RuleTests(SeatCase):
    """Each test breaks if one single rule is removed. Another rule would often hide that."""

    def watch(self, index: int, change: Callable[[str, Any], Any]) -> None:
        """Pass each answer of a keeper through a function, with the path of the request."""
        keeper = self.world.keepers[index]
        assert keeper
        handle = keeper.handle

        def changed(name: str, role: str, path: str, body: object) -> tuple[int, dict]:
            """Answer as the keeper does, then let the test act."""
            status, answer = handle(name, role, path, body)
            return status, change(path.rsplit("/", 1)[-1], answer) or answer

        patcher = patch.object(keeper, "handle", changed)
        patcher.start()
        self.addCleanup(patcher.stop)

    def jump(self, wanted: str) -> Callable[[str, Any], None]:
        """Return a function that freezes the Hub at each answer to one kind of request."""
        def change(path: str, _: Any) -> None:
            """Let two leases pass."""
            if path == wanted:
                self.world.now += 2 * LEASE
        return change

    def newcomer(self) -> str:
        """Give keeper 2 an empty disk, and return the number that it asks for."""
        shutil.rmtree(self.folder / "keeper-2")
        self.world.start_keeper(2)
        return str(self.post(2, "head", at=0)[1]["learning"])

    def subjects(self, hub: ClusterHub) -> list[str]:
        """Return the subjects in a Hub's own log."""
        return [str(r["subject"]) for r in AuditLog(hub._seat.path, KEY).records()]

    def test_a_late_claim_cannot_use_an_old_epoch_again(self) -> None:
        self.a.attempt()
        self.a.stop()
        self.assertEqual(self.post(0, "head", at=0)[1]["wait_s"], 0)
        self.assertIs(self.post(0, "claim", epoch=1)[1]["granted"], False)
        self.assertIs(self.post(0, "claim", epoch=2)[1]["granted"], True)

    def test_a_late_message_of_the_same_hub_from_an_older_epoch_is_refused(self) -> None:
        self.a.attempt()
        self.a.stop()
        self.assertTrue(self.a.attempt())
        body = {"after": 0, "after_head": "0" * 64, "records": [], "committed": 0}
        self.assertIs(self.post(0, "append", epoch=1, **body)[1]["holds"], False)
        self.assertIs(self.post(0, "append", epoch=2, **body)[1]["holds"], True)

    def test_records_are_stored_only_after_the_same_record(self) -> None:
        self.a.attempt()
        answer = self.post(0, "append", epoch=1, after=1, after_head="f" * 64, records=[],
                           committed=0)[1]
        self.assertEqual((answer["stored"], answer["holds"]), (False, True))

    def test_a_newcomer_needs_its_number_and_all_confirmed_records(self) -> None:
        self.a.attempt()
        self.ask(self.a)
        lines = (self.folder / "keeper-0" / "log.jsonl").read_text().splitlines()
        number = self.newcomer()
        for challenge, committed, joins in (
            (None, 2, False), ("0" * 32, 2, False), (number, 0, False), (number, 3, False),
            (number, 2, True),
        ):
            answer = self.post(2, "append", epoch=1, after=0, after_head="0" * 64, records=lines,
                               committed=committed, challenge=challenge)[1]
            self.assertIs(answer["holds"], joins, (challenge, committed))

    def test_a_newcomer_does_not_count_for_a_decision(self) -> None:
        self.a.attempt()
        self.newcomer()
        self.world.keepers[1] = None
        # It has the records, but goes on asking for a proof that this Hub is still active
        self.watch(2, lambda path, answer: {**answer, "holds": False, "learning": "a" * 32}
                   if path == "append" else answer)
        self.assertEqual(self.ask(self.a)[0], 503)
        self.assertEqual(self.a._seat._keepers[2].matched, 2)

    def test_a_frozen_hub_does_not_vouch_for_a_newcomer(self) -> None:
        """Its first message brings the number. By the second one, its lease is over."""
        self.a.attempt()
        number = self.newcomer()
        self.watch(2, self.jump("append"))
        self.a._seat.renew()
        self.assertEqual(self.post(2, "head", at=0)[1]["learning"], number)

    def test_a_hub_asks_for_nothing_that_it_cannot_win(self) -> None:
        self.a.attempt()
        self.world.cut = {("hub-a", 2)}
        for _ in range(3):
            self.world.now += LEASE / 2
            self.a._seat.renew()
        paths: list[str] = []
        self.watch(2, lambda path, _: paths.append(path))
        self.assertEqual(self.post(2, "head", at=0)[1]["wait_s"], 0)
        self.assertFalse(self.b.attempt())
        self.assertNotIn("claim", paths)

    def test_contact_with_one_keeper_does_not_keep_the_place(self) -> None:
        self.a.attempt()
        self.world.cut = {("hub-a", 1), ("hub-a", 2)}
        for _ in range(2):
            self.world.now += LEASE / 2
            self.a._seat.renew()
        self.assertFalse(self.a.active)
        self.assertTrue(self.b.attempt())

    def test_old_records_do_not_count_as_confirmed_before_the_epoch_has_begun(self) -> None:
        """Another Hub could still win without them, although most keepers have them."""
        self.a.attempt()
        self.world.cut = {("hub-a", 1), ("hub-a", 2)}
        self.assertEqual(self.ask(self.a, "open")[0], 503)  # Only on keeper 0
        self.world.now += 2 * LEASE
        self.world.cut = {("hub-b", 1)}
        seat = self.b._seat
        self.assertTrue(seat.claim())
        self.assertTrue(seat.renew())
        self.assertEqual(self.post(2, "head", at=0)[1]["count"], 2)
        self.assertEqual(seat.committed, 1)
        # Nor while the record that begins the epoch is still on its way to keeper 2
        seat._keepers[2].matched = seat._keepers[2].stored = 0
        left = [2]

        def two(path: str, _: Any) -> None:
            """Answer two messages with records."""
            left[0] -= path == "append"
            if left[0] < 0:
                raise OSError("the answer was lost")

        self.watch(2, two)
        with patch("security_hub.hub.cluster.seat.PAGE", 1), self.assertRaises(PlaceLost):
            AuditLog(seat.path, KEY, witness=seat).append(
                event="hub_active", subject="hub-b", target="all-hubs", outcome="recorded",
                reason=f"epoch-{seat.epoch}", policy_version="1")
        self.assertEqual((seat._keepers[2].stored, seat.committed), (2, 1))

    def test_the_latest_epoch_counts_more_than_the_longest_log(self) -> None:
        self.a.attempt()
        self.world.cut = {("hub-a", 1), ("hub-a", 2)}
        for number in range(4):
            self.assertEqual(self.ask(self.a, f"open-{number}")[0], 503)
        self.world.now += 2 * LEASE
        self.world.cut = {("hub-b", 0)}
        self.assertTrue(self.b.attempt())
        self.assertEqual(self.ask(self.b, "kept")[0], 200)
        counts: list[Any] = [self.post(number, "head", at=0)[1]["count"] for number in (0, 1)]
        self.assertGreater(*counts)
        self.b.stop()
        self.world.keepers[2] = None
        self.world.now += 2 * LEASE
        third = self.world.hubs["hub-c"]
        self.assertTrue(third.attempt())
        self.assertEqual(self.subjects(third), ["hub-a", "hub-b", "kept", "hub-c"])

    def test_the_first_record_of_an_epoch_must_say_so(self) -> None:
        seat = self.a._seat
        self.assertTrue(seat.claim())
        audit = AuditLog(seat.path, KEY, witness=seat)
        with self.assertRaisesRegex(PlaceLost, "must start the new epoch"):
            audit.append(event="note", subject="s", target="t", outcome="allow", reason="r",
                         policy_version="1")

    def test_a_log_that_something_else_changed_is_not_confirmed(self) -> None:
        self.a.attempt()
        with self.assertRaisesRegex(PlaceLost, "changed by something else"):
            self.a._seat.save(1, "f" * 64)

    def test_a_record_that_took_longer_than_the_lease_does_not_count(self) -> None:
        self.a.attempt()
        for index in range(3):
            self.watch(index, self.jump("append"))
        with self.assertRaisesRegex(PlaceLost, "this Hub is not active"):
            self.a._active[1].append(  # type: ignore[index]
                event="note", subject="s", target="t", outcome="allow", reason="r",
                policy_version="1")

    def test_a_copy_must_end_with_the_record_that_the_keeper_named(self) -> None:
        self.a.attempt()
        self.a.stop()
        for index in range(3):
            self.watch(index, lambda path, answer: {**answer, "head": "f" * 64})
        self.assertFalse(self.b._seat.claim())
        self.assertEqual(self.b._seat.epoch, 0)

    def test_a_place_that_ran_out_during_the_copy_is_given_up(self) -> None:
        self.a.attempt()
        self.a.stop()
        for index in range(3):
            self.watch(index, self.jump("read"))
        self.assertFalse(self.b._seat.claim())
        self.assertEqual(self.b._seat.epoch, 0)  # Or it could never follow again

    def test_a_hub_that_was_overtaken_closes_its_log_and_takes_its_changes_back(self) -> None:
        self.a.attempt()
        service, audit = self.a._active  # type: ignore[misc]
        self.world.now += 2 * LEASE
        self.b.attempt()
        self.assertFalse(self.a.attempt())
        self.assertTrue(service.stood_down)  # type: ignore[attr-defined]
        before = self.a._seat.path.read_bytes()
        with self.assertRaises(OSError):
            audit.append(event="note", subject="s", target="t", outcome="allow", reason="r",
                         policy_version="1")
        self.assertEqual(self.a._seat.path.read_bytes(), before)


class ClientTests(unittest.TestCase):
    """Which Hub a client asks, without a network."""

    def ask(self, answers: dict[str, Any], times: int = 1) -> list[str]:
        """Send requests, and return which Hubs were asked. An exception stands for no answer."""
        settings = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        settings.minimum_version = ssl.TLSVersion.TLSv1_3
        client, asked = HubClient("a", 1, settings, standby=[("b", 1)]), []

        def answer(connection: Any, *_: object) -> tuple[int, dict]:
            """Answer as this Hub would."""
            asked.append(connection)
            if isinstance(answers[connection], Exception):
                raise answers[connection]
            return answers[connection]

        with (patch.object(client, "_connect", lambda address: address[0]),
              patch.object(client, "_ask", answer)):
            for _ in range(times):
                try:
                    client.post("/v1/state", {})
                except OSError:
                    asked.append("failed")
        return asked

    def test_a_hub_that_only_waits_is_passed_over_and_the_active_one_remembered(self) -> None:
        waits = 503, {"error": "this Hub is not active", "active": False}
        self.assertEqual(self.ask({"a": waits, "b": (200, {})}, 2), ["a", "b", "b"])
        self.assertEqual(self.ask({"a": waits, "b": waits}), ["a", "b", "failed"])

    def test_a_request_that_may_have_been_carried_out_is_not_sent_again(self) -> None:
        lost = 503, {"error": "this Hub lost its place while it decided"}
        self.assertEqual(self.ask({"a": lost, "b": (200, {})}), ["a", "failed"])
        # But the next request starts with the other Hub if the first one gave no answer
        self.assertEqual(self.ask({"a": OSError("no answer"), "b": (200, {})}, 2),
                         ["a", "failed", "b"])


class LogFileTests(ClusterCase):
    def lines(self, *marks: str) -> list[str]:
        """Return records whose hash repeats one letter."""
        return [json.dumps({"sequence": number, "mac": mark * 64, "event": "note"})
                for number, mark in enumerate(marks, start=1)]

    def test_a_late_copy_does_not_remove_newer_records(self) -> None:
        log = LogFile(self.folder / "log")
        lines = self.lines("a", "b", "c")
        log.extend(0, lines)
        log.extend(0, lines[:1])
        self.assertEqual((log.count, log.head), (3, "c" * 64))

    def test_records_that_differ_are_replaced_from_there_on(self) -> None:
        log = LogFile(self.folder / "log")
        log.extend(0, self.lines("a", "b", "c"))
        log.extend(1, self.lines("a", "d")[1:])
        self.assertEqual((log.count, log.head), (2, "d" * 64))
        self.assertEqual(LogFile(self.folder / "log").head, "d" * 64)

    def test_half_a_record_is_removed_and_a_gap_is_not_accepted(self) -> None:
        path = self.folder / "log"
        first, second, third = self.lines("a", "b", "c")
        path.write_text(f"{first}\n{second[:20]}")
        self.assertEqual(LogFile(path).count, 1)
        self.assertEqual(path.read_text(), f"{first}\n")
        path.write_text(f"{first}\n{third}\n")
        with self.assertRaisesRegex(ValueError, "record 2 is missing"):
            LogFile(path)

    def test_an_epoch_cannot_follow_a_later_one(self) -> None:
        marks = [json.dumps({"sequence": number, "mac": "a" * 64, "event": "hub_active",
                             "reason": f"epoch-{epoch}"})
                 for number, epoch in ((1, 2), (2, 2), (2, 1), (2, 3))]
        log = LogFile(self.folder / "log")
        log.extend(0, marks[:1])
        for wrong in marks[1:3]:
            with self.assertRaisesRegex(ValueError, "later than the one before"):
                log.extend(1, [wrong])
            self.assertEqual((log.count, LogFile(self.folder / "log").count), (1, 1))
        log.extend(1, marks[3:])
        self.assertEqual((log.epoch, log.epoch_start), (3, 2))

    def test_a_failed_write_leaves_the_log_as_it_was(self) -> None:
        log = LogFile(self.folder / "log", sync=True)
        log.extend(0, self.lines("a"))
        with patch("os.fsync", side_effect=OSError("disk full")), self.assertRaises(OSError):
            log.extend(1, self.lines("a", "b")[1:])
        self.assertEqual((log.count, LogFile(self.folder / "log").count), (1, 1))

    def test_an_answer_holds_a_limited_number_of_records(self) -> None:
        log = LogFile(self.folder / "log")
        lines = self.lines("a", "b", "c")
        log.extend(0, lines)
        self.assertEqual(log.lines(0, 1), lines[:1])  # Always one, or nothing would move
        self.assertEqual(log.lines(1, 10_000), lines[1:])
        self.assertEqual(log.lines(3, 10_000), [])


class StateTests(ClusterCase):
    """What the next Hub knows about devices, grants, agents, and incidents."""

    def setUp(self) -> None:
        super().setUp()
        self.audit = AuditLog(self.folder / "log", KEY)

    def context(self, name: str, trust: float = 0.95) -> AccessContext:
        return AccessContext(
            device_id=name, requested_slice="ps", allowed_slices=frozenset({"ps"}),
            identity_verified=True, attestation_verified=True, trust_score=trust,
            risk_score=0.1, evidence_age_s=0.0, runs_agents=False)

    def again(self) -> tuple[AuditLog, LogState]:
        """Read the log as another Hub would."""
        state = LogState()
        return AuditLog(self.folder / "log", KEY, reader=state.take), state

    def test_devices_continue_where_the_last_hub_stopped(self) -> None:
        devices = QuarantineController(AccessPolicy(), self.audit)
        for name in ("clear", "failed", "blocked", "strict", "released"):
            devices.admit(name)
        for name in ("clear", "strict"):
            devices.submit_evidence(name, devices.next_nonce(name), self.context(name))
        for _ in range(2):
            devices.submit_evidence("failed", devices.next_nonce("failed"),
                                    self.context("failed", 0.8))
        devices.block("blocked", "alice")
        devices.block("released", "alice")
        devices.release("released", "alice")
        devices.block("never-seen", "alice")
        devices.return_for_clearance("strict", DEADLINE_REASON)
        kept = {name: item.failures for name, item in devices._devices.items()}
        audit, state = self.again()
        self.assertEqual({name: item[1] for name, item in state.devices.items()}, kept)
        later = QuarantineController(AccessPolicy(), audit, store=LogDevices(state))
        self.assertEqual(
            {name: item.state.value for name, item in later._devices.items()},
            {"clear": "quarantined", "failed": "quarantined", "strict": "quarantined",
             "released": "quarantined", "blocked": "blocked", "never-seen": "blocked"})
        # The third failure still blocks, on another host
        later.submit_evidence("failed", later.next_nonce("failed"), self.context("failed", 0.8))
        self.assertIs(later.state("failed"), DeviceState.BLOCKED)

    def test_the_new_hub_asks_for_one_confirmation_not_one_per_device(self) -> None:
        devices = QuarantineController(AccessPolicy(), self.audit)
        for number in range(20):
            name = f"d{number}"
            devices.admit(name)
            devices.submit_evidence(name, devices.next_nonce(name), self.context(name))
        audit, state = self.again()
        with patch.object(audit, "_report_head") as report:
            QuarantineController(AccessPolicy(), audit, store=LogDevices(state))
            self.assertEqual(report.call_count, 1)

    def test_revoked_grants_and_stopped_agents_stay_so(self) -> None:
        revocations = LogRevocations(LogState(), self.audit)
        revocations.add("g1", 4e9, 0.0)
        guard = Guardrails(guardrail_record(self.audit), refusals_until_stop=1)
        guard.stop("a1", "alice")
        guard.stop("a2", "alice")
        guard.resume("a2", "alice")
        with self.assertRaises(PermissionError):
            guard.before(Principal.from_credential("a3", "lab", frozenset(), frozenset()),
                         {"target": "not a plain name"})
        audit, state = self.again()
        self.assertTrue(LogRevocations(state, audit).contains_any(["g1"]))
        self.assertFalse(LogRevocations(state, audit).contains_any(["g2"]))
        later = Guardrails(guardrail_record(audit), stopped=state.stopped)
        self.assertEqual([later.is_stopped(name) for name in ("a1", "a2", "a3")],
                         [True, False, True])

    def test_a_revocation_counts_at_once_even_if_it_cannot_be_recorded(self) -> None:
        revocations = LogRevocations(LogState(), self.audit)
        self.audit.close()
        with self.assertRaises(OSError):
            revocations.add("g1", 4e9, 0.0)
        self.assertTrue(revocations.contains_any(["g1"]))

    def test_time_does_not_go_back_when_the_next_clock_is_slow(self) -> None:
        with patch("time.time", return_value=5_000.0):
            state = LogState()
            state.latest = 9_000.0
            self.assertEqual(state.now(), 9_000.0)
            state.latest = 1_000.0
            self.assertEqual(state.now(), 5_000.0)

    def test_a_decided_incident_is_not_opened_again(self) -> None:
        for name in ("d1", "d2"):
            self.audit.append(event="production_recheck", subject=name, target="blocked",
                              outcome="deny", reason="trust_too_low", policy_version="1")
        first = self.desk(self.audit)
        first.take_audit_records()
        self.assertEqual(len(first.incidents.incidents()), 2)
        self.audit.append(event="incident_decision", subject="alice", target="d1",
                          outcome="dismiss", reason="incident-1", policy_version="1")
        self.audit.append(event="incident_decision", subject="mallory", target="d2",
                          outcome="deny", reason="dismiss:not_an_operator", policy_version="1")
        later = self.desk(self.again()[0])
        later.take_audit_records()
        self.assertEqual([item.subject for item in later.incidents.incidents()], ["d2"])

    def test_a_sign_after_the_decision_keeps_the_incident_open(self) -> None:
        """For example a report about the signaling, which does not come from the log."""
        moment = [datetime(2026, 12, 1, tzinfo=timezone.utc)]
        audit = AuditLog(self.folder / "timed", KEY, lambda: moment[0])
        for name in ("d1", "d2"):
            audit.append(event="production_recheck", subject=name, target="blocked",
                         outcome="deny", reason="trust_too_low", policy_version="1")
        first = next(iter(audit.records()))
        for name in ("d1", "d2"):
            audit.append(event="incident_decision", subject="alice", target=name,
                         outcome="dismiss", reason="incident-1", policy_version="1")
        desk = self.desk(audit)
        signal = from_audit_record(first)
        assert signal
        desk.incidents.add(replace(signal, at=signal.at + 60))
        desk.take_audit_records()
        self.assertEqual([item.subject for item in desk.incidents.incidents()], ["d1"])

    def desk(self, audit: AuditLog) -> IncidentDesk:
        """Return a new incident desk."""
        return IncidentDesk(IncidentAgent(), GrantAuthority("lab", b"g" * 32),
                            GovernanceAgent({"lab"}, {"incident.dismiss"}), audit, ["alice"])


class WatchdogTests(ClusterCase):
    def test_an_old_hub_can_no_longer_change_a_slice(self) -> None:
        core, path = LabCore(), self.folder / "slices.json"
        core.register("d")
        watchdog = SliceWatchdog(core, path)
        self.addCleanup(watchdog.close)

        class Direct:
            """Calls the watchdog without a network."""

            def post(self, path, body):
                """Send a request."""
                status, answer = watchdog.handle("hub", "hub", path, dict(body))
                if status != 200:
                    raise {403: PermissionError}.get(status, Refused)(answer["error"])
                return answer

        old, new = RemoteSlices(Direct(), epoch=1), RemoteSlices(Direct(), epoch=2)
        old.authorize("d", "ps")
        self.assertIn("ps", core.allowed("d"))
        self.assertEqual(new.revoke_all(["d"]), {"d"})
        for change in (lambda: old.authorize("d", "ps"), lambda: old.renew(["d"]),
                       lambda: RemoteSlices(Direct()).authorize("d", "ps")):
            with self.assertRaisesRegex(OSError, "another Hub has taken over"):
                change()
        self.assertNotIn("ps", core.allowed("d"))
        again = SliceWatchdog(core, path)  # The epoch survives a restart
        self.addCleanup(again.close)
        self.assertEqual(again.handle("h", "hub", "/v1/renew", {"device_ids": [], "epoch": 1})[0], 403)
        self.assertEqual(again.handle("h", "hub", "/v1/renew", {"device_ids": [], "epoch": "2"})[0], 400)


if __name__ == "__main__":
    unittest.main()
