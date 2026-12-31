#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for allowed slices and the watchdogs that withdraw them.
"""

import json
import threading
import time
from collections.abc import Mapping
from dataclasses import replace
from typing import Any
from unittest.mock import Mock, patch

try:
    import resource
except ModuleNotFoundError:  # Windows
    resource = None

from security_hub.hub import (
    AccessPolicy,
    DeviceState,
    LabCore,
    QuarantineController,
    RemoteSlices,
    SeveralWatchdogs,
    SliceWatchdog,
)
from security_hub.hub.audit.witness import Refused
from security_hub.storage import DeviceStore

from tests.hub.lab import GOOD, HubTestCase


class SliceTests(HubTestCase):
    """The allowed slices in a lab model of the core follow the Hub's decisions."""

    def setUp(self) -> None:
        super().setUp()
        self.core = LabCore()
        self.core.register("d")
        self.hub = self.start()

    def start(self, **options) -> QuarantineController:
        return QuarantineController(
            AccessPolicy(), self.audit, slices=self.core, clock=lambda: self.now, **options
        )

    def clear(self, device_id: str = "d") -> None:
        context = replace(GOOD, device_id=device_id)
        self.assertEqual(
            self.hub.submit_evidence(device_id, self.hub.next_nonce(device_id), context).outcome.value,
            "allow",
        )

    def test_the_core_allows_the_slice_only_in_production(self) -> None:
        self.hub.admit("d")
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        self.assertFalse(self.core.open_session("d", "ps"))
        self.clear()
        self.assertTrue(self.core.open_session("d", "ps"))
        self.core.log.clear()
        self.hub.recheck(replace(GOOD, trust_score=0.8))
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        self.assertEqual(self.core.sessions("d"), frozenset())
        self.assertEqual(self.core.log, [
            "AAA Revoke Auth Request", "Nnssaaf_NSSAA_RevocationNotification",
            "UE Configuration Update", "PDU Session Release",
        ])
        self.clear()
        self.hub.recheck(replace(GOOD, trust_score=0.1))
        self.assertIs(self.hub.state("d"), DeviceState.BLOCKED)
        self.assertEqual(self.core.allowed("d"), {"quarantine"})

    def test_a_core_that_does_not_answer(self) -> None:
        self.hub.admit("d")
        with patch.object(self.core, "authorize", side_effect=OSError("timeout")):
            with self.assertRaises(OSError):
                self.clear()
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)
        self.clear()
        with patch.object(self.core, "revoke", side_effect=OSError("timeout")):
            self.hub.recheck(replace(GOOD, trust_score=0.8))
            self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)
            self.assertEqual(self.hub.unconfirmed_withdrawals, {"d"})
            with self.assertRaisesRegex(OSError, "last withdrawal"):
                self.clear()
        self.core.register("e")
        self.hub.admit("e")  # Any later call repeats the withdrawal
        self.assertEqual(self.hub.unconfirmed_withdrawals, frozenset())
        self.assertEqual(self.core.allowed("d"), {"quarantine"})

    def test_a_failing_audit_log_or_a_restart_never_leaves_the_slice_open(self) -> None:
        store = DeviceStore(self.path.with_name("devices.db"))
        self.hub = self.start(store=store)
        self.hub.admit("d")
        self.clear()
        self.assertIn("ps", self.core.allowed("d"))
        self.hub = self.start(store=store)
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        self.clear()
        with patch.object(self.audit, "append", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.hub.recheck(replace(GOOD, trust_score=0.8))
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        # A block that could not be saved is saved by the next call
        with patch.object(store, "save", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.hub.block("d", "alice")
        self.hub.admit("another")
        self.assertEqual({name: state for name, state, _ in store.load()}["d"], "blocked")

    def test_a_rolled_back_store_does_not_release_a_blocked_device(self) -> None:
        store = DeviceStore(self.path.with_name("devices.db"))
        self.hub = self.start(store=store)
        self.assertFalse(self.path.exists())  # A first start has nothing to compare
        for name in ("d", "e", "f"):
            self.hub.admit(name)
        old = store.load()
        self.hub.block("d", "alice")
        self.hub.block("e", "alice")
        self.hub.release("e", "alice")
        self.hub.block("never-seen", "alice")
        store.save(old)
        self.hub = self.start(store=store)
        states = {name: self.hub.state(name).value for name in ("d", "e", "f", "never-seen")}
        self.assertEqual(states, {
            "d": "blocked", "e": "quarantined", "f": "quarantined", "never-seen": "blocked",
        })
        self.assertEqual({name: state for name, state, _ in store.load()}["d"], "blocked")
        records = [json.loads(line) for line in self.path.read_text().splitlines()]
        self.assertEqual(records[-2]["reason"], "blocked_in_the_audit_log")
        self.assertEqual(records[-1]["event"], "hub_started")
        self.assertIn(records[-3]["recorded_at"], records[-1]["reason"])
        # A store that is lost completely has the same result
        empty = DeviceStore(self.path.with_name("new.db"))
        self.hub = self.start(store=empty)
        self.assertIs(self.hub.state("d"), DeviceState.BLOCKED)
        with self.assertRaisesRegex(ValueError, "already known"):
            self.hub.admit("d")

    def test_a_restart_that_is_cut_short_keeps_the_block(self) -> None:
        store = DeviceStore(self.path.with_name("devices.db"))
        self.hub = self.start(store=store)
        for name in ("d", "e"):
            self.core.register(name)
            self.hub.admit(name)
            self.clear(name)
        old = store.load()  # Both in production
        self.hub.block("d", "alice")
        store.save(old)
        append, calls = self.audit.append, []

        def fail_later(**fields):
            calls.append(fields)
            if len(calls) == 2:
                raise OSError("disk full")
            return append(**fields)

        with patch.object(self.audit, "append", side_effect=fail_later):
            with self.assertRaises(OSError):
                self.start(store=store)
        self.hub = self.start(store=store)
        self.assertIs(self.hub.state("d"), DeviceState.BLOCKED)
        self.assertIs(self.hub.state("e"), DeviceState.QUARANTINED)

    def test_slow_withdrawals_are_limited_and_take_turns(self) -> None:
        names = ["a", "b", "c"]
        for name in names:
            self.core.register(name)
            self.hub.admit(name)
            self.clear(name)
        tried: list[str] = []

        def slow(name: str) -> None:
            tried.append(name)
            time.sleep(0.6)
            raise OSError("timeout")

        with patch.object(self.core, "revoke", side_effect=slow), \
                patch("security_hub.hub.access.quarantine._BATCH", 1):
            self.hub.withdraw(names, "test")  # Stops after about a second
            self.assertEqual(tried, ["a", "b"])
            self.hub.withdraw([], "")
            self.assertEqual(tried[2], "c")  # Not "a" again
        self.hub.withdraw([], "")
        self.assertEqual(self.hub.unconfirmed_withdrawals, frozenset())

    def test_a_slow_withdrawal_does_not_hold_up_other_devices(self) -> None:
        for name in ("a", "b", "c"):
            self.core.register(name)
            self.hub.admit(name)
        self.clear("a")
        self.clear("b")
        started, release = threading.Event(), threading.Event()
        revoke, sent = self.core.revoke, []

        def slow(name: str) -> None:
            sent.append(name)
            started.set()
            if name == "a":
                release.wait(10)
            revoke(name)

        with patch.object(self.core, "revoke", side_effect=slow):
            first = threading.Thread(target=self.hub.withdraw, args=(["a"], "test"))
            first.start()
            self.assertTrue(started.wait(5))
            start = time.monotonic()
            self.clear("c")  # Another device is cleared meanwhile
            self.hub.withdraw(["b"], "test")  # Left to the thread that is sending
            self.assertEqual(self.hub.unconfirmed_withdrawals, {"a", "b"})
            # The same device cannot be cleared before the core has confirmed
            with self.assertRaisesRegex(OSError, "not confirmed"):
                self.clear("a")
            self.assertLess(time.monotonic() - start, 1)
            release.set()
            first.join(5)
        self.assertEqual(sent, ["a", "b"])
        self.assertEqual(self.hub.unconfirmed_withdrawals, frozenset())
        self.assertIs(self.hub.state("c"), DeviceState.PRODUCTION)
        self.assertEqual(self.core.allowed("b"), {"quarantine"})

    def test_withdrawals_are_sent_once_at_the_outermost_end(self) -> None:
        self.hub.admit("d")
        self.clear()
        with patch.object(self.core, "revoke_all", wraps=self.core.revoke_all) as sent:
            with self.hub.hold():
                self.hub.withdraw(["d"], "test")
                with self.hub.hold():
                    pass
                sent.assert_not_called()
            sent.assert_called_once_with(["d"])
            self.hub.withdraw([], "test")
            sent.assert_called_once()  # Nothing to send
        # An answer that must be quick leaves them to the next call
        self.hub.submit_evidence("d", self.hub.next_nonce("d"), GOOD)
        with self.hub.hold(send=False):
            self.hub.withdraw(["d"], "test")
        self.assertEqual(self.hub.unconfirmed_withdrawals, {"d"})
        with self.hub.hold():
            pass
        self.assertEqual(self.hub.unconfirmed_withdrawals, frozenset())
        # Without a slice control there is nothing to confirm
        hub = QuarantineController(AccessPolicy(), self.audit)
        hub.admit("d")
        hub.block("d", "operator")
        self.assertEqual(hub.unconfirmed_withdrawals, frozenset())

    def test_a_slice_is_withdrawn_although_the_record_fails(self) -> None:
        self.hub.admit("d")
        self.clear()
        with patch.object(self.audit, "append", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(OSError, "disk full"):
                self.hub.withdraw(["d"], "test")
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        self.assertEqual(self.hub.unconfirmed_withdrawals, frozenset())

    def test_an_old_renewal_answer_does_not_end_a_new_clearance(self) -> None:
        self.hub.admit("d")
        self.clear()
        renew = self.core.renew

        def meanwhile(names):
            renew(names)
            self.hub.recheck(replace(GOOD, trust_score=0.8))
            self.clear()
            return {"d"}  # The answer describes the time before

        with patch.object(self.core, "renew", side_effect=meanwhile):
            self.hub.renew_slices()
        self.assertIs(self.hub.state("d"), DeviceState.PRODUCTION)

    def test_a_device_without_any_slice_is_deregistered(self) -> None:
        core = LabCore(quarantine_slices=())
        with self.assertRaisesRegex(OSError, "not registered"):
            core.authorize("d", "ps")
        core.register("d")
        core.authorize("d", "ps")
        core.revoke("d")
        self.assertEqual(core.log[-1], "Network-initiated Deregistration")
        with self.assertRaisesRegex(OSError, "not registered"):
            core.authorize("d", "ps")
        before = list(core.log)
        core.revoke("d")
        core.revoke("unknown")
        self.assertEqual(core.log, before)


class EmergencySessionTests(SliceTests):
    """A session for emergency calls does not depend on the Hub. All tests above hold too."""

    def setUp(self) -> None:
        super().setUp()
        self.core.open_emergency_session("d")
        self.core.log.clear()

    def test_it_stays_when_no_slice_is_left(self) -> None:
        self.core = LabCore(quarantine_slices=())
        self.core.register("d")
        self.core.authorize("d", "ps")
        self.core.open_session("d", "ps")
        self.core.open_emergency_session("d")
        self.core.revoke("d")
        self.assertEqual((self.core.allowed("d"), self.core.sessions("d")), (frozenset(), frozenset()))
        self.assertTrue(self.core.has_emergency_session("d"))
        self.assertNotIn("Network-initiated Deregistration", self.core.log)
        self.assertFalse(self.core.open_session("d", "ps"))
        self.core.close_emergency_session("d")
        self.assertEqual(self.core.log[-1], "Network-initiated Deregistration")
        with self.assertRaises(OSError):
            self.core.authorize("d", "ps")

    def test_a_device_without_registration_gets_nothing_else(self) -> None:
        self.core.open_emergency_session("stranger")
        self.assertEqual(self.core.allowed("stranger"), frozenset())
        self.assertFalse(self.core.open_session("stranger", "quarantine"))
        with self.assertRaises(OSError):
            self.core.authorize("stranger", "ps")
        self.core.close_emergency_session("stranger")
        self.core.close_emergency_session("stranger")
        self.core.close_emergency_session("never-seen")
        self.assertFalse(self.core.has_emergency_session("stranger"))

    def test_it_survives_a_new_registration(self) -> None:
        self.core.register("d")
        self.assertTrue(self.core.has_emergency_session("d"))

    def test_the_watchdog_ends_the_slice_and_not_the_emergency_session(self) -> None:
        core = LabCore(quarantine_slices=())
        core.register("d")
        watchdog = SliceWatchdog(core, self.path.with_name("watchdog.json"), clock=lambda: self.now)
        self.addCleanup(watchdog.close)
        status, _ = watchdog.handle("hub", "hub", "/v1/authorize", {"device_id": "d", "slice": "ps"})
        self.assertEqual((status, core.allowed("d")), (200, {"ps"}))
        core.open_emergency_session("d")
        self.now += 16  # The Hub is silent
        watchdog.maintain()
        self.assertEqual(core.allowed("d"), frozenset())
        self.assertTrue(core.has_emergency_session("d"))


class WatchdogTests(HubTestCase):
    """A slice watchdog between the Hub and the core, reached directly."""

    def setUp(self) -> None:
        super().setUp()
        self.core = LabCore()
        self.file = self.path.with_name("slices.json")
        self.answers = True
        self.delay = 0.0
        self.sizes: list[int] = []
        self.watchdog = self.restart()
        self.slices = RemoteSlices(self, clock=lambda: self.now)
        for name in ("d", "e"):
            self.core.register(name)

    def restart(self) -> SliceWatchdog:
        return self.closed_later(
            SliceWatchdog(self.core, self.file, clock=lambda: self.now)
        )

    def closed_later(self, watchdog: SliceWatchdog) -> SliceWatchdog:
        self.addCleanup(watchdog.close)
        return watchdog

    def post(self, path: str, body: Mapping[str, object]) -> dict[str, Any]:
        self.now += self.delay
        self.sizes.append(len(json.dumps(body)))
        if not self.answers:
            raise OSError("no answer")
        status, answer = self.watchdog.handle("hub-1", "hub", path, body)
        if status != 200:
            # As HubClient does
            raise {400: ValueError, 403: PermissionError}.get(status, Refused)(
                answer["error"]
            )
        return answer

    def test_a_silent_hub_loses_every_slice(self) -> None:
        for name in ("d", "e"):
            self.slices.authorize(name, "ps")
        self.now += 14
        self.assertEqual(self.slices.renew(["d"]), set())
        self.watchdog.maintain()
        self.assertIn("ps", self.core.allowed("e"))
        self.now += 1  # Exactly the lease of the device that was not renewed
        self.watchdog.maintain()
        self.assertEqual(self.core.allowed("e"), {"quarantine"})
        self.assertIn("ps", self.core.allowed("d"))
        self.now += 14
        self.watchdog.maintain()
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        self.assertEqual(self.slices.renew(["d", "e"]), {"d", "e"})

    def test_an_ended_lease_cannot_be_renewed(self) -> None:
        self.slices.authorize("d", "ps")
        self.now += 15  # Before the watchdog had time to withdraw it
        self.assertEqual(self.slices.renew(["d"]), {"d"})
        self.watchdog.maintain()
        self.assertEqual(self.core.allowed("d"), {"quarantine"})

    def test_a_restart_of_the_watchdog_forgets_nothing(self) -> None:
        self.slices.authorize("d", "ps")
        self.watchdog = self.restart()
        self.assertEqual(self.slices.renew(["d"]), set())
        self.now += 15
        self.watchdog.maintain()
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        self.assertEqual(json.loads(self.file.read_text()), [])
        for text in ("{}", "[5]", '["a\\n"]', "x"):
            self.file.write_text(text)
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.restart()

    def test_a_failing_core(self) -> None:
        for name in ("d", "e"):
            self.slices.authorize(name, "ps")
        self.now += 15
        real = self.core.revoke

        def revoke(name: str) -> None:
            if name == "d":
                raise OSError("timeout")
            real(name)

        with patch.object(self.core, "revoke", side_effect=revoke):
            self.watchdog.maintain()  # One device must not keep the slice of another
            self.assertEqual(self.core.allowed("e"), {"quarantine"})
            with self.assertRaises(OSError):
                self.slices.revoke("d")
        self.watchdog.maintain()
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        # The answer to an authorization was lost: the lease ends it all the same
        authorize = self.core.authorize

        def lost(name: str, s_nssai: str) -> None:
            authorize(name, s_nssai)
            raise OSError("timeout")

        with patch.object(self.core, "authorize", side_effect=lost):
            with self.assertRaises(OSError):
                self.slices.authorize("d", "ps")
        self.now += 15
        self.watchdog.maintain()
        self.assertEqual(self.core.allowed("d"), {"quarantine"})

    def test_the_hub_and_the_watchdog_together(self) -> None:
        hub = QuarantineController(
            AccessPolicy(), self.audit, slices=self.slices, clock=lambda: self.now
        )
        hub.renew_slices()
        self.assertEqual(self.sizes, [])  # Nothing to renew
        hub.submit_evidence("d", hub.admit("d"), GOOD)
        for _ in range(5):
            self.now += 10
            hub.renew_slices()
            self.watchdog.maintain()
        self.assertIn("ps", self.core.allowed("d"))
        # The device is withdrawn while the watchdog cannot be reached
        self.answers = False
        hub.recheck(replace(GOOD, trust_score=0.8))
        self.assertEqual(hub.unconfirmed_withdrawals, {"d"})
        with self.assertRaises(OSError):
            self.slices.renew(["d"])
        self.now += 15
        self.watchdog.maintain()
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        # The Hub was frozen, and finds that the slices ended meanwhile
        self.answers = True
        hub.withdraw([], "")  # Repeats the withdrawal, as the maintenance does
        self.assertEqual(hub.unconfirmed_withdrawals, frozenset())
        hub.submit_evidence("d", hub.next_nonce("d"), GOOD)
        self.assertIs(hub.state("d"), DeviceState.PRODUCTION)
        self.now += 15
        self.watchdog.maintain()
        hub.renew_slices()
        self.assertIs(hub.state("d"), DeviceState.QUARANTINED)
        self.assertIn("slice_authorization_ended", self.path.read_text())

    def test_a_silent_watchdog_pauses_the_changes(self) -> None:
        self.slices.authorize("d", "ps")
        self.answers = False
        with self.assertRaisesRegex(OSError, "no answer"):
            self.slices.revoke("d")
        sent = len(self.sizes)
        for change in (
            lambda: self.slices.revoke("d"), lambda: self.slices.authorize("e", "ps")
        ):
            with self.assertRaisesRegex(OSError, "a moment ago"):
                change()
        self.assertEqual(len(self.sizes), sent)
        self.answers = True
        self.assertEqual(self.slices.renew(["d"]), set())  # Never paused
        self.now += 5
        self.slices.revoke("d")
        # A watchdog that answers with a refusal causes no pause
        with patch.object(self.core, "revoke", side_effect=OSError("core down")):
            for _ in range(2):
                with self.assertRaisesRegex(Refused, "core down"):
                    self.slices.revoke("d")

    def test_a_withdrawal_ends_the_lease_even_if_the_core_fails(self) -> None:
        self.slices.authorize("d", "ps")
        with patch.object(self.core, "revoke", side_effect=OSError("core down")):
            with self.assertRaises(Refused):
                self.slices.revoke("d")
        self.assertEqual(self.slices.renew(["d"]), {"d"})
        self.watchdog.maintain()
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        self.assertEqual(json.loads(self.file.read_text()), [])

    def test_a_slow_core_neither_delays_the_answer_nor_other_devices(self) -> None:
        self.watchdog = self.closed_later(SliceWatchdog(self.core, self.file))  # A real clock
        self.slices = RemoteSlices(self)
        for name in ("d", "e"):
            self.slices.authorize(name, "ps")
        release = threading.Event()
        revoke = self.core.revoke

        def slow(name: str) -> None:
            if name == "d":
                release.wait(10)
            revoke(name)

        with patch.object(self.core, "revoke", side_effect=slow):
            start = time.monotonic()
            with self.assertRaisesRegex(Refused, "in time"):
                self.slices.revoke("d")
            with self.assertRaisesRegex(Refused, "still under way"):
                self.slices.authorize("d", "ps")
            self.assertLess(time.monotonic() - start, 3)
            self.slices.revoke("e")  # Another device is not held up
            self.assertEqual(self.core.allowed("e"), {"quarantine"})
            release.set()
            deadline = time.monotonic() + 5
            while "ps" in self.core.allowed("d") and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertEqual(self.core.allowed("d"), {"quarantine"})

    def test_many_leases_end_together(self) -> None:
        names = [f"d{number}" for number in range(200)]
        for name in names:
            self.core.register(name)
            self.slices.authorize(name, "ps")
        revoke = self.core.revoke

        def slow(name: str) -> None:
            time.sleep(0.01)
            revoke(name)

        self.now += 15
        with patch.object(self.core, "revoke", side_effect=slow):
            start = time.monotonic()
            self.watchdog.maintain()
        # One after another this would take 2 seconds
        self.assertLess(time.monotonic() - start, 1)
        self.assertTrue(all(self.core.allowed(name) == {"quarantine"} for name in names))
        self.assertEqual(json.loads(self.file.read_text()), [])

    def test_the_lease_starts_when_the_request_arrives(self) -> None:
        self.slices.authorize("d", "ps")
        self.now += 10
        # The request waited 4 seconds before the watchdog could act on it
        self.watchdog._renew({"device_ids": ["d"]}, self.now - 4)
        self.now += 10.9
        self.watchdog.maintain()
        self.assertIn("ps", self.core.allowed("d"))
        self.now += 0.1
        self.watchdog.maintain()
        self.assertEqual(self.core.allowed("d"), {"quarantine"})

    def test_many_long_names_stay_below_the_body_limit(self) -> None:
        names = [f"{number:04d}" + "\u4e2d" * 252 for number in range(300)]
        self.sizes.clear()
        self.assertEqual(self.slices.renew(names), set(names))
        self.assertGreater(len(self.sizes), 1)
        self.assertLess(max(self.sizes), 60_000)

    def test_a_hung_core_call_does_not_stop_the_leases(self) -> None:
        """Expiry answers in about a second, and the Hub's changes do not wait for it."""
        for name in ("d", "e", "f"):
            self.core.register(name)
        for name in ("d", "e"):
            self.slices.authorize(name, "ps")
        revoke, release = self.core.revoke, threading.Event()

        def hangs(name: str) -> None:
            if name == "d":
                release.wait(10)
            revoke(name)

        self.now += 16
        with patch.object(self.core, "revoke", side_effect=hangs):
            start = time.monotonic()
            self.watchdog.maintain()
            self.assertLess(time.monotonic() - start, 1.5)
            self.assertEqual(self.slices.renew(["d", "e"]), {"d", "e"})
            self.slices.authorize("f", "ps")  # Not held up by the hung expiry
            # The hung call still holds d: a skipped withdrawal does not free it
            self.assertEqual(self.watchdog_post("/v1/withdraw_all", {"device_ids": ["d"]}),
                             {"withdrawn": []})
            with self.assertRaisesRegex(OSError, "still under way"):
                self.watchdog_post("/v1/authorize", {"device_id": "d", "slice": "ps"})
            self.watchdog.maintain()  # Does not start a second call for d
            self.assertEqual(self.watchdog._until.keys(), {"d", "f"})
            release.set()
            for _ in range(50):
                self.watchdog.maintain()
                if "d" not in self.watchdog._until:
                    break
        self.assertEqual(self.watchdog._until.keys(), {"f"})
        self.assertEqual(self.watchdog._busy, {})  # No lock is left behind
        self.assertTrue(self.watchdog._has_ended("never-authorized"))

    def test_a_withdrawal_that_must_wait_still_stops_renewals(self) -> None:
        self.slices.authorize("d", "ps")
        busy = self.watchdog._take("d")
        busy.acquire()  # As if another change of d were under way
        try:
            answer = self.watchdog_post("/v1/withdraw_all", {"device_ids": ["d"]})
            self.assertEqual(answer, {"withdrawn": []})
            self.assertEqual(self.slices.renew(["d"]), {"d"})
            # Expiry leaves a device alone while its lease runs
            self.watchdog._until["e"] = self.now + 10
            self.assertFalse(self.watchdog._expire("e"))
        finally:
            busy.release()
            self.watchdog._drop("d")
        self.assertIn("ps", self.core.allowed("d"))  # Not withdrawn yet, but ending
        self.watchdog.maintain()
        self.assertNotIn("ps", self.core.allowed("d"))

    def test_a_silent_watchdog_is_not_asked_for_a_slice(self) -> None:
        """The Hub holds every device while it asks, so only other requests try again."""
        self.answers = False
        with self.assertRaisesRegex(OSError, "no answer"):
            self.slices.authorize("d", "ps")
        self.now += 6  # The pause is over
        sent = len(self.sizes)
        with self.assertRaisesRegex(OSError, "not answered again"):
            self.slices.authorize("d", "ps")
        self.assertEqual(len(self.sizes), sent)
        for again in (
            lambda: self.slices.renew(["d"]), lambda: self.slices.revoke_all(["d"]),
            lambda: self.slices.revoke("d"),
        ):
            self.answers = True
            again()
            self.slices.authorize("d", "ps")
            self.answers = False
            with self.assertRaises(OSError):
                again()
            self.now += 6
            with self.assertRaisesRegex(OSError, "not answered again"):
                self.slices.authorize("d", "ps")
        # A refusal is an answer too
        self.answers = True
        with patch.object(self.core, "revoke", side_effect=OSError("busy")):
            with self.assertRaises(Refused):
                self.slices.revoke("d")
        self.slices.authorize("d", "ps")

    def test_a_withdrawal_during_an_expiry_pass(self) -> None:
        """The Hub withdraws d after its expiry, while the pass still waits for e."""
        for name in ("d", "e"):
            self.slices.authorize(name, "ps")
        revoke, release, d_done = self.core.revoke, threading.Event(), threading.Event()

        def slow_e(name: str) -> None:
            if name == "e":
                release.wait(10)
            revoke(name)
            if name == "d":
                d_done.set()

        def hub_withdraws_d() -> None:
            d_done.wait(5)
            time.sleep(0.2)  # d's expiry has released the device
            self.watchdog_post("/v1/withdraw", {"device_id": "d"})

        self.now += 16
        helper = threading.Thread(target=hub_withdraws_d)
        with patch.object(self.core, "revoke", side_effect=slow_e):
            helper.start()
            self.watchdog.maintain()  # Must not fail
            helper.join(5)
            release.set()
            for _ in range(50):
                self.watchdog.maintain()
                if not self.watchdog._until:
                    break
        self.assertEqual(self.watchdog._until, {})
        self.assertEqual(self.watchdog._expiry_failures, {})

    def test_a_closed_watchdog_stops_its_threads(self) -> None:
        before = set(threading.enumerate())
        self.watchdog = self.restart()
        self.slices.authorize("d", "ps")
        self.now += 16
        self.watchdog.maintain()
        self.slices.authorize("e", "ps")
        started = set(threading.enumerate()) - before
        self.assertTrue(started)
        self.watchdog.close()
        for thread in started:
            thread.join(5)
            self.assertFalse(thread.is_alive())
        for path, body in (
            ("/v1/authorize", {"device_id": "d", "slice": "ps"}),
            ("/v1/withdraw", {"device_id": "e"}),
            ("/v1/withdraw_all", {"device_ids": ["d", "e"]}),
        ):
            with self.subTest(path=path), self.assertRaisesRegex(OSError, "stopping"):
                self.watchdog_post(path, body)
        self.now += 16
        with self.assertRaisesRegex(OSError, "stopping"):
            self.watchdog.maintain()
        self.assertEqual(self.watchdog._busy, {})
        # The next start still knows the slice, and ends it
        self.assertEqual(json.loads(self.file.read_text()), ["e"])

    def test_a_withdrawal_is_forgotten_at_once(self) -> None:
        for name in ("d", "e"):
            self.slices.authorize(name, "ps")
        self.slices.revoke("d")
        self.assertEqual(self.slices.revoke_all(["e", "unknown"]), {"e", "unknown"})
        self.assertEqual(self.watchdog._until, {})
        self.assertEqual(json.loads(self.file.read_text()), [])

    def test_failed_expiries_come_after_new_ones(self) -> None:
        with patch("security_hub.hub.access.slices._WORKERS", 1):
            self.watchdog = self.restart()
        self.slices.authorize("d", "ps")
        self.now += 5
        self.slices.authorize("e", "ps")
        revoke, order = self.core.revoke, []

        def fails_for_d(name: str) -> None:
            order.append(name)
            if name == "d":
                raise OSError("no answer")
            revoke(name)

        with patch.object(self.core, "revoke", side_effect=fails_for_d):
            self.now += 11  # Only d has ended
            self.watchdog.maintain()
            self.now += 5  # Now e too
            self.watchdog.maintain()
        self.assertEqual(order, ["d", "e", "d"])

    def test_an_authorization_that_could_not_start_in_time_is_dropped(self) -> None:
        """The Hub was told it failed, so it must never happen later."""
        with patch("security_hub.hub.access.slices._WORKERS", 1):
            self.watchdog = self.restart()
        self.core.register("f")
        authorize, release = self.core.authorize, threading.Event()
        granted: list[str] = []

        def slow(name: str, s_nssai: str) -> None:
            if name == "e":
                release.wait(10)
            granted.append(name)
            authorize(name, s_nssai)

        with patch.object(self.core, "authorize", side_effect=slow):
            with self.assertRaisesRegex(OSError, "in time"):
                self.watchdog_post("/v1/authorize", {"device_id": "e", "slice": "ps"})
            start = time.monotonic()
            with self.assertRaisesRegex(OSError, "in time"):
                self.watchdog_post("/v1/authorize", {"device_id": "d", "slice": "ps"})
            self.assertLess(time.monotonic() - start, 1.5)  # One second in all
            release.set()
            self.watchdog_post("/v1/authorize", {"device_id": "f", "slice": "ps"})
        self.assertEqual(granted, ["e", "f"])
        self.assertEqual(self.watchdog._busy, {})

    def watchdog_post(self, path: str, body: dict) -> dict:
        status, answer = self.watchdog.handle("hub-1", "hub", path, body)
        if status != 200:
            raise {400: ValueError}.get(status, OSError)(answer["error"])
        return answer

    def test_many_withdrawals_in_one_request(self) -> None:
        self.watchdog = self.closed_later(SliceWatchdog(self.core, self.file))  # A real clock
        self.slices = RemoteSlices(self)
        names = [f"d{number}" for number in range(100)]
        for name in names:
            self.core.register(name)
            self.slices.authorize(name, "ps")
        revoke = self.core.revoke
        release = threading.Event()

        def slow(name: str) -> None:
            if name == "d7":
                release.wait(10)  # Still running when the answer is sent
            elif name == "d8":
                raise OSError("timeout")
            time.sleep(0.02)
            revoke(name)

        # Each withdrawal is saved, and a slow disk would need more than the second for all
        with patch.object(self.core, "revoke", side_effect=slow), \
                patch("security_hub.hub.access.slices.os.fsync"):
            start = time.monotonic()
            confirmed = self.slices.revoke_all(names + ["d1", "unknown"])
            self.assertLess(time.monotonic() - start, 3)
            release.set()
        self.assertEqual(confirmed, set(names + ["unknown"]) - {"d7", "d8"})
        self.assertEqual(self.slices.renew(["d8"]), {"d8"})  # Ended all the same
        self.answers = False
        with self.assertRaises(OSError):
            self.slices.revoke_all(["d1"])
        with self.assertRaisesRegex(OSError, "a moment ago"):
            self.slices.revoke_all(["d1"])

    def test_requests_are_checked(self) -> None:
        good: dict[str, Any] = {"device_id": "d", "slice": "ps"}
        for name, role, path, body, status in list[Any]([
            ("hub-1", "device", "/v1/authorize", good, 403),
            ("", "hub", "/v1/authorize", good, 403),
            ("hub-1", "hub", "/v1/admit", good, 404),
            ("hub-1", "hub", "/v1/renew", [], 400),
            ("hub-1", "hub", "/v1/renew", {}, 400),
            ("hub-1", "hub", "/v1/renew", {"device_ids": [["d"]]}, 400),
            ("hub-1", "hub", "/v1/authorize", {"device_id": "d"}, 400),
            ("hub-1", "hub", "/v1/withdraw", {"device_id": 5}, 400),
            ("hub-1", "hub", "/v1/withdraw_all", {"device_ids": "d"}, 400),
        ]):
            with self.subTest(path=path, body=body, role=role):
                self.assertEqual(self.watchdog.handle(name, role, path, body)[0], status)
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        for lease in list[Any]([0, -1, float("nan"), True, "5"]):
            with self.subTest(lease=lease), self.assertRaises(ValueError):
                SliceWatchdog(self.core, self.file, lease_s=lease)
        for answer in list[Any]([{}, {"ended": "d"}, {"ended": [["d"]]}, {"ended": ["other"]}]):
            with self.subTest(answer=answer), patch.object(self, "post", return_value=answer):
                with self.assertRaises(OSError):
                    self.slices.renew(["d"])


class SeveralWatchdogsTests(HubTestCase):
    """Two watchdogs on different hosts, both in front of the same core."""

    def setUp(self) -> None:
        super().setUp()
        self.core = LabCore()
        for name in ("d", "e"):
            self.core.register(name)
        self.up = [True, True]
        self.watchdogs = [self.start(number) for number in range(2)]
        self.both = SeveralWatchdogs([
            RemoteSlices(self.link(number), clock=lambda: self.now) for number in range(2)
        ])

    def start(self, number: int) -> SliceWatchdog:
        watchdog = SliceWatchdog(
            self.core, self.path.with_name(f"slices-{number}.json"), clock=lambda: self.now
        )
        self.addCleanup(watchdog.close)
        return watchdog

    def link(self, number: int) -> Any:
        """The client of one watchdog, which answers only while its host is up."""
        test = self

        class Link:
            def post(self, path: str, body: Mapping[str, object]) -> dict[str, Any]:
                if not test.up[number]:
                    raise OSError("no answer")
                status, answer = test.watchdogs[number].handle("hub-1", "hub", path, body)
                if status != 200:
                    raise {400: ValueError}.get(status, Refused)(answer["error"])
                return answer

        return Link()

    def maintain(self) -> None:
        for number, watchdog in enumerate(self.watchdogs):
            if self.up[number]:
                watchdog.maintain()

    def test_the_hub_and_one_watchdog_fail_together(self) -> None:
        self.both.authorize("d", "ps")
        self.up[0] = False
        self.now += 14
        self.maintain()
        self.assertIn("ps", self.core.allowed("d"))
        self.now += 1
        self.maintain()
        self.assertEqual(self.core.allowed("d"), {"quarantine"})

    def test_one_watchdog_is_enough_to_go_on(self) -> None:
        self.both.authorize("d", "ps")
        self.up[0] = False
        for _ in range(4):
            self.now += 10
            self.assertEqual(self.both.renew(["d"]), set())
            self.maintain()
        self.both.authorize("e", "ps")
        self.assertEqual(self.core.allowed("e"), {"quarantine", "ps"})
        self.assertEqual(self.both.revoke_all(["d"]), {"d"})
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        # The first one starts again. It does not know e, which must be cleared again.
        self.up[0] = True
        self.watchdogs[0] = self.start(0)
        self.assertEqual(self.both.renew(["e"]), {"e"})
        self.both.revoke("e")
        self.both.authorize("e", "ps")
        self.assertEqual(self.both.renew(["e"]), set())
        # It still had a lease for d, which nobody renews
        self.now += 15
        self.maintain()
        self.assertEqual(self.watchdogs[0]._until, {})

    def test_without_any_watchdog_nothing_is_allowed(self) -> None:
        self.up = [False, False]
        for change in (
            lambda: self.both.authorize("d", "ps"), lambda: self.both.renew(["d"]),
            lambda: self.both.revoke("d"), lambda: self.both.revoke_all(["d"]),
        ):
            with self.assertRaises(OSError):
                change()
        self.assertEqual(self.core.allowed("d"), {"quarantine"})
        with self.assertRaises(ValueError):
            SeveralWatchdogs([])

    def test_a_refusal_by_one_watchdog_counts(self) -> None:
        for error in (PermissionError("wrong role"), ValueError("no"), Refused("busy")):
            client = Mock()
            client.post.side_effect = error
            both = SeveralWatchdogs([RemoteSlices(client), RemoteSlices(self.link(1))])
            with self.subTest(error=error), self.assertRaises(Refused):
                both.authorize("d", "ps")

    def test_every_answer_must_confirm(self) -> None:
        self.both.authorize("d", "ps")
        busy = self.watchdogs[0]._take("d")
        busy.acquire()  # A change of d is still under way at the first one
        self.assertEqual(self.both.revoke_all(["d", "e"]), {"e"})
        busy.release()
        self.watchdogs[0]._drop("d")
        self.assertEqual(self.both.revoke_all(["d"]), {"d"})
        with patch.object(self.core, "authorize", side_effect=[OSError("busy"), None]):
            with self.assertRaises(Refused):
                self.both.authorize("d", "ps")
