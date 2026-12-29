#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the access policy, quarantine, audit log, and PS access.
"""

import gc
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, cast
from unittest import TestCase, skipUnless
from unittest.mock import Mock, patch

try:
    import resource
except ModuleNotFoundError:  # Windows
    resource = None

import security_hub
from security_hub.agents import GovernanceAgent, GrantAuthority
from security_hub.hub import (
    AccessContext,
    AccessPolicy,
    AttestationPolicy,
    AttestationService,
    AuditLog,
    AuditWitness,
    BootstrapAgent,
    DeviceState,
    LabCore,
    PsDomainGateway,
    QuarantineController,
    RemoteSlices,
    SeveralWatchdogs,
    RemoteWitness,
    SliceWatchdog,
    agent_subject,
    delete_archives,
    export_siem,
    verify_archives,
    verify_audit_log,
)
from security_hub.hub.socket_filter import SocketFilter
from security_hub.hub.witness import Refused
from security_hub.keys import SharedKey
from security_hub.storage import ActiveLock, DeviceStore

KEY = b"k" * 32
SOURCE = str(Path(security_hub.__file__).resolve().parents[1])
GOOD = AccessContext("d", "ps", frozenset({"ps"}), True, True, 0.95, 0.1, 1.0)
RECORD = {
    "event": "e", "subject": "s", "target": "t",
    "outcome": "o", "reason": "r", "policy_version": "v",
}


class PolicyTests(TestCase):
    def test_only_complete_evidence_is_allowed(self) -> None:
        policy = AccessPolicy()
        self.assertEqual(policy.evaluate(GOOD).outcome.value, "allow")
        for change, outcome, reason in (
            ({"identity_verified": False}, "deny", "identity_not_verified"),
            ({"identity_verified": "yes"}, "deny", "identity_not_verified"),
            ({"requested_slice": "other"}, "deny", "slice_not_allowed"),
            ({"requested_slice": "p", "allowed_slices": "ps"}, "deny", "slice_not_allowed"),
            ({"requested_slice": "", "allowed_slices": frozenset({""})},
             "deny", "slice_not_allowed"),
            ({"trust_score": 0.71}, "deny", "trust_too_low"),
            ({"trust_score": math.nan}, "deny", "invalid_score"),
            ({"trust_score": 10**400}, "deny", "invalid_score"),
            ({"risk_score": None}, "deny", "invalid_score"),
            ({"attestation_verified": 1}, "quarantine", "attestation_not_verified"),
            ({"evidence_age_s": 31}, "quarantine", "evidence_not_fresh"),
            ({"evidence_age_s": -1}, "quarantine", "evidence_not_fresh"),
            ({"evidence_age_s": math.nan}, "quarantine", "evidence_not_fresh"),
            ({"risk_score": 0.31}, "quarantine", "risk_too_high"),
            ({"trust_score": 0.89}, "quarantine", "trust_below_production"),
        ):
            with self.subTest(change=change):
                decision = policy.evaluate(replace(GOOD, **change))
                self.assertEqual(
                    (decision.outcome.value, decision.reason), (outcome, reason)
                )
        without_agents = replace(GOOD, trust_score=0.90, runs_agents=False)
        self.assertEqual(policy.evaluate(without_agents).outcome.value, "allow")
        # Without a statement, the stricter limit applies
        self.assertEqual(
            policy.evaluate(replace(GOOD, trust_score=0.90)).reason,
            "trust_below_production_with_agents",
        )

    def test_devices_with_agents_need_more_trust(self) -> None:
        """Each agent can act by itself, so a device with agents needs more trust."""
        policy = AccessPolicy()
        for trust, without, with_agents in (
            (0.89, "trust_below_production", "trust_below_production"),
            (0.90, "policy_allow", "trust_below_production_with_agents"),
            (0.949, "policy_allow", "trust_below_production_with_agents"),
            (0.95, "policy_allow", "policy_allow"),
        ):
            for runs_agents, expected in ((False, without), (True, with_agents)):
                with self.subTest(trust=trust, runs_agents=runs_agents):
                    context = replace(GOOD, trust_score=trust, runs_agents=runs_agents)
                    self.assertEqual(policy.evaluate(context).reason, expected)
        # Anything but False counts as a device with agents
        for value in list[Any]([1, "no", None]):
            context = replace(GOOD, trust_score=0.92, runs_agents=value)
            self.assertEqual(
                policy.evaluate(context).reason, "trust_below_production_with_agents"
            )
        # Denial and quarantine before the limit stay the same
        self.assertEqual(
            policy.evaluate(replace(GOOD, trust_score=0.5, runs_agents=True)).reason,
            "trust_too_low",
        )
        self.assertEqual(AccessPolicy(production_trust=0.95).production_trust_with_agents, 0.95)

    def test_unusable_settings_are_refused(self) -> None:
        for settings in list[Any]([
            {"production_trust": math.nan}, {"deny_below_trust": 0},
            {"deny_below_trust": 0.95}, {"maximum_risk": "x"},
            {"deny_below_trust": True, "production_trust": True},
            {"maximum_evidence_age_s": math.inf}, {"maximum_evidence_age_s": 0},
            {"version": " "},
            {"production_trust_with_agents": 0.89},
            {"production_trust_with_agents": 1.01},
            {"production_trust_with_agents": math.nan},
        ]):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                AccessPolicy(**settings)


    def test_an_operator_policy_file(self) -> None:
        example = Path(__file__).resolve().parents[1] / "examples/access_policy.json"
        self.assertEqual(AccessPolicy.load(example), AccessPolicy())
        settings = json.loads(example.read_text())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            path.write_text(json.dumps({**settings, "maximum_risk": 0.05}))
            policy = AccessPolicy.load(path)
            self.assertEqual(policy.evaluate(GOOD).reason, "risk_too_high")
            for bad in (
                {}, [], {**settings, "maximum_riks": 0.1}, {**settings, "maximum_risk": "x"},
                {k: v for k, v in settings.items() if k != "maximum_risk"},
            ):
                path.write_text(json.dumps(bad))
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    AccessPolicy.load(path)


class HubTestCase(TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "audit.jsonl"
        self.now = 0.0
        self.audit = AuditLog(self.path, KEY)
        self.hub = QuarantineController(
            AccessPolicy(), self.audit, clock=lambda: self.now
        )

    def clear(self, device_id: str = "d") -> None:
        nonce = self.hub.admit(device_id)
        self.hub.submit_evidence(device_id, nonce, replace(GOOD, device_id=device_id))


class OutageTests(HubTestCase):
    """What happens when a part of the Hub fails."""

    def test_devices_without_a_monitor_lose_access_even_if_the_log_fails(self) -> None:
        for name in ("a", "b", "c"):
            self.clear(name)
        self.hub.withdraw(["a", "a"], "no_recent_assessment")
        self.assertEqual(self.hub.in_production(), ["b", "c"])
        self.assertEqual(
            json.loads(self.path.read_text().splitlines()[-1])["reason"], "no_recent_assessment"
        )
        self.path.write_text("damaged")
        with self.assertRaises(OSError):
            self.hub.withdraw(["b", "c"], "no_recent_assessment")
        self.assertEqual(self.hub.in_production(), [])

    @skipUnless(resource, "needs POSIX file size limits")
    def test_a_full_disk_stops_decisions_and_leaves_a_usable_log(self) -> None:
        self.clear("first")
        self.hub.admit("d")
        size = self.path.stat().st_size
        # The next record fits only in part, as on a disk that is almost full
        code = (
            "import resource, sys\n"
            "from security_hub.hub import *\n"
            "limits = resource.getrlimit(resource.RLIMIT_FSIZE)\n"
            "audit = AuditLog(sys.argv[1], bytes.fromhex(sys.argv[2]))\n"
            "hub = QuarantineController(AccessPolicy(), audit)\n"
            "nonce = hub.admit('d')\n"
            "good = AccessContext('d','ps',frozenset({'ps'}),True,True,.95,.1,1.)\n"
            "import os\n"
            "full = os.path.getsize(sys.argv[1]) + 50\n"
            "resource.setrlimit(resource.RLIMIT_FSIZE, (full, limits[1]))\n"
            "try:\n    hub.submit_evidence('d', nonce, good)\n"
            "except OSError:\n    print('refused', hub.state('d').value)\n"
            "resource.setrlimit(resource.RLIMIT_FSIZE, limits)\n"
            "print(hub.submit_evidence('d', hub.next_nonce('d'), good).outcome.value)\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", code, str(self.path), KEY.hex()],
            capture_output=True, text=True, env={**os.environ, "PYTHONPATH": SOURCE},
        )
        self.assertEqual(
            result.stdout.splitlines(), ["refused quarantined", "allow"], result.stderr
        )
        self.assertGreater(self.path.stat().st_size, size)
        self.assertEqual(verify_audit_log(self.path, KEY)[0], 5)

    def test_the_lock_is_free_again_after_a_crash(self) -> None:
        path = self.path.with_name("active.lock")
        code = (
            "import sys, time; from security_hub.storage import ActiveLock;"
            "lock = ActiveLock(sys.argv[1]); lock.acquire(); print('held', flush=True);"
            "time.sleep(60)"
        )
        with subprocess.Popen(
            [sys.executable, "-c", code, str(path)], stdout=subprocess.PIPE, text=True,
            env={**os.environ, "PYTHONPATH": SOURCE},
        ) as other:
            assert other.stdout
            self.assertEqual(other.stdout.readline(), "held\n")
            lock = ActiveLock(path)
            self.assertFalse(lock.acquire(0))
            other.kill()
            self.assertTrue(lock.acquire(10))
        self.assertTrue(lock.acquire(0))  # Already held
        self.assertFalse(ActiveLock(path).acquire(0))
        lock.release()
        lock = ActiveLock(path)
        self.assertTrue(lock.acquire(0))
        lock.release()
        with self.assertRaises(OSError):
            ActiveLock(path.parent).acquire(0)
        lock.release()
        # A lock that the caller did not store stays held all the same
        self.assertTrue(ActiveLock(path).acquire(0))
        gc.collect()
        self.assertFalse(ActiveLock(path).acquire(0))
        for held in list(ActiveLock._all_held):
            held.release()
        self.assertTrue(lock.acquire(0))
        lock.release()


# TODO: N4 - Test the network-function adapters against a recorded exchange.
# TODO: N5 - Test with evidence from device hardware and a real NSSAAF.
class QuarantineTests(HubTestCase):
    def test_a_device_leaves_quarantine_only_with_good_evidence(self) -> None:
        nonce = self.hub.admit("d")
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)
        self.hub.submit_evidence("d", nonce, replace(GOOD, attestation_verified=False))
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)
        # The first nonce is spent, even with good evidence
        self.assertEqual(
            self.hub.submit_evidence("d", nonce, GOOD).reason, "nonce_not_valid"
        )
        self.hub.submit_evidence("d", self.hub.next_nonce("d"), GOOD)
        self.assertIs(self.hub.state("d"), DeviceState.PRODUCTION)
        self.assertEqual(verify_audit_log(self.path, KEY)[0], 4)

    def test_failures_and_time_block_until_an_operator_releases(self) -> None:
        self.hub.admit("d")
        for nonce in list[Any](["x", None, ""]):
            self.hub.submit_evidence("d", nonce, GOOD)
        self.assertIs(self.hub.state("d"), DeviceState.BLOCKED)
        self.assertEqual(self.hub.submit_evidence("d", "x", GOOD).reason, "device_blocked")
        with self.assertRaisesRegex(ValueError, "operator"):
            self.hub.release("d", " ")
        nonce = self.hub.release("d", "alice")
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)
        self.now = 300.1
        self.assertEqual(
            self.hub.submit_evidence("d", nonce, GOOD).reason, "quarantine_time_exceeded"
        )
        self.assertIs(self.hub.state("d"), DeviceState.BLOCKED)

    def test_production_access_is_withdrawn_when_evidence_worsens(self) -> None:
        for name, change, state in (
            ("a", {"evidence_age_s": 99}, DeviceState.QUARANTINED),
            ("b", {"trust_score": 0.1}, DeviceState.BLOCKED),
            ("c", {}, DeviceState.PRODUCTION),
        ):
            with self.subTest(change=change):
                self.clear(name)
                self.hub.recheck(replace(GOOD, device_id=name, **change))
                self.assertIs(self.hub.state(name), state)

    def test_no_access_is_granted_when_the_audit_log_fails(self) -> None:
        self.clear("inside")
        nonce = self.hub.admit("d")
        self.path.write_text("damaged", encoding="utf-8")
        with self.assertRaises(OSError):
            self.hub.submit_evidence("d", nonce, GOOD)
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)
        with self.assertRaises(OSError):
            self.hub.recheck(replace(GOOD, device_id="inside", trust_score=0.1))
        self.assertIs(self.hub.state("inside"), DeviceState.BLOCKED)

    def test_a_restart_keeps_blocks_and_ends_production(self) -> None:
        path = self.path.with_name("devices.db")

        def start(log="audit.jsonl"):
            return QuarantineController(
                AccessPolicy(), AuditLog(self.path.with_name(log), KEY),
                store=DeviceStore(path), clock=lambda: self.now,
            )

        hub = start()
        for name in ("clear", "bad", "trying"):
            nonce = hub.admit(name)
            if name == "clear":
                hub.submit_evidence(name, nonce, replace(GOOD, device_id=name))
        for _ in range(3):
            hub.submit_evidence("bad", "x", replace(GOOD, device_id="bad"))
        for _ in range(2):
            hub.submit_evidence("trying", "x", replace(GOOD, device_id="trying"))
        self.assertIs(hub.state("clear"), DeviceState.PRODUCTION)

        hub = start()
        states = [hub.state(name).value for name in ("clear", "bad", "trying")]
        self.assertEqual(states, ["quarantined", "blocked", "quarantined"])
        # A restart does not give back the failed attempts
        hub.submit_evidence("trying", "x", replace(GOOD, device_id="trying"))
        self.assertIs(hub.state("trying"), DeviceState.BLOCKED)
        good = replace(GOOD, device_id="clear")
        hub.submit_evidence("clear", hub.next_nonce("clear"), good)
        self.assertIs(hub.state("clear"), DeviceState.PRODUCTION)

        # Without the file nothing is granted
        nonce = hub.admit("late")
        path.unlink()
        with self.assertRaises(OSError):
            hub.submit_evidence("late", nonce, replace(GOOD, device_id="late"))
        self.assertIs(hub.state("late"), DeviceState.BLOCKED)

    def test_a_signed_result_replaces_the_callers_flag(self) -> None:
        wall = 500.0
        key = SharedKey(b"v" * 32)
        service = AttestationService("verifier", key, clock=lambda: wall)
        others = {
            "attestation_not_authentic": AttestationService(
                "verifier", SharedKey(b"w" * 32), clock=lambda: wall
            ),
            "attestation_from_another_verifier": AttestationService(
                "other", key, clock=lambda: wall
            ),
            "evidence_not_fresh": AttestationService(
                "verifier", key, clock=lambda: wall - 31
            ),
        }
        hub = QuarantineController(
            AccessPolicy(), self.audit, maximum_failures=20,
            attestation=AttestationPolicy("verifier", key, {"good"}, clock=lambda: wall),
        )
        # The caller's own flag says that all is well each time
        old = hub.admit("d")
        self.assertEqual(
            hub.submit_evidence("d", old, GOOD).reason, "attestation_not_authentic"
        )

        def submit(make) -> str:
            nonce = hub.next_nonce("d")
            return hub.submit_evidence("d", nonce, GOOD, make(nonce)).reason

        for reason, signer in others.items():
            with self.subTest(reason=reason):
                self.assertEqual(submit(lambda n: signer.attest("d", n, "good")), reason)
        for make, reason in (
            (lambda n: service.attest("d", old, "good"), "attestation_for_another_request"),
            (lambda n: service.attest("e", n, "good"), "attestation_for_another_request"),
            (lambda n: service.attest("d", n, "bad"), "device_software_not_accepted"),
            (lambda n: None, "attestation_not_authentic"),
        ):
            with self.subTest(reason=reason):
                self.assertEqual(submit(make), reason)
        self.assertEqual(submit(lambda n: service.attest("d", n, "good")), "policy_allow")

    def test_a_clock_that_runs_backwards_does_not_extend_the_limit(self) -> None:
        self.now = 1_000.0
        nonce = self.hub.admit("d")
        self.now = 0.0
        self.hub.submit_evidence("d", nonce, GOOD)
        self.assertIs(self.hub.state("d"), DeviceState.BLOCKED)

    def test_limits_and_names(self) -> None:
        for name in list[Any](["", " d", "d\n", "e\u0301", "x" * 257, None]):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.hub.admit(name)
        small = QuarantineController(AccessPolicy(), self.audit, maximum_devices=1)
        small.admit("a")
        with self.assertRaisesRegex(ValueError, "more devices"):
            small.admit("b")
        for limits in list[Any]([
            {"maximum_failures": 0}, {"maximum_devices": 0},
            {"maximum_quarantine_s": math.nan}, {"maximum_quarantine_s": 0},
        ]):
            with self.subTest(limits=limits), self.assertRaises(ValueError):
                QuarantineController(AccessPolicy(), self.audit, **limits)

    def test_wrong_devices_are_refused(self) -> None:
        nonce = self.hub.admit("d")
        with self.assertRaisesRegex(ValueError, "already known"):
            self.hub.admit("d")
        with self.assertRaisesRegex(ValueError, "another device"):
            self.hub.submit_evidence("d", nonce, replace(GOOD, device_id="e"))
        for call in (self.hub.state, self.hub.next_nonce):
            with self.assertRaisesRegex(ValueError, "unknown device"):
                call("nobody")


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
                patch("security_hub.hub.quarantine._BATCH", 1):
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
        with patch("security_hub.hub.slices._WORKERS", 1):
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
        with patch("security_hub.hub.slices._WORKERS", 1):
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

        with patch.object(self.core, "revoke", side_effect=slow):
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


class WitnessTests(HubTestCase):
    """An audit witness, reached directly instead of over a network."""

    def setUp(self) -> None:
        super().setUp()
        self.kept = self.path.with_name("witness.jsonl")
        self.witness = AuditWitness(self.kept)
        self.remote = RemoteWitness(self)

    def post(self, path: str, body: Mapping[str, object]) -> dict[str, Any]:
        status, answer = self.witness.handle("hub-1", "hub", path, body)
        if status != 200:
            raise {400: ValueError}.get(status, OSError)(answer["error"])
        return answer

    def test_a_shortened_or_rewritten_log_is_noticed(self) -> None:
        audit = AuditLog(self.path, KEY, witness=self.remote)
        for _ in range(3):
            audit.append(**RECORD)
        self.assertEqual(self.remote.last(), (3, audit.head))
        text = self.path.read_text()
        self.path.write_text("".join(text.splitlines(keepends=True)[:2]))
        with self.assertRaisesRegex(ValueError, "missing"):
            AuditLog(self.path, KEY, witness=self.remote)
        # Someone with the audit key writes a new, valid log of the same length
        self.path.unlink()
        forged = AuditLog(self.path, KEY)
        for _ in range(3):
            forged.append(**{**RECORD, "outcome": "allow"})
        with self.assertRaisesRegex(ValueError, "does not match"):
            AuditLog(self.path, KEY, witness=self.remote)
        self.path.write_text(text)
        self.witness = AuditWitness(self.kept)  # The witness restarts too
        self.assertEqual(AuditLog(self.path, KEY, witness=self.remote).count, 3)

    def test_the_witness_never_goes_back(self) -> None:
        self.remote.save(5, "a" * 64)
        self.remote.save(5, "a" * 64)  # Sent again after a lost answer
        for count, head in ((5, "b" * 64), (4, "a" * 64)):
            with self.assertRaisesRegex(OSError, "went back"):
                self.remote.save(count, head)
        wrong: list[Any] = [(0, "a" * 64), (True, "a" * 64), (6, "A" * 64), (6, None)]
        for count, head in wrong:
            with self.subTest(count=count, head=head), self.assertRaises(OSError):
                self.remote.save(count, head)
        self.assertEqual(len(self.kept.read_text().splitlines()), 1)
        for arguments, status in (
            (("hub-1", "device", "/v1/last", {}), 403), (("", "hub", "/v1/last", {}), 403),
            (("hub-1", "hub", "/v1/admit", {}), 404), (("hub-1", "hub", "/v1/last", []), 400),
        ):
            self.assertEqual(self.witness.handle(*arguments)[0], status)
        self.assertEqual(
            self.witness.handle("hub-2", "hub", "/v1/last", {})[1]["count"], 0
        )

    def test_no_decision_without_the_witness(self) -> None:
        hub = QuarantineController(
            AccessPolicy(), AuditLog(self.path, KEY, witness=self.remote)
        )
        nonce = hub.admit("d")
        with patch.object(self.witness, "_store", side_effect=OSError("full")):
            with self.assertRaises(OSError):
                hub.submit_evidence("d", nonce, GOOD)
        self.assertIs(hub.state("d"), DeviceState.QUARANTINED)
        self.assertEqual(
            hub.submit_evidence("d", hub.next_nonce("d"), GOOD).outcome.value, "allow"
        )

    def test_a_crash_while_archiving_is_not_reported_as_missing_records(self) -> None:
        copy = self.path.with_name("head")
        audit = AuditLog(self.path, KEY, head_copy=copy, witness=self.remote)
        audit.append(**RECORD)
        with patch.object(Path, "rename", side_effect=OSError("stopped")):
            with self.assertRaises(OSError):
                audit.archive(self.path.with_name("archive"))
        restarted = AuditLog(self.path, KEY, head_copy=copy, witness=self.remote)
        self.assertEqual(restarted.count, 1)
        restarted.archive(self.path.with_name("archive"))
        self.assertEqual(self.remote.last(), (2, restarted.head))


# TODO: N3 - Test the retention time and fields that an operator chooses.
class AuditTests(HubTestCase):
    def test_changes_are_detected(self) -> None:
        for number in range(3):
            self.audit.append(**{**RECORD, "subject": f"line\n{number}\u2028"})
        text = self.path.read_text(encoding="utf-8")
        lines = text.splitlines(keepends=True)
        for damaged in (
            text.replace('"o"', '"x"', 1), "".join(lines[1:]), lines[0] + lines[2],
            "".join(reversed(lines)), text[:-20], text + "{}\n", "[" * 100_000,
        ):
            self.path.write_text(damaged, encoding="utf-8")
            with self.subTest(damaged=damaged[:30]):
                with self.assertRaisesRegex(ValueError, "fails verification"):
                    AuditLog(self.path, KEY)
        self.path.write_text(text, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "line 1"):
            verify_audit_log(self.path, b"z" * 32)

    def test_it_continues_after_a_restart_with_one_writer_only(self) -> None:
        self.audit.append(**RECORD)
        restarted = AuditLog(self.path, KEY)
        restarted.append(**RECORD)
        self.assertEqual(verify_audit_log(self.path, KEY), (2, restarted.head))
        with self.assertRaisesRegex(OSError, "changed by something else"):
            self.audit.append(**RECORD)

    def test_parallel_threads_keep_the_chain_valid(self) -> None:
        threads = [
            threading.Thread(
                target=lambda: [self.audit.append(**RECORD) for _ in range(50)]
            )
            for _ in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(verify_audit_log(self.path, KEY)[0], 400)

    def test_archives_form_one_chain(self) -> None:
        moments = iter(range(1, 100))
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        audit = AuditLog(
            self.path, KEY, clock=lambda: start + timedelta(days=next(moments))
        )
        folder = self.path.with_name("archive")
        for _ in range(3):
            audit.append(**RECORD)
            audit.append(**RECORD)
            audit.archive(folder)
        audit.append(**RECORD)
        self.assertEqual(verify_archives(folder, self.path, KEY), 10)
        self.assertEqual(AuditLog(self.path, KEY).count, 10)
        with self.assertRaisesRegex(ValueError, "reserved"):
            audit.append(**{**RECORD, "event": "log_continued"})
        first, second, third = sorted(folder.iterdir())
        with self.assertRaises(OSError):
            AuditLog(self.path.with_name("empty.jsonl"), KEY).archive(folder)
        # An archive that is missing from the middle is noticed, and stops deletion
        second.rename(self.path.with_name("taken"))
        with self.assertRaisesRegex(ValueError, "missing"):
            delete_archives(folder, self.path, KEY, start + timedelta(days=99))
        self.path.with_name("taken").rename(second)
        self.assertEqual(
            delete_archives(folder, self.path, KEY, start + timedelta(days=4)), [first.name]
        )
        self.assertEqual(verify_archives(folder, self.path, KEY), 8)
        self.assertEqual(sorted(folder.iterdir()), [second, third])

    def test_archiving_survives_a_crash_between_its_steps(self) -> None:
        folder = self.path.with_name("archive")
        self.audit.append(**RECORD)
        with patch.object(Path, "rename", side_effect=OSError("stopped")):
            with self.assertRaises(OSError):
                self.audit.archive(folder)
        restarted = AuditLog(self.path, KEY)
        self.assertEqual(restarted.count, 1)
        target = restarted.archive(folder)
        # Stopped after the first of the two renames
        self.path.rename(self.path.with_name(self.path.name + ".next"))
        self.assertEqual(AuditLog(self.path, KEY).count, 2)
        self.assertEqual(verify_archives(folder, self.path, KEY), 2)
        self.assertEqual(target.name, "audit-000000000001.jsonl")

    def test_a_copy_of_the_head_shows_missing_records(self) -> None:
        copy = self.path.with_name("head")
        audit = AuditLog(self.path, KEY, head_copy=copy)
        for _ in range(3):
            audit.append(**RECORD)
        text, saved = self.path.read_text(), copy.read_text()
        lines = text.splitlines(keepends=True)
        for content in ("".join(lines[:2]), ""):
            self.path.write_text(content)
            with self.assertRaisesRegex(ValueError, "missing"):
                AuditLog(self.path, KEY, head_copy=copy)
        self.path.write_text(text)
        copy.write_text(saved[:-1] + ("0" if saved[-1] != "0" else "1"))
        with self.assertRaisesRegex(ValueError, "does not match"):
            AuditLog(self.path, KEY, head_copy=copy)
        # The Hub stopped after writing a record and before updating the copy
        copy.write_text(f"2 {json.loads(lines[1])['mac']}")
        self.assertEqual(AuditLog(self.path, KEY, head_copy=copy).count, 3)

    def test_siem_export(self) -> None:
        hostile = 'a"] \\ [x="1"]\n<13>1 forged\u2028'
        self.audit.append(**{**RECORD, "subject": hostile, "outcome": "deny"})
        self.audit.append(**RECORD)
        target = self.path.with_name("siem.log")
        self.assertEqual(export_siem(self.path, KEY, target), 2)
        lines = target.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        self.assertRegex(lines[0], r"^<108>1 \S+ - security-hub - - \[audit@32473 .*\]$")
        self.assertTrue(lines[1].startswith("<109>1 "))
        # Every quote or bracket inside a value is escaped, so none can end it early
        value = re.findall(r' subject="((?:[^"\\\]]|\\.)*)" ', lines[0])[0]
        self.assertIn("forged", value)
        with self.assertRaises(FileExistsError):
            export_siem(self.path, KEY, target)
        self.path.write_text("changed")
        with self.assertRaisesRegex(ValueError, "fails verification"):
            export_siem(self.path, KEY, self.path.with_name("other.log"))
        self.assertFalse(self.path.with_name("other.log").exists())

    def test_only_the_listed_fields_are_stored(self) -> None:
        for fields in ({**RECORD, "imsi": "1"}, {"event": "e"}, {**RECORD, "event": 1}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.audit.append(**fields)
        with self.assertRaisesRegex(ValueError, "16 bytes"):
            AuditLog(self.path, b"short")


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


# The eBPF filter itself is tested in a Linux kernel by bpf/test_filter.py.
# TODO: N6 - Test the filter on a target device.
class PsDomainTests(HubTestCase):
    CODE = b"agent v1"

    def setUp(self) -> None:
        super().setUp()
        self.grants = GrantAuthority("lab", KEY, clock=lambda: self.now)
        self.gateway = PsDomainGateway(
            self.hub, self.grants,
            GovernanceAgent({"lab"}, {"ps_domain.connect"}), self.audit,
        )
        self.bootstrap = BootstrapAgent(
            "d", {"telemetry": hashlib.sha256(self.CODE).hexdigest()}, self.gateway
        )

    def grant(self, agent: str = "telemetry", device: str = "d", **changes) -> str:
        return self.grants.issue(**{
            "subject": agent_subject(device, agent),
            "audience": "ps-domain-gateway",
            "capabilities": ["ps_domain.connect"],
            "targets": ["enterprise-ps"],
            **changes,
        })

    def reason(self, grant: str, agent: Any = "telemetry", code: Any = CODE,
               network: Any = "enterprise-ps") -> str:
        return self.bootstrap.connect(agent, code, grant, network).reason

    def test_agents_are_locked_until_the_device_is_cleared(self) -> None:
        grant = self.grant()
        self.assertEqual(self.reason(grant), "sockets_locked")
        self.clear()
        self.assertEqual(self.reason(grant), "policy_allow")
        self.hub.recheck(replace(GOOD, trust_score=0.8))
        self.assertEqual(self.reason(grant), "sockets_locked")

    def test_each_agent_needs_its_own_valid_grant(self) -> None:
        self.clear()
        revoked = self.grant()
        self.grants.revoke(revoked)
        self.now = 2.0
        good = self.grant()
        for expected, arguments in list[Any]([
            ("policy_allow", {"grant": good}),
            ("agent_not_approved", {"grant": good, "agent": "miner"}),
            ("agent_code_changed", {"grant": good, "code": b"agent v2"}),
            ("target_outside_principal_scope", {"grant": good, "network": "internet"}),
            ("grant_belongs_to_another_agent", {"grant": self.grant("other")}),
            ("grant_belongs_to_another_agent", {"grant": self.grant(device="e")}),
            ("grant_not_valid", {"grant": revoked}),
            ("grant_not_valid", {"grant": self.grant(audience="hub")}),
            ("grant_not_valid", {"grant": None}),
            ("capability_not_granted_to_principal",
             {"grant": self.grant(capabilities=["telemetry.read"])}),
        ]):
            with self.subTest(expected=expected):
                self.assertEqual(self.reason(**arguments), expected)

    def test_a_grant_past_its_deadline_sends_the_device_back(self) -> None:
        """Strict: the device and every agent on it must be cleared again."""
        self.clear()
        expired, good = self.grant(lifetime_s=1), self.grant()
        self.now = 1.0
        self.assertEqual(self.reason(good), "policy_allow")
        self.assertEqual(self.reason(expired), "grant_deadline_missing_or_passed")
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)
        # Also the agent with a good grant is locked out until clearance
        self.assertEqual(self.reason(good), "sockets_locked")
        self.assertEqual(
            self.gateway.connect("d", "telemetry", good, "enterprise-ps").reason,
            "device_not_cleared",
        )
        # The refusal counts: two failed attempts block it now, not three
        for _ in range(2):
            nonce = self.hub.next_nonce("d")
            self.hub.submit_evidence("d", nonce, replace(GOOD, trust_score=0.8))
        self.assertIs(self.hub.state("d"), DeviceState.BLOCKED)
        records = [record["reason"] for record in AuditLog(self.path, KEY).records()]
        self.assertEqual(records.count("grant_deadline_missing_or_passed"), 2)

    def test_a_grant_past_its_deadline_from_a_device_in_quarantine(self) -> None:
        expired = self.grant(lifetime_s=1)
        self.now = 1.0
        self.hub.admit("d")
        decision = self.gateway.connect("d", "telemetry", expired, "enterprise-ps")
        self.assertEqual(decision.reason, "device_not_cleared")
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)

    def test_the_network_decides_even_if_the_device_skips_its_check(self) -> None:
        self.hub.admit("d")
        grant = self.grant()
        for device in ("d", "unknown"):
            decision = self.gateway.connect(device, "telemetry", grant, "enterprise-ps")
            self.assertEqual(decision.reason, "device_not_cleared")
        self.assertEqual(verify_audit_log(self.path, KEY)[0], 3)

    def test_no_connection_without_an_audit_record(self) -> None:
        self.clear()
        self.path.write_text("damaged", encoding="utf-8")
        with self.assertRaises(OSError):
            self.reason(self.grant())

    def test_clearance_lost_during_a_decision_stops_the_connection(self) -> None:
        test = self

        class LateGovernance(GovernanceAgent):
            def authorize(self, principal, capability, target):
                test.hub.recheck(replace(GOOD, trust_score=0.1))
                return super().authorize(principal, capability, target)

        self.clear()
        gateway = PsDomainGateway(
            self.hub, self.grants,
            LateGovernance({"lab"}, {"ps_domain.connect"}), self.audit,
        )
        decision = gateway.connect("d", "telemetry", self.grant(), "enterprise-ps")
        self.assertEqual(decision.reason, "device_not_cleared")

    def test_a_block_and_a_connection_never_overlap(self) -> None:
        for number in range(30):
            device = f"d{number}"
            self.clear(device)
            grant = self.grant(device=device)
            block = threading.Thread(
                target=self.hub.recheck,
                args=(replace(GOOD, device_id=device, trust_score=0.1),),
            )
            block.start()
            self.gateway.connect(device, "telemetry", grant, "enterprise-ps")
            block.join()
        # In the log, no connection is allowed after its device was blocked
        blocked = set()
        for line in self.path.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            if record["target"] == "blocked":
                blocked.add(record["subject"])
            elif record["event"] == "ps_domain_connect":
                if record["outcome"] == "allow":
                    self.assertNotIn(record["subject"].split("/")[0], blocked)

    def test_the_bootstrap_agent_sets_the_filter(self) -> None:
        calls = []

        class Filter(SocketFilter):
            def withdraw_all(self):
                pass

            def set_cleared(self, cleared, age_s=0.0):
                calls.append(cleared)

            def approve(self, cgroup):
                calls.append(f"approve {cgroup}")

            def withdraw(self, cgroup):
                calls.append(f"withdraw {cgroup}")

        approved = {"telemetry": hashlib.sha256(self.CODE).hexdigest()}
        agent = BootstrapAgent("d", approved, self.gateway, Filter("/maps"))
        agent.sync()
        self.clear()
        agent.sync()
        self.hub.recheck(replace(GOOD, trust_score=0.1))
        agent.sync()
        with patch.object(self.gateway, "cleared_agents", side_effect=OSError("down")):
            with self.assertRaises(OSError):
                agent.sync()
        self.assertEqual(calls, [False, True, False, False])
        calls.clear()
        for name, code in (("telemetry", self.CODE), ("telemetry", b"new"), ("x", self.CODE)):
            agent.start_agent(name, code, "g")
        self.assertEqual(calls, ["withdraw g"] * 3)  # Closed until a connection is allowed
        self.assertEqual(agent._cgroups, {})  # Neither may ever be opened

    def test_the_filter_follows_the_grant_of_each_agent(self) -> None:
        opened: set[str] = set()
        broken = False

        class Filter(SocketFilter):
            cleared = False

            def withdraw_all(self):
                pass

            def set_cleared(self, cleared, age_s=0.0):
                self.cleared = cleared

            def approve(self, cgroup):
                opened.add(str(cgroup))

            def withdraw(self, cgroup):
                if broken:
                    raise OSError("bpftool failed")
                opened.discard(str(cgroup))

        digest = hashlib.sha256(self.CODE).hexdigest()
        socket_filter = Filter("/maps")
        agent = BootstrapAgent(
            "d", {"telemetry": digest, "other": digest}, self.gateway, socket_filter
        )
        agent.start_agent("telemetry", self.CODE, "t")
        agent.start_agent("other", self.CODE, "o")
        self.clear()
        self.assertTrue(agent.sync())
        self.assertEqual(opened, set())  # Cleared, but no agent has shown a grant

        def connect(name: str, grant: str, network: str = "enterprise-ps") -> str:
            return agent.connect(name, self.CODE, grant, network).reason

        first, other = self.grant(lifetime_s=100), self.grant("other", lifetime_s=50)
        self.assertEqual(connect("telemetry", first, "internet"), "target_outside_principal_scope")
        self.assertEqual(opened, set())
        self.assertEqual(connect("telemetry", first), "policy_allow")
        self.assertEqual(opened, {"t"})  # At once
        connect("other", other)
        agent.sync()
        self.assertEqual(opened, {"t", "o"})
        # A revoked grant closes the open connection of its agent, and of no other
        self.grants.revoke(first)
        agent.sync()
        self.assertEqual(opened, {"o"})
        self.assertEqual(connect("telemetry", first), "grant_not_valid")
        agent.sync()
        self.assertEqual(opened, {"o"})
        # A grant that ends does the same. Unlike showing it again, that is no offence.
        self.now = 50.0
        agent.sync()
        self.assertEqual(opened, set())
        self.assertIs(self.hub.state("d"), DeviceState.PRODUCTION)
        # A new grant in time keeps the connection open
        connect("telemetry", self.grant(lifetime_s=10))
        connect("telemetry", self.grant(lifetime_s=100))
        self.now = 61.0
        agent.sync()
        self.assertEqual(opened, {"t"})
        # The filter cannot tell networks apart: one lost grant ends all access
        second = self.grant(targets=["n2"])
        self.assertEqual(connect("telemetry", second, "n2"), "policy_allow")
        self.grants.revoke(second)
        self.assertEqual(self.gateway.cleared_agents("d"), frozenset())
        # A new clearance does not bring back the connections of the old one
        connect("telemetry", self.grant())
        self.hub.withdraw(["d"], "test")
        self.assertFalse(agent.sync())
        nonce = self.hub.next_nonce("d")
        self.hub.submit_evidence("d", nonce, replace(GOOD, device_id="d"))
        self.assertTrue(agent.sync())
        self.assertEqual(opened, set())
        self.assertEqual(self.gateway.cleared_agents("d"), frozenset())  # And stays so
        # If the filter cannot close one agent, it locks them all and tries again
        third = self.grant()
        connect("telemetry", third)
        self.grants.revoke(third)
        broken = True
        with self.assertRaises(OSError):
            agent.sync()
        self.assertFalse(socket_filter.cleared)
        broken = False
        self.assertTrue(agent.sync())
        self.assertEqual(opened, set())
        # Restarting an agent closes its place until its next connection
        connect("telemetry", self.grant())
        agent.start_agent("telemetry", self.CODE, "t")
        self.assertEqual(opened, set())
        self.hub.recheck(replace(GOOD, trust_score=0.1))
        self.assertIsNone(self.gateway.cleared_agents("d"))
        self.assertIsNone(self.gateway.cleared_agents("unknown"))

    def test_the_filter_changes_only_when_needed(self) -> None:
        socket_filter = Mock()
        approved = {"telemetry": hashlib.sha256(self.CODE).hexdigest()}
        agents = [
            BootstrapAgent("d", approved, self.gateway, item) for item in (socket_filter, None)
        ]
        self.clear()
        grant = self.grant()
        for agent in agents:  # Also without a filter
            agent.sync()
            refused = agent.start_agent("telemetry", b"changed", "c")
            self.assertEqual(refused.outcome.value, "deny")
            self.assertEqual(
                agent.start_agent("telemetry", self.CODE, "c").reason, "agent_approved"
            )
            for _ in range(2):
                decision = agent.connect("telemetry", self.CODE, grant, "enterprise-ps")
                self.assertEqual(decision.reason, "policy_allow")
                self.assertTrue(agent.sync())
        socket_filter.approve.assert_called_once_with("c")

    def test_a_failed_filter_change_is_not_forgotten(self) -> None:
        approved = {"telemetry": hashlib.sha256(self.CODE).hexdigest()}
        failing: set[str] = set()
        flags = {"left over": 1}  # From an earlier bootstrap agent
        leases: list[bool] = []

        class Filter(SocketFilter):
            def _write(self, action: str, cgroup, value: int) -> None:
                if cgroup == "gone":
                    raise FileNotFoundError(cgroup)
                flags[cgroup] = value  # The change may have worked all the same
                if action in failing:
                    raise OSError("no answer in time")

            def approve(self, cgroup):
                self._write("approve", cgroup, 1)

            def withdraw(self, cgroup):
                if "withdraw" in failing:
                    raise OSError("failed")
                self._write("withdraw", cgroup, 0)

            def withdraw_all(self):
                if "withdraw_all" in failing:
                    raise OSError("failed")
                flags.clear()

            def set_cleared(self, cleared, age_s=0.0):
                leases.append(cleared)

        agent = BootstrapAgent("d", approved, self.gateway, Filter("/maps"))

        def fails(action: str) -> None:
            """The filter locks for everyone while one change is not confirmed."""
            failing.add(action)
            with self.assertRaises(OSError):
                agent.sync()
            self.assertFalse(leases[-1])
            failing.clear()

        def connect(grant: str) -> None:
            agent.connect("telemetry", self.CODE, grant, "enterprise-ps")

        self.clear()
        fails("withdraw_all")
        self.assertTrue(agent.sync())
        self.assertEqual(flags, {})
        agent.start_agent("telemetry", self.CODE, "t")
        # The filter was opened, but the answer got lost, and then the grant ends
        grant = self.grant()
        failing.add("approve")
        with self.assertRaises(OSError):
            connect(grant)
        failing.clear()
        self.assertEqual(flags["t"], 1)
        self.grants.revoke(grant)
        agent.sync()
        self.assertEqual(flags["t"], 0)
        # An agent comes back with other code while the filter cannot be changed
        connect(self.grant())
        self.assertEqual(flags["t"], 1)
        failing.add("withdraw")
        with self.assertRaises(OSError):
            agent.start_agent("telemetry", b"changed", "t")
        fails("withdraw")
        self.assertTrue(agent.sync())
        self.assertEqual(flags["t"], 0)
        # An agent whose cgroup is gone does not lock out the others
        agent.start_agent("telemetry", self.CODE, "t")
        agent._cgroups["gone"] = "telemetry"
        connect(self.grant())
        self.assertTrue(agent.sync())
        self.assertEqual((flags["t"], set(agent._cgroups)), (1, {"t"}))
        with self.assertRaises(FileNotFoundError):
            agent.start_agent("telemetry", self.CODE, "gone")
        self.assertTrue(agent.sync())
        self.assertEqual(set(agent._open), {"t"})

    def test_connections_belong_to_one_clearance(self) -> None:
        self.clear()
        grant = self.grant()
        self.assertEqual(self.reason(grant), "policy_allow")
        self.assertEqual(self.gateway.cleared_agents("d"), {"telemetry"})
        # Nobody asks between the loss of clearance and the next one
        self.hub.withdraw(["d"], "test")
        self.assertIsNone(self.hub.clearance("d"))
        self.hub.submit_evidence("d", self.hub.next_nonce("d"), GOOD)
        self.assertEqual(self.gateway.cleared_agents("d"), frozenset())
        self.assertEqual(self.reason(grant), "policy_allow")
        self.assertEqual(self.gateway.cleared_agents("d"), {"telemetry"})

    def test_a_late_answer_shortens_the_lease(self) -> None:
        socket_filter = Mock()
        agent = BootstrapAgent("d", {}, self.gateway, socket_filter)

        def slow(device_id: str) -> frozenset[str]:
            time.sleep(0.05)
            return frozenset()

        with patch.object(self.gateway, "cleared_agents", side_effect=slow):
            agent.sync()
        cleared, age = socket_filter.set_cleared.call_args.args
        self.assertTrue(cleared)
        self.assertGreaterEqual(age, 0.05)
        with patch.object(SocketFilter, "_change") as change:
            before = time.monotonic_ns()
            SocketFilter("/maps", lease_s=5).set_cleared(True, 4)
        until = int.from_bytes(change.call_args.args[2], sys.byteorder)
        self.assertTrue(before + 1e9 <= until <= time.monotonic_ns() + 1e9)

    def test_entries_of_an_earlier_process_are_removed(self) -> None:
        socket_filter = SocketFilter("/maps")
        dump = json.dumps([{"key": ["0x01", "0xff"], "value": ["0x01"]}] * 2).encode()
        with patch("security_hub.hub.socket_filter.subprocess.run") as run:
            run.return_value.stdout = dump
            socket_filter.withdraw_all()
            self.assertEqual(
                [call.args[0][3:] for call in run.call_args_list],
                [["dump", "pinned", "/maps/approved_agents"]]
                + [["delete", "pinned", "/maps/approved_agents", "key", "hex", "01", "ff"]] * 2,
            )
            for answer in (b"", b"[{}]", b"[1]", b'[{"key": ["x"]}]'):
                run.return_value.stdout = answer
                with self.subTest(answer=answer), self.assertRaises(OSError):
                    socket_filter.withdraw_all()

    def test_a_wrong_list_of_agent_devices_is_refused(self) -> None:
        self.gateway.enroll_agent_devices(["d"])
        for names in list[Any](["d", ["d", ""], [1]]):
            with self.subTest(names=names), self.assertRaisesRegex(ValueError, "agent_devices"):
                self.gateway.enroll_agent_devices(names)
        self.assertTrue(self.gateway.allows_agents("d"))
        self.assertFalse(self.gateway.allows_agents("e"))

    def test_the_filter_opens_for_a_short_time_only(self) -> None:
        with patch("security_hub.hub.socket_filter.subprocess.run") as run:
            socket_filter = SocketFilter("/maps", lease_s=2)
            before = time.monotonic_ns()
            socket_filter.set_cleared(True)
            socket_filter.set_cleared(False)
            socket_filter.set_cleared(cast(Any, "yes"))
        values = [
            int.from_bytes(bytes.fromhex("".join(call.args[0][-8:])), sys.byteorder)
            for call in run.call_args_list
        ]
        self.assertTrue(before + 2e9 <= values[0] <= time.monotonic_ns() + 2e9)
        self.assertEqual(values[1:], [0, 0])
        for lease in list[Any]([0, -1, 61, True, None]):
            with self.subTest(lease=lease), self.assertRaises(ValueError):
                SocketFilter("/maps", lease_s=lease)

    def test_the_bootstrap_agent_survives_an_outage_and_locks_at_the_end(self) -> None:
        calls, stop = [], threading.Event()

        class Filter(SocketFilter):
            def withdraw_all(self):
                pass

            def set_cleared(self, cleared, age_s=0.0):
                calls.append(cleared)

        answers = iter([True, OSError("down"), True])

        def cleared(device_id):
            answer = next(answers, None)
            if answer is None:
                stop.set()
                return frozenset()
            if isinstance(answer, OSError):
                raise answer
            return frozenset()

        with patch.object(self.gateway, "cleared_agents", side_effect=cleared):
            BootstrapAgent("d", {}, self.gateway, Filter("/maps")).run(stop, 0.001)
        self.assertEqual(calls, [True, False, True, True, False])

    def test_a_failed_filter_command_is_an_error(self) -> None:
        for tool in ("false", "/does/not/exist"):
            with self.subTest(tool=tool), self.assertRaises(OSError):
                SocketFilter("/maps", tool).set_cleared(True)

    def test_wrong_types_from_an_agent_are_refused(self) -> None:
        self.clear()
        grant = self.grant()
        for name in (None, [], 5):
            self.assertEqual(self.reason(grant, agent=name), "agent_not_approved")
        for arguments in ({"code": "text"}, {"network": ""}, {"network": None}):
            with self.assertRaises(ValueError):
                self.reason(grant, **arguments)
        with self.assertRaises(ValueError):
            BootstrapAgent("d", cast(Any, {"telemetry": None}), self.gateway)

    def test_ambiguous_names_and_digests_are_refused(self) -> None:
        for device, agent in list[Any]([("a/b", "c"), ("a", "b/c"), ("", "c"), ("a", None)]):
            with self.subTest(agent=agent), self.assertRaises(ValueError):
                agent_subject(device, agent)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            BootstrapAgent("d", {"telemetry": "abc"}, self.gateway)
