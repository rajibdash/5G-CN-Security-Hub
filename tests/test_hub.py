#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the access policy, quarantine, audit log, and PS access.
"""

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
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, cast
from unittest import TestCase, skipUnless
from unittest.mock import patch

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
    RemoteWitness,
    agent_subject,
    delete_archives,
    export_siem,
    verify_archives,
    verify_audit_log,
)
from security_hub.hub.socket_filter import SocketFilter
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
        self.assertEqual(
            policy.evaluate(replace(GOOD, trust_score=0.90)).outcome.value, "allow"
        )

    def test_unusable_settings_are_refused(self) -> None:
        for settings in list[Any]([
            {"production_trust": math.nan}, {"deny_below_trust": 0},
            {"deny_below_trust": 0.95}, {"maximum_risk": "x"},
            {"deny_below_trust": True, "production_trust": True},
            {"maximum_evidence_age_s": math.inf}, {"version": " "},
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


class WitnessTests(HubTestCase):
    """An audit witness, reached directly instead of over a network."""

    def setUp(self) -> None:
        super().setUp()
        self.kept = self.path.with_name("witness.jsonl")
        self.witness = AuditWitness(self.kept)
        self.remote = RemoteWitness(self)

    def post(self, path: str, body: dict) -> dict:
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
        expired = self.grant(lifetime_s=1)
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
            ("grant_not_valid", {"grant": expired}),
            ("grant_not_valid", {"grant": revoked}),
            ("grant_not_valid", {"grant": self.grant(audience="hub")}),
            ("grant_not_valid", {"grant": None}),
            ("capability_not_granted_to_principal",
             {"grant": self.grant(capabilities=["telemetry.read"])}),
        ]):
            with self.subTest(expected=expected):
                self.assertEqual(self.reason(**arguments), expected)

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
            def set_cleared(self, cleared):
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
        with patch.object(self.gateway, "device_cleared", side_effect=OSError("down")):
            with self.assertRaises(OSError):
                agent.sync()
        self.assertEqual(calls, [False, True, False, False])
        calls.clear()
        for name, code in (("telemetry", self.CODE), ("telemetry", b"new"), ("x", self.CODE)):
            agent.start_agent(name, code, "g")
        self.assertEqual(calls, ["approve g", "withdraw g", "withdraw g"])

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
            def set_cleared(self, cleared):
                calls.append(cleared)

        answers = iter([True, OSError("down"), True])

        def cleared(device_id):
            answer = next(answers, None)
            if answer is None:
                stop.set()
                return True
            if isinstance(answer, OSError):
                raise answer
            return answer

        with patch.object(self.gateway, "device_cleared", side_effect=cleared):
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
