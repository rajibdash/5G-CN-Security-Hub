#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the access policy, the quarantine, and a Hub that is down.
"""

import gc
import json
import math
import os
import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import TestCase, skipUnless

try:
    import resource
except ModuleNotFoundError:  # Windows
    resource = None

from security_hub.hub import (
    AccessPolicy,
    AttestationPolicy,
    AttestationService,
    AuditLog,
    DeviceState,
    QuarantineController,
    verify_audit_log,
)
from security_hub.keys import SharedKey
from security_hub.storage import ActiveLock, DeviceStore

from tests.hub.lab import GOOD, KEY, SOURCE, HubTestCase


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
        example = Path(__file__).resolve().parents[3] / "examples/data/access_policy.json"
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


# TODO: N4 - Test ``core_network`` against an exchange that was recorded in a real core.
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
