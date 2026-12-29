#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the device clearance agent and gateway (clearance extra).
"""

import copy
import json
import math
import random
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

from security_hub.storage import UsedTokens

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    from security_hub.clearance.behavior import BehavioralBaseline
    from security_hub.clearance.certificates import LabCertificateAuthority
    from security_hub.clearance.device_agent import RANSecurityAIAgent
    from security_hub.clearance.core_gateway import FiveGCoreAIDomainGateway
except ModuleNotFoundError as error:
    if error.name not in {"cryptography", "river"}:
        raise
    raise unittest.SkipTest("requires the optional clearance extra") from error

ATTACK = {
    "rsrp_dbm": -52.0,
    "sinr_db": 4.5,
    "rrc_latency_ms": 95.0,
    "packet_jitter_ms": 28.0,
    "prb_utilization": 0.98,
}


def normal(rng: random.Random) -> dict[str, float]:
    return {
        "rsrp_dbm": rng.uniform(-88.0, -82.0),
        "sinr_db": rng.uniform(18.0, 24.0),
        "rrc_latency_ms": rng.uniform(10.0, 16.0),
        "packet_jitter_ms": rng.uniform(1.0, 3.5),
        "prb_utilization": rng.uniform(0.30, 0.55),
    }


# TODO: P1 - Test a key held in device hardware.
# TODO: P2 - Test a trust score measured in a real network.
# TODO: N11 - Test admission through the 6G AI gateway.
# TODO: N13 - Test the certificate format that an operator chooses.
class ClearanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rng = random.Random(7)
        self.agent = RANSecurityAIAgent("gNB-test")
        self.gateway = FiveGCoreAIDomainGateway()
        self.gateway.register_device_public_key(
            "gNB-test", self.agent.public_key_pem, allowed_slices=["eMBB-AI-01"]
        )

    def train(self) -> None:
        for _ in range(60):
            self.agent.continuous_train(normal(self.rng))

    def token(self) -> dict:
        approved, token = self.agent.generate_signed_clearance_token(normal(self.rng))
        self.assertTrue(approved)
        return token

    def verify(self, token: Any, observed_trust: Any = 1.0) -> tuple[bool, str]:
        return self.gateway.verify_and_grant_clearance(token, observed_trust)

    def signed(self, **changes: object) -> dict:
        """A validly signed token, as a compromised device could produce."""
        payload = {
            "device_id": "gNB-test",
            "target_ai_domain_slice": "eMBB-AI-01",
            "trust_score": 1.0,
            "nonce": str(self.rng.random()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **changes,
        }
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        signature = self.agent._private_key.sign(data, ec.ECDSA(hashes.SHA256()))
        return {"payload": payload, "signature_hex": signature.hex()}

    def test_a_certificate_enrolls_a_device_until_it_expires(self) -> None:
        self.train()
        authority = LabCertificateAuthority()
        certificate = authority.issue("gNB-test", "device", self.agent.public_key_pem)
        gateway = FiveGCoreAIDomainGateway()
        trusted, slices = authority.certificate_pem, ["eMBB-AI-01"]
        with self.assertRaisesRegex(ValueError, "another issuer"):
            gateway.register_device_certificate(
                certificate, LabCertificateAuthority().certificate_pem, slices
            )
        gateway.register_device_certificate(certificate, trusted, slices)
        self.assertTrue(gateway.verify_and_grant_clearance(self.token(), 1.0)[0])
        gateway.certificate_expiry["gNB-test"] = datetime.now(timezone.utc)
        granted, message = gateway.verify_and_grant_clearance(self.token(), 1.0)
        self.assertFalse(granted)
        self.assertIn("expired", message)
        # A device that is registered again by key is not bound to the old expiry
        gateway.revoke_device("gNB-test")
        self.assertEqual(gateway.certificate_expiry, {})

    def test_both_signatures_are_required_after_enrollment(self) -> None:
        try:
            self.agent = RANSecurityAIAgent("gNB-test", use_post_quantum=True)
            other = RANSecurityAIAgent("other", use_post_quantum=True)
        except ValueError as error:
            self.skipTest(str(error))
        self.train()
        with self.assertRaises(ValueError):
            self.gateway.register_device_public_key(
                "x", self.agent.public_key_pem, ["eMBB-AI-01"], b"short"
            )
        self.gateway.revoke_device("gNB-test")
        self.gateway.register_device_public_key(
            "gNB-test", self.agent.public_key_pem, ["eMBB-AI-01"],
            self.agent.post_quantum_public_key,
        )
        name = "post_quantum_signature_hex"
        token = self.token()
        for wrong in (None, "", "zz", 5, "00" * 3309):
            with self.subTest(wrong=wrong):
                self.assertIn("Post-quantum", self.verify({**token, name: wrong})[1])
        stripped = {key: value for key, value in token.items() if key != name}
        self.assertIn("Post-quantum", self.verify(stripped)[1])
        self.agent._post_quantum_key = other._post_quantum_key
        self.assertIn("Post-quantum", self.verify(self.token())[1])
        self.assertTrue(self.verify(token)[0])

    def test_a_restart_or_a_second_gateway_does_not_allow_a_replay(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "used.db"
            first, second = (
                FiveGCoreAIDomainGateway(used_tokens=UsedTokens(path)) for _ in range(2)
            )
            for gateway in (first, second):
                gateway.register_device_public_key(
                    "gNB-test", self.agent.public_key_pem, ["eMBB-AI-01"]
                )
            token = self.signed()
            self.assertTrue(first.verify_and_grant_clearance(token, 1.0)[0])
            granted, message = second.verify_and_grant_clearance(token, 1.0)
            self.assertFalse(granted)
            self.assertIn("Replay", message)
            path.unlink()
            granted, message = second.verify_and_grant_clearance(self.signed(), 1.0)
            self.assertFalse(granted)
            self.assertIn("not available", message)

    def test_untrained_agent_fails_closed(self) -> None:
        self.assertFalse(self.agent.generate_signed_clearance_token(ATTACK)[0])

    def test_normal_is_cleared_once_and_replay_is_rejected(self) -> None:
        self.train()
        token = self.token()
        self.assertTrue(self.verify(token)[0])
        granted, message = self.verify(token)
        self.assertFalse(granted)
        self.assertIn("nonce", message)

    def test_tampering_is_caught_by_the_signature(self) -> None:
        self.train()
        token = copy.deepcopy(self.token())
        token["payload"]["trust_score"] = 0.99
        granted, message = self.verify(token)
        self.assertFalse(granted)
        self.assertIn("signature", message)

    def test_malformed_tokens_are_rejected_without_crashing(self) -> None:
        self.train()
        bad_signature = {**self.token(), "signature_hex": "not-hex"}
        self.assertFalse(self.verify(bad_signature)[0])
        for timestamp in (None, "yesterday", "2026-01-01T00:00:00"):
            token = copy.deepcopy(self.token())
            token["payload"]["timestamp"] = timestamp
            self.assertFalse(self.verify(token)[0])

    def test_attack_and_non_finite_telemetry_are_blocked(self) -> None:
        self.train()
        self.assertFalse(self.agent.generate_signed_clearance_token(ATTACK)[0])
        broken = {**normal(self.rng), "sinr_db": float("nan")}
        self.assertFalse(self.agent.generate_signed_clearance_token(broken)[0])

    def test_corrupt_training_sample_cannot_disable_detection(self) -> None:
        broken = {name: float("nan") for name in ATTACK}
        self.assertFalse(self.agent.continuous_train(broken))
        self.assertEqual(self.agent.samples_trained, 0)
        self.train()
        trained = self.agent.samples_trained
        self.assertFalse(self.agent.continuous_train(broken))
        self.assertEqual(self.agent.samples_trained, trained)
        self.assertFalse(self.agent.generate_signed_clearance_token(ATTACK)[0])
        self.token()  # Normal telemetry is still trusted

    def test_slow_drift_cannot_teach_the_agent_to_trust_an_attack(self) -> None:
        self.train()
        learned = []
        for step in range(2000):
            share = min(1.0, step / 1500)
            sample = {
                name: (1 - share) * value + share * ATTACK[name]
                for name, value in normal(self.rng).items()
            }
            learned.append(self.agent.continuous_train(sample))
        self.assertTrue(learned[0])
        self.assertFalse(learned[-1])
        self.assertFalse(self.agent.generate_signed_clearance_token(ATTACK)[0])

    def test_network_assessment_overrides_the_device_claim(self) -> None:
        self.assertTrue(self.verify(self.signed())[0])
        self.assertFalse(self.verify(self.signed(), observed_trust=0.1)[0])
        self.assertFalse(self.verify(self.signed(trust_score=0.1))[0])

    def test_invalid_trust_scores_are_rejected(self) -> None:
        for score in (float("nan"), float("inf"), "1", None, True, 2, -1, [1]):
            with self.subTest(score=score):
                self.assertFalse(self.verify(self.signed(trust_score=score))[0])
                self.assertFalse(self.verify(self.signed(), observed_trust=score)[0])

    def test_device_is_limited_to_its_slices(self) -> None:
        granted, message = self.verify(
            self.signed(target_ai_domain_slice="core-admin")
        )
        self.assertFalse(granted)
        self.assertIn("not allowed", message)
        with self.assertRaisesRegex(ValueError, "collection"):
            self.gateway.register_device_public_key(
                "gNB-2", self.agent.public_key_pem, "eMBB-AI-01"
            )

    def test_malformed_requests_are_rejected_without_crashing(self) -> None:
        good = self.signed()
        for request in (
            None, [], {}, {"payload": []}, {"payload": good["payload"]},
            {**good, "signature_hex": 5},
            self.signed(device_id=["x"]), self.signed(nonce=["x"]),
            self.signed(nonce=None), self.signed(target_ai_domain_slice=None),
            self.signed(timestamp="0001-01-01T00:00:00+14:00"),
            {**good, "payload": {**good["payload"], "extra": {1, 2}}},
        ):
            with self.subTest(request=request):
                self.assertFalse(self.verify(request)[0])

    def test_expired_nonces_are_dropped_and_recent_ones_kept(self) -> None:
        first = self.signed()
        self.assertTrue(self.verify(first)[0])
        self.assertTrue(self.verify(self.signed())[0])
        self.assertEqual(len(self.gateway.used_nonces), 2)
        self.assertFalse(self.verify(first)[0])

        later = datetime.now(timezone.utc) + timedelta(seconds=60)
        with patch("security_hub.clearance.core_gateway.datetime", wraps=datetime) as clock:
            clock.now.return_value = later
            self.assertFalse(self.verify(first)[0])
            self.assertTrue(self.verify(self.signed(timestamp=later.isoformat()))[0])
        self.assertEqual(len(self.gateway.used_nonces), 1)

    def test_a_removed_device_loses_access_and_cannot_replay(self) -> None:
        used, unused = self.signed(), self.signed()
        self.assertTrue(self.verify(used)[0])
        self.assertTrue(self.gateway.revoke_device("gNB-test"))
        self.assertFalse(self.gateway.revoke_device("gNB-test"))
        self.assertIn("Unregistered", self.verify(unused)[1])
        self.gateway.register_device_public_key(
            "gNB-test", self.agent.public_key_pem, allowed_slices=["eMBB-AI-01"]
        )
        self.assertIn("nonce", self.verify(used)[1])

    def test_unsafe_registrations_are_refused(self) -> None:
        def pem(key) -> bytes:
            return key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )

        good = self.agent.public_key_pem
        for device, key, slices in list[Any]([
            ("gNB-test", pem(ec.generate_private_key(ec.SECP256R1())), ["s"]),
            ("new", pem(ec.generate_private_key(ec.SECP384R1())), ["s"]),
            ("new", pem(rsa.generate_private_key(65537, 2048)), ["s"]),
            ("new", b"not a key", ["s"]),
            ("new", good, []), ("new", good, "s"), ("new", good, [" "]),
            (" ", good, ["s"]), (None, good, ["s"]),
        ]):
            with self.subTest(device=device, slices=slices):
                with self.assertRaises(ValueError):
                    self.gateway.register_device_public_key(device, key, slices)
        self.assertTrue(self.verify(self.signed())[0])  # The first key still works

    def test_settings_cannot_switch_the_checks_off(self) -> None:
        for settings in list[Any]([
            {"min_required_trust": math.nan}, {"min_required_trust": 0},
            {"min_required_trust": -1}, {"min_required_trust": True},
            {"max_token_age_sec": math.inf}, {"max_token_age_sec": 0},
        ]):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                FiveGCoreAIDomainGateway(**settings)
        with self.assertRaises(ValueError):
            RANSecurityAIAgent("d", trust_threshold=math.nan)

    def test_missing_or_extra_metrics_get_no_trust(self) -> None:
        self.train()
        baseline = self.agent.baseline
        sample = normal(self.rng)
        partial = {name: sample[name] for name in list(sample)[:-1]}
        for features in ({}, partial, {**sample, "new": 0.0}, {**sample, "sinr_db": "20"}):
            with self.subTest(features=sorted(features)):
                self.assertEqual(baseline.trust_score(features), 0.0)
                self.assertFalse(baseline.learn(features))
        self.assertFalse(BehavioralBaseline().learn({}))

    def test_deeply_nested_tokens_are_rejected(self) -> None:
        nested: list = []
        for _ in range(100_000):
            nested = [nested]
        token = self.signed()
        token["payload"]["extra"] = nested
        self.assertFalse(self.verify(token)[0])

    def test_simultaneous_copies_of_a_token_pass_once(self) -> None:
        token, results, barrier = self.signed(), [], threading.Barrier(16)

        def send() -> None:
            barrier.wait()
            results.append(self.verify(token)[0])

        threads = [threading.Thread(target=send) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(results), 1)
