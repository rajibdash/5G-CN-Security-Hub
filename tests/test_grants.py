#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for short-lived agent grants.
"""

import importlib.util
import json
import math
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import TestCase

from security_hub.agents import GovernanceAgent, GrantAuthority, GrantError
from security_hub.agents.revocations import SharedRevocations
from security_hub.keys import PrivateKey, SharedKey

KEY = b"k" * 32


# TODO: N7 - Test key rotation and a managed issuer.
# TODO: N8 - Test that a revocation reaches another host in time.
class GrantTests(TestCase):
    def setUp(self) -> None:
        self.now = 1_000.0
        self.authority = GrantAuthority("lab", KEY, clock=lambda: self.now)

    def issue(self, **changes) -> str:
        return self.authority.issue(**{
            "subject": "a", "audience": "hub", "capabilities": ["read", "list"],
            "targets": ["amf", "smf"], **changes,
        })

    def test_a_grant_becomes_a_verified_principal(self) -> None:
        principal = self.authority.verify(self.issue(), "hub")
        governance = GovernanceAgent({"lab"}, {"read"})
        self.assertEqual(
            governance.authorize(principal, "read", "amf").reason, "policy_allow"
        )

    def test_forged_misdirected_and_expired_grants_are_refused(self) -> None:
        grant = self.issue()
        body, mac = grant.split(".")
        other = GrantAuthority("other", KEY, clock=lambda: self.now)
        for bad in (
            None, 5, "", ".", "é.é", body, f"{body[:-2]}00.{mac}", f"00{grant}",
            GrantAuthority("lab", b"z" * 32, clock=lambda: self.now).issue(
                subject="a", audience="hub", capabilities=["read"], targets=["amf"]
            ),
        ):
            with self.subTest(bad=str(bad)[:20]):
                with self.assertRaisesRegex(GrantError, "not authentic"):
                    self.authority.verify(bad, "hub")
        with self.assertRaisesRegex(GrantError, "another service"):
            self.authority.verify(grant, "elsewhere")
        with self.assertRaisesRegex(GrantError, "another issuer"):
            other.verify(grant, "hub")
        # At a service whose clock is behind the issuer's, and exactly at expiry
        for moment in (999.0, 1_060.0):
            service = GrantAuthority("lab", KEY, clock=lambda: moment)
            with self.assertRaisesRegex(GrantError, "not valid at this time"):
                service.verify(grant, "hub")

    def test_delegation_can_only_narrow(self) -> None:
        parent = self.issue(lifetime_s=30)

        def delegate(capabilities, targets):
            return self.authority.delegate(
                parent, subject="b", audience="hub",
                capabilities=capabilities, targets=targets,
            )

        for capabilities, targets in ((["read", "write"], ["amf"]), (["read"], ["upf"])):
            with self.assertRaisesRegex(GrantError, "broader"):
                delegate(capabilities, targets)
        child = delegate(["read"], ["amf"])
        self.assertEqual(
            self.authority.verify(child, "hub").targets, frozenset({"amf"})
        )
        self.now += 30  # The child cannot outlive its parent
        with self.assertRaises(GrantError):
            self.authority.verify(child, "hub")

    def test_a_service_with_the_public_key_cannot_create_grants(self) -> None:
        if importlib.util.find_spec("cryptography") is None:
            self.skipTest("requires the optional clearance extra")
        private = PrivateKey()
        issuer = GrantAuthority("lab", private, clock=lambda: self.now)
        service = GrantAuthority("lab", private.public, clock=lambda: self.now)
        request = {
            "subject": "a", "audience": "hub", "capabilities": ["read"], "targets": ["amf"],
        }
        grant = issuer.issue(**request)
        self.assertEqual(service.verify(grant, "hub").identity, "a")
        body, seal = grant.split(".")
        for forged in (f"{body}.{seal.upper()}", f"{body}.{'0' * 128}", f"{body}.x", body):
            with self.subTest(forged=forged[-9:]), self.assertRaises(GrantError):
                service.verify(forged, "hub")
        with self.assertRaisesRegex(ValueError, "only check"):
            service.issue(**request)
        with self.assertRaisesRegex(ValueError, "only check"):
            service.delegate(grant, **request)
        # Knowing the public key does not help with a shared-key grant either
        fake = GrantAuthority("lab", private.raw, clock=lambda: self.now).issue(**request)
        with self.assertRaises(GrantError):
            service.verify(fake, "hub")

    def test_a_seal_works_for_one_purpose(self) -> None:
        key = SharedKey(KEY)
        self.assertTrue(key.check("a", "text", key.seal("a", "text")))
        self.assertFalse(key.check("b", "text", key.seal("a", "text")))
        with self.assertRaisesRegex(ValueError, "32 bytes"):
            SharedKey(b"short")

    def test_a_revocation_reaches_another_process(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "revoked # 1.db"
            first, second = (
                GrantAuthority(
                    "lab", KEY, clock=lambda: self.now, revocations=SharedRevocations(path)
                )
                for _ in range(2)
            )
            request = {
                "subject": "a", "audience": "hub", "capabilities": ["read"],
                "targets": ["amf"],
            }
            grant, other = first.issue(**request), first.issue(**request)
            child = first.delegate(grant, **request)
            second.verify(child, "hub")
            grant_id = json.loads(bytes.fromhex(grant.split(".")[0]))["id"]
            code = (
                "import sys; from security_hub.agents.revocations import SharedRevocations;"
                "SharedRevocations(sys.argv[1]).add(sys.argv[2], 9e9, 0)"
            )
            subprocess.run([sys.executable, "-c", code, str(path), grant_id], check=True)
            for authority in (first, second):
                with self.assertRaisesRegex(GrantError, "revoked"):
                    authority.verify(child, "hub")
                authority.verify(other, "hub")
            # A missing or damaged file means no access, not an empty list
            path.write_bytes(b"damaged" * 200)
            with self.assertRaises(OSError):
                first.verify(other, "hub")
            path.unlink()
            with self.assertRaises(OSError):
                first.verify(other, "hub")

    def test_a_faulty_clock_does_not_restore_a_revoked_grant(self) -> None:
        start, grant = self.now, self.issue()
        self.authority.revoke(grant)
        other = self.issue()
        self.now = math.nan
        for action in (self.issue, lambda: self.authority.revoke(other)):
            with self.assertRaisesRegex(GrantError, "clock"):
                action()
        self.now = start + 10_000
        self.authority.revoke(self.issue())
        self.now = start
        for old in (grant, other):
            with self.assertRaises(GrantError):
                self.authority.verify(old, "hub")

    def test_delegation_has_a_depth_limit(self) -> None:
        grant = self.issue()
        for _ in range(4):
            grant = self.authority.delegate(
                grant, subject="b", audience="hub", capabilities=["read"], targets=["amf"]
            )
        with self.assertRaisesRegex(GrantError, "at most"):
            self.authority.delegate(
                grant, subject="b", audience="hub", capabilities=["read"], targets=["amf"]
            )

    def test_revocation_reaches_every_descendant(self) -> None:
        chain = [self.issue()]
        for name in ("b", "c"):
            chain.append(self.authority.delegate(
                chain[-1], subject=name, audience="hub",
                capabilities=["read"], targets=["amf"],
            ))
        self.authority.revoke(chain[1])
        self.authority.verify(chain[0], "hub")
        for grant in chain[1:]:
            with self.assertRaisesRegex(GrantError, "revoked"):
                self.authority.verify(grant, "hub")

    def test_invalid_requests_and_settings_are_refused(self) -> None:
        for change in (
            {"lifetime_s": 0}, {"lifetime_s": 301}, {"lifetime_s": math.nan},
            {"capabilities": "read"}, {"capabilities": []}, {"targets": [" "]},
            {"subject": ""}, {"audience": " "}, {"subject": 5}, {"capabilities": [5]},
            {"lifetime_s": True}, {"subject": "a\n"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.issue(**change)
        with self.assertRaisesRegex(ValueError, "32 bytes"):
            GrantAuthority("lab", b"short")
