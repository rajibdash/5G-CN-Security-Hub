#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for short-lived agent grants.
"""

import math
from unittest import TestCase

from security_hub.agents import GovernanceAgent, GrantAuthority, GrantError

KEY = b"k" * 32


# TODO: N7 - Test that a service which can verify a grant cannot create one.
# TODO: N8 - Test that a revocation reaches a second process in time.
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
