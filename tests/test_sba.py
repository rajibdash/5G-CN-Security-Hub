#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the lab model of zero trust between network functions.
"""

import importlib.util
import json
import math
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from unittest import TestCase, skipUnless
from unittest.mock import patch

from security_hub.hub import (
    AuditLog,
    CallerCheck,
    LabNrf,
    LabProducer,
    LabScp,
    LabSepp,
    NfIdentity,
    NfProfile,
    NfTrustController,
    NfTrustPolicy,
    SbaError,
    SignalingBaseline,
    SignalingWatch,
    verify_audit_log,
)
from security_hub.hub.sba import _TOKEN, NfAction, _seal, sign_assertion
from security_hub.hub.sba_proxy import SignalingReport
from security_hub.hub.segment_filter import SegmentFilter
from security_hub.keys import PrivateKey, SharedKey

HOME, VISITED = "001-01", "002-02"
AMF = NfIdentity("amf-1", "AMF", HOME)
AMF_2 = NfIdentity("amf-2", "AMF", HOME)
SMF = NfIdentity("smf-1", "SMF", HOME)
UDM = NfIdentity("udm-1", "UDM", HOME)
UDM_2 = NfIdentity("udm-2", "UDM", HOME)
SCP = NfIdentity("scp-1", "SCP", HOME)
SEPP = NfIdentity("sepp-1", "SEPP", HOME)
REMOTE_AMF = NfIdentity("amf-v", "AMF", VISITED)
SDM, UECM = "nudm-sdm", "nudm-uecm"
BOTH = frozenset({"ps", "iot"})
PS = frozenset({"ps"})
UDM_PROFILE = NfProfile(
    UDM, BOTH, {SDM: frozenset({"AMF", "SMF"}), UECM: frozenset({"AMF"})}, frozenset({VISITED})
)
KEY, AMF_KEY, SMF_KEY = (SharedKey(letter * 32) for letter in (b"n", b"a", b"s"))


class SbaTestCase(TestCase):
    """One home network with two AMFs, one SMF, two UDMs, and a proxy."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "audit.jsonl"
        self.audit = AuditLog(self.path, b"k" * 32)
        self.now = 1_000.0
        self.certificates = {"amf-1": (AMF, AMF_KEY), "smf-1": (SMF, SMF_KEY)}
        self.nrf = LabNrf(
            NfIdentity("nrf-1", "NRF", HOME), KEY, self.audit,
            [
                NfProfile(AMF, BOTH), NfProfile(AMF_2, PS), NfProfile(SMF, PS),
                NfProfile(SCP, BOTH), UDM_PROFILE,
                NfProfile(UDM_2, PS, UDM_PROFILE.services),
            ],
            callers=self.callers("NRF"), clock=self.clock,
        )
        for item in (AMF, AMF_2, SMF, UDM, UDM_2, SCP):
            self.nrf.register(item)
        self.udm = self.producer()

    def clock(self) -> float:
        return self.now

    def callers(self, own_type: str) -> CallerCheck:
        return CallerCheck(own_type, proxies={"scp-1"}, certificates=self.certificates)

    def producer(self, profile: NfProfile = UDM_PROFILE, **changes: Any) -> LabProducer:
        return LabProducer(profile, "nrf-1", KEY, self.audit, **{
            "callers": self.callers("UDM"), "sepps": {"sepp-1"}, "clock": self.clock, **changes,
        })

    def refused(self, reason: str, call, *arguments: Any, **options: Any) -> None:
        """The call must fail for this reason, and the audit log must say so."""
        with self.assertRaises(SbaError) as caught:
            call(*arguments, **options)
        self.assertEqual(str(caught.exception), reason)
        last = list(self.audit.records())[-1]
        self.assertEqual((last["outcome"], last["reason"]), ("deny", reason))

    def assertion(self, *audience: str, key=AMF_KEY, who=AMF, **options: Any) -> str:
        return sign_assertion(key, who, audience, clock=self.clock, **options)


# TODO: N16 - Test against a real NRF and a real network function.
class TokenTests(SbaTestCase):
    def test_a_function_reaches_only_its_service_slice_and_time(self) -> None:
        self.assertEqual(self.nrf.discover(AMF, "UDM", SDM, "ps"), ("udm-1", "udm-2"))
        self.assertEqual(self.nrf.discover(AMF, "UDM", SDM, "iot"), ("udm-1",))
        token = self.nrf.request_token(AMF, "UDM", SDM, "ps")
        self.assertEqual(self.udm.handle(AMF, token, SDM, "ps"), "amf-1")
        self.refused("service_not_allowed", self.udm.handle, AMF, token, UECM, "ps")
        self.refused("slice_not_allowed", self.udm.handle, AMF, token, SDM, "iot")
        self.now += 120
        self.refused("token_expired", self.udm.handle, AMF, token, SDM, "ps")
        self.now -= 60  # A clock set back must not revive it
        self.refused("token_expired", self.udm.handle, AMF, token, SDM, "ps")
        self.assertEqual(verify_audit_log(self.path, b"k" * 32)[0], self.audit.count)

    def test_the_nrf_gives_nothing_beyond_the_operators_profile(self) -> None:
        ask = self.nrf.request_token
        self.refused("no_authorized_producer", ask, SMF, "UDM", UECM, "ps")
        self.refused("slice_not_allowed", ask, SMF, "UDM", SDM, "iot")
        self.refused("no_authorized_producer", ask, AMF, "PCF", "npcf", "ps")
        self.refused("no_authorized_producer", self.nrf.discover, SMF, "UDM", UECM, "ps")
        stranger = NfIdentity("amf-9", "AMF", HOME)
        for claimed in (stranger, NfIdentity("smf-1", "AMF", HOME)):
            for call in (
                lambda: self.nrf.register(claimed), lambda: ask(claimed, "UDM", SDM, "ps"),
            ):
                self.refused("function_not_enrolled", call)

    def test_a_function_must_register_before_it_gets_a_token(self) -> None:
        nrf = LabNrf(self.nrf.identity, KEY, self.audit, [NfProfile(AMF, PS), UDM_PROFILE])
        self.refused("function_not_registered", nrf.request_token, AMF, "UDM", SDM, "ps")
        nrf.register(AMF)
        self.refused("no_authorized_producer", nrf.request_token, AMF, "UDM", SDM, "ps")

    def test_a_stolen_token_is_useless_to_another_function(self) -> None:
        token = self.nrf.request_token(AMF, "UDM", SDM, "ps")
        self.refused("token_of_another_function", self.udm.handle, AMF_2, token, SDM, "ps")
        self.refused("token_of_another_function", self.udm.handle, SMF, token, SDM, "ps")

    def test_forged_and_misdirected_tokens_are_refused(self) -> None:
        good = {
            "issuer": "nrf-1", "subject": "amf-1", "audience": "UDM", "scope": SDM,
            "slices": ["ps"], "issued_at": self.now, "expires_at": self.now + 60,
            "consumer_plmn": HOME, "producer_plmn": HOME,
        }
        self.assertEqual(self.udm.handle(AMF, _seal(KEY, _TOKEN, good), SDM, "ps"), "amf-1")
        for changes, reason in list[Any]([
            ({"issuer": "nrf-2"}, "token_from_another_issuer"),
            ({"audience": "SMF"}, "token_for_another_audience"),
            ({"audience": "udm-2"}, "token_for_another_audience"),
            ({"producer_plmn": VISITED}, "token_for_another_network"),
            ({"consumer_plmn": VISITED}, "token_of_another_function"),
            ({"expires_at": None}, "token_time_not_valid"),
            ({"issued_at": self.now + 1}, "token_time_not_valid"),
            ({"expires_at": self.now + 301}, "token_lasts_too_long"),
            ({"extra": 1}, "token_not_authentic"),
        ]):
            with self.subTest(changes=changes):
                token = _seal(KEY, _TOKEN, {**good, **changes})
                self.refused(reason, self.udm.handle, AMF, token, SDM, "ps")
        # An assertion is sealed for another purpose, so it never passes as a token
        for bad in list[Any]([
            None, 5, "", ".", "é.é", _seal(AMF_KEY, _TOKEN, good), self.assertion("UDM"),
            _seal(KEY, "security-hub-grant-v1", good),
        ]):
            with self.subTest(bad=str(bad)[:20]):
                self.refused("token_not_authentic", self.udm.handle, AMF, bad, SDM, "ps")

    def test_a_token_can_name_one_producer(self) -> None:
        claims = {
            "issuer": "nrf-1", "subject": "amf-1", "audience": "udm-1", "scope": SDM,
            "slices": ["ps"], "issued_at": self.now, "expires_at": self.now + 60,
            "consumer_plmn": HOME, "producer_plmn": HOME,
        }
        token = _seal(KEY, _TOKEN, claims)
        self.assertEqual(self.udm.handle(AMF, token, SDM, "ps"), "amf-1")

    def test_the_producer_does_not_rely_on_the_nrf_alone(self) -> None:
        """A valid token for a type that the producer does not serve is refused."""
        token = _seal(KEY, _TOKEN, {
            "issuer": "nrf-1", "subject": "smf-1", "audience": "UDM", "scope": UECM,
            "slices": ["ps"], "issued_at": self.now, "expires_at": self.now + 60,
            "consumer_plmn": HOME, "producer_plmn": HOME,
        })
        self.refused("consumer_type_not_allowed", self.udm.handle, SMF, token, UECM, "ps")

    def test_nothing_is_allowed_without_an_audit_record(self) -> None:
        token = self.nrf.request_token(AMF, "UDM", SDM, "ps")
        with self.path.open("a") as stream:
            stream.write("changed\n")
        for call in (
            lambda: self.nrf.request_token(AMF, "UDM", SDM, "ps"),
            lambda: self.udm.handle(AMF, token, SDM, "ps"),
        ):
            with self.assertRaises(OSError):
                call()

    def test_wrong_settings_are_refused(self) -> None:
        identity = self.nrf.identity
        for profiles, lifetime in list[Any]([
            ([], 0), ([], math.nan), ([UDM_PROFILE, UDM_PROFILE], 60),
            ([NfProfile(REMOTE_AMF, PS)], 60),
        ]):
            with self.assertRaises(ValueError):
                LabNrf(identity, KEY, self.audit, profiles, token_lifetime_s=lifetime)
        for arguments in list[Any]([
            (AMF, "ps"), (AMF, frozenset()), (AMF, PS, {SDM: "AMF"}), (AMF, PS, {"": PS}),
        ]):
            with self.assertRaises(ValueError):
                NfProfile(*arguments)
        with self.assertRaises(ValueError):
            NfIdentity("", "AMF", HOME)
        with self.assertRaises(ValueError):
            sign_assertion(AMF_KEY, AMF, "UDM")
        self.now = math.nan
        self.refused("clock_not_valid", self.nrf.request_token, AMF, "UDM", SDM, "ps")

    @skipUnless(importlib.util.find_spec("cryptography"), "requires the clearance extra")
    def test_a_producer_with_the_public_key_cannot_issue_tokens(self) -> None:
        key = PrivateKey()
        nrf = LabNrf(
            self.nrf.identity, key, self.audit, [NfProfile(AMF, PS), UDM_PROFILE],
            clock=self.clock,
        )
        nrf.register(AMF)
        nrf.register(UDM)
        token = nrf.request_token(AMF, "UDM", SDM, "ps")
        udm = LabProducer(UDM_PROFILE, "nrf-1", key.public, self.audit, clock=self.clock)
        self.assertEqual(udm.handle(AMF, token, SDM, "ps"), "amf-1")
        with self.assertRaises(ValueError):
            _seal(key.public, _TOKEN, {})


class ProxyTests(SbaTestCase):
    def test_a_proxy_needs_the_consumers_own_assertion(self) -> None:
        proof = self.assertion("NRF", "UDM")
        token = self.nrf.request_token(SCP, "UDM", SDM, "ps", assertion=proof)
        self.assertEqual(self.udm.handle(SCP, token, SDM, "ps", assertion=proof), "amf-1")
        self.refused("assertion_missing", self.nrf.request_token, SCP, "UDM", SDM, "ps")
        self.refused("assertion_missing", self.udm.handle, SCP, token, SDM, "ps")

    def test_wrong_assertions_are_refused(self) -> None:
        token = self.nrf.request_token(AMF, "UDM", SDM, "ps")
        for proof, reason in list[Any]([
            (self.assertion("NRF"), "assertion_for_another_audience"),
            (self.assertion("UDM", key=SMF_KEY), "assertion_for_another_function"),
            (self.assertion("UDM", key=SMF_KEY, who=SMF), "token_of_another_function"),
            (self.assertion("UDM", key=SharedKey(b"x" * 32)), "assertion_not_authentic"),
            (self.assertion("UDM", lifetime_s=11), "assertion_lasts_too_long"),
            (self.assertion("UDM", lifetime_s=0), "assertion_expired"),
            (token, "assertion_not_authentic"),
            (5, "assertion_not_authentic"),
        ]):
            with self.subTest(reason=reason):
                self.refused(reason, self.udm.handle, SCP, token, SDM, "ps", assertion=proof)
        self.refused(
            "proxy_not_trusted", self.udm.handle, SMF, token, SDM, "ps",
            assertion=self.assertion("UDM"),
        )

    def test_known_gap_a_proxy_can_reuse_an_assertion_until_it_ends(self) -> None:
        """The assertion does not cover the request (TS 33.501 clause 13.3.8.1)."""
        proof = self.assertion("NRF", "UDM")
        token = self.nrf.request_token(SCP, "UDM", UECM, "ps", assertion=proof)
        self.assertEqual(self.udm.handle(SCP, token, UECM, "ps", assertion=proof), "amf-1")
        self.now += 5
        self.refused(
            "assertion_expired", self.udm.handle, SCP, token, UECM, "ps", assertion=proof
        )


class RoamingTests(SbaTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.visited = LabNrf(
            NfIdentity("nrf-v", "NRF", VISITED), SharedKey(b"v" * 32), self.audit,
            [NfProfile(REMOTE_AMF, BOTH)], clock=self.clock,
        )
        self.visited.register(REMOTE_AMF)
        self.visited.connect(self.nrf)
        self.sepp = LabSepp(SEPP, self.audit, {VISITED})

    def test_a_partner_reaches_a_producer_only_through_the_edge(self) -> None:
        token = self.visited.request_token(REMOTE_AMF, "UDM", SDM, "ps", plmn=HOME)
        forward = self.sepp.forward
        self.assertEqual(forward(VISITED, VISITED, self.udm, token, SDM, "ps"), "amf-v")
        self.refused(
            "network_does_not_match", forward, VISITED, HOME, self.udm, token, SDM, "ps"
        )
        self.refused(
            "no_roaming_partner", forward, "003-03", "003-03", self.udm, token, SDM, "ps"
        )
        local = self.nrf.request_token(AMF, "UDM", SDM, "ps")
        for bad in list[Any]([local, "", "5b5d.x", None]):
            self.refused(
                "token_of_another_network", forward, VISITED, VISITED, self.udm, bad, SDM, "ps"
            )
        # The edge proxy cannot use a token from its own network either
        self.refused("network_not_allowed", self.udm.handle, SEPP, local, SDM, "ps")

    def test_the_home_network_decides_what_a_partner_may_use(self) -> None:
        ask = self.visited.request_token
        self.refused("no_roaming_partner", ask, REMOTE_AMF, "UDM", SDM, "ps", plmn="003-03")
        self.refused(
            "network_does_not_match", self.nrf.request_token_for_partner,
            VISITED, AMF, "UDM", SDM, "ps",
        )
        self.nrf.isolate("udm-1")  # The other UDM does not serve partners
        self.refused("no_authorized_producer", ask, REMOTE_AMF, "UDM", SDM, "ps", plmn=HOME)


class IsolationTests(SbaTestCase):
    def controller(self, *types: str) -> NfTrustController:
        return NfTrustController(
            self.nrf, self.audit, NfTrustPolicy(automatic_types=frozenset(types))
        )

    def test_an_isolated_function_is_cut_off_in_both_directions(self) -> None:
        self.nrf.subscribe(self.udm.isolation_changed)
        token = self.nrf.request_token(AMF, "UDM", SDM, "ps")
        self.assertIn(("amf-1", "udm-1"), self.nrf.segments())
        self.controller().isolate("amf-1", "alice")
        self.refused("function_isolated", self.udm.handle, AMF, token, SDM, "ps")
        for call in (
            lambda: self.nrf.request_token(AMF, "UDM", SDM, "ps"),
            lambda: self.nrf.discover(AMF, "UDM", SDM, "ps"),
            lambda: self.nrf.register(AMF),
            lambda: self.nrf.request_token(
                SCP, "UDM", SDM, "ps", assertion=self.assertion("NRF")
            ),
        ):
            self.refused("function_isolated", call)
        self.assertNotIn("amf-1", {name for pair in self.nrf.segments() for name in pair})
        self.assertIn(("amf-2", "udm-1"), self.nrf.segments())
        self.controller().isolate("udm-1", "alice")
        self.assertEqual(self.nrf.discover(AMF_2, "UDM", SDM, "ps"), ("udm-2",))

    def test_without_a_notice_access_ends_with_the_token(self) -> None:
        token = self.nrf.request_token(AMF, "UDM", SDM, "ps")
        self.nrf.isolate("amf-1")
        self.now += 119
        self.assertEqual(self.udm.handle(AMF, token, SDM, "ps"), "amf-1")
        self.now += 1
        self.refused("token_expired", self.udm.handle, AMF, token, SDM, "ps")

    def test_a_producer_that_starts_later_learns_what_is_isolated(self) -> None:
        token = self.nrf.request_token(AMF, "UDM", SDM, "ps")
        self.nrf.isolate("amf-1")
        self.nrf.subscribe(self.udm.isolation_changed)
        self.refused("function_isolated", self.udm.handle, AMF, token, SDM, "ps")

    def test_only_an_operator_ends_an_isolation(self) -> None:
        self.nrf.subscribe(self.udm.isolation_changed)
        hub = self.controller("AMF")
        self.assertEqual(hub.report(AMF, 0.5, 0.9), NfAction.REVIEW)
        self.assertEqual(hub.report(AMF, 0.5, 0.9), NfAction.ISOLATE)
        self.assertEqual(hub.report(AMF, 1.0, 0.0), NfAction.KEEP)
        self.refused("function_isolated", self.nrf.register, AMF)
        with self.assertRaises(ValueError):
            hub.release("amf-1", "")
        hub.release("amf-1", "alice")
        last = list(self.audit.records())[-1]
        self.assertEqual((last["subject"], last["reason"]), ("alice", "operator_release"))
        self.refused("function_not_registered", self.nrf.request_token, AMF, "UDM", SDM, "ps")
        self.nrf.register(AMF)
        token = self.nrf.request_token(AMF, "UDM", SDM, "ps")
        self.assertEqual(self.udm.handle(AMF, token, SDM, "ps"), "amf-1")

    def test_the_hub_acts_alone_only_where_the_operator_allows_it(self) -> None:
        hub = self.controller()
        for _ in range(5):
            self.assertEqual(hub.report(AMF, 0.1, 0.9), NfAction.REVIEW)
        self.nrf.request_token(AMF, "UDM", SDM, "ps")
        hub = self.controller("AMF", "SMF")
        for trust, risk, expected, reason in list[Any]([
            (0.71, 0.1, NfAction.REVIEW, "waiting_for_confirmation"),
            (0.95, 0.1, NfAction.KEEP, "policy_allow"),
            (0.71, 0.1, NfAction.REVIEW, "waiting_for_confirmation"),
            (0.89, 0.1, NfAction.REVIEW, "trust_low"),
            (0.95, 0.31, NfAction.REVIEW, "risk_high"),
            (math.nan, 0.1, NfAction.REVIEW, "scores_not_valid"),
            (0.71, 1.1, NfAction.REVIEW, "scores_not_valid"),
            (0.71, 0.1, NfAction.REVIEW, "waiting_for_confirmation"),
            (0.71, 0.1, NfAction.ISOLATE, "trust_lost"),
        ]):
            self.assertEqual(hub.report(AMF, trust, risk), expected)
            self.assertEqual(list(self.audit.records())[-1]["reason"], reason)

    def test_the_last_function_of_a_type_needs_an_operator(self) -> None:
        hub = self.controller("SMF")
        hub.report(SMF, 0.1, 0.9)
        self.assertEqual(hub.report(SMF, 0.1, 0.9), NfAction.REVIEW)
        self.assertEqual(
            list(self.audit.records())[-1]["reason"], "last_function_of_its_type"
        )
        self.nrf.request_token(SMF, "UDM", SDM, "ps")
        hub.isolate("smf-1", "alice")
        self.refused("function_isolated", self.nrf.request_token, SMF, "UDM", SDM, "ps")
        self.assertTrue(self.nrf.isolate("smf-1"))
        with self.assertRaises(ValueError):
            hub.isolate("unknown", "alice")

    def test_a_failing_log_does_not_keep_access_open(self) -> None:
        with self.path.open("a") as stream:
            stream.write("changed\n")
        with self.assertRaises(OSError):
            self.controller().isolate("amf-1", "alice")
        self.assertNotIn("amf-1", {name for pair in self.nrf.segments() for name in pair})

    def test_segments_follow_services_and_slices(self) -> None:
        self.assertEqual(self.nrf.segments(), {
            (consumer, producer)
            for consumer in ("amf-1", "amf-2", "smf-1")
            for producer in ("udm-1", "udm-2")
        })

    def test_wrong_limits_are_refused(self) -> None:
        for changes in list[Any]([
            {"isolate_below_trust": 0.95}, {"maximum_risk": math.nan}, {"reports_needed": 0},
            {"reports_needed": True}, {"automatic_types": "AMF"},
        ]):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                NfTrustPolicy(**changes)


class WatchTests(SbaTestCase):
    """The proxy counts, the Hub judges, and the NRF, producer, and proxy enforce."""

    def setUp(self) -> None:
        super().setUp()
        self.nrf.subscribe(self.udm.isolation_changed)
        hub = NfTrustController(
            self.nrf, self.audit, NfTrustPolicy(automatic_types=frozenset({"AMF"}))
        )
        # Even windows of 10 requests: the limit is 10 + 3.5 * sqrt(10) = 21.07
        baseline = SignalingBaseline.learn([10] * 20, [0] * 20, {("UDM", SDM)})
        self.watch = SignalingWatch({"AMF": baseline})
        self.scp = LabScp(SCP, self.watch, hub.report)
        self.nrf.subscribe(self.scp.isolation_changed)
        self.token = self.nrf.request_token(AMF, "UDM", SDM, "ps")
        self.proof = self.assertion("UDM")

    def send(self, count: int = 1, service: str = SDM) -> None:
        for _ in range(count):
            self.scp.forward(AMF, self.udm, self.token, service, "ps", self.proof)

    def window(self) -> tuple[str, tuple[str, ...]]:
        action, reasons = self.scp.finish_window()["amf-1"]
        return action.value, reasons

    def probe(self, count: int) -> None:
        """Ask for a service that the token does not cover."""
        for _ in range(count):
            with self.assertRaisesRegex(SbaError, "service_not_allowed"):
                self.send(service=UECM)

    def test_many_requests_alone_never_isolate(self) -> None:
        """A harmless wave of registrations looks the same as an attack."""
        self.send(21)
        self.assertEqual(self.window(), ("keep", ()))
        for count in (22, 60, 60, 60):
            self.send(count)
            self.assertEqual(self.window(), ("review", ("request_rate",)))
        self.send()

    def test_forbidden_attempts_lead_to_an_isolation_everywhere(self) -> None:
        for expected in ("review", "isolate"):
            self.probe(6)
            self.assertEqual(self.window(), (expected, ("refusals", "unknown_operation")))
        with self.assertRaisesRegex(SbaError, "function_isolated"):
            self.send()
        self.refused("function_isolated", self.udm.handle, AMF, self.token, SDM, "ps")
        self.refused("function_isolated", self.nrf.request_token, AMF, "UDM", SDM, "ps")

    def test_a_normal_window_ends_a_row_of_bad_ones(self) -> None:
        for probes, expected in ((6, "review"), (0, "keep"), (6, "review")):
            self.send(10)
            self.probe(probes)
            self.assertEqual(self.window()[0], expected)

    def test_a_new_operation_is_reviewed(self) -> None:
        self.token = self.nrf.request_token(AMF, "UDM", UECM, "ps")
        self.send(service=UECM)  # Allowed, but never seen in training
        self.assertEqual(self.window(), ("review", ("unknown_operation",)))

    def test_known_gap_quiet_misuse_looks_normal(self) -> None:
        for _ in range(10):
            self.send(10)
            self.assertEqual(self.window(), ("keep", ()))

    def test_the_proxy_does_not_replace_the_consumers_proof(self) -> None:
        with self.assertRaisesRegex(SbaError, "assertion_missing"):
            self.scp.forward(AMF, self.udm, self.token, SDM, "ps", None)
        with self.assertRaisesRegex(SbaError, "assertion_of_another_function"):
            self.scp.forward(SMF, self.udm, self.token, SDM, "ps", self.proof)
        with self.assertRaisesRegex(SbaError, "assertion_of_another_function"):
            self.scp.forward(AMF, self.udm, self.token, SDM, "ps", "not an assertion")
        with self.assertRaisesRegex(SbaError, "token_of_another_function"):
            self.scp.forward(
                SMF, self.udm, self.token, SDM, "ps",
                self.assertion("UDM", key=SMF_KEY, who=SMF),
            )

    def test_a_type_without_a_baseline_is_reviewed(self) -> None:
        self.watch.observe(SMF, ("UDM", SDM), False)
        self.assertEqual(
            self.watch.finish_window(), (SignalingReport(SMF, 0.80, ("no_baseline",)),)
        )
        self.assertEqual(self.watch.finish_window(), ())

    def test_the_baseline_needs_enough_valid_windows(self) -> None:
        good = [10] * 20
        for requests, refusals, threshold in list[Any]([
            (good[1:], good, 3.5), (good, good[1:], 3.5), ([*good, -1], good, 3.5),
            ([*good, 1.5], good, 3.5), (good, good, 0), (good, good, math.nan),
        ]):
            with self.assertRaises(ValueError):
                SignalingBaseline.learn(requests, refusals, (), threshold)


class FakeKernel:
    """Answers like bpftool and keeps the map in memory."""

    def __init__(self) -> None:
        self.pairs: set[str] = set()
        self.commands: list[str] = []
        self.broken = False

    def __call__(self, command: list[str], **_options: Any) -> Any:
        if self.broken:
            raise subprocess.CalledProcessError(1, command)
        action, rest = command[3], command[6:]
        self.commands.append(action)
        if action == "dump":
            entries = [{"key": [f"0x{x}" for x in key.split()]} for key in self.pairs]
            return subprocess.CompletedProcess(command, 0, json.dumps(entries).encode())
        key = " ".join(rest[2:14])
        (self.pairs.add if action == "update" else self.pairs.discard)(key)
        return subprocess.CompletedProcess(command, 0, b"")


class SegmentFilterTests(SbaTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.kernel = FakeKernel()
        patcher = patch("security_hub.hub.socket_filter.subprocess.run", self.kernel)
        patcher.start()
        self.addCleanup(patcher.stop)
        names = ("amf-1", "amf-2", "smf-1", "udm-1", "udm-2")
        self.addresses = {name: (f"10.0.0.{n}", 8443) for n, name in enumerate(names, 1)}
        self.filter = SegmentFilter("/maps", self.nrf.segments, self.addresses)

    def test_the_kernel_list_follows_the_nrf(self) -> None:
        self.kernel.pairs.add("01 01 01 01 02 02 02 02 00 01 00 00")  # Left by an earlier run
        self.filter.sync()
        self.assertEqual(len(self.kernel.pairs), 6)
        # 10.0.0.1 to 10.0.0.4, port 8443
        first = "0a 00 00 01 0a 00 00 04 20 fb 00 00"
        self.assertIn(first, self.kernel.pairs)
        self.assertEqual(self.kernel.commands[1], "delete")
        self.nrf.subscribe(self.filter.isolation_changed)
        self.nrf.isolate("amf-1")
        self.assertEqual(len(self.kernel.pairs), 4)
        self.assertNotIn(first, self.kernel.pairs)
        self.nrf.release("amf-1")
        self.assertEqual(len(self.kernel.pairs), 4)
        self.nrf.register(AMF)
        self.assertIn(first, self.kernel.pairs)

    def test_a_failing_filter_does_not_hide_an_isolation_from_others(self) -> None:
        self.nrf.subscribe(self.filter.isolation_changed)
        self.nrf.subscribe(self.udm.isolation_changed)
        token = self.nrf.request_token(AMF, "UDM", SDM, "ps")
        self.kernel.broken = True
        with self.assertRaises(OSError):
            self.nrf.isolate("amf-1")
        self.refused("function_isolated", self.udm.handle, AMF, token, SDM, "ps")

    def test_wrong_addresses_are_refused(self) -> None:
        for changes in list[Any]([
            {"amf-1": ("10.0.0.2", 1)}, {"amf-1": ("::1", 1)}, {"amf-1": ("10.0.0.1", 0)},
            {"amf-1": ("10.0.0.1", 65_536)},
        ]):
            with self.assertRaises(ValueError):
                SegmentFilter("/maps", self.nrf.segments, {**self.addresses, **changes})
        del self.addresses["udm-1"]
        with self.assertRaisesRegex(OSError, "udm-1"):
            SegmentFilter("/maps", self.nrf.segments, self.addresses).sync()


class DemoTests(TestCase):
    def test_the_demo_shows_each_decision(self) -> None:
        demo = Path(__file__).resolve().parents[1] / "examples/run_zero_trust_sba_demo.py"
        if not demo.exists():
            self.skipTest("requires the examples")
        result = subprocess.run(
            [sys.executable, str(demo)], check=True, capture_output=True, text=True
        ).stdout
        for text in ("allowed", "token_of_another_function", "function_isolated"):
            self.assertIn(text, result)
