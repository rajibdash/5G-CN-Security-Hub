#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the decisions of zero trust between network functions.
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
    NfAddress,
    NfIdentity,
    NfProfile,
    NfTrustController,
    NfTrustPolicy,
    SbaError,
    SignalingBaseline,
    SignalingWatch,
    verify_audit_log,
)
from security_hub.hub.network_functions import jws
from security_hub.hub.network_functions.sba import NfAction, known_keys, sign_proof
from security_hub.hub.network_functions.sba_proxy import RateLimit, SignalingReport
from security_hub.hub.network_functions.segment_filter import SegmentFilter
from security_hub.storage import IsolationStore

HOME, VISITED = "001-01", "002-02"
# Instance ids are UUIDs; these names keep the tests readable
ID = {
    name: f"{number:08x}-0000-4000-8000-000000000000"
    for number, name in enumerate((
        "nrf-1", "amf-1", "amf-2", "smf-1", "udm-1", "udm-2", "scp-1", "sepp-1", "amf-v",
        "nrf-v", "nrf-2", "amf-9",
    ), 1)
}


def function(name: str, plmn: str = HOME) -> NfIdentity:
    """Return the identity with this readable name."""
    return NfIdentity(ID[name], name.split("-")[0].upper(), plmn)


AMF, AMF_2, SMF, UDM, UDM_2, SCP, SEPP = map(
    function, ("amf-1", "amf-2", "smf-1", "udm-1", "udm-2", "scp-1", "sepp-1")
)
REMOTE_AMF = function("amf-v", VISITED)
SDM, UECM = "nudm-sdm", "nudm-uecm"
BOTH = frozenset({"1", "2-0000a1"})
PS = frozenset({"1"})
UDM_PROFILE = NfProfile(
    UDM, BOTH, {SDM: frozenset({"AMF", "SMF"}), UECM: frozenset({"AMF"})}, frozenset({VISITED})
)
KEY, AMF_KEY, SMF_KEY = (
    jws.HmacKey(name.encode() * 32, name) for name in ("nrf-key", "amf-key", "smf-key")
)


class SbaTestCase(TestCase):
    """One home network with two AMFs, one SMF, two UDMs, and a proxy."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "audit.jsonl"
        self.audit = AuditLog(self.path, b"k" * 32)
        self.now = 1_000.0
        self.certificates = {"amf-key": (AMF, AMF_KEY), "smf-key": (SMF, SMF_KEY)}
        self.nrf = LabNrf(
            function("nrf-1"), KEY, self.audit,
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
        return CallerCheck(own_type, proxies={ID["scp-1"]}, verify_proof=known_keys(self.certificates))

    def producer(self, profile: NfProfile = UDM_PROFILE, **changes: Any) -> LabProducer:
        return LabProducer(profile, ID["nrf-1"], {KEY.kid: KEY}, self.audit, **{
            "callers": self.callers("UDM"), "sepps": {ID["sepp-1"]}, "clock": self.clock, **changes,
        })

    def refused(self, reason: str, call, *arguments: Any, **options: Any) -> None:
        """The call must fail for this reason, and the audit log must say so."""
        with self.assertRaises(SbaError) as caught:
            call(*arguments, **options)
        self.assertEqual(str(caught.exception), reason)
        last = list(self.audit.records())[-1]
        self.assertEqual((last["outcome"], last["reason"]), ("deny", reason))

    def proof_of(self, *audience: str, key=AMF_KEY, who=AMF, **options: Any) -> str:
        return sign_proof(key, who, audience, clock=self.clock, **options)


# TODO: N16 - Test against a real NRF and a real network function.
class TokenTests(SbaTestCase):
    def test_a_function_reaches_only_its_service_slice_and_time(self) -> None:
        self.assertEqual(self.nrf.discover(AMF, "UDM", SDM, "1"), (ID["udm-1"], ID["udm-2"]))
        self.assertEqual(self.nrf.discover(AMF, "UDM", SDM, "2-0000a1"), (ID["udm-1"],))
        token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        self.assertEqual(self.udm.handle(AMF, token, SDM, "1"), ID["amf-1"])
        self.refused("service_not_allowed", self.udm.handle, AMF, token, UECM, "1")
        self.refused("slice_not_allowed", self.udm.handle, AMF, token, SDM, "2-0000a1")
        self.now += 120
        self.refused("token_expired", self.udm.handle, AMF, token, SDM, "1")
        self.now -= 60  # A clock set back must not revive it
        self.refused("token_expired", self.udm.handle, AMF, token, SDM, "1")
        self.assertEqual(verify_audit_log(self.path, b"k" * 32)[0], self.audit.count)

    def test_the_nrf_gives_nothing_beyond_the_operators_profile(self) -> None:
        ask = self.nrf.request_token
        self.refused("no_authorized_producer", ask, SMF, "UDM", UECM, "1")
        self.refused("slice_not_allowed", ask, SMF, "UDM", SDM, "2-0000a1")
        self.refused("no_authorized_producer", ask, AMF, "PCF", "npcf", "1")
        self.refused("no_authorized_producer", self.nrf.discover, SMF, "UDM", UECM, "1")
        stranger = function("amf-9")
        for claimed in (stranger, NfIdentity(ID["smf-1"], "AMF", HOME)):
            for call in (
                lambda: self.nrf.register(claimed), lambda: ask(claimed, "UDM", SDM, "1"),
            ):
                self.refused("function_not_enrolled", call)

    def test_a_request_without_a_slice_gives_the_shared_slices_only(self) -> None:
        self.assertEqual(self.nrf.discover(AMF, "UDM", SDM, None), (ID["udm-1"], ID["udm-2"]))
        self.assertEqual(self.nrf.discover(SMF, "UDM", SDM, None), (ID["udm-1"], ID["udm-2"]))

        def slices(who: NfIdentity, **options: Any) -> object:
            return jws.read(self.nrf.request_token(who, "UDM", SDM, None, **options))[1]["producerSnssaiList"]

        both = [{"sst": 1}, {"sst": 2, "sd": "0000a1"}]
        self.assertEqual(slices(AMF), both)
        self.assertEqual(slices(SMF), both[:1])  # It does not serve the other one itself
        self.assertEqual(slices(AMF, target=ID["udm-2"]), both[:1])  # Nor does this producer
        token = self.nrf.request_token(SMF, "UDM", SDM, None)
        self.refused("slice_not_allowed", self.udm.handle, SMF, token, SDM, "2-0000a1")
        self.refused("no_authorized_producer", self.nrf.request_token, SMF, "UDM", UECM, None)

    def test_an_address_that_cannot_be_right(self) -> None:
        for host, port, versions in list[Any]([
            ("", 1, {}), ("UDM", 1, {}), ("-udm", 1, {}), ("udm/x", 1, {}), (5, 1, {}), ("a" * 254, 1, {}),
            ("udm", 0, {}), ("udm", 65_536, {}), ("udm", True, {}), ("udm", 1, {SDM: "v2"}),
            ("udm", 1, {SDM: "0.1.0"}), ("udm", 1, {SDM: 2}), ("udm", 1, {"other": "1.0.0"}),
        ]):
            with self.subTest(host=host, port=port, versions=versions), self.assertRaises(ValueError):
                NfProfile(UDM, PS, {SDM: frozenset({"AMF"})}, address=NfAddress(host, port, versions))

    def test_a_function_must_register_before_it_gets_a_token(self) -> None:
        nrf = LabNrf(self.nrf.identity, KEY, self.audit, [NfProfile(AMF, PS), UDM_PROFILE])
        self.refused("function_not_registered", nrf.request_token, AMF, "UDM", SDM, "1")
        nrf.register(AMF)
        self.refused("no_authorized_producer", nrf.request_token, AMF, "UDM", SDM, "1")

    def test_a_stolen_token_is_useless_to_another_function(self) -> None:
        token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        self.refused("token_of_another_function", self.udm.handle, AMF_2, token, SDM, "1")
        self.refused("token_of_another_function", self.udm.handle, SMF, token, SDM, "1")

    def test_forged_and_misdirected_tokens_are_refused(self) -> None:
        good = {
            "iss": ID["nrf-1"], "sub": ID["amf-1"], "aud": "UDM", "scope": SDM,
            "producerSnssaiList": [{"sst": 1}], "iat": 1_000, "exp": 1_060,
            "consumerPlmnId": {"mcc": "001", "mnc": "01"},
            "producerPlmnId": {"mcc": "001", "mnc": "01"},
        }
        # A producer ignores claims it does not know, and accepts a clock 2 s ahead
        for fine in ({}, {"extra": 1}, {"iat": 1_002}, {"scope": f"{UECM} {SDM}"}):
            token = jws.sign({**good, **fine}, KEY)
            self.assertEqual(self.udm.handle(AMF, token, SDM, "1"), ID["amf-1"])
        other = {"mcc": "002", "mnc": "02"}
        for changes, reason in list[Any]([
            ({"iss": ID["nrf-2"]}, "token_from_another_issuer"),
            ({"aud": "SMF"}, "token_for_another_audience"),
            ({"aud": [ID["udm-2"]]}, "token_for_another_audience"),
            ({"aud": ID["udm-1"]}, "token_for_another_audience"),  # Ids come in a list
            ({"producerPlmnId": other}, "token_for_another_network"),
            ({"consumerPlmnId": other}, "token_of_another_function"),
            ({"sub": None}, "token_of_another_function"),
            ({"scope": [SDM]}, "service_not_allowed"),
            ({"scope": SDM + "x"}, "service_not_allowed"),
            ({"producerSnssaiList": None}, "slice_not_allowed"),
            ({"producerSnssaiList": [{"sst": 1, "sd": "0000a1"}]}, "slice_not_allowed"),
            ({"exp": None}, "token_time_not_valid"),
            ({"exp": 1_060.5}, "token_time_not_valid"),
            ({"iat": True}, "token_time_not_valid"),
            ({"iat": 1_003, "exp": 1_060}, "token_time_not_valid"),
            ({"exp": 1_301}, "token_lasts_too_long"),
        ]):
            with self.subTest(changes=changes):
                token = jws.sign({**good, **changes}, KEY)
                self.refused(reason, self.udm.handle, AMF, token, SDM, "1")
        # A proof is signed with another key, so it never passes as a token
        self.refused("token_missing", self.udm.handle, AMF, "", SDM, "1")
        for bad in list[Any]([
            5, ".", "a.b.c", "é.é.é", jws.sign(good, AMF_KEY), self.proof_of("UDM"),
            jws.sign(good, jws.HmacKey(b"x" * 32, KEY.kid)),
        ]):
            with self.subTest(bad=str(bad)[:20]):
                self.refused("token_not_authentic", self.udm.handle, AMF, bad, SDM, "1")

    def test_a_token_can_name_one_producer(self) -> None:
        claims = {
            "iss": ID["nrf-1"], "sub": ID["amf-1"], "aud": [ID["udm-1"]], "scope": SDM,
            "producerSnssaiList": [{"sst": 1}], "iat": 1_000, "exp": 1_060,
            "consumerPlmnId": {"mcc": "001", "mnc": "01"},
            "producerPlmnId": {"mcc": "001", "mnc": "01"},
        }
        token = jws.sign(claims, KEY)
        self.assertEqual(self.udm.handle(AMF, token, SDM, "1"), ID["amf-1"])

    def test_the_producer_does_not_rely_on_the_nrf_alone(self) -> None:
        """A valid token for a type that the producer does not serve is refused."""
        token = jws.sign({
            "iss": ID["nrf-1"], "sub": ID["smf-1"], "aud": "UDM", "scope": UECM,
            "producerSnssaiList": [{"sst": 1}], "iat": 1_000, "exp": 1_060,
            "consumerPlmnId": {"mcc": "001", "mnc": "01"},
            "producerPlmnId": {"mcc": "001", "mnc": "01"},
        }, KEY)
        self.refused("consumer_type_not_allowed", self.udm.handle, SMF, token, UECM, "1")

    def test_nothing_is_allowed_without_an_audit_record(self) -> None:
        token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        with self.path.open("a") as stream:
            stream.write("changed\n")
        for call in (
            lambda: self.nrf.request_token(AMF, "UDM", SDM, "1"),
            lambda: self.udm.handle(AMF, token, SDM, "1"),
        ):
            with self.assertRaises(OSError):
                call()

    def test_wrong_settings_are_refused(self) -> None:
        identity = self.nrf.identity
        for profiles, lifetime in list[Any]([
            ([], 0), ([], 1.5), ([UDM_PROFILE, UDM_PROFILE], 60),
            ([NfProfile(REMOTE_AMF, PS)], 60),
        ]):
            with self.assertRaises(ValueError):
                LabNrf(identity, KEY, self.audit, profiles, token_lifetime_s=lifetime)
        for arguments in list[Any]([
            (AMF, "1"), (AMF, frozenset()), (AMF, PS, {SDM: "AMF"}), (AMF, PS, {"": PS}),
            (AMF, PS, {"a b": PS}), (AMF, {"ps"}), (AMF, {"256"}), (AMF, {"01"}),
        ]):
            with self.assertRaises(ValueError):
                NfProfile(*arguments)
        for name, plmn in (
            ("", HOME), ("amf-1", HOME), (AMF.instance_id.replace("-4", "-1", 1), HOME),
            (AMF.instance_id, "1-1"), (AMF.instance_id, "٠٠١-٠١"),
        ):
            with self.assertRaises(ValueError):
                NfIdentity(name, "AMF", plmn)
        with self.assertRaises(ValueError):
            sign_proof(AMF_KEY, AMF, "UDM")
        self.now = math.nan
        self.refused("clock_not_valid", self.nrf.request_token, AMF, "UDM", SDM, "1")

    @skipUnless(importlib.util.find_spec("cryptography"), "requires the clearance extra")
    def test_a_producer_with_the_public_key_cannot_issue_tokens(self) -> None:
        from security_hub.clearance.certificates import new_key

        key = jws.Es256Key(new_key()[0], "nrf-key")
        nrf = LabNrf(
            self.nrf.identity, key, self.audit, [NfProfile(AMF, PS), UDM_PROFILE],
            clock=self.clock,
        )
        nrf.register(AMF)
        nrf.register(UDM)
        token = nrf.request_token(AMF, "UDM", SDM, "1")
        udm = LabProducer(
            UDM_PROFILE, ID["nrf-1"], {key.kid: key.public}, self.audit, clock=self.clock
        )
        self.assertEqual(udm.handle(AMF, token, SDM, "1"), ID["amf-1"])
        self.assertFalse(hasattr(key.public, "sign"))

    def test_a_token_can_cover_several_services_or_one_producer(self) -> None:
        ask = self.nrf.request_token
        token = ask(AMF, "UDM", f"{SDM} {UECM}", "1", target=ID["udm-1"])
        for service in (SDM, UECM):
            self.assertEqual(self.udm.handle(AMF, token, service, "1"), ID["amf-1"])
        other = LabProducer(
            NfProfile(UDM_2, PS, UDM_PROFILE.services), ID["nrf-1"], {KEY.kid: KEY}, self.audit,
            clock=self.clock,
        )
        self.refused("token_for_another_audience", other.handle, AMF, token, SDM, "1")
        self.refused("no_authorized_producer", ask, SMF, "UDM", f"{SDM} {UECM}", "1")
        self.refused("no_authorized_producer", ask, AMF, "UDM", SDM, "1", target=ID["smf-1"])


class ProxyTests(SbaTestCase):
    def test_a_proxy_needs_the_consumers_own_proof(self) -> None:
        proof = self.proof_of("NRF", "UDM")
        token = self.nrf.request_token(SCP, "UDM", SDM, "1", proof=proof)
        self.assertEqual(self.udm.handle(SCP, token, SDM, "1", proof=proof), ID["amf-1"])
        self.refused("proof_missing", self.nrf.request_token, SCP, "UDM", SDM, "1")
        self.refused("proof_missing", self.udm.handle, SCP, token, SDM, "1")

    def test_wrong_proofs_are_refused(self) -> None:
        token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        for proof, reason in list[Any]([
            (self.proof_of("NRF"), "proof_for_another_audience"),
            (self.proof_of("UDM", key=SMF_KEY), "proof_for_another_function"),
            (self.proof_of("UDM", key=SMF_KEY, who=SMF), "token_of_another_function"),
            (self.proof_of("UDM", key=jws.HmacKey(b"x" * 32, "amf-key")), "proof_not_authentic"),
            (self.proof_of("UDM", lifetime_s=11), "proof_lasts_too_long"),
            (self.proof_of("UDM", lifetime_s=0), "proof_expired"),
            (token, "proof_not_authentic"),
            (5, "proof_not_authentic"),
        ]):
            with self.subTest(reason=reason):
                self.refused(reason, self.udm.handle, SCP, token, SDM, "1", proof=proof)
        self.refused(
            "proxy_not_trusted", self.udm.handle, SMF, token, SDM, "1",
            proof=self.proof_of("UDM"),
        )

    def test_known_gap_a_proxy_can_reuse_a_proof_until_it_ends(self) -> None:
        """The proof does not cover the request (TS 33.501 clause 13.3.8.1)."""
        proof = self.proof_of("NRF", "UDM")
        token = self.nrf.request_token(SCP, "UDM", UECM, "1", proof=proof)
        self.assertEqual(self.udm.handle(SCP, token, UECM, "1", proof=proof), ID["amf-1"])
        self.now += 5
        self.refused(
            "proof_expired", self.udm.handle, SCP, token, UECM, "1", proof=proof
        )


class RoamingTests(SbaTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.visited = LabNrf(
            function("nrf-v", VISITED), jws.HmacKey(b"v" * 32, "v"), self.audit,
            [NfProfile(REMOTE_AMF, BOTH)], clock=self.clock,
        )
        self.visited.register(REMOTE_AMF)
        self.visited.connect(self.nrf)
        self.sepp = LabSepp(SEPP, self.audit, {VISITED})

    def test_a_request_to_a_partner_must_name_the_slice(self) -> None:
        """The partner does not know the consumer's profile, so it cannot find the shared ones."""
        self.refused(
            "slice_not_allowed", self.visited.request_token, REMOTE_AMF, "UDM", SDM, None, plmn=HOME)

    def test_a_partner_reaches_a_producer_only_through_the_edge(self) -> None:
        token = self.visited.request_token(REMOTE_AMF, "UDM", SDM, "1", plmn=HOME)
        forward = self.sepp.forward
        self.assertEqual(forward(VISITED, VISITED, self.udm, token, SDM, "1"), ID["amf-v"])
        self.refused(
            "network_does_not_match", forward, VISITED, HOME, self.udm, token, SDM, "1"
        )
        self.refused(
            "no_roaming_partner", forward, "003-03", "003-03", self.udm, token, SDM, "1"
        )
        local = self.nrf.request_token(AMF, "UDM", SDM, "1")
        for bad in list[Any]([local, "", "5b5d.x", None]):
            self.refused(
                "token_of_another_network", forward, VISITED, VISITED, self.udm, bad, SDM, "1"
            )
        # The edge proxy cannot use a token from its own network either
        self.refused("network_not_allowed", self.udm.handle, SEPP, local, SDM, "1")

    def test_the_home_network_decides_what_a_partner_may_use(self) -> None:
        ask = self.visited.request_token
        self.refused("no_roaming_partner", ask, REMOTE_AMF, "UDM", SDM, "1", plmn="003-03")
        self.refused(
            "network_does_not_match", self.nrf.request_token_for_partner,
            VISITED, AMF, "UDM", SDM, "1",
        )
        self.nrf.isolate(ID["udm-1"])  # The other UDM does not serve partners
        self.refused("no_authorized_producer", ask, REMOTE_AMF, "UDM", SDM, "1", plmn=HOME)


class IsolationTests(SbaTestCase):
    def controller(self, *types: str) -> NfTrustController:
        return NfTrustController(
            self.nrf, self.audit, NfTrustPolicy(automatic_types=frozenset(types))
        )

    def test_an_isolated_function_is_cut_off_in_both_directions(self) -> None:
        self.nrf.subscribe(self.udm.isolation_changed)
        token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        self.assertIn((ID["amf-1"], ID["udm-1"]), self.nrf.segments())
        self.controller().isolate(ID["amf-1"], "alice")
        self.refused("function_isolated", self.udm.handle, AMF, token, SDM, "1")
        for call in (
            lambda: self.nrf.request_token(AMF, "UDM", SDM, "1"),
            lambda: self.nrf.discover(AMF, "UDM", SDM, "1"),
            lambda: self.nrf.register(AMF),
            lambda: self.nrf.request_token(
                SCP, "UDM", SDM, "1", proof=self.proof_of("NRF")
            ),
        ):
            self.refused("function_isolated", call)
        self.assertNotIn(ID["amf-1"], {name for pair in self.nrf.segments() for name in pair})
        self.assertIn((ID["amf-2"], ID["udm-1"]), self.nrf.segments())
        self.controller().isolate(ID["udm-1"], "alice")
        self.assertEqual(self.nrf.discover(AMF_2, "UDM", SDM, "1"), (ID["udm-2"],))

    def test_without_a_notice_access_ends_with_the_token(self) -> None:
        token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        self.nrf.isolate(ID["amf-1"])
        self.now += 119
        self.assertEqual(self.udm.handle(AMF, token, SDM, "1"), ID["amf-1"])
        self.now += 1
        self.refused("token_expired", self.udm.handle, AMF, token, SDM, "1")

    def test_a_producer_that_starts_later_learns_what_is_isolated(self) -> None:
        token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        self.nrf.isolate(ID["amf-1"])
        self.nrf.subscribe(self.udm.isolation_changed)
        self.refused("function_isolated", self.udm.handle, AMF, token, SDM, "1")

    def test_only_an_operator_ends_an_isolation(self) -> None:
        self.nrf.subscribe(self.udm.isolation_changed)
        hub = self.controller("AMF")
        self.assertEqual(hub.report(AMF, 0.5, 0.9), NfAction.REVIEW)
        self.assertEqual(hub.report(AMF, 0.5, 0.9), NfAction.ISOLATE)
        self.assertEqual(hub.report(AMF, 1.0, 0.0), NfAction.KEEP)
        self.refused("function_isolated", self.nrf.register, AMF)
        with self.assertRaises(ValueError):
            hub.release(ID["amf-1"], "")
        hub.release(ID["amf-1"], "alice")
        last = list(self.audit.records())[-1]
        self.assertEqual((last["subject"], last["reason"]), ("alice", "operator_release"))
        self.refused("function_not_registered", self.nrf.request_token, AMF, "UDM", SDM, "1")
        self.nrf.register(AMF)
        token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        self.assertEqual(self.udm.handle(AMF, token, SDM, "1"), ID["amf-1"])

    def test_the_hub_acts_alone_only_where_the_operator_allows_it(self) -> None:
        hub = self.controller()
        for _ in range(5):
            self.assertEqual(hub.report(AMF, 0.1, 0.9), NfAction.REVIEW)
        self.nrf.request_token(AMF, "UDM", SDM, "1")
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
            list(self.audit.records())[-1]["reason"], "limit_for_automatic_isolation"
        )
        self.nrf.request_token(SMF, "UDM", SDM, "1")
        hub.isolate(ID["smf-1"], "alice")
        self.refused("function_isolated", self.nrf.request_token, SMF, "UDM", SDM, "1")
        self.assertTrue(self.nrf.isolate(ID["smf-1"]))
        with self.assertRaises(ValueError):
            hub.isolate("unknown", "alice")

    def test_the_hub_alone_can_isolate_only_a_few(self) -> None:
        hub = self.controller("AMF", "UDM")
        for _ in range(2):
            hub.report(UDM, 0.1, 0.9)
        for _ in range(3):
            self.assertEqual(hub.report(AMF, 0.1, 0.9), NfAction.REVIEW)
        self.nrf.request_token(AMF, "UDM", SDM, "1")
        hub.isolate(ID["amf-1"], "alice")
        self.refused("function_isolated", self.nrf.request_token, AMF, "UDM", SDM, "1")

    def test_an_isolation_survives_a_restart(self) -> None:
        path = self.path.with_name("isolated.db")

        def start() -> LabNrf:
            return LabNrf(
                self.nrf.identity, KEY, self.audit, [NfProfile(AMF, PS), UDM_PROFILE],
                store=IsolationStore(path), clock=self.clock,
            )

        start().isolate(ID["amf-1"], keep_last=False)
        nrf = start()
        nrf.subscribe(self.udm.isolation_changed)
        self.refused("function_isolated", nrf.register, AMF)
        token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        self.refused("function_isolated", self.udm.handle, AMF, token, SDM, "1")
        nrf.release(ID["amf-1"])
        start().register(AMF)

    def test_an_isolation_that_cannot_be_saved_still_works_and_is_saved_later(self) -> None:
        path = self.path.with_name("isolated.db")
        store = IsolationStore(path)
        nrf = LabNrf(self.nrf.identity, KEY, self.audit, [NfProfile(AMF, PS)], store=store)
        nrf.subscribe(self.udm.isolation_changed)
        path.rename(path.with_suffix(".away"))
        with self.assertRaises(OSError):
            nrf.isolate(ID["amf-1"], keep_last=False)
        self.refused("function_isolated", nrf.register, AMF)
        token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        self.refused("function_isolated", self.udm.handle, AMF, token, SDM, "1")
        path.with_suffix(".away").rename(path)
        self.assertTrue(nrf.isolate(ID["amf-1"]))
        self.assertEqual(store.load(), {ID["amf-1"]})

    def test_a_failing_log_does_not_keep_access_open(self) -> None:
        with self.path.open("a") as stream:
            stream.write("changed\n")
        with self.assertRaises(OSError):
            self.controller().isolate(ID["amf-1"], "alice")
        self.assertNotIn(ID["amf-1"], {name for pair in self.nrf.segments() for name in pair})

    def test_segments_follow_services_and_slices(self) -> None:
        self.assertEqual(self.nrf.segments(), {
            (consumer, producer)
            for consumer in (ID["amf-1"], ID["amf-2"], ID["smf-1"])
            for producer in (ID["udm-1"], ID["udm-2"])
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
        self.token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        self.proof = self.proof_of("UDM")

    def send(self, count: int = 1, service: str = SDM) -> None:
        for _ in range(count):
            self.scp.forward(AMF, self.udm, self.token, service, "1", self.proof)

    def window(self) -> tuple[str, tuple[str, ...]]:
        action, reasons = self.scp.finish_window()[ID["amf-1"]]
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
        self.refused("function_isolated", self.udm.handle, AMF, self.token, SDM, "1")
        self.refused("function_isolated", self.nrf.request_token, AMF, "UDM", SDM, "1")

    def test_a_normal_window_ends_a_row_of_bad_ones(self) -> None:
        for probes, expected in ((6, "review"), (0, "keep"), (6, "review")):
            self.send(10)
            self.probe(probes)
            self.assertEqual(self.window()[0], expected)

    def test_a_new_operation_is_reviewed(self) -> None:
        self.token = self.nrf.request_token(AMF, "UDM", UECM, "1")
        self.send(service=UECM)  # Allowed, but never seen in training
        self.assertEqual(self.window(), ("review", ("unknown_operation",)))

    def test_known_gap_quiet_misuse_looks_normal(self) -> None:
        for _ in range(10):
            self.send(10)
            self.assertEqual(self.window(), ("keep", ()))

    def test_the_proxy_does_not_replace_the_consumers_proof(self) -> None:
        with self.assertRaisesRegex(SbaError, "proof_missing"):
            self.scp.forward(AMF, self.udm, self.token, SDM, "1", None)
        with self.assertRaisesRegex(SbaError, "proof_of_another_function"):
            self.scp.forward(SMF, self.udm, self.token, SDM, "1", self.proof)
        with self.assertRaisesRegex(SbaError, "proof_of_another_function"):
            self.scp.forward(AMF, self.udm, self.token, SDM, "1", "not a proof")
        with self.assertRaisesRegex(SbaError, "token_of_another_function"):
            self.scp.forward(
                SMF, self.udm, self.token, SDM, "1",
                self.proof_of("UDM", key=SMF_KEY, who=SMF),
            )

    def test_the_proxy_refuses_an_isolated_function_itself(self) -> None:
        self.scp.isolation_changed(ID["amf-1"], True)  # The producer has not heard of it
        with self.assertRaisesRegex(SbaError, "function_isolated"):
            self.send()
        self.scp.isolation_changed(ID["amf-1"], False)
        self.send()

    def test_one_function_cannot_flood_the_proxy(self) -> None:
        limit = RateLimit(2.0, 3, clock=self.clock)
        self.scp = LabScp(SCP, self.watch, lambda *_: NfAction.KEEP, limit)
        self.send(3)
        with self.assertRaisesRegex(SbaError, "too_many_requests"):
            self.send()
        self.assertTrue(limit.allow(ID["smf-1"]))  # Others are not affected
        self.now += 0.5
        self.send()
        with self.assertRaisesRegex(SbaError, "too_many_requests"):
            self.send()
        self.now += 1_000  # A long pause does not add up to a larger burst
        allowed = [limit.allow(ID["amf-1"]) for _ in range(4)]
        self.assertEqual(allowed, [True, True, True, False])
        for rate, burst in list[Any]([(0, 1), (math.nan, 1), (1, 0), (1, 1.5)]):
            with self.assertRaises(ValueError):
                RateLimit(rate, burst)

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
        key = " ".join(rest[2:38])
        (self.pairs.add if action == "update" else self.pairs.discard)(key)
        return subprocess.CompletedProcess(command, 0, b"")


class SegmentFilterTests(SbaTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.kernel = FakeKernel()
        patcher = patch("security_hub.hub.device.socket_filter.subprocess.run", self.kernel)
        patcher.start()
        self.addCleanup(patcher.stop)
        names = (ID["amf-1"], ID["amf-2"], ID["smf-1"], ID["udm-1"], ID["udm-2"])
        self.addresses = {name: (f"10.0.0.{n}", 8443) for n, name in enumerate(names, 1)}
        self.filter = SegmentFilter("/maps", self.nrf.segments, self.addresses)

    def test_the_kernel_list_follows_the_nrf(self) -> None:
        self.kernel.pairs.add(" ".join(["01"] * 16 + ["02"] * 16 + ["00", "01", "00", "00"]))  # Left by an earlier run
        self.filter.sync()
        self.assertEqual(len(self.kernel.pairs), 6)
        # 10.0.0.1 to 10.0.0.4, port 8443
        mapped = "00 " * 10 + "ff ff "
        first = f"{mapped}0a 00 00 01 {mapped}0a 00 00 04 20 fb 00 00"
        self.assertIn(first, self.kernel.pairs)
        self.assertEqual(self.kernel.commands[1], "delete")
        self.nrf.subscribe(self.filter.isolation_changed)
        self.nrf.isolate(ID["amf-1"])
        self.assertEqual(len(self.kernel.pairs), 4)
        self.assertNotIn(first, self.kernel.pairs)
        self.nrf.release(ID["amf-1"])
        self.assertEqual(len(self.kernel.pairs), 4)
        self.nrf.register(AMF)
        self.assertIn(first, self.kernel.pairs)

    def test_ipv6_addresses_reach_the_kernel(self) -> None:
        addresses = {name: (f"fd00::{n}", 8443) for n, name in enumerate(self.addresses, 1)}
        SegmentFilter("/maps", self.nrf.segments, addresses).sync()
        self.assertEqual(len(self.kernel.pairs), 6)
        prefix = "fd " + "00 " * 14
        self.assertIn(f"{prefix}01 {prefix}04 20 fb 00 00", self.kernel.pairs)

    def test_a_failing_filter_does_not_hide_an_isolation_from_others(self) -> None:
        self.nrf.subscribe(self.filter.isolation_changed)
        self.nrf.subscribe(self.udm.isolation_changed)
        token = self.nrf.request_token(AMF, "UDM", SDM, "1")
        self.kernel.broken = True
        with self.assertRaises(OSError):
            self.nrf.isolate(ID["amf-1"])
        self.refused("function_isolated", self.udm.handle, AMF, token, SDM, "1")

    def test_wrong_addresses_are_refused(self) -> None:
        for changes in list[Any]([
            {ID["amf-1"]: ("10.0.0.2", 1)}, {ID["amf-1"]: ("::1", 1)}, {ID["amf-1"]: ("10.0.0.1", 0)},
            {ID["amf-1"]: ("10.0.0.1", 65_536)}, {ID["amf-1"]: ("0.0.0.0", 1)},
            {ID["amf-1"]: ("224.0.0.1", 1)}, {ID["amf-1"]: ("fd00::1", 1)},  # A mixture
            {ID["amf-1"]: ("::ffff:10.0.0.1", 1)}, {ID["amf-1"]: ("amf.example", 1)},
        ]):
            with self.assertRaises(ValueError):
                SegmentFilter("/maps", self.nrf.segments, {**self.addresses, **changes})
        for address in ("::", "ff02::1", "::ffff:10.0.0.1", "fe80::1%eth0", "fd00::1/64", "fd00::2"):
            changed = {name: (f"fd00::{n}", 1) for n, name in enumerate(self.addresses, 1)}
            changed[ID["amf-1"]] = (address, 1)
            with self.subTest(address=address), self.assertRaises(ValueError):
                SegmentFilter("/maps", self.nrf.segments, changed)
        del self.addresses[ID["udm-1"]]
        with self.assertRaisesRegex(OSError, ID["udm-1"]):
            SegmentFilter("/maps", self.nrf.segments, self.addresses).sync()


class DemoTests(TestCase):
    def test_the_demo_shows_each_decision(self) -> None:
        demo = Path(__file__).resolve().parents[3] / "examples/demos/run_zero_trust_sba_demo.py"
        if not demo.exists():
            self.skipTest("requires the examples")
        result = subprocess.run(
            [sys.executable, str(demo)], check=True, capture_output=True, text=True
        ).stdout
        for text in ("allowed", "token_of_another_function", "function_isolated"):
            self.assertIn(text, result)
