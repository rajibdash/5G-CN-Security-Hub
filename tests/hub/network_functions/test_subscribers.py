#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests that a network function reads only the subscribers that it serves.
"""

import json
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from unittest import TestCase

from security_hub.hub import NfProfile, SbaError, SubscriberPolicy, SubscriberRegister
from security_hub.hub.network_functions.sba import Consumer
from security_hub.hub.network_functions.subscribers import (
    AmfRegistration,
    AuthEvent,
    network_name,
)

from tests.hub.network_functions import test_sba_service as services
from tests.hub.network_functions.test_sba_service import (
    AMF,
    AMF_2,
    AUSF,
    CONTENTS,
    HUB,
    NOBODY,
    NRF,
    PATH,
    QUERY,
    REGISTRATION_PATH,
    SDM,
    SESSION_PATH,
    SMF,
    SUPI,
    SUPI_2,
    UDM,
    UEAU,
    UECM,
    guami,
)

HOME, ABROAD = "001-01", "002-02"
A, B, FAR = (
    Consumer("amf-a", "AMF", HOME), Consumer("amf-b", "AMF", HOME), Consumer("amf-far", None, ABROAD)
)
SESSIONS, SERVER = Consumer("smf", "SMF", HOME), Consumer("ausf", "AUSF", HOME)
FIRST, SECOND = "amf-3gpp-access", "amf-non-3gpp-access"
DEVICE = "imsi-001010000000001"


class RegisterTests(TestCase):
    """The decisions alone, with a clock that the test sets."""

    def setUp(self) -> None:
        self.now = 10_000.0
        self.register = SubscriberRegister(SubscriberPolicy(
            confirmation_s=60, sessions_per_period=2, period_s=60, maximum=3
        ))

    def confirm(self, supi: str = DEVICE, *, at: float | None = None, plmn: str = HOME,
                success: bool = True, who: Consumer = SERVER, of: str = "ausf") -> None:
        event = AuthEvent(of, success, self.now if at is None else at, network_name(plmn))
        self.register.confirm(supi, event, who, self.now)()

    def claim(self, who: Consumer, supi: str = DEVICE, access: str = FIRST, **changes: Any) -> bool:
        claimed = AmfRegistration(
            changes.get("amf_id", who.instance_id), changes.get("guami", (who.plmn, "000001"))
        )
        return self.register.register(supi, access, claimed, who, self.now)()

    def leave(self, who: Consumer, access: str = FIRST, number: str = "000001") -> None:
        self.register.deregister(DEVICE, access, (who.plmn, number), who)()

    def read(self, who: Consumer, supi: str = DEVICE, data: str | None = None) -> None:
        self.register.read(
            supi, data or ("sm-data" if who.nf_type == "SMF" else "am-data"), who, self.now
        )

    def refused(self, reason: str, call: Any, *arguments: Any, **options: Any) -> None:
        with self.assertRaises(SbaError) as caught:
            call(*arguments, **options)
        self.assertEqual(str(caught.exception), reason)

    def test_only_the_amf_that_serves_a_subscriber_reads(self) -> None:
        self.refused("subscriber_not_served", self.read, A)
        self.confirm()
        self.refused("subscriber_not_served", self.read, A)  # Not registered yet
        self.assertTrue(self.claim(A))
        self.read(A)
        self.refused("subscriber_not_served", self.read, B)
        self.refused("subscriber_not_served", self.read, A, "imsi-001010000000002")
        self.now += 100_000  # Serving does not end by itself
        self.read(A)

    def test_registering_needs_a_recent_authentication(self) -> None:
        self.refused("reauthentication_required", self.claim, A)
        self.confirm(success=False)
        self.refused("reauthentication_required", self.claim, A)
        self.confirm()
        self.now += 60
        self.assertTrue(self.claim(A))  # The last moment
        self.now += 0.001
        self.refused("reauthentication_required", self.claim, B)

    def test_a_compromised_amf_cannot_use_the_confirmation_of_another(self) -> None:
        self.confirm()
        self.claim(A)
        self.refused("reauthentication_required", self.claim, B)
        self.refused("reauthentication_required", self.claim, B, access=SECOND)
        self.refused("subscriber_not_served", self.read, B, data="nssai")
        self.read(A)

    def test_known_gap_an_amf_can_be_faster_than_the_right_one(self) -> None:
        """The AUSF does not say through which AMF it was, so the first one wins."""
        self.confirm()
        self.claim(B)
        self.read(B)
        # The right AMF is refused, which at least shows that something is wrong
        self.refused("reauthentication_required", self.claim, A)

    def test_a_subscriber_moves_to_another_amf(self) -> None:
        self.confirm()
        self.claim(A)
        self.now += 5
        self.refused("reauthentication_required", self.claim, B)
        self.confirm()
        self.assertFalse(self.claim(B))
        self.read(B)
        self.refused("subscriber_not_served", self.read, A)
        self.refused("not_the_registered_amf", self.leave, A)
        self.read(B)

    def test_an_update_by_the_same_amf_needs_no_authentication(self) -> None:
        self.confirm()
        self.claim(A)
        self.now += 1_000
        self.assertFalse(self.claim(A, guami=(HOME, "000002")))
        self.assertTrue(self.claim(A, access=SECOND))
        self.leave(A, number="000002")
        self.read(A)  # It still serves the other access
        self.leave(A, SECOND)
        self.refused("subscriber_not_served", self.read, A)

    def test_two_networks_serve_two_accesses(self) -> None:
        self.confirm()
        self.claim(A)
        self.refused("reauthentication_required", self.claim, FAR, access=SECOND)
        self.confirm(plmn=ABROAD)
        self.claim(FAR, access=SECOND)
        self.read(A)
        self.read(FAR)
        self.now += 61
        # Serving one access is no reason to push another AMF out of the other one
        self.refused("reauthentication_required", self.claim, A, access=SECOND)
        self.refused("reauthentication_required", self.claim, FAR)
        self.leave(A)
        self.read(FAR)

    def test_leaving_ends_the_right_to_read(self) -> None:
        self.confirm()
        self.claim(A)
        for who, number in ((B, "000001"), (A, "000009"), (FAR, "000001")):
            self.refused("not_the_registered_amf", self.leave, who, number=number)
        self.refused("not_the_registered_amf", self.leave, A, SECOND)
        self.leave(A)
        self.refused("subscriber_not_served", self.read, A)
        self.refused("subscriber_not_served", self.read, SESSIONS)
        self.refused("reauthentication_required", self.claim, A)
        self.refused("not_the_registered_amf", self.leave, A)

    def test_an_authentication_report_must_be_true_and_new(self) -> None:
        self.refused("consumer_type_not_allowed", self.confirm, who=A, of="amf-a")
        self.refused("event_of_another_function", self.confirm, of="ausf-2")
        self.refused("event_time_not_valid", self.confirm, at=self.now + 2.1)
        self.refused("event_time_not_valid", self.confirm, at=float("nan"))
        self.refused("event_too_old", self.confirm, at=self.now - 60.1)
        self.refused("reauthentication_required", self.claim, A)
        self.confirm(at=self.now + 2)
        self.claim(A)

    def test_an_old_or_repeated_report_does_not_open_the_way_again(self) -> None:
        self.confirm()
        self.claim(A)
        for at in (self.now, self.now - 1):
            self.confirm(at=at)
            self.refused("reauthentication_required", self.claim, B)
        self.leave(A)
        self.confirm(at=self.now)
        self.refused("reauthentication_required", self.claim, B)

    def test_a_failed_authentication_disturbs_nobody(self) -> None:
        """Anybody with a radio can cause one in the name of another device."""
        self.confirm()
        self.now += 1
        self.confirm(success=False)
        self.claim(A)
        self.confirm(success=False)
        self.read(A)

    def test_an_amf_registers_only_itself(self) -> None:
        self.confirm()
        self.refused("registration_of_another_function", self.claim, A, amf_id="amf-b")
        self.refused("guami_of_another_network", self.claim, A, guami=(ABROAD, "000001"))
        self.refused("consumer_type_not_allowed", self.claim, SESSIONS)
        self.refused("reauthentication_required", self.claim, FAR)  # Not through its network
        self.claim(A)

    def test_each_type_gets_only_the_data_that_it_needs(self) -> None:
        self.confirm()
        self.claim(A)
        for data in ("am-data", "nssai", "smf-select-data", "ue-context-in-smf-data"):
            self.read(A, data=data)
            self.refused("data_not_allowed", self.read, SESSIONS, data=data)
        for data in ("sm-data", "sms-data", "id-translation-result", "am-data "):
            self.refused("data_not_allowed", self.read, A, data=data)
        self.refused("data_not_allowed", self.read, Consumer("pcf", "PCF", HOME), data="am-data")
        self.refused("data_not_allowed", self.read, Consumer("far", None, ABROAD), data="sm-data")

    def test_slice_data_may_be_read_before_registration(self) -> None:
        """An AMF needs it to choose a better AMF (TS 23.502 clause 4.2.2.2.3)."""
        self.refused("subscriber_not_served", self.read, A, data="nssai")
        self.confirm()
        self.read(A, data="nssai")
        self.read(B, data="nssai")
        self.refused("subscriber_not_served", self.read, A, data="am-data")
        self.now += 61
        self.refused("subscriber_not_served", self.read, A, data="nssai")

    def test_an_smf_reads_only_served_subscribers_and_not_too_many(self) -> None:
        names = [f"imsi-00101000000000{number}" for number in range(1, 4)]
        self.refused("subscriber_not_served", self.read, SESSIONS, names[0])
        for name in names:
            self.confirm(name)
            self.claim(A, name)
        for name in (names[0], names[1], names[0], names[1]):
            self.read(SESSIONS, name)
        self.refused("too_many_subscribers", self.read, SESSIONS, names[2])
        self.read(SESSIONS, names[0])  # One that it knows is no new one
        self.read(Consumer("smf-2", "SMF", HOME), names[2])  # Each one has its own limit
        self.now += 59
        self.refused("too_many_subscribers", self.read, SESSIONS, names[2])
        self.now += 1
        self.read(SESSIONS, names[2])

    def test_isolation_takes_the_subscribers(self) -> None:
        self.confirm()
        self.claim(A)
        self.claim(A, access=SECOND)
        self.register.isolation_changed("amf-b", True)
        self.read(A)
        self.register.isolation_changed("amf-a", True)
        self.register.isolation_changed("amf-a", False)
        self.refused("subscriber_not_served", self.read, A)
        self.refused("reauthentication_required", self.claim, A)
        self.now += 1
        self.confirm()
        self.claim(B)
        self.read(B)

    def test_an_isolation_does_not_give_an_smf_a_new_limit(self) -> None:
        names = [f"imsi-00101000000000{number}" for number in (1, 2, 3)]
        for name in names:
            self.confirm(name)
            self.claim(A, name)
        for name in names[:2]:
            self.read(SESSIONS, name)
        self.register.isolation_changed("smf", True)
        self.register.isolation_changed("smf", False)
        self.refused("too_many_subscribers", self.read, SESSIONS, names[2])

    def test_memory_has_a_limit(self) -> None:
        names = [f"imsi-0010100000000{number}" for number in range(10, 20)]
        for name in names[:3]:
            self.confirm(name)
        self.refused("no_room_for_subscribers", self.confirm, names[3])
        self.now += 1
        self.confirm(names[0])  # A newer result for a known one needs no room
        self.now += 60
        self.confirm(names[3])  # The old ones made room
        for name in names[:2]:
            self.confirm(name)
            self.claim(A, name)
        self.claim(A, names[3])
        self.now += 61
        self.confirm(names[5])
        self.refused("no_room_for_subscribers", self.claim, A, names[5])

    def test_a_refused_or_unrecorded_change_changes_nothing(self) -> None:
        event = AuthEvent("ausf", True, self.now, network_name(HOME))
        self.register.confirm(DEVICE, event, SERVER, self.now)  # Checked, never carried out
        self.refused("reauthentication_required", self.claim, A)
        self.confirm()
        claimed = AmfRegistration("amf-a", (HOME, "000001"))
        self.register.register(DEVICE, FIRST, claimed, A, self.now)
        self.refused("subscriber_not_served", self.read, A)
        self.claim(B)  # So the confirmation was not used either

    def test_only_one_of_many_amfs_wins(self) -> None:
        self.confirm()
        many = [Consumer(f"amf-{number}", "AMF", HOME) for number in range(8)]

        def compete(who: Consumer) -> bool:
            try:
                with self.register.lock:
                    self.claim(who)
                return True
            except SbaError:
                return False

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(compete, many)), 1)

    def test_limits_must_be_whole_numbers(self) -> None:
        for name in ("confirmation_s", "sessions_per_period", "period_s", "maximum"):
            for value in (0, -1, 1.5, True, "5", None):
                wrong: dict[str, Any] = {name: value}
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    SubscriberPolicy(**wrong)

    def test_the_name_of_a_network(self) -> None:
        self.assertEqual(network_name("001-01"), "5G:mnc001.mcc001.3gppnetwork.org")
        self.assertEqual(network_name("310-410"), "5G:mnc410.mcc310.3gppnetwork.org")


class SubscriberTests(services.NetworkTestCase):
    """The same rules over real connections. The C++ version has to pass these tests too."""

    policy = SubscriberPolicy(sessions_per_period=3)

    def denied(self, answer: Any, reason: str, status: int = 403, cause: str | None = None) -> None:
        self.expect(answer, status, cause)
        self.assertEqual(self.last_reason(), reason)

    def test_the_whole_way_of_a_subscriber(self) -> None:
        self.denied(self.get(AMF, self.token(), PATH.replace(SUPI, NOBODY)), "subscriber_not_served")
        answer = self.authenticate(NOBODY)
        self.assertEqual(answer.status, 201, answer.body)
        self.assertTrue(answer.headers["location"].startswith(f"/nudm-ueau/v1/{NOBODY}/auth-events/"))
        answer = self.claim(AMF, NOBODY)
        self.assertEqual(answer.status, 201, answer.body)
        self.assertEqual(answer.headers["location"], REGISTRATION_PATH.replace(SUPI, NOBODY))
        self.assertEqual(json.loads(answer.body)["amfInstanceId"], AMF.instance_id)
        self.assertEqual(self.claim(AMF, NOBODY).status, 200)
        for data in ("am-data", "nssai"):
            answer = self.call(AMF, "GET", f"/nudm-sdm/v2/{NOBODY}/{data}")
            self.assertEqual((answer.status, json.loads(answer.body)), (200, CONTENTS[data]))
        answer = self.call(SMF, "GET", SESSION_PATH.replace(SUPI, NOBODY))
        self.assertEqual((answer.status, json.loads(answer.body)), (200, CONTENTS["sm-data"]))
        self.assertEqual(self.purge(AMF, NOBODY).status, 204)
        self.denied(self.call(AMF, "GET", PATH.replace(SUPI, NOBODY)), "subscriber_not_served")
        self.denied(self.call(SMF, "GET", SESSION_PATH.replace(SUPI, NOBODY)), "subscriber_not_served")

    def test_a_valid_function_cannot_read_other_subscribers(self) -> None:
        """The attack that a token alone does not stop."""
        token = self.token(AMF_2)
        self.assertEqual(self.get(AMF_2, token).status, 200)
        answers = [self.get(AMF_2, token, PATH.replace(SUPI, name)) for name in (SUPI, NOBODY)]
        self.denied(answers[0], "subscriber_not_served")
        # The answer does not tell whether the subscriber is there
        self.assertEqual(answers[0], answers[1])
        self.denied(self.claim(AMF_2), "reauthentication_required", 403, "REAUTHENTICATION_REQUIRED")
        self.denied(self.purge(AMF_2), "not_the_registered_amf", 403, "INVALID_GUAMI")
        self.denied(self.purge(AMF_2, guami=guami(AMF)), "not_the_registered_amf", 403, "INVALID_GUAMI")
        self.assertEqual(self.get(AMF, self.token()).status, 200)

    def test_the_proxy_does_not_open_another_way(self) -> None:
        token = self.token(AMF_2)
        answer = self.through_proxy(AMF_2, token, self.proof(AMF_2, "UDM"), PATH)
        self.denied(answer, "subscriber_not_served")
        answer = self.through_proxy(AMF_2, token, self.proof(AMF_2, "UDM"))
        self.assertEqual(answer.status, 200)

    def test_nobody_can_invent_an_authentication(self) -> None:
        path = f"/nudm-ueau/v1/{NOBODY}/auth-events"
        for who in (AMF, SMF):
            answer = self.call(who, "POST", path, self.event(who=who), token=self.token(who))
            self.expect(answer, 403)
            self.assertEqual(self.last_reason(), "service_not_allowed")
            self.assertEqual(self.ask(who, UEAU).status, 400)
        self.denied(self.authenticate(NOBODY, nfInstanceId=AMF.instance_id), "event_of_another_function")
        self.denied(self.authenticate(NOBODY, age_s=61), "event_too_old")
        self.denied(self.authenticate(NOBODY, age_s=-60), "event_time_not_valid")
        self.assertEqual(self.authenticate(NOBODY, success=False).status, 201)
        self.expect(self.claim(AMF, NOBODY), 403, "REAUTHENTICATION_REQUIRED")
        # A result for another network does not help an AMF of this one
        foreign = "5G:mnc002.mcc002.3gppnetwork.org"
        self.assertEqual(self.authenticate(NOBODY, servingNetworkName=foreign).status, 201)
        self.expect(self.claim(AMF, NOBODY), 403, "REAUTHENTICATION_REQUIRED")

    def test_a_confirmation_ends(self) -> None:
        self.assertEqual(self.authenticate(NOBODY, age_s=59.3).status, 201)
        time.sleep(0.8)
        self.expect(self.claim(AMF, NOBODY), 403, "REAUTHENTICATION_REQUIRED")

    def test_an_smf_cannot_collect_subscribers(self) -> None:
        names = [f"imsi-00101000000010{number}" for number in range(4)]
        for name in names:
            self.attach(AMF, name)
        token = self.token(SMF)
        for name in names[:3]:
            self.assertEqual(self.get(SMF, token, SESSION_PATH.replace(SUPI, name)).status, 200)
        answer = self.get(SMF, token, SESSION_PATH.replace(SUPI, names[3]))
        self.denied(answer, "too_many_subscribers", 429, "NF_CONGESTION_RISK")
        self.assertEqual(answer.headers["retry-after"], "1")
        self.assertEqual(self.get(SMF, token, SESSION_PATH.replace(SUPI, names[0])).status, 200)

    def test_each_type_gets_only_its_own_data(self) -> None:
        self.denied(self.call(AMF, "GET", SESSION_PATH), "data_not_allowed")
        self.denied(self.call(SMF, "GET", PATH), "data_not_allowed")
        self.denied(self.call(AMF, "GET", PATH.replace("am-data", "sms-data")), "data_not_allowed")
        self.denied(self.call(AMF, "GET", PATH.replace("am-data", "no-such-data")), "data_not_allowed")

    def test_wrong_reports_and_registrations(self) -> None:
        events = f"/nudm-ueau/v1/{NOBODY}/auth-events"
        for changes in list[Any]([
            {"success": None}, {"success": 1}, {"success": "true"}, {"nfInstanceId": ""},
            {"nfInstanceId": 5}, {"authType": ""}, {"authType": None}, {"servingNetworkName": "x"},
            {"servingNetworkName": "5G:mnc01.mcc001.3gppnetwork.org"}, {"servingNetworkName": None},
            {"servingNetworkName": services.NETWORK + "\n"}, {"authRemovalInd": True},
            {"authRemovalInd": 0}, {"timeStamp": 5}, {"timeStamp": None}, {"timeStamp": ""},
            *({"timeStamp": text} for text in (
                "2026-13-01T00:00:00Z", "2026-02-29T00:00:00Z", "2026-01-00T00:00:00Z",
                "2026-01-01T24:00:00Z", "2026-01-01T00:60:00Z", "2026-01-01T00:00:60Z",
                "2026-01-01T00:00:00", "2026-01-01 00:00:00Z", "2026-01-01t00:00:00z",
                "2026-01-01T00:00:00+24:00", "2026-01-01T00:00:00+0100", "2026-01-01T00:00:00.Z",
                "0000-01-01T00:00:00Z", "2026-01-01T00:00:00.1234567890Z", "\u0662026-01-01T00:00:00Z",
            )),
        ]):
            with self.subTest(changes=changes):
                self.expect(self.authenticate(NOBODY, **changes), 400, "MANDATORY_IE_INCORRECT")
        other = {"mcc": "001", "mnc": "1"}
        good = {"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "000003"}
        for changes in list[Any]([
            {"amfInstanceId": ""}, {"amfInstanceId": 5}, {"ratType": ""}, {"deregCallbackUri": None},
            {"purgeFlag": True}, {"purgeFlag": False}, {"guami": None}, {"guami": {}}, {"guami": []},
            {"guami": {**good, "amfId": "00003"}}, {"guami": {**good, "amfId": "00000g"}},
            {"guami": {**good, "amfId": 3}}, {"guami": {**good, "x": 1}},
            {"guami": {**good, "plmnId": other}}, {"guami": {**good, "plmnId": "001-01"}},
            {"guami": {**good, "plmnId": {"mcc": 1, "mnc": 1}}},
        ]):
            with self.subTest(changes=changes):
                self.expect(self.claim(AMF, **changes), 400, "MANDATORY_IE_INCORRECT")
        for path, method, kind in (
            (events, "POST", "application/json"), (REGISTRATION_PATH, "PUT", "application/json"),
            (REGISTRATION_PATH, "PATCH", "application/merge-patch+json"),
        ):
            who = AUSF if method == "POST" else AMF
            for body in (b"", b"[]", b"{}", b"5", b"\xff", b'{"a":1,"a":2}', b'{"guami":NaN}', b"{" * 200):
                with self.subTest(path=path, body=body):
                    self.expect(self.call(who, method, path, body, kind), 400, "MANDATORY_IE_INCORRECT")
            self.expect(self.call(who, method, path, b"{}", "text/plain"), 415)
        for changes in list[Any]([
            {"purgeFlag": False}, {"purgeFlag": 1}, {"purgeFlag": None}, {"pei": "x"}, {"guami": None},
        ]):
            with self.subTest(changes=changes):
                self.expect(self.purge(AMF, **changes), 400, "MANDATORY_IE_INCORRECT")
        self.denied(self.claim(AMF, amfInstanceId=AMF_2.instance_id), "registration_of_another_function")
        abroad = {"plmnId": {"mcc": "002", "mnc": "02"}, "amfId": "000003"}
        self.denied(self.claim(AMF, guami=abroad), "guami_of_another_network", 403, "INVALID_GUAMI")
        self.assertEqual(self.get(AMF, self.token()).status, 200)  # Nothing of this did harm

    def test_a_path_has_only_one_spelling(self) -> None:
        token = self.token(AMF_2)
        for path in (
            "/nudm-sdm/v2/imsi%2D001010000000001/am-data", f"/nudm-sdm/v2/{SUPI_2}/../{SUPI}/am-data",
            f"//x{PATH}", f"{PATH}#x", f"{PATH};x",
            f"/nudm-sdm/v2//{SUPI}/am-data", f"//nudm-sdm/v2/{SUPI}/am-data", f"/nudm-sdm/v1/{SUPI}/am-data",
            f"/nudm-sdm/v2/{SUPI}/am-data/", f"/nudm-sdm/v2/{SUPI.upper()}/am-data",
            f"/nudm-sdm/v2/{SUPI}/AM-DATA", "/nudm-sdm/v2/imsi-1234/am-data",
            "/nudm-sdm/v2/imsi-1234567890123456/am-data", "/nudm-sdm/v2/msisdn-4912345678/am-data",
            "/nudm-sdm/v2/nai-user@example.org/am-data", "/nudm-sdm/v2/shared-data", "/nudm-sdm/v2",
            f"/nudm-sdm/v2/{SUPI}", f"/nudm-uecm/v1/{SUPI}/registrations",
            f"/nudm-uecm/v1/{SUPI}/registrations/smf-registrations/5", f"/nudm-ueau/v1/{SUPI}/auth-events/1",
        ):
            with self.subTest(path=path):
                self.expect(self.get(AMF_2, token, path), 404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")

    def test_wrong_methods(self) -> None:
        for who, method, path, body in (
            (AMF, "POST", PATH, {}), (AMF, "DELETE", PATH, None),
            (SMF, "PUT", SESSION_PATH, {}),
            (AMF, "GET", REGISTRATION_PATH, None), (AMF, "DELETE", REGISTRATION_PATH, None),
            (AUSF, "GET", f"/nudm-ueau/v1/{SUPI}/auth-events", None),
            (AUSF, "PUT", f"/nudm-ueau/v1/{SUPI}/auth-events", {}),
        ):
            with self.subTest(method=method, path=path):
                self.expect(self.call(who, method, path, body), 405)
        # Whoever may not use the service does not learn which methods it has
        self.expect(self.client(SMF, UDM).request("GET", REGISTRATION_PATH), 401)

    def test_queries_that_can_be_read_in_two_ways(self) -> None:
        for query in ("x", "=", "a=", "=1", "a=1&a=2", "a=1&", "&a=1", "a=%zz", "a=%4", "a=%ff"):
            with self.subTest(query=query):
                self.expect(
                    self.call(AMF, "GET", f"{PATH}?{query}"), 400, "MANDATORY_QUERY_PARAM_INCORRECT"
                )
        self.assertEqual(self.call(AMF, "GET", f"{PATH}?supported-features=1").status, 200)
        self.assertEqual(self.call(AMF, "GET", PATH + QUERY).status, 200)
        # A slice that is named must be a real one, also where none is needed
        for wrong in ("1", "%7B%7D", "%7B%22sst%22%3A256%7D", "%7B%22sst%22%3A%221%22%7D"):
            self.expect(self.call(AMF, "GET", f"{PATH}?single-nssai={wrong}"), 400,
                        "MANDATORY_QUERY_PARAM_INCORRECT")
        self.assertEqual(
            self.call(AMF, "GET", f"{PATH}?single-nssai=%7B%22sst%22%3A3%7D").status, 403)

    def test_two_accesses_of_one_subscriber(self) -> None:
        second = "amf-non-3gpp-access"
        self.expect(self.claim(AMF, access=second, imsVoPs=None), 400, "MANDATORY_IE_INCORRECT")
        self.assertEqual(self.claim(AMF, access=second).status, 201)
        self.assertEqual(self.purge(AMF).status, 204)
        self.assertEqual(self.get(AMF, self.token()).status, 200)
        self.assertEqual(self.purge(AMF, access=second).status, 204)
        self.denied(self.get(AMF, self.token()), "subscriber_not_served")

    def test_a_subscriber_moves_to_another_amf(self) -> None:
        self.assertEqual(self.authenticate().status, 201)
        self.assertEqual(self.claim(AMF_2).status, 200)
        self.assertEqual(self.get(AMF_2, self.token(AMF_2), PATH).status, 200)
        self.denied(self.get(AMF, self.token()), "subscriber_not_served")

    def test_after_a_restart_nobody_is_served(self) -> None:
        self.udm_server.close()
        self.start_producer()
        self.denied(self.get(AMF, self.token()), "subscriber_not_served")
        self.expect(self.claim(AMF), 403, "REAUTHENTICATION_REQUIRED")
        self.attach(AMF)
        self.assertEqual(self.get(AMF, self.token()).status, 200)

    def test_an_unrecorded_change_does_not_count(self) -> None:
        token, claim = self.token(AUSF, UEAU), self.token(AMF, UECM)
        before = self.producer_log().read_bytes()
        with self.producer_log().open("a") as stream:
            stream.write("changed\n")
        with self.failure_is_reported():
            answer = self.call(
                AUSF, "POST", f"/nudm-ueau/v1/{NOBODY}/auth-events", self.event(), token=token
            )
        self.assertEqual(answer.status, 500)
        self.producer_log().write_bytes(before)
        answer = self.client(AMF, UDM).request("PUT", REGISTRATION_PATH.replace(SUPI, NOBODY), {
            "authorization": f"Bearer {claim}", "content-type": "application/json",
        }, json.dumps({
            "amfInstanceId": AMF.instance_id, "guami": guami(AMF), "ratType": "NR",
            "deregCallbackUri": "https://amf.example/callback",
        }).encode())
        self.expect(answer, 403, "REAUTHENTICATION_REQUIRED")

    def test_the_log_names_no_subscriber(self) -> None:
        self.get(AMF, self.token())
        self.get(AMF_2, self.token(AMF_2), PATH)
        text = self.producer_log().read_text()
        self.assertIn("subscriber_not_served", text)
        self.assertNotIn("imsi", text)
        self.assertNotIn(SUPI[5:], text)

    def test_an_isolated_amf_loses_its_subscribers(self) -> None:
        def notice(event: str) -> None:
            answer = self.client(NRF, UDM).request("POST", "/lab-callback/v1/nf-status", {}, json.dumps({
                "event": event, "nfInstanceUri": f"/nnrf-nfm/v1/nf-instances/{AMF.instance_id}",
            }).encode())
            self.assertEqual(answer.status, 204)

        notice("NF_DEREGISTERED")
        self.denied(self.get(AMF, self.token()), "function_isolated")
        self.denied(self.call(SMF, "GET", SESSION_PATH), "subscriber_not_served")
        notice("NF_REGISTERED")
        self.denied(self.get(AMF, self.token()), "subscriber_not_served")
        self.expect(self.claim(AMF), 403, "REAUTHENTICATION_REQUIRED")
        self.assertEqual(self.get(AMF_2, self.token(AMF_2)).status, 200)

    def test_a_token_without_a_slice_of_the_udm(self) -> None:
        """A request without a slice still needs a token for a slice of this producer."""
        claims = services.jws.read(self.token())[1]
        for slices in ([], None, [{"sst": 2}], "1-0000a1"):
            token = services.jws.sign({**claims, "producerSnssaiList": slices}, self.nrf_key)
            self.denied(self.get(AMF, token), "slice_not_allowed", 403, "ACCESS_TOKEN_CLAIM_MISMATCH")

    def test_the_operators_profile_still_limits_the_type(self) -> None:
        self.assertIsInstance(services.UDM_PROFILE, NfProfile)
        for who, scope in ((SMF, UECM), (AUSF, SDM), (HUB, SDM), (AMF, UEAU)):
            self.assertEqual(self.ask(who, scope).status, 400)
