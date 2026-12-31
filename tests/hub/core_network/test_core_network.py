#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the signaling between the Hub and the RAN and core, over real connections.

``SchemaTests`` compares every message with the OpenAPI files of 3GPP. They are not in this
repository. Set ``SPEC_3GPP`` to a folder with them; without it, these tests are skipped.
"""

import copy
import json
import os
import ssl
import struct
import tempfile
import time
from importlib.util import find_spec
from pathlib import Path
from typing import Any, cast
from unittest import SkipTest, TestCase, skipUnless

if not all(find_spec(name) for name in ("cryptography", "h2")):
    raise SkipTest("requires the sba extra")

from security_hub.agents import GovernanceAgent, GrantAuthority  # noqa: E402
from security_hub.agents.analysis.incidents import Action, IncidentAgent, Priority, SignalKind  # noqa: E402
from security_hub.clearance.certificates import LabCertificateAuthority, new_key  # noqa: E402
from security_hub.hub import (  # noqa: E402
    AccessContext, AccessPolicy, AttestationPolicy, AttestationService, AuditLog, DeviceState,
    HubParts, LabCore, LabNrf, LabProducer, NfIdentity, NfProfile, PsDomainGateway,
    QuarantineController, Subscribers, verify_audit_log,
)
from security_hub.hub.audit.witness import Refused  # noqa: E402
from security_hub.hub.core_network import (  # noqa: E402
    aaa, eap, events, lab_core, messages, nas, slice_authentication,
)
from security_hub.hub.core_network.messages import CoreEvent, EventKind  # noqa: E402
from security_hub.hub.core_network.signaling import ConnectedHub, CoreSignaling  # noqa: E402
from security_hub.hub.core_network.slice_authentication import SliceAuthenticator  # noqa: E402
from security_hub.hub.network_functions import jws, sba_service  # noqa: E402
from security_hub.hub.network_functions.http2 import Http2Client, Http2Server, Response  # noqa: E402
from security_hub.hub.response.desk import AUDIENCE, IncidentDesk  # noqa: E402
from security_hub.hub.service import HubService, tls_context  # noqa: E402
from security_hub.keys import SharedKey  # noqa: E402
from security_hub.simulation.ota.reporting import LocalJsonlSink  # noqa: E402
from tests.hub.lab import NETWORKS  # noqa: E402
from tests.hub.network_functions.test_sba_service import Holder  # noqa: E402

NRF, HUB, AMF, SMF, NWDAF, NSSAAF, GNB, GNB_2 = (
    NfIdentity(f"{number:08x}-0000-4000-8000-000000000000", kind, "001-01")
    for number, kind in enumerate(
        ("NRF", "HUB", "AMF", "SMF", "NWDAF", "NSSAAF", "GNB", "GNB"), 1)
)
SLICE, OPEN_SLICE = "1-0000a1", "1"
SUPI, GPSI, DEVICE = "imsi-001010000000001", "msisdn-491700000001", "drone-7"
OTHER, OTHER_GPSI = "imsi-001010000000002", "msisdn-491700000002"
DN = "SubNetwork=lab,ManagedElement=gnb-1"
DN_2 = "SubNetwork=lab,ManagedElement=gnb-10"  # Starts with the name of the first one
LOST = "radio-connection-with-ue-lost"
KEY = b"k" * 32
FILES: dict[str, Any] = {}  # Of 3GPP, read once


class FakeDevices:
    """The device states, as far as ``Subscribers`` reads them."""

    def __init__(self) -> None:
        self.states = {DEVICE: DeviceState.PRODUCTION}

    def state(self, name: str) -> DeviceState:
        return self.states[name]


class SignalingCase(TestCase):
    """The Hub's side without a network."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.now = Path(folder.name), time.time()
        self.devices, self.withdrawn, self.revoked = FakeDevices(), [], []
        self.failing = False
        self.audit = AuditLog(self.folder / "audit.jsonl", KEY)
        self.incidents = IncidentAgent(clock=lambda: self.now)
        self.core_events = events.CoreEvents(
            Subscribers(cast(Any, self.devices), {SUPI: DEVICE}), self.incidents, self.audit,
            frozenset({SLICE}), withdraw=lambda *item: self.withdrawn.append(item),
            revoke=self.revoke, clock=lambda: self.now,
        )

    def revoke(self, device: str) -> None:
        if self.failing:
            raise OSError("no answer")
        self.revoked.append(device)

    def take(self, kind: EventKind, detail: str = "detail", **more: Any) -> None:
        subject = more.pop("subject", SUPI)
        self.core_events.take(CoreEvent(kind, more.pop("at", self.now), subject, detail, **more))

    def kinds(self) -> list[SignalKind]:
        return [sign.kind for item in self.incidents.incidents() for sign in item.signals]


class DecisionTests(SignalingCase):
    def test_a_device_that_left_the_network_loses_its_clearance(self):
        self.take(EventKind.DEREGISTERED)
        self.assertEqual(self.withdrawn, [(DEVICE, "deregistered_in_the_core")])
        self.devices.states[DEVICE] = DeviceState.QUARANTINED
        self.take(EventKind.DEREGISTERED)
        self.take(EventKind.DEREGISTERED, subject="imsi-99999")
        self.assertEqual(len(self.withdrawn), 1)

    def test_an_old_event_changes_nothing(self):
        self.take(EventKind.DEREGISTERED, at=self.now - 3601)
        self.assertEqual(self.withdrawn, [])

    def test_a_session_of_a_cleared_device_is_normal(self):
        self.take(EventKind.SESSION_STARTED, s_nssai=SLICE)
        self.assertEqual((self.kinds(), self.revoked), ([], []))

    def test_a_session_without_clearance_is_withdrawn(self):
        self.devices.states[DEVICE] = DeviceState.QUARANTINED
        self.take(EventKind.SESSION_STARTED, s_nssai=SLICE)
        self.assertEqual(self.kinds(), [SignalKind.SESSION_WITHOUT_CLEARANCE])
        self.assertEqual(self.revoked, [DEVICE])

    def test_a_session_on_an_open_slice_needs_no_clearance(self):
        self.devices.states[DEVICE] = DeviceState.QUARANTINED
        self.take(EventKind.SESSION_STARTED, s_nssai=OPEN_SLICE)
        self.assertEqual((self.kinds(), self.revoked), ([], []))

    def test_a_failed_withdrawal_is_tried_again(self):
        self.devices.states[DEVICE] = DeviceState.BLOCKED
        self.failing = True
        self.take(EventKind.SESSION_STARTED, s_nssai=SLICE)
        with self.assertRaises(OSError):
            self.core_events.maintain()
        self.failing = False
        self.core_events.maintain()
        self.core_events.maintain()
        self.assertEqual(self.revoked, [DEVICE])

    def test_only_repeated_radio_losses_are_a_sign(self):
        for _ in range(4):
            self.take(EventKind.RADIO_LOST, LOST)
        self.assertEqual(self.kinds(), [])
        self.take(EventKind.RADIO_LOST, LOST)
        self.assertEqual(self.kinds(), [SignalKind.RADIO_FAILURES])

    def test_radio_losses_far_apart_are_no_sign(self):
        for _ in range(12):
            self.take(EventKind.RADIO_LOST, LOST)
            self.now += 100
        self.assertEqual(self.kinds(), [])

    def test_radio_losses_never_propose_to_block_a_device(self):
        for _ in range(5):
            self.take(EventKind.RADIO_LOST, LOST)
        self.take(EventKind.MANY_REGISTRATIONS)
        (incident,) = self.incidents.incidents()
        self.assertEqual(
            (incident.priority, incident.proposal.action), (Priority.REVIEW, Action.INVESTIGATE))

    def test_radio_losses_at_many_devices_point_to_a_shared_cause(self):
        for number in range(3):
            for _ in range(5):
                self.take(EventKind.RADIO_LOST, LOST, subject=f"imsi-00101000000010{number}")
        for incident in self.incidents.incidents():
            self.assertEqual(incident.priority, Priority.HIGH)
            self.assertEqual(incident.proposal.action, Action.INVESTIGATE)
            self.assertIn("shared cause", incident.proposal.reason)

    def test_a_cell_is_never_switched_off(self):
        """Even two independent signs only propose to look."""
        self.take(EventKind.CELL_LOAD, subject=DN)
        self.take(EventKind.RAN_SECURITY_ALARM, subject=DN)
        (incident,) = self.incidents.incidents()
        self.assertIs(incident.proposal.action, Action.INVESTIGATE)

    def test_without_a_record_there_is_no_sign(self):
        self.audit.append = cast(Any, self.no_disk)
        with self.assertRaises(OSError):
            self.take(EventKind.ABNORMAL_BEHAVIOUR)
        self.assertEqual(self.kinds(), [])

    def no_disk(self, **_: str) -> None:
        raise OSError("disk full")

    def test_wrong_settings_are_refused(self):
        wrong: list[dict[str, Any]] = [{"radio_losses": 0}, {"radio_losses": True}, {"window_s": 0},
                                       {"window_s": float("nan")}]
        for more in wrong:
            with self.assertRaises(ValueError):
                events.EventPolicy(**more)


def amf_report(kind: str, **more: Any) -> dict[str, Any]:
    return {"type": kind, "state": {"active": True}, "timeStamp": "2026-01-01T00:00:00Z",
            "supi": SUPI, **more}


class MessageTests(TestCase):
    """What the reader takes from a message, and what it refuses."""

    def amf(self, *reports: Any) -> tuple[CoreEvent, ...]:
        return messages.read_amf_notification(
            {"notifyCorrelationId": "c", "reportList": list(reports)}, "c")

    def test_one_access_may_end(self):
        both = [{"rmState": "DEREGISTERED", "accessType": "3GPP_ACCESS"},
                {"rmState": "REGISTERED", "accessType": "NON_3GPP_ACCESS"}]
        kind = "REGISTRATION_STATE_REPORT"
        self.assertEqual(self.amf(amf_report(kind, rmInfoList=both)), ())
        (event,) = self.amf(amf_report(kind, rmInfoList=both[:1]))
        self.assertEqual((event.kind, event.subject, event.at),
                         (EventKind.DEREGISTERED, SUPI, 1767225600.0))

    def test_the_cause_of_the_gnb_decides(self):
        def kinds(group: int, value: int) -> list[EventKind]:
            cause = {"ranReleaseCode": {"group": group, "value": value}}
            return [item.kind for item in self.amf(
                amf_report("COMMUNICATION_FAILURE_REPORT", commFailure=cause))]

        place = messages.RADIO_CAUSES.index
        self.assertEqual(place(LOST), 21)  # Counted in TS 38.413 clause 9.4.5
        self.assertEqual(kinds(0, 21), [EventKind.RADIO_LOST])
        self.assertEqual(kinds(0, place("up-integrity-protection-not-possible")),
                         [EventKind.PROTECTION_REFUSED])
        self.assertEqual(kinds(0, place("user-inactivity")), [])
        self.assertEqual(kinds(2, 21), [])  # The same number in another group
        self.assertEqual(kinds(0, 9999), [])
        nas = amf_report("COMMUNICATION_FAILURE_REPORT", commFailure={"nasReleaseCode": "x"})
        self.assertEqual(self.amf(nas), ())

    def test_unknown_things_are_left_out(self):
        self.assertEqual(self.amf(amf_report("LOCATION_REPORT", location={})), ())
        self.assertEqual(self.amf(amf_report("NEW_IN_RELEASE_21")), ())
        other = amf_report("FREQUENT_MOBILITY_REGISTRATION_REPORT", registrationNumber=9)
        self.assertEqual(self.amf({**other, "supi": "nai-user@example"}), ())
        self.assertEqual(len(self.amf({**other, "new": 1})), 1)

    def test_broken_amf_messages_are_refused(self):
        good = amf_report("FREQUENT_MOBILITY_REGISTRATION_REPORT", registrationNumber=9)
        for change in (
            {"timeStamp": "yesterday"}, {"state": {}}, {"state": {"active": 1}}, {"type": ""},
            {"registrationNumber": -1}, {"registrationNumber": True}, {"supi": 5},
        ):
            with self.subTest(change), self.assertRaises((KeyError, TypeError, ValueError)):
                self.amf({**good, **change})
        for body in (None, [], {}, {"notifyCorrelationId": "x", "reportList": [good]},
                     {"notifyCorrelationId": "c", "reportList": []},
                     {"notifyCorrelationId": "c", "reportList": [good] * 101}):
            with self.assertRaises((KeyError, TypeError, ValueError)):
                messages.read_amf_notification(body, "c")

    def smf(self, **more: Any) -> tuple[CoreEvent, ...]:
        report = {"event": "PDU_SES_EST", "timeStamp": "2026-01-01T00:00:00Z", "supi": SUPI, **more}
        return messages.read_smf_notification({"notifId": "c", "eventNotifs": [report]}, "c")

    def test_a_slice_has_one_spelling(self):
        (event,) = self.smf(snssai={"sst": 1, "sd": "0000A1"})
        self.assertEqual(event.s_nssai, SLICE)
        self.assertEqual(self.smf(snssai={"sst": 1})[0].s_nssai, "1")
        self.assertEqual(self.smf(), ())
        self.assertEqual(self.smf(event="PDU_SES_REL", snssai={"sst": 1}), ())
        for wrong in ({"sst": 256}, {"sst": True}, {"sst": 1, "sd": "a1"}, "1", {}):
            with self.subTest(wrong), self.assertRaises(ValueError):
                self.smf(snssai=wrong)

    def nwdaf(self, **more: Any) -> tuple[CoreEvent, ...]:
        found = {"supis": [SUPI], "excep": {"excepId": "SUSPICION_OF_DDOS_ATTACK"}, **more}
        return messages.read_nwdaf_notification([{
            "subscriptionId": "s", "notifCorrId": "c",
            "eventNotifications": [{"event": "ABNORMAL_BEHAVIOUR", "abnorBehavrs": [found]}],
        }], "c", 7.0)

    def test_analytics_need_confidence(self):
        self.assertEqual(self.nwdaf(confidence=49), ())
        for more in ({"confidence": 50}, {}):
            (event,) = self.nwdaf(**more)
            self.assertEqual((event.kind, event.at), (EventKind.ABNORMAL_BEHAVIOUR, 7.0))
        (event,) = self.nwdaf(excep={"excepId": "UNEXPECTED_RADIO_LINK_FAILURES"})
        self.assertIs(event.kind, EventKind.RADIO_LOST)
        self.assertEqual(self.nwdaf(supis=["other", 5]), ())

    def ran(self, **changes: Any) -> messages.RanNotification:
        return messages.read_ran_notification({
            "href": f"{DN},NRCellCU=1", "notificationId": 1, "systemDN": DN,
            "notificationType": "notifyThresholdCrossing", "eventTime": "2026-01-01T00:00:00Z",
            "observedPerfMetricName": "RRC.ConnEstabAtt.mo-Signalling",
            "observedPerfMetricValue": 900, "observedPerfMetricDirection": "UP", **changes,
        })

    def test_only_a_rise_of_a_watched_counter_counts(self):
        found = self.ran().event
        assert found
        self.assertIs(found.kind, EventKind.CELL_LOAD)
        self.assertIsNone(self.ran(observedPerfMetricDirection="DOWN").event)
        self.assertIsNone(self.ran(observedPerfMetricName="RRC.ConnEstabSucc.mo-Data").event)
        self.assertIsNone(self.ran(notificationType="notifyFileReady").event)

    def test_only_a_security_alarm_counts(self):
        alarm: dict[str, Any] = {
            "notificationType": "notifyNewAlarm", "alarmId": "1", "probableCause": "x",
            "alarmType": "INTEGRITY_VIOLATION", "perceivedSeverity": "MAJOR"}
        found = self.ran(**alarm).event
        assert found
        self.assertIs(found.kind, EventKind.RAN_SECURITY_ALARM)
        self.assertIsNone(self.ran(**{**alarm, "alarmType": "EQUIPMENT_ALARM"}).event)
        self.assertIsNone(self.ran(**{**alarm, "perceivedSeverity": "CLEARED"}).event)
        for wrong in ({"alarmType": "NEW"}, {"perceivedSeverity": "HIGH"}, {"alarmId": ""},
                      {"probableCause": None}, {"notificationId": "1"}, {"systemDN": ""},
                      {"eventTime": None}):
            with self.subTest(wrong), self.assertRaises(ValueError):
                self.ran(**{**alarm, **wrong})


class RadiusTests(TestCase):
    def setUp(self) -> None:
        self.packet = aaa.write_disconnect(7, GPSI, SLICE, 1000.9)

    def test_the_bytes_follow_the_standards(self):
        """Each number is from RFC 2865, RFC 5176, or TS 29.561 clause 16.3.1."""
        code, identifier, length = struct.unpack("!BBH", self.packet[:4])
        self.assertEqual((code, identifier, length), (40, 7, len(self.packet)))
        number = GPSI.removeprefix("msisdn-").encode()
        self.assertEqual(self.packet[20:-18], (
            bytes([31, len(number) + 2]) + number
            + bytes([26, 12]) + struct.pack("!I", 10415) + bytes([200, 6, 1, 0, 0, 0xA1])
            + bytes([55, 6]) + struct.pack("!I", 1000)
        ))
        self.assertEqual(self.packet[-18:-16], bytes([80, 18]))

    def test_a_request_comes_back_as_it_was(self):
        for s_nssai in (SLICE, "1", "255-ffffff", "0"):
            read = aaa.read_disconnect(aaa.write_disconnect(255, GPSI, s_nssai, 5))
            self.assertEqual((read.identifier, read.gpsi, read.s_nssai, read.at),
                             (255, GPSI, s_nssai, 5))

    def test_every_changed_byte_is_noticed(self):
        for place in range(len(self.packet)):
            wrong = bytearray(self.packet)
            wrong[place] ^= 1
            with self.subTest(place), self.assertRaises(aaa.RadiusError):
                aaa.read_disconnect(bytes(wrong))

    def test_every_shortened_packet_is_refused(self):
        for length in range(len(self.packet)):
            with self.assertRaises(aaa.RadiusError):
                aaa.read_disconnect(self.packet[:length])

    def test_an_answer_belongs_to_one_request(self):
        request = aaa.read_disconnect(self.packet)
        self.assertIsNone(aaa.read_answer(aaa.write_answer(request), self.packet))
        self.assertEqual(aaa.read_answer(aaa.write_answer(request, 503), self.packet), 503)
        other = aaa.write_disconnect(7, GPSI, "2", 1000)
        with self.assertRaises(aaa.RadiusError):
            aaa.read_answer(aaa.write_answer(request), other)
        with self.assertRaises(aaa.RadiusError):
            aaa.read_answer(self.packet, self.packet)

    def sealed(self, *attributes: tuple[int, bytes]) -> bytes:
        return aaa._seal(40, 1, None, list(attributes))

    def test_doubled_and_broken_attributes_are_refused(self):
        number, vendor = (31, b"491700000001"), (26, struct.pack("!I", 10415) + bytes([200, 3, 1]))
        moment = (55, bytes(4))
        aaa.read_disconnect(self.sealed(number, vendor, moment))
        for wrong in ((number, number), (vendor, vendor), (moment, moment), ((31, b"12"),),
                      ((31, b"49170000\n"),), ((55, b"1"),),
                      ((26, struct.pack("!I", 10415) + bytes([200, 9, 1])),),
                      ((26, struct.pack("!I", 10415) + bytes([200, 4, 1, 1])),),
                      ((80, bytes(16)),)):
            with self.subTest(wrong), self.assertRaises(aaa.RadiusError):
                aaa.read_disconnect(self.sealed(*wrong))

    def test_missing_attributes_are_seen(self):
        read = aaa.read_disconnect(self.sealed())
        self.assertEqual((read.gpsi, read.s_nssai, read.at), (None, None, None))

    def test_a_wrong_name_is_never_sent(self):
        for gpsi in ("491700000001", "msisdn-1", "extid-a@b", "msisdn-49170000000a"):
            with self.assertRaises(ValueError):
                aaa.write_disconnect(1, gpsi, SLICE, 1)


class AccessPacketTests(TestCase):
    """The RADIUS packets that carry EAP (RFC 3579)."""

    def setUp(self) -> None:
        self.eap = eap.write_packet(eap.Packet(eap.RESPONSE, 5, eap.TLS, bytes(range(256)) * 3))
        self.packet = self.write(self.eap)

    def write(self, content: bytes, state: bytes | None = b"s" * 16) -> bytes:
        return aaa.write_access(
            9, GPSI, SLICE, content, state, user=b"@hub.example", nssaaf_id=NSSAAF.instance_id)

    def test_a_long_eap_packet_is_cut_and_joined(self):
        read = aaa.read_access(self.packet)
        self.assertEqual((read.identifier, read.gpsi, read.s_nssai, read.eap, read.state),
                         (9, GPSI, SLICE, self.eap, b"s" * 16))
        pieces = [value for kind, value in aaa._split(self.packet[20:]) if kind == 79]
        self.assertEqual([len(item) for item in pieces], [253, 253, 253, 14])

    def test_the_bytes_follow_the_standards(self):
        """User-Name 1, NAS-Identifier 32, Calling-Station-Id 31, vendor 26, EAP 79, State 24."""
        self.assertEqual(self.packet[0], 1)
        self.assertEqual([kind for kind, _ in aaa._split(self.packet[20:])],
                         [1, 32, 31, 26, 79, 79, 79, 79, 24, 80])
        self.assertNotEqual(self.packet[4:20], self.write(self.eap)[4:20])  # Random each time

    def test_every_changed_byte_is_noticed(self):
        for place in range(len(self.packet)):
            wrong = bytearray(self.packet)
            wrong[place] ^= 1
            with self.subTest(place), self.assertRaises(aaa.RadiusError):
                aaa.read_access(bytes(wrong))

    def test_the_answers(self):
        request = aaa.read_access(self.packet)
        success = eap.write_packet(eap.Packet(eap.SUCCESS, 5))
        for code, state in ((aaa.ACCESS_CHALLENGE, b"n" * 16), (aaa.ACCESS_ACCEPT, None),
                            (aaa.ACCESS_REJECT, None)):
            packet = aaa.write_access_answer(request, code, success, state)
            self.assertEqual(aaa.read_access_answer(packet, self.packet),
                             aaa.AccessAnswer(code, success, state))
            with self.assertRaises(aaa.RadiusError):  # The same number, but another request
                aaa.read_access_answer(packet, self.write(self.eap))
        for code, state in ((aaa.ACCESS_CHALLENGE, None), (aaa.ACCESS_ACCEPT, b"n")):
            with self.assertRaises(aaa.RadiusError):
                aaa.read_access_answer(
                    aaa.write_access_answer(request, code, success, state), self.packet)

    def test_an_answer_with_another_number_is_refused(self):
        success = [(79, eap.write_packet(eap.Packet(eap.SUCCESS, 5)))]
        aaa.read_access_answer(aaa._seal(2, 9, self.packet[4:20], success), self.packet)
        with self.assertRaises(aaa.RadiusError):
            aaa.read_access_answer(aaa._seal(2, 8, self.packet[4:20], success), self.packet)

    def test_a_server_wants_certificates(self):
        with self.assertRaises(ValueError):
            aaa.AaaServer(lambda *_: b"", ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))

    def test_an_older_version_of_tls_is_refused(self):
        def old(side):
            context = ssl.SSLContext(side)
            context.verify_mode = ssl.CERT_REQUIRED
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            return context

        server, client = old(ssl.PROTOCOL_TLS_SERVER), old(ssl.PROTOCOL_TLS_CLIENT)
        for name, make in {
            "AAA server": lambda: aaa.AaaServer(lambda *_: b"", server),
            "AAA client": lambda: aaa.AaaLink("127.0.0.1", 1, client, ""),
            "EAP server": lambda: eap.EapServer(server, lambda _: None),
            "EAP peer": lambda: eap.EapPeer(client, "localhost"),
            "HTTP/2 server": lambda: Http2Server(lambda *_: Response(200), server),
            "HTTP/2 client": lambda: Http2Client("127.0.0.1", 1, client, ""),
        }.items():
            with self.subTest(user=name), self.assertRaisesRegex(ValueError, "1.3"):
                make()

    def test_broken_packets_are_refused(self):
        piece, state = (79, b"\x02\x05\x00\x05\x01"), (24, b"s")
        aaa.read_access(aaa._seal(1, 1, None, [piece, piece, state]))
        for wrong in ([], [state], [piece, state, piece], [piece, state, state]):
            with self.subTest(wrong), self.assertRaises(aaa.RadiusError):
                aaa.read_access(aaa._seal(1, 1, None, wrong))
        with self.assertRaises(aaa.RadiusError):
            aaa.read_access(aaa.write_disconnect(1, GPSI, SLICE, 5))
        with self.assertRaises(aaa.RadiusError):
            aaa.read_disconnect(self.packet)
        with self.assertRaises(ValueError):
            self.write(bytes(4096))


class NasTests(TestCase):
    """The three NAS messages of slice authentication (TS 24.501)."""

    def test_the_bytes_follow_the_standard(self):
        message = nas.SliceMessage(nas.COMMAND, "1-0000a1", b"\x01\x00\x00\x05\x01")
        data = nas.write_message(message)
        self.assertEqual(data.hex(), "7e0050" "04010000a1" "0005" "0100000501")
        self.assertEqual(nas.read_message(data), message)
        self.assertEqual(nas.write_message(nas.SliceMessage(nas.RESULT, "2", b"\x03\x01\x00\x04")).hex(),
                         "7e0052" "0102" "0004" "03010004")

    def test_every_shortened_or_longer_message_is_refused(self):
        data = nas.write_message(nas.SliceMessage(nas.COMPLETE, SLICE, bytes(9)))
        for wrong in (*(data[:size] for size in range(len(data))), data + b"x"):
            with self.subTest(wrong), self.assertRaises(ValueError):
                nas.read_message(wrong)

    def test_wrong_values_are_refused(self):
        for text in ("7e0053010200040301" "0004", "7e0150" "0102" "0004" "03010004",
                     "7e0050" "0102" "0003" "030100", "2e0050" "0102" "0004" "03010004", "7e0050" "020201" "0004" "03010004"):
            with self.subTest(text), self.assertRaises(ValueError):
                nas.read_message(bytes.fromhex(text))
        for kind, size in ((0x53, 4), (nas.COMMAND, 3), (nas.COMMAND, 1501)):
            with self.assertRaises(ValueError):
                nas.write_message(nas.SliceMessage(kind, SLICE, bytes(size)))


class NetworkCase(SignalingCase):
    """The Hub, an NRF, a gNB, AMF, SMF, NWDAF, and NSSAAF, each behind its own TLS server."""

    def setUp(self) -> None:
        super().setUp()
        self.authority = LabCertificateAuthority()
        (self.folder / "ca.pem").write_bytes(self.authority.certificate_pem)
        self.holders = {who.instance_id: Holder(self.folder, self.authority, who) for who in (
            NRF, HUB, AMF, SMF, NWDAF, NSSAAF, GNB, GNB_2)}
        self.servers: dict[str, Any] = {}
        nrf_key = jws.Es256Key(new_key()[0], "nrf-key")
        slices, hub = frozenset({SLICE}), frozenset({"HUB"})
        profiles = {
            HUB: NfProfile(HUB, slices), AMF: NfProfile(AMF, slices, {"namf-evts": hub}),
            SMF: NfProfile(SMF, slices, {"nsmf-event-exposure": hub}),
            NWDAF: NfProfile(NWDAF, slices, {"nnwdaf-eventssubscription": hub}),
            NSSAAF: NfProfile(NSSAAF, slices, {"nnssaaf-nssaa": frozenset({"AMF"})}),
        }
        self.nrf = LabNrf(NRF, nrf_key, self.audit, list(profiles.values()))
        for who in profiles:
            self.nrf.register(who)
        self.serve(NRF, sba_service.NrfService(self.nrf, HUB.instance_id).handle)
        self.service = events.CoreEventService(
            self.core_events.take, self.audit,
            {GNB.instance_id: DN, GNB_2.instance_id: DN_2}, clock=lambda: self.now)
        self.serve(HUB, self.service.handle)

        def producer(who: NfIdentity) -> LabProducer:
            return LabProducer(profiles[who], NRF.instance_id, {"nrf-key": nrf_key.public}, self.audit)

        def to_hub(who: NfIdentity) -> dict[str, Http2Client]:
            return {HUB.instance_id: self.client(who, HUB)}

        self.core = LabCore()
        self.core.register(SUPI)
        self.amf = lab_core.LabAmf(
            producer(AMF), to_hub(AMF), self.core, NSSAAF.instance_id, {GPSI: SUPI})
        self.smf = lab_core.LabSmf(producer(SMF), to_hub(SMF))
        self.nwdaf = lab_core.LabNwdaf(producer(NWDAF), to_hub(NWDAF))
        for who, function in ((AMF, self.amf), (SMF, self.smf), (NWDAF, self.nwdaf)):
            self.serve(who, function.handle)
            self.addCleanup(function.events.close)
        self.serving: str | None = AMF.instance_id
        self.start_hub_aaa()
        self.access = aaa.AccessLink("127.0.0.1", self.hub_aaa.port, self.context(NSSAAF, False),
                                     HUB.instance_id)
        self.addCleanup(self.access.close)
        self.nssaaf = lab_core.LabNssaaf(
            {SLICE: frozenset({HUB.instance_id})}, lambda _: self.serving,
            {AMF.instance_id: self.client(NSSAAF, AMF)}, own_id=NSSAAF.instance_id,
            producer=producer(NSSAAF), hub=self.access, clock=lambda: self.now)
        self.serve(NSSAAF, self.nssaaf.handle)
        self.start_nssaaf()
        self.nssaa = lab_core.SliceAuthentication(
            AMF, NSSAAF, self.client(AMF, NRF), self.client(AMF, NSSAAF))
        self.device = lab_core.LabDevice(self.device_context(SUPI))
        self.subscriptions = [self.subscription(who) for who in (AMF, SMF, NWDAF)]

    def start_nssaaf(self) -> None:
        self.aaa_server = aaa.AaaServer(
            aaa.Withdrawals(self.nssaaf.withdraw).answer, self.context(NSSAAF, True)).start()
        self.addCleanup(self.aaa_server.close)
        self.aaa = self.aaa_link(HUB)

    def start_hub_aaa(self) -> None:
        """The Hub as AAA server. In EAP-TLS it shows a certificate of its own."""
        self.authenticator = SliceAuthenticator(
            self.eap_context("hub", "hub", server=True), {SUPI: GPSI, OTHER: OTHER_GPSI}, {SLICE},
            {NSSAAF.instance_id}, self.audit, clock=lambda: self.now)
        self.hub_aaa = aaa.AaaServer(self.authenticator.answer, self.context(HUB, True)).start()
        self.addCleanup(self.hub_aaa.close)

    def eap_context(
        self, name: str, role: str, *, server: bool = False,
        authority: LabCertificateAuthority | None = None,
    ) -> Any:
        key, public = new_key()
        number = len(list(self.folder.glob("eap-*.pem")))
        paths = self.folder / f"eap-{number}.pem", self.folder / f"eap-{number}.key"
        paths[0].write_bytes((authority or self.authority).issue(name, role, public, server=server))
        paths[1].write_bytes(key)
        return tls_context(*paths, self.folder / "ca.pem", server=server)

    def device_context(self, name: str) -> Any:
        return self.eap_context(name, "device")

    def ask_for_slice(self, **more: Any) -> bool:
        """The device asks the AMF for the slice."""
        return self.amf.authenticate_slice(
            GPSI, SLICE, more.get("device", self.device.receive), self.nssaa)

    def aaa_link(self, who: NfIdentity, **more: Any) -> aaa.AaaLink:
        link = aaa.AaaLink("127.0.0.1", self.aaa_server.port, self.context(who, False),
                           more.pop("server", NSSAAF.instance_id), **more)
        self.addCleanup(link.close)
        return link

    def context(self, who: NfIdentity, server: bool) -> Any:
        return tls_context(*self.holders[who.instance_id].paths, self.folder / "ca.pem", server=server)

    def serve(self, who: NfIdentity, handler: Any) -> None:
        server = Http2Server(handler, self.holders[who.instance_id].context(server=True)).start()
        self.addCleanup(server.close)
        self.servers[who.instance_id] = server

    def client(self, who: NfIdentity, target: NfIdentity) -> Http2Client:
        client = Http2Client(
            "127.0.0.1", self.servers[target.instance_id].port,
            self.holders[who.instance_id].context(server=False), target.instance_id)
        self.addCleanup(client.close)
        return client

    def subscription(self, target: NfIdentity, **more: Any) -> events.CoreSubscription:
        return events.CoreSubscription(
            HUB, target, self.client(HUB, NRF), self.client(HUB, target), self.service,
            "https://hub.example", SLICE, clock=lambda: self.now, **more)

    def subscribe(self) -> None:
        for item in self.subscriptions:
            item.maintain()

    def deliver(self) -> None:
        for function in (self.amf, self.smf, self.nwdaf):
            function.events.wait()

    def slices(self) -> aaa.AaaSlices:
        """The Hub's control of slices. Devices have the name of their SUPI in the lab core."""
        return aaa.AaaSlices(self.aaa, self.authenticator, {SUPI: GPSI}, {SLICE})


class EventNetworkTests(NetworkCase):
    def test_a_lost_registration_reaches_the_hub(self):
        self.subscribe()
        self.amf.registered(SUPI)
        self.amf.deregistered(SUPI)
        self.deliver()
        self.assertEqual(self.withdrawn, [(DEVICE, "deregistered_in_the_core")])

    def test_the_radio_the_smf_and_the_analytics_reach_the_hub(self):
        self.subscribe()
        self.devices.states[DEVICE] = DeviceState.QUARANTINED
        for _ in range(5):
            self.amf.context_released(SUPI, LOST)
        self.amf.many_registrations(SUPI, 40)
        self.smf.session_established(SUPI, SLICE)
        self.nwdaf.found(SUPI, "SUSPICION_OF_DDOS_ATTACK", 80)
        self.deliver()
        self.assertEqual(set(self.kinds()), {
            SignalKind.RADIO_FAILURES, SignalKind.MANY_REGISTRATIONS,
            SignalKind.SESSION_WITHOUT_CLEARANCE, SignalKind.ABNORMAL_BEHAVIOUR})
        self.assertEqual(self.revoked, [DEVICE])
        (incident,) = self.incidents.incidents()
        # All of it comes from the core: one source is not enough for a strong proposal
        self.assertIs(incident.proposal.action, Action.INVESTIGATE)
        verify_audit_log(self.folder / "audit.jsonl", KEY)

    def test_nobody_is_told_before_the_hub_subscribes(self):
        self.amf.deregistered(SUPI)
        self.deliver()
        self.assertEqual(self.withdrawn, [])

    def test_a_subscription_is_renewed_and_the_old_one_ends(self):
        item = self.subscriptions[0]
        item.maintain()
        first = set(self.amf.events._subscriptions)
        item.maintain()
        self.assertEqual(set(self.amf.events._subscriptions), first)
        self.now += 301
        item.maintain()
        second = set(self.amf.events._subscriptions)
        self.assertEqual((len(second), first & second), (1, set()))
        self.assertEqual(len(self.service._expected), 1)

    def test_an_amf_that_restarted_gets_a_new_subscription(self):
        item = self.subscriptions[0]
        item.maintain()
        self.amf.events._subscriptions.clear()
        self.now += 301
        item.maintain()
        self.amf.deregistered(SUPI)
        self.deliver()
        self.assertEqual(len(self.withdrawn), 1)

    def test_a_function_without_a_token_cannot_subscribe(self):
        body = json.dumps(messages.amf_subscription(
            HUB.instance_id, "https://hub.example/x", "c", self.now + 60)).encode()
        for who, headers, status in (
            (HUB, {}, 401), (GNB, {"authorization": "Bearer x"}, 401),
        ):
            answer = self.client(who, AMF).request(
                "POST", "/namf-evts/v1/subscriptions", headers, body)
            self.assertEqual(answer.status, status)

    def test_a_refused_subscription_leaves_nothing_behind(self):
        self.nrf.isolate(HUB.instance_id, keep_last=False)
        with self.assertRaises(OSError):
            self.subscriptions[0].maintain()
        self.assertEqual(self.service._expected, {})

    def post(self, who: NfIdentity, path: str, body: Any, **more: str) -> int:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        return self.client(who, HUB).request(
            "POST", path, {"content-type": "application/json", **more}, data).status

    def deregistration(self, correlation: str, **more: Any) -> dict[str, Any]:
        return {"notifyCorrelationId": correlation, "reportList": [amf_report(
            "REGISTRATION_STATE_REPORT", timeStamp=messages.date_time(self.now),
            rmInfoList=[{"rmState": "DEREGISTERED", "accessType": "3GPP_ACCESS"}]) | more]}

    def test_only_the_subscribed_function_is_believed(self):
        self.subscribe()
        (correlation,) = [
            name for name, item in self.service._expected.items() if item.path == events.AMF_PATH]
        body = self.deregistration(correlation)
        self.assertEqual(self.post(SMF, events.AMF_PATH, body), 403)
        self.assertEqual(self.post(AMF, events.AMF_PATH, self.deregistration("guess")), 404)
        self.assertEqual(self.post(AMF, events.AMF_PATH, body, **{"content-type": "text/plain"}), 415)
        for wrong in (b"", b"{", b"[]", b"null", b'{"notifyCorrelationId": 5}',
                      self.deregistration(correlation, rmInfoList=[{}])):
            self.assertEqual(self.post(AMF, events.AMF_PATH, wrong), 400)
        late = self.deregistration(correlation, timeStamp=messages.date_time(self.now + 90))
        self.assertEqual(self.post(AMF, events.AMF_PATH, late), 400)
        self.assertEqual(self.withdrawn, [])
        self.assertEqual(self.post(AMF, events.AMF_PATH, body), 204)
        self.assertEqual(len(self.withdrawn), 1)
        self.now += 601
        self.assertEqual(self.post(AMF, events.AMF_PATH, self.deregistration(correlation)), 404)
        hub = self.client(AMF, HUB)
        self.assertEqual(hub.request("GET", events.AMF_PATH).status, 405)
        self.assertEqual(hub.request("POST", events.AMF_PATH + "?x=1").status, 404)

    def test_each_function_has_its_own_address(self):
        """The AMF cannot send a report of an SMF with its own correlation id."""
        self.subscribe()
        name = next(key for key, item in self.service._expected.items() if item.path == events.AMF_PATH)
        body = {"notifId": name, "eventNotifs": [{
            "event": "PDU_SES_EST", "timeStamp": messages.date_time(self.now), "supi": SUPI,
            "pduSeId": 1, "snssai": {"sst": 1, "sd": "0000a1"}}]}
        self.assertEqual(self.post(AMF, events.SMF_PATH, body), 403)

    def test_the_amf_sends_again_when_the_hub_cannot_write(self):
        self.subscribe()
        real, failures = self.audit.append, [1, 1]

        def sometimes(**record: str) -> Any:
            if failures and record["event"] == "core_event":
                failures.pop()
                raise OSError("disk full")
            return real(**record)

        self.audit.append = cast(Any, sometimes)
        self.amf.many_registrations(SUPI, 40)
        self.deliver()
        self.assertEqual(self.kinds(), [SignalKind.MANY_REGISTRATIONS])
        self.assertEqual(self.amf.events.lost, 0)


class RanInterfaceTests(NetworkCase):
    """The direct interface from a gNB to the Hub (H-RAN)."""

    def setUp(self) -> None:
        super().setUp()
        self.gnb = lab_core.LabGnb(DN, self.client(GNB, HUB))

    def test_a_flooded_cell_is_reported(self):
        status = self.gnb.threshold_crossed(
            events.THRESHOLD_PATH, 1, "RRC.ConnEstabAtt.mo-Signalling", 900, 500)
        self.assertEqual((status, self.kinds()), (204, [SignalKind.CELL_LOAD]))
        (incident,) = self.incidents.incidents()
        self.assertEqual(incident.subject, self.gnb.cell(1))

    def test_an_alarm_of_the_gnb_is_reported(self):
        self.assertEqual(self.gnb.alarm(events.ALARM_PATH, "INTEGRITY_VIOLATION", "x"), 204)
        self.assertEqual(self.gnb.alarm(events.ALARM_PATH, "EQUIPMENT_ALARM", "x"), 204)
        self.assertEqual(self.kinds(), [SignalKind.RAN_SECURITY_ALARM])

    def test_a_repeated_notification_counts_once(self):
        for _ in range(2):
            self.gnb._number = 0
            self.assertEqual(self.gnb.alarm(events.ALARM_PATH, "INTEGRITY_VIOLATION", "x"), 204)
        self.assertEqual(len(self.kinds()), 1)

    def test_a_gnb_speaks_only_for_itself(self):
        liar = lab_core.LabGnb(DN, self.client(GNB_2, HUB))
        self.assertEqual(liar.alarm(events.ALARM_PATH, "INTEGRITY_VIOLATION", "x"), 403)
        other = lab_core.LabGnb(DN, self.client(GNB, HUB))
        other.cell = lambda number: f"{DN_2},NRCellCU={number}"
        self.assertEqual(other.threshold_crossed(
            events.THRESHOLD_PATH, 1, "RRC.ConnEstabAtt.mo-Data", 9, 5), 403)
        stranger = lab_core.LabGnb(DN, self.client(AMF, HUB))
        self.assertEqual(stranger.alarm(events.ALARM_PATH, "INTEGRITY_VIOLATION", "x"), 403)
        self.assertEqual(self.kinds(), [])

    def test_each_address_takes_its_own_notification(self):
        self.assertEqual(self.gnb.alarm(events.THRESHOLD_PATH, "INTEGRITY_VIOLATION", "x"), 400)


class WithdrawalTests(NetworkCase):
    """The way of a withdrawal: Hub, NSSAAF, AMF."""

    def setUp(self) -> None:
        super().setUp()
        self.slices().authorize(SUPI, SLICE)
        self.assertTrue(self.ask_for_slice())
        self.assertTrue(self.core.open_session(SUPI, SLICE))

    def test_a_slice_is_taken_back_through_the_nssaaf(self):
        self.slices().revoke(SUPI)
        self.assertEqual(self.core.allowed(SUPI), {"quarantine"})
        self.assertEqual(self.core.sessions(SUPI), frozenset())
        self.slices().revoke(SUPI)  # Twice does no harm

    def test_a_stranger_cannot_withdraw_a_slice(self):
        with self.assertRaises(Refused):
            self.aaa_link(SMF).disconnect(GPSI, SLICE)
        with self.assertRaises(Refused):
            self.aaa.disconnect(GPSI, OPEN_SLICE)
        self.assertIn(SLICE, self.core.allowed(SUPI))

    def test_only_the_nssaaf_can_tell_the_amf(self):
        body = json.dumps({"notifType": "SLICE_REVOCATION", "gpsi": GPSI,
                           "snssai": {"sst": 1, "sd": "0000a1"}}).encode()
        path = lab_core.REVOCATION_PATH
        self.assertEqual(self.client(HUB, AMF).request("POST", path, {}, body).status, 403)
        wrong = body.replace(b"SLICE_REVOCATION", b"SLICE_RE_AUTH")
        self.assertEqual(self.client(NSSAAF, AMF).request("POST", path, {}, wrong).status, 400)
        self.assertIn(SLICE, self.core.allowed(SUPI))

    def test_a_device_that_no_amf_serves_needs_no_withdrawal(self):
        self.serving = None
        self.slices().revoke(SUPI)

    def test_a_silent_amf_is_reported_to_the_hub(self):
        self.servers[AMF.instance_id].close()
        with self.assertRaises(Refused):
            self.slices().revoke(SUPI)
        self.assertEqual(self.slices().revoke_all([SUPI]), set())

    def test_a_silent_nssaaf_is_reported_to_the_hub(self):
        self.aaa_server.close()
        with self.assertRaises(OSError) as raised:
            self.slices().revoke(SUPI)
        self.assertNotIsInstance(raised.exception, Refused)
        self.start_nssaaf()
        self.assertEqual(self.slices().revoke_all([SUPI]), {SUPI})

    def test_the_hub_checks_who_answers(self):
        with self.assertRaises(OSError):
            self.aaa_link(HUB, server=AMF.instance_id).disconnect(GPSI, SLICE)

    def test_an_old_request_is_refused(self):
        for shift in (-310, 310):  # Up to a second passes, and the time has whole seconds
            with self.assertRaises(Refused):
                self.aaa_link(HUB, clock=lambda: time.time() + shift).disconnect(GPSI, SLICE)

    def test_a_slice_outside_the_list_is_never_given(self):
        with self.assertRaises(Refused):
            self.slices().authorize(SUPI, "2")
        with self.assertRaises(Refused):
            self.slices().revoke("unknown")

    def test_a_broken_packet_ends_the_connection(self):
        link = self.aaa_link(HUB)._open()
        self.addCleanup(link.close)
        link.sendall(b"\x28\x01\x00\x05" + bytes(16))
        self.assertEqual(link.recv(1), b"")


class EapTests(NetworkCase):
    """EAP-TLS between a device and the Hub, without the network between them."""

    def setUp(self) -> None:
        super().setUp()
        self.verdict: list[str | None] = [None]
        self.start()

    def start(self, device: Any = None, hub: Any = None) -> None:
        self.server = eap.EapServer(
            hub or self.eap_context("hub", "hub", server=True), lambda _: self.verdict[-1])
        self.peer = eap.EapPeer(device or self.device_context(SUPI), "localhost")

    def run_dialogue(self, change: Any = None) -> list[tuple[str, bytes]]:
        """Pass packets on until the end. ``change`` may replace one on its way."""
        change = change or (lambda _, data: data)
        packet, seen = eap.write_packet(eap.Packet(eap.REQUEST, 0, eap.IDENTITY)), []
        while True:
            packet = change("hub", packet)
            seen.append(("hub", packet))
            answer = self.peer.receive(packet)
            if answer is None:
                return seen
            answer = change("device", answer)
            seen.append(("device", answer))
            packet = self.server.receive(answer)

    def test_both_sides_agree(self):
        seen = self.run_dialogue()
        self.assertTrue(self.peer.succeeded)
        self.assertTrue(self.server.ended)
        self.assertIsNone(self.server.reason)
        self.assertEqual(seen[-1][1][0], eap.SUCCESS)
        self.assertTrue(all(len(data) <= eap.FRAGMENT + 10 for _, data in seen))
        self.assertTrue(any(data[5] & 0x40 for _, data in seen if len(data) > 5))  # Cut in pieces

    def test_the_name_of_the_device_is_never_readable(self):
        seen = b"".join(data for _, data in self.run_dialogue())
        self.assertNotIn(SUPI.encode(), seen)
        self.assertIn(b"@hub.example", seen)

    def test_a_forged_success_convinces_nobody(self):
        self.peer.receive(eap.write_packet(eap.Packet(eap.REQUEST, 0, eap.IDENTITY)))
        self.assertIsNone(self.peer.receive(eap.write_packet(eap.Packet(eap.SUCCESS, 1))))
        self.assertFalse(self.peer.succeeded)

    def test_a_device_with_a_strange_certificate_is_refused(self):
        self.start(self.eap_context(SUPI, "device", authority=LabCertificateAuthority()))
        self.run_dialogue()
        self.assertEqual(self.server.reason, "device_not_authenticated")
        self.assertFalse(self.peer.succeeded)

    def test_a_false_hub_is_refused_by_the_device(self):
        false = LabCertificateAuthority()
        self.start(hub=self.eap_context("hub", "hub", server=True, authority=false))
        self.run_dialogue()
        self.assertEqual(self.server.reason, "device_not_authenticated")
        self.assertFalse(self.peer.succeeded)

    def test_a_clearance_that_ends_during_the_dialogue(self):
        """The second decision is just before the Success."""
        def change(sender: str, data: bytes) -> bytes:
            if sender == "device" and self.server._stage == "accepted":
                self.verdict.append("device_not_cleared")
            return data
        self.run_dialogue(change)
        self.assertEqual(self.server.reason, "device_not_cleared")
        self.assertFalse(self.peer.succeeded)

    def test_a_refused_device_never_gets_the_encrypted_yes(self):
        self.verdict = ["device_not_cleared"]
        self.run_dialogue()
        self.assertFalse(self.peer._accepted)
        self.assertEqual(self.server.reason, "device_not_cleared")

    def test_a_change_on_the_way_never_ends_in_success(self):
        """Flip one bit in each packet of the dialogue, one dialogue per packet."""
        contexts = self.device_context(SUPI), self.eap_context("hub", "hub", server=True)
        self.start(*contexts)
        last = len(self.run_dialogue()) - 1
        for number in range(last + 1):
            for part in (0, 1, 3, 4, 5, 0.3, 0.6, -1):
                self.start(*contexts)
                changed: list[int] = []
                count = [-1]

                def change(_: str, packet: bytes) -> bytes:
                    count[0] += 1
                    # The length differs a little from one dialogue to the next
                    place = int(part * len(packet)) if isinstance(part, float) else part % len(packet)
                    if count[0] != number or isinstance(part, int) and part >= len(packet):
                        return packet
                    changed.append(place)
                    return packet[:place] + bytes([packet[place] ^ 1]) + packet[place + 1:]

                with self.subTest(number=number, part=part):
                    try:
                        self.run_dialogue(change)
                    except eap.EapError:
                        pass
                    if self.peer.succeeded and changed:
                        # Only what decides nothing may change: a reserved flag, the first
                        # exchange before TLS, or the number of the final Success
                        self.assertTrue(changed[0] == 5 or number in (0, 1, last))

    def test_wrong_answers_end_the_dialogue(self):
        first = eap.write_packet(eap.Packet(eap.RESPONSE, 0, eap.IDENTITY, b"x"))
        for wrong, reason in (
            (b"", "eap_not_valid"), (b"\x02\x01\x00\x09\x0d", "eap_not_valid"),
            (eap.write_packet(eap.Packet(eap.RESPONSE, 7, eap.TLS, b"\x00")), "eap_not_valid"),
            (eap.write_packet(eap.Packet(eap.REQUEST, 1, eap.TLS, b"\x00")), "eap_not_valid"),
            (eap.write_packet(eap.Packet(eap.RESPONSE, 1, eap.TLS)), "eap_not_valid"),
            (eap.write_packet(eap.Packet(eap.RESPONSE, 1, eap.TLS, b"\x00")), "eap_not_valid"),
            (eap.write_packet(eap.Packet(eap.RESPONSE, 1, 4, b"md5")), "eap_not_valid"),
            (eap.write_packet(eap.Packet(eap.RESPONSE, 1, eap.NAK, b"\x04")), "method_refused"),
            (eap.write_packet(eap.Packet(eap.RESPONSE, 1, eap.TLS, b"\x00" + bytes(9))),
             "device_not_authenticated"),
        ):
            self.start()
            self.server.receive(first)
            answer = self.server.receive(wrong)
            with self.subTest(wrong):
                if not self.server.ended:  # The alert goes first
                    self.server.receive(eap.write_packet(
                        eap.Packet(eap.RESPONSE, answer[1], eap.TLS, b"\x00")))
                self.assertEqual(self.server.reason, reason)
                with self.assertRaises(eap.EapError):
                    self.server.receive(first)

    def test_a_request_is_no_answer(self):
        self.server.receive(eap.write_packet(eap.Packet(eap.REQUEST, 0, eap.IDENTITY)))
        self.assertEqual(self.server.reason, "eap_not_valid")

    def test_the_last_answer_must_be_empty(self):
        def change(sender: str, data: bytes) -> bytes:
            if sender == "device" and self.server._stage == "accepted":
                return eap.write_packet(eap.Packet(eap.RESPONSE, data[1], eap.TLS, b"\x00more"))
            return data
        self.run_dialogue(change)
        self.assertEqual(self.server.reason, "eap_not_valid")

    def test_only_the_right_encrypted_byte_is_a_yes(self):
        link = self.server._tls.link

        class Wrong:
            def __getattr__(self, name: str) -> Any:
                return getattr(link, name)

            def write(self, _: bytes) -> int:
                return link.write(b"\x01")

        self.server._tls.link = cast(Any, Wrong())
        self.run_dialogue()
        self.assertFalse(self.peer.succeeded)

    def test_both_sides_want_certificates(self):
        with self.assertRaises(ValueError):
            eap.EapServer(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), lambda _: None)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        with self.assertRaises(ValueError):
            eap.EapPeer(context, "localhost")

    def test_another_method_is_declined(self):
        answer = self.peer.receive(eap.write_packet(eap.Packet(eap.REQUEST, 3, 4, b"md5")))
        self.assertEqual(answer, b"\x02\x03\x00\x06\x03\x0d")

    def test_pieces_have_a_limit(self):
        def big(length: int) -> bytes:
            return bytes([0x80 | 0x40]) + struct.pack("!I", length) + b"x"
        for wrong in ([big(20_000)], [big(3), big(4)], [big(2), b"\x00xx"], [big(5), b"\x00x"],
                      [b"\x40"], [b"\x80\x00"], [b"\x40" + b"x" * 9_000] * 2):
            pieces = eap._Pieces()
            with self.subTest(wrong[0][:8]), self.assertRaises(eap.EapError):
                for item in wrong:
                    pieces.take(item)


class SliceAuthenticationTests(NetworkCase):
    """The whole way: device, AMF, NSSAAF, Hub, and back."""

    def permit(self) -> None:
        self.slices().authorize(SUPI, SLICE)

    def reasons(self) -> list[tuple[str, str]]:
        verify_audit_log(self.folder / "audit.jsonl", KEY)
        lines = (self.folder / "audit.jsonl").read_text("utf-8").splitlines()
        return [(record["subject"], record["reason"]) for record in map(json.loads, lines)
                if record["event"] == "slice_authentication"]

    def test_a_cleared_device_gets_the_slice(self):
        self.permit()
        self.assertTrue(self.ask_for_slice())
        self.assertIn(SLICE, self.core.allowed(SUPI))
        self.assertEqual(self.device.results, [True])
        self.assertEqual(self.reasons(), [(SUPI, "device_authenticated")])

    def test_a_device_without_clearance_does_not(self):
        self.assertFalse(self.ask_for_slice())
        self.assertNotIn(SLICE, self.core.allowed(SUPI))
        self.assertEqual(self.device.results, [False])
        self.assertEqual(self.reasons(), [(SUPI, "device_not_cleared")])

    def test_a_certificate_works_for_its_own_number_only(self):
        """A cleared device cannot lend its number to another device."""
        self.permit()
        other = lab_core.LabDevice(self.device_context(OTHER))
        self.assertFalse(self.ask_for_slice(device=other.receive))
        operator = lab_core.LabDevice(self.eap_context(SUPI, "operator"))
        self.assertFalse(self.ask_for_slice(device=operator.receive))
        self.assertEqual(self.reasons(), [(SUPI, "certificate_of_another_device")] * 2)

    def test_a_permission_is_for_one_slice(self):
        self.authenticator.permit(SUPI, OPEN_SLICE)
        self.assertFalse(self.ask_for_slice())

    def test_unknown_numbers_and_slices_are_refused_at_once(self):
        self.permit()
        self.amf._supi_of["msisdn-491700000009"] = SUPI
        self.assertFalse(self.amf.authenticate_slice(
            "msisdn-491700000009", SLICE, self.device.receive, self.nssaa))
        self.assertEqual(self.device.results, [False])
        self.assertEqual(self.exchange(None, s_nssai=OPEN_SLICE).code, aaa.ACCESS_REJECT)
        self.assertEqual([reason for _, reason in self.reasons()],
                         ["device_not_enrolled", "slice_not_of_the_hub"])

    def test_a_failed_authentication_ends_an_old_permission_in_the_core(self):
        self.permit()
        self.ask_for_slice()
        self.authenticator.forbid(SUPI)
        self.assertFalse(self.ask_for_slice())
        self.assertNotIn(SLICE, self.core.allowed(SUPI))

    def test_a_withdrawal_during_the_dialogue_wins(self):
        """The Hub has already sent Access-Accept when the withdrawal overtakes it."""
        self.permit()
        real = self.nssaa.send

        def late(*arguments: Any) -> Any:
            answer = real(*arguments)
            if answer[0][0] == eap.SUCCESS:
                self.slices().revoke(SUPI)
            return answer

        self.nssaa.send = cast(Any, late)
        self.assertFalse(self.ask_for_slice())
        self.assertNotIn(SLICE, self.core.allowed(SUPI))
        self.assertEqual(self.device.results, [False])

    def test_without_a_record_nobody_gets_a_slice(self):
        self.permit()
        self.audit.append = cast(Any, self.no_disk)
        with self.assertRaises(OSError):
            self.ask_for_slice()
        self.assertNotIn(SLICE, self.core.allowed(SUPI))

    def no_disk(self, **record: str) -> None:
        if record["event"] == "slice_authentication":
            raise OSError("no space")

    def test_a_silent_hub_changes_nothing(self):
        self.permit()
        self.assertTrue(self.ask_for_slice())
        self.hub_aaa.close()
        with self.assertRaises(OSError):
            self.ask_for_slice()
        self.assertIn(SLICE, self.core.allowed(SUPI))  # The watchdog ends it, if used

    def exchange(self, state: bytes | None, link: Any = None, **more: Any) -> aaa.AccessAnswer:
        packet = eap.write_packet(eap.Packet(eap.RESPONSE, more.get("number", 0), eap.IDENTITY, b"@x"))
        return (link or self.access).send(
            NSSAAF.instance_id, more.get("gpsi", GPSI), more.get("s_nssai", SLICE), b"@x", packet, state)

    def test_a_state_works_once_and_for_a_short_time(self):
        first = self.exchange(None)
        self.assertEqual(first.code, aaa.ACCESS_CHALLENGE)
        self.exchange(first.state)
        self.exchange(first.state)
        self.exchange(b"invented")
        self.assertEqual([reason for _, reason in self.reasons()],
                         ["eap_not_valid", "dialogue_not_known", "dialogue_not_known"])
        old = self.exchange(None).state
        self.now += 31
        self.exchange(old)
        self.assertEqual(self.reasons()[-1][1], "dialogue_not_known")

    def test_a_state_belongs_to_one_device(self):
        state = self.exchange(None).state
        self.assertEqual(self.exchange(state, gpsi=OTHER_GPSI).code, aaa.ACCESS_REJECT)
        self.assertEqual(self.reasons()[-1], (OTHER_GPSI, "dialogue_of_another_device"))

    def test_a_new_dialogue_of_a_device_ends_its_old_one(self):
        old = self.exchange(None).state
        self.exchange(None)
        self.assertEqual(len(self.authenticator._dialogues), 1)
        self.assertEqual(self.exchange(old).code, aaa.ACCESS_REJECT)

    def test_only_the_enrolled_nssaaf_may_ask(self):
        link = aaa.AccessLink(
            "127.0.0.1", self.hub_aaa.port, self.context(AMF, False), HUB.instance_id)
        self.addCleanup(link.close)
        self.assertEqual(self.exchange(None, link).code, aaa.ACCESS_REJECT)
        self.assertEqual(self.reasons()[-1][1], "not_an_enrolled_nssaaf")

    def ask_directly(self, who: NfIdentity, state: bytes | None, gpsi: str = GPSI) -> aaa.AccessAnswer:
        """Give a packet to the Hub's code as if TLS had shown this caller."""
        packet = aaa.write_access(
            1, gpsi, SLICE, eap.write_packet(eap.Packet(eap.RESPONSE, 0, eap.IDENTITY)), state,
            user=b"@x", nssaaf_id=who.instance_id)
        return aaa.read_access_answer(self.authenticator.answer(who, packet), packet)

    def test_a_dialogue_belongs_to_one_nssaaf(self):
        second = NfIdentity("000000aa-0000-4000-8000-000000000000", "NSSAAF", "001-01")
        self.ask_directly(second, None)
        self.assertEqual(self.reasons()[-1][1], "not_an_enrolled_nssaaf")
        self.authenticator._nssaafs |= {second.instance_id}
        state = self.ask_directly(NSSAAF, None).state
        self.ask_directly(second, state)
        self.assertEqual(self.reasons()[-1][1], "dialogue_not_known")
        self.assertIn(state, self.authenticator._dialogues)  # The right one can go on

    def test_dialogues_have_limits(self):
        for name, value in (("_MOST_ROUNDS", 0), ("_MOST_DIALOGUES", 1)):
            self.addCleanup(setattr, slice_authentication, name, getattr(slice_authentication, name))
            setattr(slice_authentication, name, value)
        state = self.ask_directly(NSSAAF, None).state
        self.ask_directly(NSSAAF, None, OTHER_GPSI)
        self.assertEqual(self.reasons()[-1], (OTHER_GPSI, "too_many_dialogues"))
        self.ask_directly(NSSAAF, state)
        self.assertEqual(self.reasons()[-1][1], "dialogue_too_long")

    def test_a_withdrawal_ends_the_permission(self):
        self.permit()
        self.assertEqual(self.slices().renew([SUPI, OTHER]), {OTHER})
        self.slices().revoke(SUPI)
        self.assertEqual(self.slices().renew([SUPI]), {SUPI})
        self.assertFalse(self.ask_for_slice())

    def test_the_nssaaf_checks_the_amf(self):
        path = lab_core.AUTHENTICATION_PATH
        content = json.dumps({"gpsi": GPSI, "snssai": {"sst": 1, "sd": "0000a1"},
                              "eapIdRsp": "AgAABQE="}).encode()
        client = self.client(AMF, NSSAAF)
        self.assertEqual(client.request("POST", path, {}, content).status, 401)
        with self.assertRaises(OSError):
            events.get_token(self.client(SMF, NRF), SMF, NSSAAF, "nnssaaf-nssaa", SLICE)
        token = events.get_token(self.client(AMF, NRF), AMF, NSSAAF, "nnssaaf-nssaa", SLICE)
        headers = {"authorization": f"Bearer {token}"}
        for method, where, body, status in (
            ("POST", path, b"{}", 400), ("POST", path, content.replace(b"AgAABQE=", b"AQAABQE="), 400),
            ("POST", path, content.replace(b"AgAABQE=", b"?"), 400),
            ("PUT", f"{path}/unknown", content.replace(b"eapIdRsp", b"eapMessage"), 404),
            ("PUT", path, content, 404), ("GET", path, b"", 404),
        ):
            with self.subTest(method=method, where=where, body=body):
                self.assertEqual(client.request(method, where, headers, body).status, status)

    def test_a_device_that_answers_wrongly_gets_nothing(self):
        self.permit()
        for answer in (None, b"", nas.write_message(nas.SliceMessage(nas.COMPLETE, "9", bytes(5)))):
            with self.subTest(answer), self.assertRaises(OSError):
                self.ask_for_slice(device=lambda _, answer=answer: answer)
        self.assertNotIn(SLICE, self.core.allowed(SUPI))


class WholeWayTests(NetworkCase):
    """The real device states of the Hub between the events and the withdrawal."""

    def setUp(self) -> None:
        super().setUp()
        self.real = QuarantineController(AccessPolicy(), self.audit, slices=self.slices())
        self.core_events = events.CoreEvents(
            Subscribers(self.real, {SUPI: SUPI}), self.incidents, self.audit, frozenset({SLICE}),
            withdraw=lambda device, reason: self.real.withdraw([device], reason),
            revoke=self.slices().revoke, clock=lambda: self.now)
        self.service._take = self.core_events.take
        self.subscribe()

    def clear(self) -> None:
        nonce = self.real.admit(SUPI)
        self.real.submit_evidence(SUPI, nonce, AccessContext(
            SUPI, SLICE, frozenset({SLICE}), True, True, 0.95, 0.1, 1.0))

    def test_clearance_event_quarantine_and_withdrawal(self):
        self.clear()
        self.assertIs(self.real.state(SUPI), DeviceState.PRODUCTION)
        self.assertEqual(self.core.allowed(SUPI), {"quarantine"})  # Permitted, not yet given
        self.assertTrue(self.ask_for_slice())
        self.assertTrue(self.core.open_session(SUPI, SLICE))
        self.amf.deregistered(SUPI)
        self.deliver()
        self.real.renew_slices()
        self.assertIs(self.real.state(SUPI), DeviceState.QUARANTINED)
        self.assertEqual(self.core.allowed(SUPI), {"quarantine"})
        self.assertEqual(self.core.sessions(SUPI), frozenset())
        self.assertFalse(self.ask_for_slice())  # It needs new evidence first

    def test_a_core_that_allows_too_much_is_corrected(self):
        """The slice was given past the Hub. The report of the SMF ends it."""
        self.real.admit(SUPI)
        self.core.authorize(SUPI, SLICE)
        self.core.open_session(SUPI, SLICE)
        self.smf.session_established(SUPI, SLICE)
        self.deliver()
        self.assertEqual(self.core.sessions(SUPI), frozenset())
        self.assertEqual(self.kinds(), [SignalKind.SESSION_WITHOUT_CLEARANCE])


class RunningHubTests(NetworkCase):
    """A complete Hub: the paths for devices, the incident desk, and the signaling."""

    def setUp(self) -> None:
        super().setUp()
        control, key = self.slices(), SharedKey(KEY)
        self.real = QuarantineController(
            AccessPolicy(), self.audit, slices=control,
            attestation=AttestationPolicy("v", key, {"good"}))
        self.verifier, self.grants = AttestationService("v", key), GrantAuthority("lab", KEY)
        subscribers = Subscribers(self.real, {SUPI: SUPI})
        self.desk = IncidentDesk(
            self.incidents, self.grants,
            GovernanceAgent({"lab"}, {f"incident.{item.value}" for item in Action}),
            self.audit, ["alice"], devices=subscribers, device_of=subscribers.device_of)
        gateway = PsDomainGateway(
            self.real, self.grants, GovernanceAgent({"lab"}, {"ps_domain.connect"}), self.audit, NETWORKS)
        self.hub = HubService(
            self.real, gateway, {SUPI: [SLICE]}, LocalJsonlSink(self.folder / "events"),
            parts=HubParts(incidents=self.desk))
        self.settings: dict[str, Any] = {
            "contexts": (self.holders[HUB.instance_id].context(server=True), self.context(HUB, True)),
            "nrf": self.client(HUB, NRF),
            "functions": {who: self.client(HUB, who) for who in (AMF, SMF, NWDAF)},
            "slices": control, "authenticator": self.authenticator, "subscribers": subscribers,
            "incidents": self.incidents, "audit": self.audit, "protected": {SLICE},
            "cells": {GNB.instance_id: DN}, "root": "https://hub.example", "interval_s": 0.02,
        }

    def run_hub(self, **changes: Any) -> CoreSignaling:
        """Start the signaling, and tell the lab where the Hub listens now."""
        signaling = CoreSignaling(self.hub, HUB, **{**self.settings, **changes}).start()
        self.addCleanup(signaling.close)

        def client(who: NfIdentity) -> Http2Client:
            found = Http2Client("127.0.0.1", signaling.event_port,
                                self.holders[who.instance_id].context(server=False), HUB.instance_id)
            self.addCleanup(found.close)
            return found

        for who, function in ((AMF, self.amf), (SMF, self.smf), (NWDAF, self.nwdaf)):
            function.events._consumers[HUB.instance_id] = client(who)
        self.gnb = lab_core.LabGnb(DN, client(GNB))
        self.nssaaf._hub = aaa.AccessLink(
            "127.0.0.1", signaling.aaa_port, self.context(NSSAAF, False), HUB.instance_id)
        self.addCleanup(self.nssaaf._hub.close)
        return signaling

    def until(self, true: Any) -> None:
        """Wait for something that happens in the background."""
        end = time.monotonic() + 10
        while not true():
            self.assertLess(time.monotonic(), end, "it did not happen")
            time.sleep(0.01)

    def ask(self, name: str, role: str, path: str, **body: Any) -> dict[str, Any]:
        status, answer = self.hub.handle(name, role, f"/v1/{path}", body)
        self.assertEqual(status, 200, answer)
        return answer

    def clear(self) -> None:
        self.ask("m", "monitor", "assessment", device_id=SUPI, trust_score=0.95, risk_score=0.1)
        self.ask(SUPI, "device", "admit")
        nonce = self.ask(SUPI, "device", "nonce")["nonce"]
        answer = self.ask(SUPI, "device", "evidence", nonce=nonce, slice=SLICE,
                          attestation=self.verifier.attest(SUPI, nonce, "good"))
        self.assertEqual(answer["state"], "production")

    def told(self) -> list[tuple[str, str]]:
        return [(str(item["subject"]), str(item["outcome"])) for item in self.audit.records()
                if item["event"] == "core_signaling"]

    def test_from_evidence_over_the_session_to_the_withdrawal(self):
        signaling = self.run_hub()
        self.until(lambda: not signaling.silent())
        self.assertFalse(self.ask_for_slice())
        self.clear()
        self.assertTrue(self.ask_for_slice())
        self.assertTrue(self.core.open_session(SUPI, SLICE))
        self.smf.session_established(SUPI, SLICE)
        self.deliver()
        self.assertEqual(self.core.sessions(SUPI), {SLICE})  # Cleared, so it stays
        self.amf.deregistered(SUPI)
        self.deliver()
        self.assertEqual(self.ask(SUPI, "device", "state")["state"], "quarantined")
        self.hub.maintain()
        self.assertEqual(self.core.allowed(SUPI), {"quarantine"})
        self.assertEqual(self.told(), [])

    def test_signs_of_ran_and_core_reach_a_person_who_blocks_the_device(self):
        signaling = self.run_hub()
        self.until(lambda: not signaling.silent())
        self.clear()
        self.assertTrue(self.ask_for_slice())
        self.assertEqual(self.gnb.alarm(events.ALARM_PATH, "INTEGRITY_VIOLATION", "INDETERMINATE"), 204)
        self.nwdaf.found(SUPI, "SUSPICION_OF_DDOS_ATTACK", 80)
        self.deliver()
        found = {item.subject: item for item in self.incidents.incidents()}
        self.assertEqual(len(found), 2)  # The gNB, and the device
        incident = found[SUPI].incident_id
        self.assertIn(incident, str(self.ask("alice", "operator", "incidents")))
        grant = self.grants.issue(
            subject="alice", audience=AUDIENCE, capabilities=["incident.block_device"], targets=[SUPI])
        self.ask("alice", "operator", "incident/decide", incident_id=incident,
                 action="block_device", grant=grant)
        self.assertIs(self.real.state(SUPI), DeviceState.BLOCKED)
        self.assertEqual(self.core.allowed(SUPI), {"quarantine"})
        self.assertFalse(self.ask_for_slice())

    def test_a_silent_function_is_written_down_once_and_when_it_is_back(self):
        client = self.settings["functions"][AMF]
        real = client.request
        client.request = lambda *_: (_ for _ in ()).throw(OSError("no answer"))
        signaling = self.run_hub()
        self.until(lambda: signaling.silent() == {AMF.instance_id} and self.told())
        time.sleep(0.2)  # About ten more attempts
        self.assertEqual(self.told(), [(AMF.instance_id, "lost")])
        client.request = real
        self.until(lambda: len(self.told()) == 2)
        self.assertEqual(self.told()[1], (AMF.instance_id, "restored"))
        self.assertEqual(signaling.silent(), frozenset())

    def test_an_answer_that_makes_no_sense_does_not_end_the_attempts(self):
        client = self.settings["functions"][SMF]
        real = client.request
        client.request = lambda *_: None
        signaling = self.run_hub()
        self.until(lambda: self.told() == [(SMF.instance_id, "lost")])
        client.request = real
        self.until(lambda: not signaling.silent())

    def test_a_withdrawal_that_failed_is_repeated_without_a_new_event(self):
        """The NSSAAF is away while a wrong setting in the core allows a session."""
        signaling = self.run_hub()
        self.until(lambda: not signaling.silent())
        self.ask(SUPI, "device", "admit")
        self.core.authorize(SUPI, SLICE)
        self.core.open_session(SUPI, SLICE)
        real = self.aaa.disconnect
        self.aaa.disconnect = cast(Any, lambda *_: (_ for _ in ()).throw(OSError("no answer")))
        self.smf.session_established(SUPI, SLICE)
        self.deliver()
        self.assertEqual(self.core.sessions(SUPI), {SLICE})
        self.until(lambda: ("withdrawals", "lost") in self.told())
        self.assertEqual(signaling.silent(), frozenset())  # The events still arrive
        self.aaa.disconnect = cast(Any, real)
        self.until(lambda: not self.core.sessions(SUPI))
        self.until(lambda: ("withdrawals", "restored") in self.told())

    def test_a_full_disk_does_not_end_the_attempts(self):
        client = self.settings["functions"][NWDAF]
        real, append = client.request, self.audit.append
        client.request = lambda *_: (_ for _ in ()).throw(OSError("no answer"))
        failed: list[int] = []

        def full(**record: Any) -> None:
            if record["event"] == "core_signaling":
                failed.append(1)
                raise OSError("disk full")
            append(**record)

        self.audit.append = cast(Any, full)
        signaling = self.run_hub()
        self.until(lambda: len(failed) > 2)
        self.audit.append = cast(Any, append)
        self.until(lambda: self.told() == [(NWDAF.instance_id, "lost")])
        client.request = real
        self.until(lambda: not signaling.silent())

    def test_after_the_end_nothing_is_accepted_and_the_core_sends_nothing(self):
        signaling = self.run_hub()
        self.until(lambda: not signaling.silent())
        signaling.close()
        for function in (self.amf, self.smf, self.nwdaf):
            self.assertEqual(function.events._subscriptions, {})
        self.assertRaises(OSError, self.gnb.alarm, events.ALARM_PATH, "INTEGRITY_VIOLATION", "X")
        self.assertRaises(RuntimeError, signaling.start)

    def test_another_hub_goes_on_at_the_same_addresses(self):
        """What a ClusterHub does: it builds a connected Hub, and stands it down later."""
        first = self.run_hub()
        ports = first.event_port, first.aaa_port
        first.close()
        one = ConnectedHub(self.hub, CoreSignaling(self.hub, HUB, **self.settings, ports=ports))
        self.assertEqual(one.handle("alice", "operator", "/v1/incidents", {})[0], 200)
        self.assertEqual(one.handle("m", "monitor", "/v1/signaling", {})[0], 403)
        silent: Any = lambda hub: hub.handle("alice", "operator", "/v1/signaling", {})[1]["silent"]
        self.until(lambda: not silent(one))
        one.maintain()
        one.stand_down()
        self.assertEqual(self.amf.events._subscriptions, {})
        two = ConnectedHub(self.hub, CoreSignaling(self.hub, HUB, **self.settings, ports=ports))
        self.addCleanup(two.stand_down)
        self.until(lambda: not silent(two))
        self.clear()
        self.assertTrue(self.ask_for_slice())
        self.amf.deregistered(SUPI)
        self.deliver()
        self.assertIs(self.real.state(SUPI), DeviceState.QUARANTINED)

    def test_wrong_settings_are_refused(self):
        for name, value in (("interval_s", 0), ("interval_s", True), ("protected", set()),
                            ("protected", SLICE), ("root", "http://hub.example"),
                            ("root", "https://hub.example/"), ("functions", {GNB: None})):
            with self.subTest(name, value=value), self.assertRaises(ValueError):
                CoreSignaling(self.hub, HUB, **{**self.settings, name: value})

    def test_a_port_that_is_taken_leaves_no_other_open(self):
        with self.assertRaises(OSError):
            CoreSignaling(self.hub, HUB, **self.settings, ports=(0, self.hub_aaa.port))


@skipUnless(
    os.environ.get("SPEC_3GPP") and find_spec("jsonschema") and find_spec("yaml"),
    "needs the OpenAPI files of 3GPP in SPEC_3GPP",
)
class SchemaTests(NetworkCase):
    """Compare what is sent with the files that 3GPP publishes."""

    def check(self, file: str, name: str, value: Any) -> None:
        import jsonschema
        import referencing
        import referencing.jsonschema
        import yaml

        def load(uri: str) -> Any:
            if uri not in FILES:
                text = (Path(os.environ["SPEC_3GPP"]) / uri).read_text("utf-8")
                content = yaml.load(text, getattr(yaml, "CSafeLoader", yaml.SafeLoader))
                if uri == "TS28532_PerfMnS.yaml":
                    # The file wants exactly one of whole number and number to fit. In JSON
                    # Schema, a whole number is also a number, so none could ever pass
                    value = content["components"]["schemas"]["PerfMetricValue"]
                    value["anyOf"] = value.pop("oneOf")
                FILES[uri] = referencing.jsonschema.DRAFT4.create_resource(content)
            return FILES[uri]

        registry = cast(Any, referencing.Registry)(retrieve=load)
        reference = {"$ref": f"{file}#/components/schemas/{name}"}
        jsonschema.Draft4Validator(reference, registry=registry).validate(value)

    def test_the_subscriptions(self):
        until = self.now + 600
        for file, name, body in (
            ("TS29518_Namf_EventExposure.yaml", "AmfCreateEventSubscription", messages.amf_subscription),
            ("TS29508_Nsmf_EventExposure.yaml", "NsmfEventExposure", messages.smf_subscription),
            ("TS29520_Nnwdaf_EventsSubscription.yaml", "NnwdafEventsSubscription",
             messages.nwdaf_subscription),
        ):
            value = body(HUB.instance_id, "https://hub.example/x", "c", until)
            self.check(file, name, value)
            broken = copy.deepcopy(value)
            key = next(name for name in ("subscription", "eventSubs", "eventSubscriptions") if name in value)
            del broken[key]
            with self.assertRaises(Exception):
                self.check(file, name, broken)

    def test_the_notifications(self):
        sent: list[tuple[str, Any]] = []
        dialogue: list[tuple[str, Any, Any]] = []
        real = Http2Client.request

        def noted(client: Any, method: str, path: str, headers: Any = None, body: bytes = b"") -> Any:
            if method == "POST" and path.startswith("/lab-"):
                sent.append((path, json.loads(body)))
            answer = real(client, method, path, headers, body)
            if path.startswith(lab_core.AUTHENTICATION_PATH):
                dialogue.append((method, json.loads(body), json.loads(answer.body)))
            return answer

        Http2Client.request = cast(Any, noted)
        self.addCleanup(setattr, Http2Client, "request", real)
        self.subscribe()
        self.amf.deregistered(SUPI)
        self.amf.context_released(SUPI, LOST)
        self.amf.many_registrations(SUPI, 9)
        self.smf.session_established(SUPI, SLICE)
        self.nwdaf.found(SUPI, "SUSPICION_OF_DDOS_ATTACK", 80)
        self.deliver()
        gnb = lab_core.LabGnb(DN, self.client(GNB, HUB))
        gnb.threshold_crossed(events.THRESHOLD_PATH, 1, "RRC.ConnEstabAtt.mo-Data", 9, 5)
        gnb.alarm(events.ALARM_PATH, "INTEGRITY_VIOLATION", "INDETERMINATE")
        self.slices().authorize(SUPI, SLICE)
        self.assertTrue(self.ask_for_slice())
        self.slices().revoke(SUPI)
        self.assertEqual({method for method, *_ in dialogue}, {"POST", "PUT"})
        for method, *bodies in dialogue:
            names = (("SliceAuthInfo", "SliceAuthContext") if method == "POST"
                     else ("SliceAuthConfirmationData", "SliceAuthConfirmationResponse"))
            for name, body in zip(names, bodies):
                self.check("TS29526_Nnssaaf_NSSAA.yaml", name, body)
        forms = {
            events.AMF_PATH: ("TS29518_Namf_EventExposure.yaml", "AmfEventNotification"),
            events.SMF_PATH: ("TS29508_Nsmf_EventExposure.yaml", "NsmfEventExposureNotification"),
            events.THRESHOLD_PATH: ("TS28532_PerfMnS.yaml", "NotifyThresholdCrossing"),
            events.ALARM_PATH: ("TS28111_FaultNrm.yaml", "NotifyNewAlarm"),
            lab_core.REVOCATION_PATH: ("TS29526_Nnssaaf_NSSAA.yaml", "SliceAuthRevocNotification"),
        }
        for path, body in sent:
            if path == events.NWDAF_PATH:
                for item in body:
                    self.check("TS29520_Nnwdaf_EventsSubscription.yaml",
                               "NnwdafEventsSubscriptionNotification", item)
            else:
                self.check(*forms[path], body)
        self.assertEqual({path for path, _ in sent}, {*forms, events.NWDAF_PATH})

    def test_the_names(self):
        import yaml

        def names(file: str, kind: str) -> set[str]:
            text = (Path(os.environ["SPEC_3GPP"]) / file).read_text("utf-8")
            form = yaml.safe_load(text)["components"]["schemas"][kind]
            return set((form.get("anyOf") or [form])[0]["enum"])

        self.assertLessEqual(set(messages.AMF_EVENTS), names(
            "TS29518_Namf_EventExposure.yaml", "AmfEventType"))
        self.assertIn("PDU_SES_EST", names("TS29508_Nsmf_EventExposure.yaml", "SmfEvent"))
        self.assertEqual(
            {*messages.ATTACK_EXCEPTIONS, *messages._RADIO_EXCEPTIONS},
            names("TS29520_Nnwdaf_EventsSubscription.yaml", "ExceptionId"))
        self.assertEqual(messages._ALARM_TYPES, names("TS28111_FaultNrm.yaml", "AlarmType"))
        self.assertEqual(messages._SEVERITIES, names("TS28111_FaultNrm.yaml", "PerceivedSeverity"))
