#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab versions of a device, gNB, AMF, SMF, NWDAF, and NSSAAF for the signaling.

They exist to test the Hub's side with real messages over real connections. They are no
implementation of these functions:

- What a device and a gNB do over the radio and over N2 is a method call here, such as
  ``LabAmf.context_released``. No RRC or NGAP message is encoded.
- The three NAS messages of slice authentication have their real bytes, but a method call
  carries them from the AMF to the device, without the protection of NAS.
- The messages to the Hub, to the NRF, and between NSSAAF and AMF are real: HTTP/2 or RADIUS,
  over TLS with certificates on both sides.
"""

from __future__ import annotations

import base64
import binascii
import json
import queue
import secrets
import ssl
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from security_hub.files import parse_json

from ..access.slices import LabCore
from ..network_functions.http2 import Http2Client, Request, Response
from ..network_functions.sba import LabProducer, NfIdentity, SbaError, slice_claim
from ..network_functions.sba_service import answer, problem, refusal
from ..network_functions.udm_service import read_time
from . import nas
from .aaa import ACCESS_ACCEPT, ACCESS_CHALLENGE, NOT_FOUND, PROHIBITED, UNAVAILABLE, AccessLink
from .eap import (
    FAILURE, IDENTITY, REQUEST, RESPONSE, SUCCESS, EapPeer, Packet, read_packet, write_packet,
)
from .events import get_token
from .messages import RADIO_CAUSES, date_time, read_snssai

REVOCATION_PATH = "/lab-amf/v1/slice-revocations"
AUTHENTICATION_PATH = "/nnssaaf-nssaa/v1/slice-authentications"
_NSSAA = "nnssaaf-nssaa"
_LONGEST_S = 60.0  # The AMF gives the whole dialogue this time
_MOST_CONTEXTS = 1_000
_ATTEMPTS = 5
_MAXIMUM_WAITING = 1_000


@dataclass(frozen=True)
class _Subscription:
    """What a consumer asked for."""

    consumer: str
    correlation: str
    path: str
    events: frozenset[str]
    until: float


class EventSource:
    """The part that AMF, SMF, and NWDAF share: subscriptions, and sending notifications.

    Each notification goes out in the background, and again after a failure, up to five
    times. ``consumers`` maps an instance id to a connection, so a subscription cannot make
    this function connect to any other address.
    """

    def __init__(
        self, producer: LabProducer, service: str, consumers: Mapping[str, Http2Client],
        read: Callable[[dict[str, Any]], tuple[str, str, list[str], str]],
        write: Callable[[str, str, dict[str, Any]], Any],
        *, retry_s: float = 0.2, clock: Callable[[], float] = time.time,
    ) -> None:
        self._producer, self._service, self._consumers = producer, service, dict(consumers)
        self._read, self._write, self._retry_s, self._clock = read, write, retry_s, clock
        self._subscriptions: dict[str, _Subscription] = {}
        self._waiting: queue.Queue[tuple[_Subscription, Any] | None] = queue.Queue(_MAXIMUM_WAITING)
        self._lock = threading.Lock()
        self.path = f"/{service}/v1/subscriptions"
        self.lost = 0  # Notifications that nobody confirmed
        threading.Thread(target=self._send, daemon=True).start()

    def close(self) -> None:
        """Stop the thread after everything that waits."""
        self._waiting.put(None)

    def wait(self) -> None:
        """Return when each notification was confirmed or given up."""
        self._waiting.join()

    def handle(self, caller: NfIdentity, request: Request) -> Response:
        """Create or delete a subscription, for a caller with a token."""
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        try:
            self._producer.handle(
                caller, token if scheme.lower() == "bearer" else "", self._service, None
            )
        except SbaError as error:
            return refusal(error, f"/{self._service}/v1", self._service, None)
        if request.method == "POST" and request.path == self.path:
            return self._create(caller, request)
        name = request.path.removeprefix(f"{self.path}/")
        with self._lock:
            found = self._subscriptions.get(name)
            if found is None or found.consumer != caller.instance_id:
                return problem(404, "SUBSCRIPTION_NOT_FOUND")
            if request.method != "DELETE":
                return problem(405)
            del self._subscriptions[name]
        return Response(204)

    def _create(self, caller: NfIdentity, request: Request) -> Response:
        """Note a subscription. The consumer must be the caller, and known here."""
        try:
            body = parse_json(request.body.decode())
            correlation, uri, events, until = self._read(body)
            root, _, path = uri.removeprefix("https://").partition("/")
            if not uri.startswith("https://") or not root or not correlation or not events:
                raise ValueError("expected an address with TLS")
            item = _Subscription(
                caller.instance_id, correlation, f"/{path}", frozenset(events), read_time(until)
            )
        except (AttributeError, KeyError, TypeError, ValueError):
            return problem(400, "MANDATORY_IE_INCORRECT")
        if caller.instance_id not in self._consumers:
            return problem(403)
        name = secrets.token_hex(8)
        with self._lock:
            self._subscriptions[name] = item
        location = f"https://{self._service}.example{self.path}/{name}"
        created = {**body, "subscriptionId": location} if "subscription" in body else body
        return answer(201, created, {"location": location})

    def publish(self, event: str, report: dict[str, Any]) -> int:
        """Send a report to every consumer of this event, and return their number."""
        now, sent = self._clock(), 0
        with self._lock:
            self._subscriptions = {
                name: item for name, item in self._subscriptions.items() if item.until > now
            }
            for name, item in self._subscriptions.items():
                if event in item.events:
                    self._waiting.put_nowait((item, self._write(item.correlation, name, report)))
                    sent += 1
        return sent

    def _send(self) -> None:
        """Deliver one notification after the other."""
        while True:
            waiting = self._waiting.get()
            try:
                if waiting is None:
                    return
                item, body = waiting
                self.lost += not self._deliver(item, json.dumps(body).encode())
            finally:
                self._waiting.task_done()

    def _deliver(self, item: _Subscription, body: bytes) -> bool:
        """Send one notification until it is confirmed or refused for good."""
        for attempt in range(_ATTEMPTS):
            if attempt:
                time.sleep(self._retry_s)
            try:
                status = self._consumers[item.consumer].request(
                    "POST", item.path, {"content-type": "application/json"}, body
                ).status
            except OSError:
                continue
            if status < 500:
                return status == 204
        return False


def _read_amf(body: dict[str, Any]) -> tuple[str, str, list[str], str]:
    """Read an ``AmfCreateEventSubscription``."""
    item = body["subscription"]
    return (item["notifyCorrelationId"], item["eventNotifyUri"],
            [event["type"] for event in item["eventList"]], item["options"]["expiry"])


def _read_smf(body: dict[str, Any]) -> tuple[str, str, list[str], str]:
    """Read an ``NsmfEventExposure``."""
    return (body["notifId"], body["notifUri"],
            [event["event"] for event in body["eventSubs"]], body["expiry"])


def _read_nwdaf(body: dict[str, Any]) -> tuple[str, str, list[str], str]:
    """Read an ``NnwdafEventsSubscription``."""
    return (body["notifCorrId"], body["notificationURI"],
            [event["event"] for event in body["eventSubscriptions"]], body["evtReq"]["monDur"])


class LabDevice:
    """A device that proves itself for a slice with its certificate."""

    def __init__(self, context: ssl.SSLContext, server_name: str = "localhost") -> None:
        self._context, self._server_name = context, server_name
        self._peer: EapPeer | None = None
        self.results: list[bool] = []  # What the device believes about each dialogue

    def receive(self, message: bytes) -> bytes | None:
        """Take a NAS message of the AMF, and return the answer if there is one."""
        read = nas.read_message(message)
        packet = read_packet(read.eap)
        if packet.kind == IDENTITY or self._peer is None:
            self._peer = EapPeer(self._context, self._server_name)
        answer = self._peer.receive(read.eap)
        if read.kind == nas.RESULT:
            self.results.append(bool(self._peer.succeeded))
            self._peer = None
            return None
        if answer is None:
            raise ValueError("the result has its own message")
        return nas.write_message(nas.SliceMessage(nas.COMPLETE, read.s_nssai, answer))


class SliceAuthentication:
    """The AMF's use of ``Nnssaaf_NSSAA_Authenticate`` (TS 29.526)."""

    def __init__(
        self, own: NfIdentity, nssaaf: NfIdentity, nrf: Http2Client, client: Http2Client
    ) -> None:
        self._own, self._nssaaf, self._nrf, self._client = own, nssaaf, nrf, client
        self._token, self._token_for, self._token_until = "", "", 0.0

    def send(
        self, gpsi: str, s_nssai: str, eap: bytes, context: str | None
    ) -> tuple[bytes, str]:
        """Send an EAP packet of the device. Return the answer and the id of the dialogue.

        A PermissionError means that the AAA server refused at once.
        """
        body: dict[str, Any] = {"gpsi": gpsi, "snssai": slice_claim(s_nssai)}
        content = base64.b64encode(eap).decode()
        if context is None:
            body |= {"eapIdRsp": content, "amfInstanceId": self._own.instance_id}
        else:
            body["eapMessage"] = content
        now = time.monotonic()
        if self._token_for != s_nssai or now >= self._token_until:
            self._token = get_token(self._nrf, self._own, self._nssaaf, _NSSAA, s_nssai)
            self._token_for, self._token_until = s_nssai, now + 60  # The lab NRF gives 120 s
        answered = self._client.request(
            "PUT" if context else "POST",
            f"{AUTHENTICATION_PATH}/{context}" if context else AUTHENTICATION_PATH,
            {"authorization": f"Bearer {self._token}", "content-type": "application/json"},
            json.dumps(body).encode(),
        )
        if answered.status == 403:
            raise PermissionError("the AAA server refused")
        if answered.status not in (200, 201):
            raise OSError(f"the NSSAAF answered {answered.status}")
        try:
            read = parse_json(answered.body.decode())
            return _bytes(read["eapMessage"]), context or read["authCtxId"]
        except (KeyError, TypeError, ValueError) as error:
            raise OSError("the NSSAAF sent a wrong answer") from error


def _bytes(value: Any) -> bytes:
    """Return the bytes of an ``EapMessage``."""
    if not isinstance(value, str):
        raise ValueError("expected an EAP message")
    try:
        return base64.b64decode(value, validate=True)
    except binascii.Error as error:
        raise ValueError("expected an EAP message") from error


class LabAmf:
    """An AMF: reports events, and withdraws a slice when the NSSAAF says so.

    ``core`` holds the slices and sessions of each subscriber, named by the SUPI.
    """

    def __init__(
        self, producer: LabProducer, consumers: Mapping[str, Http2Client], core: LabCore,
        nssaaf_id: str, supi_of: Mapping[str, str], clock: Callable[[], float] = time.time,
    ) -> None:
        self.events = EventSource(
            producer, "namf-evts", consumers, _read_amf,
            lambda correlation, _, report: {
                "notifyCorrelationId": correlation, "reportList": [report]},
            clock=clock,
        )
        self._core, self._nssaaf_id, self._clock = core, nssaaf_id, clock
        self._supi_of = dict(supi_of)  # From the GPSI
        self._running: dict[tuple[str, str], object] = {}  # Dialogues, by device and slice
        self._lock = threading.Lock()

    def authenticate_slice(
        self, gpsi: str, s_nssai: str, device: Callable[[bytes], bytes | None],
        nssaaf: SliceAuthentication,
    ) -> bool:
        """The device asked for a slice that needs slice authentication (TS 23.502 4.2.9.2).

        ``device`` carries a NAS message to the device, and brings back its answer. The slice
        is allowed only after EAP-Success. An OSError means that there was no result; then
        nothing changes, and the device can ask again.
        """
        supi, mark = self._supi_of[gpsi], object()
        with self._lock:
            self._running[supi, s_nssai] = mark

        def ask(kind: int, eap: bytes) -> bytes | None:
            """Send one NAS message."""
            return device(nas.write_message(nas.SliceMessage(kind, s_nssai, eap)))

        try:
            until, context = self._clock() + _LONGEST_S, None
            eap = write_packet(Packet(REQUEST, 0, IDENTITY))
            while (packet := read_packet(eap)).code == REQUEST:
                if self._clock() > until:
                    raise OSError("the slice authentication took too long")
                answer = nas.read_message(ask(nas.COMMAND, eap) or b"")
                if (answer.kind, answer.s_nssai) != (nas.COMPLETE, s_nssai):
                    raise OSError("the device answered for another slice")
                try:
                    eap, context = nssaaf.send(gpsi, s_nssai, answer.eap, context)
                except PermissionError:
                    eap = write_packet(Packet(FAILURE, read_packet(answer.eap).identifier))
            with self._lock:
                # A withdrawal that came in the meantime is newer than this result
                accepted = packet.code == SUCCESS and self._running.get((supi, s_nssai)) is mark
                if accepted:
                    self._core.authorize(supi, s_nssai)
                else:
                    self._core.revoke_slice(supi, s_nssai)
            if packet.code == SUCCESS and not accepted:
                eap = write_packet(Packet(FAILURE, packet.identifier))
            ask(nas.RESULT, eap)
            return accepted
        except ValueError as error:
            raise OSError(f"the slice authentication broke off: {error}") from error
        finally:
            with self._lock:
                if self._running.get((supi, s_nssai)) is mark:
                    del self._running[supi, s_nssai]

    def handle(self, caller: NfIdentity, request: Request) -> Response:
        """Answer a request of the Hub or a notification of the NSSAAF."""
        if request.path != REVOCATION_PATH:
            return self.events.handle(caller, request)
        if caller.instance_id != self._nssaaf_id:
            return problem(403)
        try:
            body = parse_json(request.body.decode())
            if request.method != "POST" or body["notifType"] != "SLICE_REVOCATION":
                raise ValueError("expected a revocation")
            supi, s_nssai = self._supi_of[body["gpsi"]], read_snssai(body["snssai"])
        except (KeyError, TypeError, ValueError):
            return problem(400, "MANDATORY_IE_INCORRECT")
        # Here an AMF sends the UE Configuration Update over N1, and the PDU SESSION RESOURCE
        # RELEASE COMMAND or the UE CONTEXT RELEASE COMMAND over N2
        with self._lock:
            self._running.pop((supi, s_nssai), None)
            self._core.revoke_slice(supi, s_nssai)
        return Response(204)

    def deregistered(self, supi: str) -> None:
        """The device has left the network."""
        self._report("REGISTRATION_STATE_REPORT", supi, rmInfoList=[
            {"rmState": "DEREGISTERED", "accessType": "3GPP_ACCESS"}])

    def registered(self, supi: str) -> None:
        """The device has registered."""
        self._report("REGISTRATION_STATE_REPORT", supi, rmInfoList=[
            {"rmState": "REGISTERED", "accessType": "3GPP_ACCESS"}])

    def context_released(self, supi: str, cause: str) -> None:
        """A gNB sent a UE CONTEXT RELEASE REQUEST with this radio network cause over N2."""
        self._report("COMMUNICATION_FAILURE_REPORT", supi, commFailure={
            "ranReleaseCode": {"group": 0, "value": RADIO_CAUSES.index(cause)}})

    def many_registrations(self, supi: str, number: int) -> None:
        """The device sent many Registration Requests because it moved."""
        self._report("FREQUENT_MOBILITY_REGISTRATION_REPORT", supi, registrationNumber=number)

    def _report(self, kind: str, supi: str, **more: Any) -> None:
        """Send an ``AmfEventReport``."""
        self.events.publish(kind, {
            "type": kind, "state": {"active": True}, "timeStamp": date_time(self._clock()),
            "supi": supi, **more,
        })


class LabSmf:
    """An SMF that reports each new session."""

    def __init__(
        self, producer: LabProducer, consumers: Mapping[str, Http2Client],
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.events = EventSource(
            producer, "nsmf-event-exposure", consumers, _read_smf,
            lambda correlation, _, report: {"notifId": correlation, "eventNotifs": [report]},
            clock=clock,
        )
        self.handle, self._clock = self.events.handle, clock

    def session_established(self, supi: str, s_nssai: str, session_id: int = 1) -> None:
        """A device opened a session, and the SMF set up its tunnel over N4 and N2."""
        self.events.publish("PDU_SES_EST", {
            "event": "PDU_SES_EST", "timeStamp": date_time(self._clock()), "supi": supi,
            "pduSeId": session_id, "snssai": slice_claim(s_nssai), "dnn": "internet",
        })


class LabNwdaf:
    """An NWDAF that reports a finding. It analyses nothing."""

    def __init__(
        self, producer: LabProducer, consumers: Mapping[str, Http2Client],
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.events = EventSource(
            producer, "nnwdaf-eventssubscription", consumers, _read_nwdaf,
            lambda correlation, name, report: [{
                "subscriptionId": name, "notifCorrId": correlation,
                "eventNotifications": [report]}],
            clock=clock,
        )
        self.handle, self._clock = self.events.handle, clock

    def found(self, supi: str, exception: str, confidence: int) -> None:
        """Report abnormal behaviour of one device."""
        self.events.publish("ABNORMAL_BEHAVIOUR", {
            "event": "ABNORMAL_BEHAVIOUR", "timeStampGen": date_time(self._clock()),
            "abnorBehavrs": [{
                "supis": [supi], "excep": {"excepId": exception}, "confidence": confidence}],
        })


@dataclass
class _Context:
    """One slice authentication at the NSSAAF."""

    amf: str
    gpsi: str
    s_nssai: str
    user: bytes
    state: bytes | None
    until: float


class LabNssaaf:
    """An NSSAAF: brings EAP from the AMF to the AAA server, and withdrawals to the AMF.

    ``servers`` names the AAA servers that may withdraw each slice (TS 29.561 clause
    16.2.2). ``amf_of`` answers what the UDM would: which AMF serves this GPSI. The NSSAAF
    may confirm before the AMF has answered. This one waits, so that the Hub learns of a
    failure.
    """

    def __init__(
        self, servers: Mapping[str, frozenset[str]], amf_of: Callable[[str], str | None],
        amfs: Mapping[str, Http2Client], *, own_id: str = "", producer: LabProducer | None = None,
        hub: AccessLink | None = None, clock: Callable[[], float] = time.time,
    ) -> None:
        self._servers, self._amf_of, self._amfs = dict(servers), amf_of, dict(amfs)
        self._own_id, self._producer, self._hub, self._clock = own_id, producer, hub, clock
        self._contexts: dict[str, _Context] = {}
        self._lock = threading.Lock()

    def handle(self, caller: NfIdentity, request: Request) -> Response:
        """Answer ``Nnssaaf_NSSAA_Authenticate`` of an AMF (TS 29.526)."""
        if self._producer is None or self._hub is None:
            return problem(503)
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        try:
            self._producer.handle(
                caller, token if scheme.lower() == "bearer" else "", _NSSAA, None)
        except SbaError as error:
            return refusal(error, f"/{_NSSAA}/v1", _NSSAA, None)
        name = request.path.removeprefix(f"{AUTHENTICATION_PATH}/")
        if (request.method, request.path) != ("POST", AUTHENTICATION_PATH) and (
            request.method != "PUT" or name == request.path
        ):
            return problem(404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")
        first = request.method == "POST"
        try:
            body = parse_json(request.body.decode())
            gpsi, s_nssai = body["gpsi"], read_snssai(body["snssai"])
            eap = _bytes(body["eapIdRsp" if first else "eapMessage"])
            packet = read_packet(eap)
            if not isinstance(gpsi, str) or packet.code != RESPONSE:
                raise ValueError("expected a response of a device")
        except (KeyError, TypeError, ValueError):
            return problem(400, "MANDATORY_IE_INCORRECT")
        now = self._clock()
        with self._lock:
            self._contexts = {key: item for key, item in self._contexts.items() if item.until > now}
            if first:
                if len(self._contexts) >= _MOST_CONTEXTS:
                    return problem(503, "NF_CONGESTION")
                context = _Context(
                    caller.instance_id, gpsi, s_nssai, packet.data[:253], None, now + _LONGEST_S)
                name = secrets.token_hex(8)
            else:
                found = self._contexts.get(name)
                if found is None or (found.amf, found.gpsi, found.s_nssai) != (
                    caller.instance_id, gpsi, s_nssai
                ):
                    return problem(404, "CONTEXT_NOT_FOUND")
                context = self._contexts.pop(name)
        return self._ask_hub(name, context, eap, first)

    def _ask_hub(self, name: str, context: _Context, eap: bytes, first: bool) -> Response:
        """Bring one EAP packet to the AAA server, and its answer to the AMF."""
        assert self._hub is not None  # Checked by the caller
        try:
            answered = self._hub.send(
                self._own_id, context.gpsi, context.s_nssai, context.user, eap, context.state)
        except OSError:
            return problem(504, "UPSTREAM_SERVER_ERROR")
        except ValueError:
            return problem(400, "MANDATORY_IE_INCORRECT")
        body: dict[str, Any] = {
            "gpsi": context.gpsi, "snssai": slice_claim(context.s_nssai),
            "eapMessage": base64.b64encode(answered.eap).decode(),
        }
        if answered.code == ACCESS_CHALLENGE:
            context.state = answered.state
            with self._lock:
                self._contexts[name] = context
        elif first:
            return problem(403, "SLICE_AUTH_REJECTED")
        else:
            accepted = answered.code == ACCESS_ACCEPT
            body["authResult"] = "EAP_SUCCESS" if accepted else "EAP_FAILURE"
        if first:
            return answer(201, body | {"authCtxId": name}, {
                "location": f"https://nssaaf.example{AUTHENTICATION_PATH}/{name}"})
        return answer(200, body)

    def withdraw(self, caller: NfIdentity, gpsi: str, s_nssai: str) -> int | None:
        """Return None if the slice is withdrawn, or an Error-Cause of RFC 5176."""
        if caller.instance_id not in self._servers.get(s_nssai, frozenset()):
            return PROHIBITED
        amf = self._amf_of(gpsi)
        if amf is None:
            return NOT_FOUND
        answered = self._amfs[amf].request(
            "POST", REVOCATION_PATH, {"content-type": "application/json"}, json.dumps({
                "notifType": "SLICE_REVOCATION", "gpsi": gpsi, "snssai": slice_claim(s_nssai),
            }).encode(),
        )
        return None if answered.status == 204 else UNAVAILABLE


class LabGnb:
    """The management side of a gNB: alarms and crossed thresholds, straight to the Hub."""

    def __init__(
        self, system_dn: str, hub: Http2Client, clock: Callable[[], float] = time.time
    ) -> None:
        self._dn, self._hub, self._clock = system_dn, hub, clock
        self._number = 0

    def threshold_crossed(self, path: str, cell: int, counter: str, value: int, limit: int) -> int:
        """Report that a counter of a cell went above its limit. Return the HTTP status."""
        return self._send(path, "notifyThresholdCrossing", self.cell(cell), {
            "observedPerfMetricName": counter, "observedPerfMetricValue": value,
            "observedPerfMetricDirection": "UP", "thresholdValue": limit,
            "monitorGranularityPeriod": 60,
        })

    def alarm(self, path: str, kind: str, cause: str, severity: str = "MAJOR") -> int:
        """Report an alarm of the gNB itself. Return the HTTP status."""
        return self._send(path, "notifyNewAlarm", self._dn, {
            "alarmId": secrets.token_hex(8), "alarmType": kind, "probableCause": cause,
            "perceivedSeverity": severity,
        })

    def cell(self, number: int) -> str:
        """Return the distinguished name of a cell."""
        return f"{self._dn},GNBCUCPFunction=1,NRCellCU={number}"

    def _send(self, path: str, kind: str, place: str, more: dict[str, Any]) -> int:
        """Send one notification with the header of TS 28.623."""
        self._number += 1
        return self._hub.request("POST", path, {"content-type": "application/json"}, json.dumps({
            "href": place, "notificationId": self._number, "notificationType": kind,
            "eventTime": date_time(self._clock()), "systemDN": self._dn, **more,
        }).encode()).status
