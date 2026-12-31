#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Receive events from the RAN and the core over HTTP/2, and act on them.

``CoreEventService`` is the address that receives notifications. It accepts each one only
from the function that the Hub subscribed to, or from an enrolled gNB. ``CoreSubscription``
keeps a subscription alive. ``CoreEvents`` decides what an event means:

- A device that left the network goes back to quarantine at once.
- A session on a protected slice without a clearance is withdrawn, and is a strong sign.
- Everything else is a sign for the incident agent. A person decides about it.

A cell has no automatic consequence at all. Lost radio links look the same after a jammer, a
storm, and a tunnel, so they are weak signs, and many devices at once point to a shared cause.
"""

from __future__ import annotations

import contextlib
import json
import secrets
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from security_hub.agents.analysis.incidents import (
    IncidentAgent, Signal, SignalKind, Source, SubjectType,
)
from security_hub.checks import is_number, require_name
from security_hub.files import parse_json

from ..audit.audit_log import AuditLog
from ..network_functions.http2 import Http2Client, Request, Response
from ..network_functions.sba import NfIdentity
from ..network_functions.sba_service import problem, token_request
from ..parts import Subscribers
from . import messages
from .messages import CoreEvent, EventKind

AMF_PATH = "/lab-hub/v1/events/amf"
SMF_PATH = "/lab-hub/v1/events/smf"
NWDAF_PATH = "/lab-hub/v1/events/nwdaf"
# TS 28.532 fixes the last part. The alarms of TS 28.111 go to the address itself
THRESHOLD_PATH = "/lab-hub/v1/ran/notificationSink"
ALARM_PATH = "/lab-hub/v1/ran/alarms"
_VERSION = "lab-core-events-v1"
_OLDEST_S = 3600.0  # An older event says nothing about now
_SKEW_S = 60.0
_REMEMBERED = 10_000

_SIGNS = {
    EventKind.PROTECTION_REFUSED: (Source.CORE, SignalKind.PROTECTION_REFUSED),
    EventKind.MANY_REGISTRATIONS: (Source.CORE, SignalKind.MANY_REGISTRATIONS),
    EventKind.ABNORMAL_BEHAVIOUR: (Source.CORE, SignalKind.ABNORMAL_BEHAVIOUR),
    EventKind.CELL_LOAD: (Source.RAN, SignalKind.CELL_LOAD),
    EventKind.RAN_SECURITY_ALARM: (Source.RAN, SignalKind.RAN_SECURITY_ALARM),
}


@dataclass(frozen=True)
class EventPolicy:
    """How many lost radio links of one device within which time are a sign."""

    radio_losses: int = 5
    window_s: float = 300.0

    def __post_init__(self) -> None:
        if type(self.radio_losses) is not int or self.radio_losses < 1:
            raise ValueError("radio_losses must be a whole number from 1")
        if not is_number(self.window_s) or self.window_s <= 0:
            raise ValueError("window_s must be positive")


class CoreEvents:
    """Decide about events from the RAN and the core.

    ``withdraw`` sends a cleared device back to quarantine, with a reason: give
    ``HubService.withdraw``. ``revoke`` withdraws the slices of a device in the core, also if
    the Hub never cleared it: give ``AaaSlices.revoke``. ``protected`` are the slices that
    need a clearance.
    """

    def __init__(
        self,
        subscribers: Subscribers,
        incidents: IncidentAgent,
        audit: AuditLog,
        protected: frozenset[str],
        *,
        withdraw: Callable[[str, str], None],
        revoke: Callable[[str], None],
        policy: EventPolicy = EventPolicy(),
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(protected, frozenset) or not protected:
            raise ValueError("protected must be a set of slices")
        self._subscribers, self._incidents, self._audit = subscribers, incidents, audit
        self._protected, self._policy, self._clock = protected, policy, clock
        self._withdraw, self._revoke = withdraw, revoke
        self._lost: OrderedDict[str, deque[float]] = OrderedDict()
        self._to_revoke: dict[str, None] = {}  # Failed, and tried again
        self._number = 0
        self._lock = threading.Lock()

    def take(self, event: CoreEvent) -> None:
        """Act on one event. An OSError means that the sender should send it again."""
        now = self._clock()
        if event.at < now - _OLDEST_S:
            return
        at = min(event.at, now)
        if event.kind is EventKind.DEREGISTERED:
            device = self._subscribers.device_of(event.subject)
            if self._subscribers.cleared(event.subject):
                self._withdraw(device, "deregistered_in_the_core")
        elif event.kind is EventKind.SESSION_STARTED:
            self._session(event, at)
        elif event.kind is EventKind.RADIO_LOST:
            if self._is_often(event.subject, at):
                self._sign(event, at, Source.CORE, SignalKind.RADIO_FAILURES)
        else:
            self._sign(event, at, *_SIGNS[event.kind])

    def maintain(self) -> None:
        """Withdraw again what the core did not confirm. Call it every second."""
        with self._lock:
            waiting = list(self._to_revoke)
        failure = None
        for device in waiting:
            try:
                self._revoke(device)
            except OSError as error:
                failure = error
                continue
            with self._lock:
                self._to_revoke.pop(device, None)
        if failure:
            raise failure

    def _session(self, event: CoreEvent, at: float) -> None:
        """Compare a new session with the clearance. The core must not have allowed it."""
        if event.s_nssai not in self._protected or self._subscribers.cleared(event.subject):
            return
        device = self._subscribers.device_of(event.subject)
        with self._lock:
            self._to_revoke[device] = None
        self._sign(event, at, Source.CORE, SignalKind.SESSION_WITHOUT_CLEARANCE)
        try:
            self.maintain()
        except OSError:
            pass  # Noted, and tried again within a second

    def _is_often(self, subject: str, at: float) -> bool:
        """Count a lost radio link. Return True once when the limit is reached."""
        with self._lock:
            times = self._lost.setdefault(subject, deque())
            self._lost.move_to_end(subject)
            if len(self._lost) > _REMEMBERED:
                self._lost.popitem(last=False)
            times.append(at)
            newest = max(times)
            kept = [item for item in times if item > newest - self._policy.window_s]
            times.clear()
            if len(kept) >= self._policy.radio_losses:
                return True
            times.extend(kept)
            return False

    def _sign(self, event: CoreEvent, at: float, source: Source, kind: SignalKind) -> None:
        """Record a sign and hand it to the incident agent. Without a record there is none."""
        cell = source is Source.RAN
        subject = event.subject if cell else self._subscribers.device_of(event.subject)
        with self._lock:
            self._number += 1
            number = self._number
        self._audit.append(
            event="core_event", subject=subject, target=event.s_nssai or "network",
            outcome="sign", reason=f"{kind.value}:{event.detail}"[:256], policy_version=_VERSION,
        )
        self._incidents.add(Signal(
            f"{source.value}:{number}:{at}", at, source, kind,
            SubjectType.CELL if cell else SubjectType.DEVICE, subject, event.detail,
        ))


@dataclass(frozen=True)
class _Expected:
    """A subscription whose notifications the Hub accepts."""

    sender: str
    path: str
    until: float


class CoreEventService:
    """The Hub's address for notifications. Give ``handle`` to an ``Http2Server``.

    ``cells`` maps the instance id in the certificate of each gNB to its ``systemDN``, so
    that one gNB cannot speak for another.
    """

    def __init__(
        self, take: Callable[[CoreEvent], None], audit: AuditLog,
        cells: Mapping[str, str] | None = None, clock: Callable[[], float] = time.time,
    ) -> None:
        self._take, self._audit, self._clock = take, audit, clock
        self._cells = {name: require_name(dn, "systemDN") for name, dn in (cells or {}).items()}
        self._expected: dict[str, _Expected] = {}
        self._seen: OrderedDict[tuple[str, int], None] = OrderedDict()
        self._lock = threading.Lock()

    def expect(self, correlation: str, sender: str, path: str, until: float) -> None:
        """Accept the notifications of one subscription until this time."""
        now = self._clock()
        with self._lock:
            self._expected = {
                name: item for name, item in self._expected.items() if item.until > now
            }
            self._expected[correlation] = _Expected(sender, path, until)

    def forget(self, correlation: str) -> None:
        """Accept no more notifications of a subscription."""
        with self._lock:
            self._expected.pop(correlation, None)

    def handle(self, caller: NfIdentity, request: Request) -> Response:
        """Answer one notification with 204, or refuse it."""
        path = request.path
        if path not in (AMF_PATH, SMF_PATH, NWDAF_PATH, THRESHOLD_PATH, ALARM_PATH):
            return problem(404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")
        if request.method != "POST":
            return problem(405)
        if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
            return problem(415)
        try:
            body = parse_json(request.body.decode())
            if path in (THRESHOLD_PATH, ALARM_PATH):
                return self._from_ran(caller, path, body)
            return self._from_core(caller, path, body)
        except PermissionError as error:
            self._audit.append(
                event="core_event", subject=caller.instance_id, target=path, outcome="deny",
                reason=str(error), policy_version=_VERSION,
            )
            return problem(403)
        except (KeyError, TypeError, ValueError):
            return problem(400, "MANDATORY_IE_INCORRECT")
        except OSError:
            return problem(503, "NF_CONGESTION", {"retry-after": "1"})

    def _from_core(self, caller: NfIdentity, path: str, body: Any) -> Response:
        """Take a notification of the AMF, the SMF, or the NWDAF."""
        first: Any = body[0] if isinstance(body, list) and body else body
        name = {AMF_PATH: "notifyCorrelationId", SMF_PATH: "notifId", NWDAF_PATH: "notifCorrId"}
        correlation = first[name[path]]
        if not isinstance(correlation, str):
            raise ValueError("expected a correlation id")
        with self._lock:
            expected = self._expected.get(correlation)
        if expected is None or expected.until <= self._clock():
            return problem(404, "SUBSCRIPTION_NOT_FOUND")
        if (expected.sender, expected.path) != (caller.instance_id, path):
            raise PermissionError("not_the_subscribed_function")
        if path == AMF_PATH:
            events = messages.read_amf_notification(body, correlation)
        elif path == SMF_PATH:
            events = messages.read_smf_notification(body, correlation)
        else:
            events = messages.read_nwdaf_notification(body, correlation, self._clock())
        return self._take_all(events)

    def _from_ran(self, caller: NfIdentity, path: str, body: Any) -> Response:
        """Take a notification of a gNB. The same one can arrive twice, and counts once."""
        if caller.instance_id not in self._cells:
            raise PermissionError("not_an_enrolled_gnb")
        notification = messages.read_ran_notification(body)
        if notification.system_dn != self._cells[caller.instance_id]:
            raise PermissionError("speaks_for_another_gnb")
        if (body["notificationType"] == "notifyThresholdCrossing") != (path == THRESHOLD_PATH):
            raise ValueError("this address is for another notification")
        event = notification.event
        # A cell is named below its gNB, so a gNB cannot name the cell of another one
        if event and not f"{event.subject},".startswith(f"{notification.system_dn},"):
            raise PermissionError("speaks_for_another_gnb")
        key = caller.instance_id, notification.notification_id
        with self._lock:
            if key in self._seen:
                return Response(204)
        answer = self._take_all((event,) if event else ())
        with self._lock:
            self._seen[key] = None
            if len(self._seen) > _REMEMBERED:
                self._seen.popitem(last=False)
        return answer

    def _take_all(self, events: tuple[CoreEvent, ...]) -> Response:
        """Act on the events of one message."""
        if any(event.at > self._clock() + _SKEW_S for event in events):
            raise ValueError("an event lies in the future")
        for event in events:
            self._take(event)
        return Response(204)


@dataclass(frozen=True)
class _Service:
    """How to subscribe at one type of function."""

    name: str
    path: str
    callback: str
    body: Callable[[str, str, str, float], dict[str, Any]]


_SERVICES = {
    "AMF": _Service("namf-evts", "/namf-evts/v1/subscriptions", AMF_PATH,
                    messages.amf_subscription),
    "SMF": _Service("nsmf-event-exposure", "/nsmf-event-exposure/v1/subscriptions", SMF_PATH,
                    messages.smf_subscription),
    "NWDAF": _Service("nnwdaf-eventssubscription",
                      "/nnwdaf-eventssubscription/v1/subscriptions", NWDAF_PATH,
                      messages.nwdaf_subscription),
}


class CoreSubscription:
    """Keep the Hub subscribed at one AMF, SMF, or NWDAF.

    The Hub asks the NRF for a token and creates a subscription that ends by itself. Halfway,
    it creates a new one and deletes the old one. A function that restarted and forgot the
    subscription is therefore silent for half of ``lifetime_s`` at most.
    """

    def __init__(
        self, own: NfIdentity, target: NfIdentity, nrf: Http2Client, client: Http2Client,
        service: CoreEventService, root: str, s_nssai: str, *, lifetime_s: float = 600.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if target.nf_type not in _SERVICES:
            raise ValueError("only an AMF, an SMF, or an NWDAF reports events")
        if not is_number(lifetime_s) or lifetime_s <= 0:
            raise ValueError("lifetime_s must be positive")
        self._own, self._target, self._nrf, self._client = own, target, nrf, client
        self._service, self._root, self._s_nssai = service, root, s_nssai
        self._lifetime_s, self._clock = lifetime_s, clock
        self._kind = _SERVICES[target.nf_type]
        self._current: tuple[str, str] | None = None  # Correlation id and resource
        self._renew_at = float("-inf")

    def maintain(self) -> None:
        """Subscribe if it is time. An OSError means that it did not work yet."""
        now = self._clock()
        if now < self._renew_at:
            return
        token, until, before = self._token(), now + self._lifetime_s, self._current
        correlation = secrets.token_hex(16)  # Hard to guess, although the sender is checked too
        # Before the request: the first notification may overtake the answer
        self._service.expect(correlation, self._target.instance_id, self._kind.callback, until)
        body = self._kind.body(
            self._own.instance_id, self._root + self._kind.callback, correlation, until
        )
        headers = {"authorization": f"Bearer {token}"}
        try:
            answer = self._client.request(
                "POST", self._kind.path, {**headers, "content-type": "application/json"},
                json.dumps(body).encode(),
            )
            location = answer.headers.get("location", "").partition("://")[2].partition("/")[2]
            resource = f"/{location}"
            if answer.status != 201 or not resource.startswith(f"{self._kind.path}/"):
                raise OSError(f"the {self._target.nf_type} did not accept the subscription")
        except OSError:
            self._service.forget(correlation)
            raise
        self._current, self._renew_at = (correlation, resource), now + self._lifetime_s / 2
        if before:
            self._service.forget(before[0])
            with contextlib.suppress(OSError):  # The new one works, and the old one ends by itself
                self._client.request("DELETE", before[1], headers)

    def end(self) -> None:
        """Accept nothing more, and delete the subscription at the function."""
        if self._current:
            (correlation, resource), self._current = self._current, None
            self._service.forget(correlation)
            self._client.request("DELETE", resource, {"authorization": f"Bearer {self._token()}"})

    def _token(self) -> str:
        """Get a token for exactly this service."""
        return get_token(self._nrf, self._own, self._target, self._kind.name, self._s_nssai)


def get_token(
    nrf: Http2Client, own: NfIdentity, target: NfIdentity, service: str, s_nssai: str
) -> str:
    """Ask the NRF for a token for one service of one function."""
    answer = nrf.request(*token_request(
        own, target.nf_type, service, s_nssai, targetNfInstanceId=target.instance_id))
    if answer.status != 200:
        raise OSError(f"the NRF gave no token: status {answer.status}")
    return parse_json(answer.body.decode())["access_token"]
