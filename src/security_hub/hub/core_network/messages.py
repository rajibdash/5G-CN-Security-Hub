#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Read and write the 3GPP messages about events in the RAN and the core.

Each name of a field or value below is copied from the OpenAPI files of Release 18:

- AMF: TS 29.518, ``Namf_EventExposure``
- SMF: TS 29.508, ``Nsmf_EventExposure``
- NWDAF: TS 29.520, ``Nnwdaf_EventsSubscription``
- RAN alarms: TS 28.111; crossed thresholds: TS 28.532; counter names: TS 28.552

``tests/network_functions/test_core_network.py`` compares the messages with these files if
they are at hand. The files themselves are not in this repository, because they belong to 3GPP.

A sender may add fields that this module does not know, so they are ignored. A field that the
Hub needs must have the right form, or the whole message is refused.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from security_hub.checks import is_name, require_name

from ..network_functions.sba import slice_claim
from ..network_functions.udm_service import read_time

_SUPI = re.compile(r"imsi-[0-9]{5,15}")
_SD = re.compile(r"[0-9A-Fa-f]{6}")
MAXIMUM_REPORTS = 100  # In one message

# CauseRadioNetwork of TS 38.413 clause 9.4.5, in its order: the place is the number that
# NgApCause carries (TS 29.571 clause 5.4.4.12). Spelled as in the specification
RADIO_CAUSES = (
    "unspecified", "txnrelocoverall-expiry", "successful-handover",
    "release-due-to-ngran-generated-reason", "release-due-to-5gc-generated-reason",
    "handover-cancelled", "partial-handover",
    "ho-failure-in-target-5GC-ngran-node-or-target-system", "ho-target-not-allowed",
    "tngrelocoverall-expiry", "tngrelocprep-expiry", "cell-not-available",
    "unknown-targetID", "no-radio-resources-available-in-target-cell",
    "unknown-local-UE-NGAP-ID", "inconsistent-remote-UE-NGAP-ID",
    "handover-desirable-for-radio-reason", "time-critical-handover",
    "resource-optimisation-handover", "reduce-load-in-serving-cell", "user-inactivity",
    "radio-connection-with-ue-lost", "radio-resources-not-available",
    "invalid-qos-combination", "failure-in-radio-interface-procedure",
    "interaction-with-other-procedure", "unknown-PDU-session-ID", "unkown-qos-flow-ID",
    "multiple-PDU-session-ID-instances", "multiple-qos-flow-ID-instances",
    "encryption-and-or-integrity-protection-algorithms-not-supported",
    "ng-intra-system-handover-triggered", "ng-inter-system-handover-triggered",
    "xn-handover-triggered", "not-supported-5QI-value", "ue-context-transfer",
    "ims-voice-eps-fallback-or-rat-fallback-triggered",
    "up-integrity-protection-not-possible", "up-confidentiality-protection-not-possible",
    "slice-not-supported", "ue-in-rrc-inactive-state-not-reachable", "redirection",
    "resources-not-available-for-the-slice", "ue-max-integrity-protected-data-rate-reason",
    "release-due-to-cn-detected-mobility",
)
_RADIO_LOST = {"radio-connection-with-ue-lost", "failure-in-radio-interface-procedure"}
_UNPROTECTED = {
    "encryption-and-or-integrity-protection-algorithms-not-supported",
    "up-integrity-protection-not-possible", "up-confidentiality-protection-not-possible",
}
# ExceptionId of TS 29.520 that bad radio conditions explain as well as an attack does
_RADIO_EXCEPTIONS = {"UNEXPECTED_RADIO_LINK_FAILURES", "PING_PONG_ACROSS_CELLS"}
ATTACK_EXCEPTIONS = (
    "UNEXPECTED_UE_LOCATION", "UNEXPECTED_LONG_LIVE_FLOW", "UNEXPECTED_LARGE_RATE_FLOW",
    "UNEXPECTED_WAKEUP", "SUSPICION_OF_DDOS_ATTACK", "WRONG_DESTINATION_ADDRESS",
    "TOO_FREQUENT_SERVICE_ACCESS",
)
_SECURITY_ALARMS = {
    "INTEGRITY_VIOLATION", "OPERATIONAL_VIOLATION", "PHYSICAL_VIOLATION",
    "SECURITY_SERVICE_OR_MECHANISM_VIOLATION", "TIME_DOMAIN_VIOLATION",
}
_ALARM_TYPES = _SECURITY_ALARMS | {
    "COMMUNICATIONS_ALARM", "QUALITY_OF_SERVICE_ALARM", "PROCESSING_ERROR_ALARM",
    "EQUIPMENT_ALARM", "ENVIRONMENTAL_ALARM", "OTHER",
}
_SEVERITIES = {"INDETERMINATE", "CRITICAL", "MAJOR", "MINOR", "WARNING", "CLEARED"}
# Counters that grow when somebody floods a cell, or when the radio is jammed
_WATCHED_COUNTERS = ("RRC.ConnEstabAtt.", "RRC.ConnEstabFailCause.")


class EventKind(str, Enum):
    """What the Hub understands. Everything else in a message is left out."""

    DEREGISTERED = "deregistered"
    RADIO_LOST = "radio_lost"
    PROTECTION_REFUSED = "protection_refused"
    MANY_REGISTRATIONS = "many_registrations"
    SESSION_STARTED = "session_started"
    ABNORMAL_BEHAVIOUR = "abnormal_behaviour"
    CELL_LOAD = "cell_load"
    RAN_SECURITY_ALARM = "ran_security_alarm"


@dataclass(frozen=True)
class CoreEvent:
    """One event about one subscriber, or about one cell or gNB."""

    kind: EventKind
    at: float
    subject: str  # A SUPI, or the distinguished name of a cell or gNB
    detail: str
    s_nssai: str | None = None


Reader = Callable[[Any, str], tuple[CoreEvent, ...]]


# --- What the Hub reads -------------------------------------------------------------------


def read_amf_notification(body: Any, correlation: str) -> tuple[CoreEvent, ...]:
    """Read an ``AmfEventNotification``."""
    found: list[CoreEvent] = []
    for report in _reports(body, "notifyCorrelationId", correlation, "reportList"):
        kind, at = require_name(report["type"], "type"), read_time(report["timeStamp"])
        if not isinstance(report["state"], dict) or type(report["state"]["active"]) is not bool:
            raise ValueError("a report needs its state")
        if (supi := _supi(report)) is None:
            continue
        if kind == "REGISTRATION_STATE_REPORT":
            states = [_text(item["rmState"]) for item in _objects(report["rmInfoList"])]
            # One access may end while the device stays registered over the other one
            if states and all(state == "DEREGISTERED" for state in states):
                found.append(CoreEvent(EventKind.DEREGISTERED, at, supi, "deregistered"))
        elif kind == "COMMUNICATION_FAILURE_REPORT":
            cause = _radio_cause(report["commFailure"])
            if cause in _RADIO_LOST:
                found.append(CoreEvent(EventKind.RADIO_LOST, at, supi, cause))
            elif cause in _UNPROTECTED:
                found.append(CoreEvent(EventKind.PROTECTION_REFUSED, at, supi, cause))
        elif kind == "FREQUENT_MOBILITY_REGISTRATION_REPORT":
            number = _whole(report["registrationNumber"])
            found.append(CoreEvent(
                EventKind.MANY_REGISTRATIONS, at, supi, f"{number} mobility registrations"
            ))
    return tuple(found)


def read_smf_notification(body: Any, correlation: str) -> tuple[CoreEvent, ...]:
    """Read an ``NsmfEventExposureNotification``."""
    found: list[CoreEvent] = []
    for report in _reports(body, "notifId", correlation, "eventNotifs"):
        kind, at = require_name(report["event"], "event"), read_time(report["timeStamp"])
        supi = _supi(report)
        # An old or minimal SMF may leave the slice out. The Hub could not judge the session
        if kind == "PDU_SES_EST" and supi and "snssai" in report:
            s_nssai = read_snssai(report["snssai"])
            found.append(CoreEvent(
                EventKind.SESSION_STARTED, at, supi, f"session on {s_nssai}", s_nssai
            ))
    return tuple(found)


def read_nwdaf_notification(
    body: Any, correlation: str, now: float, minimum_confidence: int = 50
) -> tuple[CoreEvent, ...]:
    """Read a list of ``NnwdafEventsSubscriptionNotification``.

    The analytics are a judgement with a confidence. One below the minimum is left out; one
    without any is taken. A time is optional in this message, so ``now`` stands in for it.
    """
    if not isinstance(body, list) or not 0 < len(body) <= MAXIMUM_REPORTS:
        raise ValueError("expected a list of notifications")
    found: list[CoreEvent] = []
    for notification in body:
        if isinstance(notification, dict):
            _text(notification["subscriptionId"])
        for report in _reports(notification, "notifCorrId", correlation, "eventNotifications"):
            if report["event"] != "ABNORMAL_BEHAVIOUR" or "failNotifyCode" in report:
                continue
            at = read_time(report["timeStampGen"]) if "timeStampGen" in report else now
            for item in _objects(report["abnorBehavrs"]):
                exception = require_name(item["excep"]["excepId"], "excepId")
                if "confidence" in item and _whole(item["confidence"]) < minimum_confidence:
                    continue
                kind = (
                    EventKind.RADIO_LOST if exception in _RADIO_EXCEPTIONS
                    else EventKind.ABNORMAL_BEHAVIOUR
                )
                for supi in item.get("supis", ()):
                    if isinstance(supi, str) and _SUPI.fullmatch(supi):
                        found.append(CoreEvent(kind, at, supi, exception))
    return tuple(found[:MAXIMUM_REPORTS])


@dataclass(frozen=True)
class RanNotification:
    """The header that alarms and crossed thresholds share, and the event, if it matters."""

    system_dn: str
    notification_id: int
    event: CoreEvent | None


def read_ran_notification(body: Any) -> RanNotification:
    """Read ``NotifyThresholdCrossing``, ``NotifyNewAlarm``, or ``NotifyNewSecAlarm``."""
    if not isinstance(body, dict):
        raise ValueError("expected an object")
    place, sender = require_name(body["href"], "href"), require_name(body["systemDN"], "systemDN")
    number, at = _whole(body["notificationId"]), read_time(body["eventTime"])
    kind, event = require_name(body["notificationType"], "notificationType"), None
    if kind == "notifyThresholdCrossing":
        name = require_name(body["observedPerfMetricName"], "observedPerfMetricName")
        value, direction = body["observedPerfMetricValue"], body["observedPerfMetricDirection"]
        if type(value) not in (int, float) or direction not in ("UP", "DOWN"):
            raise ValueError("expected a value and a direction")
        if direction == "UP" and name.startswith(_WATCHED_COUNTERS):
            event = CoreEvent(EventKind.CELL_LOAD, at, place, f"{name} reached {value}")
    elif kind == "notifyNewAlarm":
        alarm, severity = body["alarmType"], body["perceivedSeverity"]
        if alarm not in _ALARM_TYPES or severity not in _SEVERITIES:
            raise ValueError("expected an alarm type and a severity")
        _text(body["alarmId"])
        if type(body["probableCause"]) not in (int, str):
            raise ValueError("expected a probable cause")
        if alarm in _SECURITY_ALARMS and severity != "CLEARED":
            event = CoreEvent(EventKind.RAN_SECURITY_ALARM, at, place, f"{alarm}, {severity}")
    return RanNotification(sender, number, event)


# --- What the Hub sends to subscribe ------------------------------------------------------

AMF_EVENTS = (
    "REGISTRATION_STATE_REPORT", "COMMUNICATION_FAILURE_REPORT",
    "FREQUENT_MOBILITY_REGISTRATION_REPORT",
)


def amf_subscription(hub_id: str, uri: str, correlation: str, until: float) -> dict[str, Any]:
    """Return an ``AmfCreateEventSubscription`` for every subscriber."""
    return {"subscription": {
        "eventList": [{"type": name} for name in AMF_EVENTS], "eventNotifyUri": uri,
        "notifyCorrelationId": correlation, "nfId": hub_id, "anyUE": True,
        "options": {"trigger": "CONTINUOUS", "expiry": date_time(until)},
    }}


def smf_subscription(hub_id: str, uri: str, correlation: str, until: float) -> dict[str, Any]:
    """Return an ``NsmfEventExposure`` for every subscriber."""
    return {
        "anyUeInd": True, "notifId": correlation, "notifUri": uri, "nfId": hub_id,
        "eventSubs": [{"event": "PDU_SES_EST"}], "notifMethod": "ON_EVENT_DETECTION",
        "expiry": date_time(until),
    }


def nwdaf_subscription(hub_id: str, uri: str, correlation: str, until: float) -> dict[str, Any]:
    """Return an ``NnwdafEventsSubscription`` about abnormal behaviour of any device."""
    return {
        "eventSubscriptions": [{
            "event": "ABNORMAL_BEHAVIOUR", "tgtUe": {"anyUe": True},
            "excepRequs": [
                {"excepId": name} for name in (*ATTACK_EXCEPTIONS, *sorted(_RADIO_EXCEPTIONS))
            ],
        }],
        "evtReq": {"notifMethod": "ON_EVENT_DETECTION", "monDur": date_time(until)},
        "notificationURI": uri, "notifCorrId": correlation,
        "consNfInfo": {"nfId": hub_id},
    }


# --- Small parts --------------------------------------------------------------------------


def date_time(at: float) -> str:
    """Write a time as in RFC 3339."""
    text = datetime.fromtimestamp(at, timezone.utc).isoformat(timespec="milliseconds")
    return text.replace("+00:00", "Z")


def read_snssai(value: Any) -> str:
    """Return a slice such as ``1-0000a1`` from an ``Snssai``."""
    if not isinstance(value, dict) or type(value.get("sst")) is not int:
        raise ValueError("expected a slice")
    differentiator = value.get("sd")
    if differentiator is None:
        text = str(value["sst"])
    elif isinstance(differentiator, str) and _SD.fullmatch(differentiator):
        text = f"{value['sst']}-{differentiator.lower()}"
    else:
        raise ValueError("expected a slice")
    slice_claim(text)  # Refuses a type above 255
    return text


def _reports(body: Any, name: str, correlation: str, listed: str) -> list[dict[str, Any]]:
    """Return the reports of a notification that belongs to the subscription."""
    if not isinstance(body, dict) or body.get(name) != correlation:
        raise ValueError("the notification belongs to another subscription")
    return _objects(body[listed])


def _objects(value: Any) -> list[dict[str, Any]]:
    """Return a list of objects of limited length."""
    if (
        not isinstance(value, list) or not 0 < len(value) <= MAXIMUM_REPORTS
        or not all(isinstance(item, dict) for item in value)
    ):
        raise ValueError("expected a list of objects")
    return value


def _supi(report: dict[str, Any]) -> str | None:
    """Return the subscriber. Another form than an IMSI is valid but unknown to this Hub."""
    supi = report.get("supi")
    if supi is not None and not is_name(supi):
        raise ValueError("expected a SUPI")
    return supi if supi and _SUPI.fullmatch(supi) else None


def _radio_cause(value: Any) -> str:
    """Return the name of the cause that the gNB gave, or an empty text."""
    if not isinstance(value, dict):
        raise ValueError("expected a communication failure")
    if "ranReleaseCode" not in value:
        return ""
    cause = value["ranReleaseCode"]
    group, number = _whole(cause["group"]), _whole(cause["value"])
    return RADIO_CAUSES[number] if group == 0 and number < len(RADIO_CAUSES) else ""


def _whole(value: Any) -> int:
    """Return a whole number from 0."""
    if type(value) is not int or value < 0:
        raise ValueError("expected a whole number")
    return value


def _text(value: Any) -> str:
    """Return a text that is not empty."""
    if not isinstance(value, str) or not value:
        raise ValueError("expected a text")
    return value
