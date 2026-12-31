#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: A UDM as an HTTP/2 service: authentication results, AMF registrations, and data.

It has the few resources of TS 29.503 that decide who may read whose data:

- ``POST /nudm-ueau/v1/{supi}/auth-events``: the AUSF confirms an authentication.
- ``PUT`` and ``PATCH /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access``, and the same for
  ``amf-non-3gpp-access``: an AMF takes over a subscriber, or gives it back.
- ``GET /nudm-sdm/v2/{supi}/{data}``: a function reads data of a subscriber.

The decisions are in ``sba.py`` (is this caller who it claims to be, and may it use the
service?) and in ``subscribers.py`` (may it do this to this subscriber?). This module only
reads requests and writes answers.

Not included: notices to the AMF that lost a subscriber. So ``deregCallbackUri`` is required,
as in the specification, but never called. Subscribers are known by IMSI only.
"""

from __future__ import annotations

import calendar
import re
from collections.abc import Callable, Mapping
from typing import Any

from security_hub.files import parse_json

from .http2 import Request, Response
from .sba import Consumer, LabProducer, NfIdentity, Rule, SbaError
from .sba_service import NOTIFY, PROOF, answer, problem, read_fields, read_notice, read_plmn
from .sba_service import read_slice, refusal
from .subscribers import AmfRegistration, AuthEvent, SubscriberRegister

# Only one spelling of each path is valid, so that no filter can be led around
_SUPI = "(imsi-[0-9]{5,15})"
_EVENTS = re.compile(rf"/nudm-ueau/v1/{_SUPI}/auth-events")
_REGISTRATION = re.compile(
    rf"/nudm-uecm/v1/{_SUPI}/registrations/(amf-3gpp-access|amf-non-3gpp-access)"
)
_DATA = re.compile(rf"/nudm-sdm/v2/{_SUPI}/([a-z][a-z-]*)")
_NETWORK = re.compile(r"5G:mnc[0-9]{3}\.mcc[0-9]{3}\.3gppnetwork\.org")
_AMF_NUMBER = re.compile(r"[0-9A-Fa-f]{6}")
_TIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?"
    r"(?:Z|([+-])([0-9]{2}):([0-9]{2}))"
)


class UdmService:
    """The UDM behind a connection.

    ``contents`` holds the answer for each kind of data, such as ``am-data``. It is the same
    for every subscriber, because the lab has no real ones.
    """

    def __init__(
        self, producer: LabProducer, nrf_id: str, register: SubscriberRegister,
        contents: Mapping[str, object],
    ) -> None:
        self._producer, self._nrf_id = producer, nrf_id
        self._register, self._contents = register, dict(contents)

    def handle(self, caller: NfIdentity, request: Request) -> Response:
        """Answer one request."""
        # Not ``urlsplit``: it takes a part of the path for a host, or for a fragment
        path, _, query = request.path.partition("?")
        if path == NOTIFY:
            return read_notice(caller, request, self._nrf_id, self._isolation_changed)
        try:
            if match := _EVENTS.fullmatch(path):
                return self._confirm(caller, request, match[1])
            if match := _REGISTRATION.fullmatch(path):
                return self._registration(caller, request, match[1], match[2])
            if match := _DATA.fullmatch(path):
                return self._data(caller, request, match[1], match[2], query)
        except SbaError as error:
            service = path.split("/")[1]
            return refusal(error, f"/{service}", service, request.headers.get(PROOF))
        return problem(404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")

    def _isolation_changed(self, instance_id: str, isolated: bool) -> None:
        """Refuse an isolated function, and take its subscribers."""
        self._producer.isolation_changed(instance_id, isolated)
        self._register.isolation_changed(instance_id, isolated)

    def _check(
        self, caller: NfIdentity, request: Request, s_nssai: str | None, rule: Rule | None
    ) -> None:
        """Run every check for a request, and record the result."""
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        self._producer.handle(
            caller, token if scheme.lower() == "bearer" else "", request.path.split("/")[1],
            s_nssai, proof=request.headers.get(PROOF), rule=rule,
        )

    def _change(
        self, caller: NfIdentity, request: Request,
        rule: Callable[[Consumer, float], Callable[[], Any]],
    ) -> Any:
        """Check, record, and only then change the register."""
        found: list[Callable[[], Any]] = []
        with self._register.lock:
            self._check(caller, request, None, lambda who, now: found.append(rule(who, now)))
            return found[0]()

    def _confirm(self, caller: NfIdentity, request: Request, supi: str) -> Response:
        """Take the result of an authentication."""
        if request.method != "POST":
            return self._no_such_method(caller, request)
        if not _is_json(request, "application/json"):
            return problem(415)
        try:
            event = _read_event(request.body)
        except ValueError:
            return problem(400, "MANDATORY_IE_INCORRECT")
        self._change(
            caller, request, lambda who, now: self._register.confirm(supi, event, who, now)
        )
        # The specification keeps one event for each subscriber and network
        number = event.network.replace(":", "-")
        return answer(201, parse_json(request.body.decode()), {
            "location": f"/nudm-ueau/v1/{supi}/auth-events/{number}"
        })

    def _registration(
        self, caller: NfIdentity, request: Request, supi: str, access: str
    ) -> Response:
        """Give a subscriber to an AMF, or take it back."""
        register = self._register
        if request.method not in ("PUT", "PATCH"):
            return self._no_such_method(caller, request)
        kind = "application/json" if request.method == "PUT" else "application/merge-patch+json"
        if not _is_json(request, kind):
            return problem(415)
        try:
            body = _object(request.body)
            guami = _read_guami(body["guami"])
            if request.method == "PUT":
                claimed = _read_registration(body, access, guami)
            # Other changes than this one are not supported
            elif body.get("purgeFlag") is True and set(body) == {"guami", "purgeFlag"}:
                claimed = None
            else:
                raise ValueError
        except (KeyError, ValueError):
            return problem(400, "MANDATORY_IE_INCORRECT")
        if claimed is None:
            self._change(caller, request, lambda who, _: register.deregister(
                supi, access, guami, who
            ))
            return Response(204)
        new = self._change(caller, request, lambda who, now: register.register(
            supi, access, claimed, who, now
        ))
        return answer(201 if new else 200, body, {"location": f"/nudm-uecm/v1/{supi}/registrations/{access}"} if new else None)

    def _data(
        self, caller: NfIdentity, request: Request, supi: str, data: str, query: str
    ) -> Response:
        """Return data of a subscriber."""
        s_nssai = None
        try:
            fields = read_fields(query)
            if "single-nssai" in fields or data == "sm-data":
                s_nssai = read_slice(fields["single-nssai"])
        except (KeyError, ValueError):
            return problem(400, "MANDATORY_QUERY_PARAM_INCORRECT")
        if request.method != "GET":
            return self._no_such_method(caller, request)
        self._check(caller, request, s_nssai, lambda who, now: self._register.read(
            supi, data, who, now
        ))
        if data not in self._contents:
            return problem(404, "DATA_NOT_FOUND")
        return answer(200, self._contents[data])

    def _no_such_method(self, caller: NfIdentity, request: Request) -> Response:
        """Refuse a method, but tell that only to a function that may use the service."""
        self._check(caller, request, None, None)
        return problem(405)


def _is_json(request: Request, kind: str) -> bool:
    """Return whether the body claims to have this form."""
    return request.headers.get("content-type", "").split(";")[0].strip().lower() == kind


def _object(body: bytes) -> dict[str, Any]:
    """Read a JSON object."""
    value = parse_json(body.decode())
    if not isinstance(value, dict):
        raise ValueError("expected an object")
    return value


def _text(value: object) -> str:
    """Return a text that is not empty."""
    if not isinstance(value, str) or not value:
        raise ValueError("expected a text")
    return value


def _read_event(body: bytes) -> AuthEvent:
    """Read an AuthEvent. Every member that TS 29.503 requires has to be there."""
    value = _object(body)
    try:
        success, network = value["success"], _text(value["servingNetworkName"])
        _text(value["authType"])
        # Removing a result is another operation, and it is not supported here
        if (
            type(success) is not bool or not _NETWORK.fullmatch(network)
            or value.get("authRemovalInd", False) is not False
        ):
            raise ValueError
        return AuthEvent(
            _text(value["nfInstanceId"]), success, read_time(value["timeStamp"]), network
        )
    except KeyError:
        raise ValueError("a member is missing") from None


def _read_guami(value: object) -> tuple[str, str]:
    """Read the name of an AMF: its network and its number."""
    if not isinstance(value, dict) or set(value) != {"plmnId", "amfId"}:
        raise ValueError("expected a GUAMI")
    if not isinstance(value["amfId"], str) or not _AMF_NUMBER.fullmatch(value["amfId"]):
        raise ValueError("expected a GUAMI")
    return read_plmn(value["plmnId"]), value["amfId"].lower()


def _read_registration(
    body: Mapping[str, object], access: str, guami: tuple[str, str]
) -> AmfRegistration:
    """Read an AMF's registration. Every member that TS 29.503 requires has to be there."""
    for name in ("deregCallbackUri", "ratType"):
        _text(body[name])
    if access == "amf-non-3gpp-access":
        _text(body["imsVoPs"])
    if "purgeFlag" in body:  # TS 29.503 allows it only when an AMF deregisters
        raise ValueError("a registration cannot end itself")
    return AmfRegistration(_text(body["amfInstanceId"]), guami)


def read_time(value: object) -> float:
    """Read a date and time as in RFC 3339, and return seconds since 1970.

    ``datetime.fromisoformat`` reads other forms in each version of Python.
    """
    match = _TIME.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ValueError("expected a date and time")
    year, month, day, hour, minute, second = (int(match[i]) for i in range(1, 7))
    if (
        year < 1 or not 1 <= month <= 12 or hour > 23 or minute > 59 or second > 59
        or not 1 <= day <= calendar.monthrange(year, month)[1]
    ):
        raise ValueError("expected a date and time")
    offset = 0
    if match[8]:
        if int(match[9]) > 23 or int(match[10]) > 59:
            raise ValueError("expected a date and time")
        offset = (int(match[9]) * 3600 + int(match[10]) * 60) * (1 if match[8] == "+" else -1)
    whole = calendar.timegm((year, month, day, hour, minute, second)) - offset
    return whole + (int(match[7]) / 10 ** len(match[7]) if match[7] else 0.0)
