#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The Hub decides whether a device gets a slice, as the AAA server of 3GPP.

A device that wants the protected slice asks the AMF. The AMF starts an EAP dialogue, and
the NSSAAF brings it to the Hub in RADIUS Access-Requests (TS 23.502 clause 4.2.9.2, TS
29.561 clause 16.2.1). The Hub answers Access-Accept only if all of this holds:

- the request came from an enrolled NSSAAF, for a slice that the Hub decides about;
- the device proved with EAP-TLS that it holds the key of its certificate;
- the certificate names the device that belongs to the GPSI, which the network vouches for;
- the device has shown good evidence, so it is in production now, for exactly this slice;
- the audit record is written.

The Hub cannot start the dialogue: with RADIUS, this release has no message for that (TS
29.561). So the evidence only *permits* the slice, and the device then has to ask for it.
"""

from __future__ import annotations

import secrets
import ssl
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass

from security_hub.checks import certificate_name

from ..audit.audit_log import AuditLog
from ..network_functions.sba import NfIdentity
from . import aaa
from .eap import EapServer, FAILURE, Packet, write_packet

DEVICE_ROLE = "device"
_VERSION = "lab-slice-authentication-v1"
_LONGEST_S = 30.0  # For a whole dialogue
_MOST_ROUNDS = 40
_MOST_DIALOGUES = 1_000


@dataclass
class _Dialogue:
    """What the Hub remembers between two Access-Requests."""

    nssaaf: str
    gpsi: str
    device: str
    s_nssai: str
    until: float
    server: EapServer
    rounds: int = 0


class SliceAuthenticator:
    """Answers the Access-Requests of the NSSAAF.

    ``gpsi_of`` is the operator's list of the public name of each device.
    """

    def __init__(
        self, context: ssl.SSLContext, gpsi_of: Mapping[str, str], slices: Collection[str],
        nssaafs: Collection[str], audit: AuditLog,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._context, self._audit, self._clock = context, audit, clock
        self._device_of = {gpsi: device for device, gpsi in gpsi_of.items()}
        self._slices, self._nssaafs = frozenset(slices), frozenset(nssaafs)
        self._permitted: dict[str, str] = {}
        self._dialogues: OrderedDict[bytes, _Dialogue] = OrderedDict()
        self._lock = threading.Lock()

    def permit(self, device_id: str, s_nssai: str) -> None:
        """The device has shown good evidence. It may now ask for this slice."""
        with self._lock:
            self._permitted[device_id] = s_nssai

    def forbid(self, device_id: str) -> None:
        """The clearance has ended. A dialogue that runs now cannot succeed any more."""
        with self._lock:
            self._permitted.pop(device_id, None)

    def permitted(self, device_id: str) -> bool:
        """Return whether a device may ask for a slice."""
        with self._lock:
            return device_id in self._permitted

    def answer(self, caller: NfIdentity, packet: bytes) -> bytes:
        """Answer one Access-Request. A broken packet or a missing record is an exception."""
        request = aaa.read_access(packet)
        dialogue = self._find(caller, request)
        if isinstance(dialogue, str):
            self._record(request.gpsi or "unknown", request.s_nssai or "unknown", dialogue)
            # The number of an EAP failure is that of the response it answers
            failure = write_packet(Packet(FAILURE, request.eap[1] if len(request.eap) > 1 else 0))
            return aaa.write_access_answer(request, aaa.ACCESS_REJECT, failure)
        eap = dialogue.server.receive(request.eap)
        if not dialogue.server.ended:
            state = secrets.token_bytes(16)  # A new one each time, so none works twice
            with self._lock:
                self._dialogues[state] = dialogue
            return aaa.write_access_answer(request, aaa.ACCESS_CHALLENGE, eap, state)
        reason = dialogue.server.reason
        self._record(dialogue.device, dialogue.s_nssai, reason)
        code = aaa.ACCESS_REJECT if reason else aaa.ACCESS_ACCEPT
        return aaa.write_access_answer(request, code, eap)

    def _find(self, caller: NfIdentity, request: aaa.AccessRequest) -> _Dialogue | str:
        """Return the dialogue of a request, or the reason to refuse it."""
        if caller.instance_id not in self._nssaafs or caller.nf_type != "NSSAAF":
            return "not_an_enrolled_nssaaf"
        now = self._clock()
        with self._lock:
            while self._dialogues and next(iter(self._dialogues.values())).until <= now:
                self._dialogues.popitem(last=False)
            if request.state is not None:
                found = self._dialogues.get(request.state)
                if found is None or found.until <= now or found.nssaaf != caller.instance_id:
                    return "dialogue_not_known"
                del self._dialogues[request.state]
                if (request.gpsi, request.s_nssai) not in (
                    (None, None), (found.gpsi, found.s_nssai)
                ):
                    return "dialogue_of_another_device"
                found.rounds += 1
                return found if found.rounds <= _MOST_ROUNDS else "dialogue_too_long"
            device = self._device_of.get(request.gpsi or "")
            if device is None or request.gpsi is None:
                return "device_not_enrolled"
            if request.s_nssai is None or request.s_nssai not in self._slices:
                return "slice_not_of_the_hub"
            # A device has one dialogue at a time, so it cannot fill the table
            for state, item in list(self._dialogues.items()):
                if item.device == device:
                    del self._dialogues[state]
            if len(self._dialogues) >= _MOST_DIALOGUES:
                return "too_many_dialogues"
        s_nssai = request.s_nssai
        server = EapServer(
            self._context, lambda subject: self._decide(device, s_nssai, subject))
        return _Dialogue(caller.instance_id, request.gpsi, device, s_nssai, now + _LONGEST_S, server)

    def _decide(self, device: str, s_nssai: str, certificate: Mapping) -> str | None:
        """Decide about a device whose certificate TLS has verified."""
        if certificate_name(certificate) != (device, DEVICE_ROLE):
            return "certificate_of_another_device"
        with self._lock:
            return None if self._permitted.get(device) == s_nssai else "device_not_cleared"

    def _record(self, device: str, s_nssai: str, reason: str | None) -> None:
        """Write the decision down before anyone learns it."""
        self._audit.append(
            event="slice_authentication", subject=device, target=s_nssai,
            outcome="deny" if reason else "allow", reason=reason or "device_authenticated",
            policy_version=_VERSION,
        )
