#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The RADIUS messages that give a slice and take it back, sent over TLS.

For slice authentication, the Hub is an AAA server (NSS-AAA). There are two directions:

- NSSAAF to Hub (TS 29.561 clause 16.2.1): Access-Request, answered by Access-Challenge,
  Access-Accept, or Access-Reject. They carry the EAP dialogue with the device (RFC 3579).
  ``slice_authentication`` decides.
- Hub to NSSAAF (clause 16.2.2): the Disconnect-Request of RFC 5176 takes a slice back. The
  NSSAAF answers with Disconnect-ACK or Disconnect-NAK, and tells the AMF.

RADIUS protects its packets with MD5, which is broken. The packets therefore travel inside
TLS 1.3 with certificates on both sides (RFC 6614). That standard fixes the shared secret to
``radsec``, so the MD5 fields only find mistakes here. The protection comes from TLS.

Not included: Diameter, and an AAA proxy between networks.

Table 16.3-2 of TS 29.561 lists the slice attribute for the Access-Request only. TS 23.502
clause 4.2.9.4 wants the slice in the request to withdraw it too. This module follows
TS 23.502 and puts the same attribute into the Disconnect-Request.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import socket
import ssl
import struct
import threading
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, TypeVar

from security_hub.checks import require_name

from ..audit.witness import Refused
from ..network_functions.http2 import Listener
from ..network_functions.nf_certificates import peer_identity
from ..network_functions.sba import NfIdentity, SbaError, slice_claim

if TYPE_CHECKING:
    from .slice_authentication import SliceAuthenticator

ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT, ACCESS_CHALLENGE = 1, 2, 3, 11
DISCONNECT_REQUEST, DISCONNECT_ACK, DISCONNECT_NAK = 40, 41, 42
# Error-Cause of RFC 5176 clause 3.5
MISSING_ATTRIBUTE, INVALID_REQUEST = 402, 404
PROHIBITED, NOT_FOUND, UNAVAILABLE = 501, 503, 506
_SECRET = b"radsec"  # RFC 6614 clause 2.3
_USER, _STATE, _VENDOR, _CALLING_STATION, _NAS_NAME = 1, 24, 26, 31, 32
_TIMESTAMP, _EAP, _AUTHENTICATOR, _ERROR = 55, 79, 80, 101
_3GPP, _S_NSSAI = 10415, 200
_ZERO = bytes(16)
_MAXIMUM = 4096  # Bytes of a packet, RFC 2865 clause 3
_WINDOW_S = 300  # RFC 5176 clause 6.3
_GPSI = re.compile(r"msisdn-([0-9]{5,15})")
MAXIMUM_CONNECTIONS = 16
_Answer = TypeVar("_Answer")


class RadiusError(ValueError):
    """A packet that is not valid. The receiver drops it without an answer."""


@dataclass(frozen=True)
class Disconnect:
    """A request to withdraw one slice from one device."""

    identifier: int
    authenticator: bytes
    gpsi: str | None
    s_nssai: str | None
    at: int | None


@dataclass(frozen=True)
class AccessRequest:
    """One step of the EAP dialogue, from the NSSAAF. ``state`` is None in the first one."""

    identifier: int
    authenticator: bytes
    gpsi: str | None
    s_nssai: str | None
    eap: bytes
    state: bytes | None


@dataclass(frozen=True)
class AccessAnswer:
    """The Hub's answer: a challenge, or the end of the dialogue."""

    code: int
    eap: bytes
    state: bytes | None


# --- Packets ------------------------------------------------------------------------------


def write_disconnect(identifier: int, gpsi: str, s_nssai: str, now: float) -> bytes:
    """Return a Disconnect-Request."""
    return _seal(DISCONNECT_REQUEST, identifier, None, [
        *_subject(gpsi, s_nssai), (_TIMESTAMP, struct.pack("!I", int(now))),
    ])


def write_access(
    identifier: int, gpsi: str, s_nssai: str, eap: bytes, state: bytes | None, *,
    user: bytes, nssaaf_id: str,
) -> bytes:
    """Return an Access-Request. ``user`` is the identity that the device gave in EAP."""
    attributes = [
        (_USER, user), (_NAS_NAME, nssaaf_id.encode()), *_subject(gpsi, s_nssai), *_pieces(eap)]
    if state is not None:
        attributes.append((_STATE, state))
    return _seal(ACCESS_REQUEST, identifier, None, attributes)


def write_access_answer(
    request: AccessRequest, code: int, eap: bytes, state: bytes | None = None
) -> bytes:
    """Return an Access-Challenge, Access-Accept, or Access-Reject with its EAP packet."""
    attributes = _pieces(eap)
    if state is not None:
        attributes.append((_STATE, state))
    return _seal(code, request.identifier, request.authenticator, attributes)


def _subject(gpsi: str, s_nssai: str) -> list[tuple[int, bytes]]:
    """Return the attributes that name a device and a slice."""
    match = _GPSI.fullmatch(gpsi)
    if not match:
        raise ValueError("a GPSI must look like msisdn-491700000001")
    claim = slice_claim(s_nssai)
    value = bytes([int(str(claim["sst"]))]) + bytes.fromhex(str(claim.get("sd", "")))
    vendor = struct.pack("!IBB", _3GPP, _S_NSSAI, len(value) + 2) + value
    return [(_CALLING_STATION, match[1].encode()), (_VENDOR, vendor)]


def _pieces(eap: bytes) -> list[tuple[int, bytes]]:
    """Cut an EAP packet into attributes of at most 253 bytes, which follow each other."""
    return [(_EAP, eap[place:place + 253]) for place in range(0, len(eap), 253)]


def write_answer(request: Disconnect, error: int | None = None) -> bytes:
    """Return a Disconnect-ACK, or a Disconnect-NAK with its Error-Cause."""
    attributes = [] if error is None else [(_ERROR, struct.pack("!I", error))]
    code = DISCONNECT_ACK if error is None else DISCONNECT_NAK
    return _seal(code, request.identifier, request.authenticator, attributes)


def read_disconnect(packet: bytes) -> Disconnect:
    """Read a Disconnect-Request, after checking both of its fingerprints."""
    code, identifier, attributes = _open(packet, None)
    if code != DISCONNECT_REQUEST:
        raise RadiusError("expected a Disconnect-Request")
    gpsi, s_nssai = _read_subject(attributes)
    times = [value for kind, value in attributes if kind == _TIMESTAMP]
    if len(times) > 1 or any(len(value) != 4 for value in times):
        raise RadiusError("expected one time")
    at = struct.unpack("!I", times[0])[0] if times else None
    return Disconnect(identifier, packet[4:20], gpsi, s_nssai, at)


def read_access(packet: bytes) -> AccessRequest:
    """Read an Access-Request that carries EAP."""
    code, identifier, attributes = _open(packet, None)
    if code != ACCESS_REQUEST:
        raise RadiusError("expected an Access-Request")
    gpsi, s_nssai = _read_subject(attributes)
    eap, state = _read_eap(attributes)
    return AccessRequest(identifier, packet[4:20], gpsi, s_nssai, eap, state)


def read_access_answer(packet: bytes, request: bytes) -> AccessAnswer:
    """Read the answer to an Access-Request."""
    code, identifier, attributes = _open(packet, request[4:20])
    if identifier != request[1] or code not in (ACCESS_ACCEPT, ACCESS_REJECT, ACCESS_CHALLENGE):
        raise RadiusError("the answer belongs to another request")
    eap, state = _read_eap(attributes)
    if (state is None) == (code == ACCESS_CHALLENGE):
        raise RadiusError("expected a state in a challenge only")
    return AccessAnswer(code, eap, state)


def _read_eap(attributes: list[tuple[int, bytes]]) -> tuple[bytes, bytes | None]:
    """Return the EAP packet, whose pieces must follow each other, and the state."""
    places = [place for place, (kind, _) in enumerate(attributes) if kind == _EAP]
    states = [value for kind, value in attributes if kind == _STATE]
    if not places or places[-1] - places[0] != len(places) - 1 or len(states) > 1:
        raise RadiusError("expected one EAP packet and at most one state")
    return b"".join(attributes[place][1] for place in places), states[0] if states else None


def _read_subject(attributes: list[tuple[int, bytes]]) -> tuple[str | None, str | None]:
    """Return the GPSI and the slice. Each may be missing, but not doubled."""
    gpsi, s_nssai = None, None
    for kind, value in attributes:
        if kind == _CALLING_STATION and gpsi is None:
            if not re.fullmatch(rb"[0-9]{5,15}", value):
                raise RadiusError("expected a number as Calling-Station-Id")
            gpsi = f"msisdn-{value.decode()}"
        elif kind == _VENDOR and len(value) > 4 and value[:4] == struct.pack("!I", _3GPP):
            for name, content in _split(value[4:]):
                if name == _S_NSSAI:
                    if len(content) not in (1, 4) or s_nssai is not None:
                        raise RadiusError("expected one slice")
                    s_nssai = str(content[0]) + (f"-{content[1:].hex()}" if content[1:] else "")
        elif kind == _CALLING_STATION:
            raise RadiusError("expected one device")
    return gpsi, s_nssai


def read_answer(packet: bytes, request: bytes) -> int | None:
    """Return None for a Disconnect-ACK, or the Error-Cause of a Disconnect-NAK (0 if none)."""
    code, identifier, attributes = _open(packet, request[4:20])
    if identifier != request[1] or code not in (DISCONNECT_ACK, DISCONNECT_NAK):
        raise RadiusError("the answer belongs to another request")
    if code == DISCONNECT_ACK:
        return None
    for kind, value in attributes:
        if kind == _ERROR and len(value) == 4:
            return struct.unpack("!I", value)[0]
    return 0


def _seal(
    code: int, identifier: int, request: bytes | None, attributes: list[tuple[int, bytes]]
) -> bytes:
    """Build a packet with its Message-Authenticator and its authenticator.

    An Access-Request has random bytes in place of the MD5 value (RFC 2865 clause 3).
    """
    if type(identifier) is not int or not 0 <= identifier < 256:
        raise ValueError("an identifier must be from 0 to 255")
    body = b"".join(
        bytes([kind, len(value) + 2]) + value for kind, value in [*attributes, (_AUTHENTICATOR, _ZERO)]
    )
    head = struct.pack("!BBH", code, identifier, 20 + len(body))
    if len(head) + 16 + len(body) > _MAXIMUM:
        raise ValueError("the packet is too long")
    asks = code == ACCESS_REQUEST
    seed = secrets.token_bytes(16) if asks else _ZERO if request is None else request
    body = body[:-16] + _fingerprint(head + seed + body)
    if asks:
        return head + seed + body
    return head + hashlib.md5(head + seed + body + _SECRET, usedforsecurity=False).digest() + body


def _open(packet: bytes, request: bytes | None) -> tuple[int, int, list[tuple[int, bytes]]]:
    """Check a packet, and return its code, its identifier, and its attributes."""
    if not 20 <= len(packet) <= _MAXIMUM or struct.unpack("!H", packet[2:4])[0] != len(packet):
        raise RadiusError("the length is wrong")
    head, body = packet[:4], packet[20:]
    asks = packet[0] == ACCESS_REQUEST
    seed = packet[4:20] if asks else _ZERO if request is None else request
    expected = hashlib.md5(head + seed + body + _SECRET, usedforsecurity=False).digest()
    if not asks and not hmac.compare_digest(expected, packet[4:20]):
        raise RadiusError("the authenticator is wrong")
    attributes, place, found = _split(body), 0, 0
    for kind, value in attributes:
        if kind == _AUTHENTICATOR:
            blank = body[:place + 2] + _ZERO + body[place + 18:]
            if len(value) != 16 or not hmac.compare_digest(
                _fingerprint(head + seed + blank), value
            ):
                raise RadiusError("the Message-Authenticator is wrong")
            found += 1
        place += len(value) + 2
    if found != 1:
        raise RadiusError("expected one Message-Authenticator")
    return packet[0], packet[1], attributes


def _split(body: bytes) -> list[tuple[int, bytes]]:
    """Cut a body into its attributes."""
    result, place = [], 0
    while place < len(body):
        if place + 2 > len(body) or not 2 <= (length := body[place + 1]) <= len(body) - place:
            raise RadiusError("an attribute has a wrong length")
        result.append((body[place], body[place + 2:place + length]))
        place += length
    return result


def _fingerprint(data: bytes) -> bytes:
    """Return the HMAC-MD5 that RADIUS asks for."""
    return hmac.new(_SECRET, data, hashlib.md5).digest()


# --- Connections --------------------------------------------------------------------------


def _receive(link: ssl.SSLSocket) -> bytes | None:
    """Return the next packet, or None at the end of the connection."""
    head = _exactly(link, 4)
    if head is None:
        return None
    length = struct.unpack("!H", head[2:])[0]
    if not 20 <= length <= _MAXIMUM:
        raise RadiusError("the length is wrong")
    rest = _exactly(link, length - 4)
    if rest is None:
        raise RadiusError("the packet is not complete")
    return head + rest


def _exactly(link: ssl.SSLSocket, size: int) -> bytes | None:
    """Return this number of bytes, or None if the other side ended the connection."""
    data = b""
    while len(data) < size:
        part = link.recv(size - len(data))
        if not part:
            return None
        data += part
    return data


class _Link:
    """A connection to one RADIUS server. One request at a time."""

    def __init__(
        self, host: str, port: int, context: ssl.SSLContext, server_id: str,
        timeout_s: float = 2.0, clock: Callable[[], float] = time.time,
        server_name: str = "localhost",
    ) -> None:
        self._address, self._context, self._server_id = (host, port), context, server_id
        self._timeout_s, self._clock, self._server_name = timeout_s, clock, server_name
        self._link: ssl.SSLSocket | None = None
        self._identifier = 0
        self._lock = threading.Lock()

    def _exchange(
        self, write: Callable[[int], bytes], read: Callable[[bytes, bytes], _Answer]
    ) -> _Answer:
        """Send the packet with the next number, and read its answer."""
        with self._lock:
            self._identifier = (self._identifier + 1) % 256
            request = write(self._identifier)
            try:
                link = self._link = self._link or self._open()
                link.sendall(request)
                packet = _receive(link)
                if packet is None:
                    raise OSError("the connection ended")
                return read(packet, request)
            except (OSError, ValueError) as problem:
                # After a missing answer, a late one could be taken for the next request's
                self._drop()
                raise OSError(f"no answer from the RADIUS server: {problem}") from problem

    def close(self) -> None:
        """End the connection."""
        with self._lock:
            self._drop()

    def _open(self) -> ssl.SSLSocket:
        """Connect, and check that the other side is the expected function."""
        raw = socket.create_connection(self._address, self._timeout_s)
        try:
            link = self._context.wrap_socket(raw, server_hostname=self._server_name)
        except BaseException:
            raw.close()
            raise
        try:
            who = peer_identity(link.getpeercert(binary_form=True))
        except ValueError:
            who = None
        if who is None or who.instance_id != self._server_id:
            link.close()
            raise OSError("another function answered")
        return link

    def _drop(self) -> None:
        """Forget the connection."""
        if self._link:
            self._link.close()
        self._link = None


class AaaLink(_Link):
    """The Hub's connection to one NSSAAF, to take slices back."""

    def disconnect(self, gpsi: str, s_nssai: str) -> None:
        """Withdraw one slice. A slice that the device does not have is no failure."""
        error = self._exchange(
            lambda number: write_disconnect(number, gpsi, s_nssai, self._clock()), read_answer)
        if error not in (None, NOT_FOUND):
            raise Refused(f"the NSSAAF refused with Error-Cause {error}")


class AccessLink(_Link):
    """An NSSAAF's connection to the Hub, to authenticate devices."""

    def send(
        self, nssaaf_id: str, gpsi: str, s_nssai: str, user: bytes, eap: bytes,
        state: bytes | None,
    ) -> AccessAnswer:
        """Send one EAP packet of the device, and return the Hub's answer."""
        return self._exchange(
            lambda number: write_access(
                number, gpsi, s_nssai, eap, state, user=user, nssaaf_id=nssaaf_id),
            read_access_answer)


class AaaServer:
    """A RADIUS server over TLS. ``answer`` gets the caller and a packet, and returns one.

    A packet that is not valid ends the connection without an answer, and so does an
    ``answer`` that raises an OSError. The Hub uses it for ``SliceAuthenticator.answer``, the
    NSSAAF for ``Withdrawals.answer``.
    """

    def __init__(
        self, answer: Callable[[NfIdentity, bytes], bytes], context: ssl.SSLContext,
        host: str = "127.0.0.1", port: int = 0, *, idle_s: float = 60.0,
    ) -> None:
        if context.verify_mode is not ssl.CERT_REQUIRED:
            raise ValueError("clients must be required to show a certificate")
        self._answer, self._context, self._idle_s = answer, context, idle_s
        self._listener = Listener(host, port)
        self.port: int = self._listener.port
        self._slots = threading.BoundedSemaphore(MAXIMUM_CONNECTIONS)
        self._links: set[socket.socket] = set()
        self._lock, self._closed = threading.Lock(), False

    def start(self) -> AaaServer:
        """Accept connections in the background."""
        self._listener.start(self._accept)
        return self

    def close(self) -> None:
        """Stop, and end every connection."""
        with self._lock:
            self._closed = True
            links = list(self._links)
        self._listener.close()
        for link in links:
            try:
                link.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # Not connected any more

    def _accept(self, raw: socket.socket) -> None:
        """Give a connection its own thread, up to the limit."""
        if not self._slots.acquire(blocking=False):
            raw.close()
            return
        try:
            threading.Thread(target=self._serve, args=(raw,), daemon=True).start()
        except RuntimeError:  # No further thread could be started
            raw.close()
            self._slots.release()

    def _serve(self, raw: socket.socket) -> None:
        """Answer the packets of one connection."""
        link: socket.socket = raw
        try:
            raw.settimeout(5)
            link = secured = self._context.wrap_socket(raw, server_side=True)
            with self._lock:
                if self._closed:
                    return
                self._links.add(link)
            caller = peer_identity(secured.getpeercert(binary_form=True))
            link.settimeout(self._idle_s)
            while (packet := _receive(secured)) is not None:
                link.sendall(self._answer(caller, packet))
        except (OSError, ValueError, SbaError):
            pass  # The peer went away, was refused by TLS, or sent a wrong packet
        finally:
            with self._lock:
                self._links.discard(link)
            link.close()
            self._slots.release()


class Withdrawals:
    """The NSSAAF's answers to Disconnect-Requests.

    ``withdraw`` gets the caller, the GPSI, and the slice. It returns None if it is done, or
    an Error-Cause.
    """

    def __init__(
        self, withdraw: Callable[[NfIdentity, str, str], int | None],
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._withdraw, self._clock = withdraw, clock

    def answer(self, caller: NfIdentity, packet: bytes) -> bytes:
        """Return a Disconnect-ACK or a Disconnect-NAK."""
        request = read_disconnect(packet)
        return write_answer(request, self._decide(caller, request))

    def _decide(self, caller: NfIdentity, request: Disconnect) -> int | None:
        """Check what the packet itself says, then let the NSSAAF decide."""
        if request.gpsi is None or request.s_nssai is None or request.at is None:
            return MISSING_ATTRIBUTE
        if abs(self._clock() - request.at) > _WINDOW_S:
            return INVALID_REQUEST
        try:
            slice_claim(request.s_nssai)
            return self._withdraw(caller, request.gpsi, request.s_nssai)
        except OSError:
            return UNAVAILABLE
        except ValueError:
            return INVALID_REQUEST


class AaaSlices:
    """The Hub's ``SliceControl`` that withdraws through the NSSAAF.

    3GPP has no message with which an AAA server gives a slice to a device: the device asks,
    and the AMF starts the EAP dialogue. ``authorize`` therefore only permits the slice at
    the ``SliceAuthenticator``, which answers that dialogue.

    ``gpsi_of`` is the operator's list of the public name of each device. ``slices`` are those
    that the Hub decides about. All of them are withdrawn, so nothing has to be remembered
    over a restart, and a slice that the device does not have is answered with 503.
    """

    def __init__(
        self, link: AaaLink, authentication: SliceAuthenticator, gpsi_of: Mapping[str, str],
        slices: Collection[str],
    ) -> None:
        if not slices or isinstance(slices, str):
            raise ValueError("expected the slices that the Hub decides about")
        for name, gpsi in gpsi_of.items():
            require_name(name, "device_id")
            if not _GPSI.fullmatch(gpsi):
                raise ValueError("a GPSI must look like msisdn-491700000001")
        if len(set(gpsi_of.values())) != len(gpsi_of):
            raise ValueError("a GPSI can belong to one device only")
        for item in slices:
            slice_claim(item)
        self._link, self._authentication = link, authentication
        self._gpsi_of, self._slices = dict(gpsi_of), tuple(sorted(slices))

    def authorize(self, device_id: str, s_nssai: str) -> None:
        """Permit the slice, so that the device passes the slice authentication."""
        self._gpsi(device_id)
        if s_nssai not in self._slices:
            # Otherwise ``revoke`` would not take it back
            raise Refused("the Hub does not decide about this slice")
        self._authentication.permit(device_id, s_nssai)

    def revoke(self, device_id: str) -> None:
        """Withdraw every slice that the Hub decides about, even if one of them fails."""
        gpsi, failure = self._gpsi(device_id), None
        self._authentication.forbid(device_id)  # First, so that it cannot come straight back
        for s_nssai in self._slices:
            try:
                self._link.disconnect(gpsi, s_nssai)
            except OSError as error:
                failure = error
        if failure:
            raise failure

    def revoke_all(self, device_ids: Collection[str]) -> set[str]:
        """Withdraw several devices. Return those that the NSSAAF confirmed."""
        confirmed = set()
        for name in device_ids:
            self._authentication.forbid(name)
        for name in device_ids:
            try:
                self.revoke(name)
            except Refused:
                continue
            except OSError:
                break  # No answer: the others would only wait for the same silence
            confirmed.add(name)
        return confirmed

    def renew(self, device_ids: Collection[str]) -> set[str]:
        """Return the devices that are not permitted, such as all of them after a restart."""
        return {name for name in device_ids if not self._authentication.permitted(name)}

    def _gpsi(self, device_id: str) -> str:
        """Return the public name of a device."""
        if device_id not in self._gpsi_of:
            raise Refused("the device has no GPSI in the operator's list")
        return self._gpsi_of[device_id]
