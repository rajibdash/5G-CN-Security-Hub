#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: EAP-TLS with TLS 1.3, for the device and for the Hub (RFC 3748, 5216, 9190).

Slice authentication carries EAP between a device and an AAA server. The method here is
EAP-TLS: both sides show a certificate, inside a real TLS 1.3 handshake of OpenSSL.

    Hub                                      device
    Request/Identity (sent by the AMF)  ->
                                        <-   Response/Identity: only the realm, no name
    Request/TLS, start                  ->
                                        <-   ClientHello
    ServerHello ... Finished            ->
                                        <-   Certificate, CertificateVerify, Finished
    encrypted byte 0x00                 ->   "you are accepted", which nobody can forge
                                        <-   empty
    Success                             ->

EAP-Success itself is four bytes without protection, so a device believes it only after the
encrypted byte. A long handshake message is cut into pieces, each confirmed by the other side.

EAP-TLS also derives keys. Slice authentication does not use them, so they are not derived.
Not included: resumption, other methods, and the notification request.
"""

from __future__ import annotations

import ssl
import struct
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from ..service import require_tls13

REQUEST, RESPONSE, SUCCESS, FAILURE = 1, 2, 3, 4
IDENTITY, NAK, TLS = 1, 3, 13
_LENGTH, _MORE, _START = 0x80, 0x40, 0x20
FRAGMENT = 1_000  # TLS bytes in one packet. NAS allows 1,500 bytes, a RADIUS packet 4,096
_MAXIMUM = 16_384  # Bytes of one handshake flight, far above any chain of this project
_ACCEPTED = b"\x00"  # RFC 9190 clause 2.5


class EapError(ValueError):
    """A packet that does not fit here. The dialogue ends."""


@dataclass(frozen=True)
class Packet:
    """An EAP packet. ``kind`` is None for Success and Failure."""

    code: int
    identifier: int
    kind: int | None = None
    data: bytes = b""


def write_packet(packet: Packet) -> bytes:
    """Return the bytes of a packet."""
    body = b"" if packet.kind is None else bytes([packet.kind]) + packet.data
    return struct.pack("!BBH", packet.code, packet.identifier, 4 + len(body)) + body


def read_packet(data: bytes) -> Packet:
    """Read a packet. Bytes after its length are padding (RFC 3748 clause 4)."""
    if len(data) < 4:
        raise EapError("the packet is too short")
    code, identifier, length = struct.unpack("!BBH", data[:4])
    if not 4 <= length <= len(data):
        raise EapError("the length is wrong")
    if code in (SUCCESS, FAILURE) and length == 4:
        return Packet(code, identifier)
    if code in (REQUEST, RESPONSE) and length > 4:
        return Packet(code, identifier, data[4], data[5:length])
    raise EapError("expected an EAP packet")


class _Pieces:
    """Cuts TLS data into pieces, and puts received pieces together."""

    def __init__(self) -> None:
        self._sending, self._first = b"", True
        self._received, self._expected = b"", 0
        self.waiting = False  # Whether pieces are left to send

    def send(self, data: bytes) -> bytes:
        """Return the first piece of new data."""
        self._sending, self._first = data, True
        return self.next()

    def next(self) -> bytes:
        """Return the next piece: flags, perhaps the whole length, and TLS data."""
        piece, rest = self._sending[:FRAGMENT], self._sending[FRAGMENT:]
        flags, length = _MORE if rest else 0, b""
        if self._first and rest:
            flags |= _LENGTH
            length = struct.pack("!I", len(self._sending))
        self._sending, self._first, self.waiting = rest, False, bool(rest)
        return bytes([flags]) + length + piece

    def take(self, data: bytes) -> bytes | None:
        """Add a received piece. Return everything after the last one, or None before."""
        if not data:
            raise EapError("the flags are missing")
        flags, piece = data[0], data[1:]
        if flags & _LENGTH:
            if len(piece) < 4:
                raise EapError("the length is missing")
            whole = struct.unpack("!I", piece[:4])[0]
            if whole > _MAXIMUM or (self._received and whole != self._expected):
                raise EapError("the message is too long")
            self._expected, piece = whole, piece[4:]
        self._received += piece
        if len(self._received) > (self._expected or _MAXIMUM):
            raise EapError("the message is longer than it says")
        if flags & _MORE:
            if not piece:
                raise EapError("a piece without content")
            return None
        if self._expected and len(self._received) != self._expected:
            raise EapError("the message is shorter than it says")
        whole_message, self._received, self._expected = self._received, b"", 0
        return whole_message


class _Tls:
    """A TLS connection that reads from and writes to memory."""

    def __init__(self, context: ssl.SSLContext, server_name: str | None) -> None:
        self._in, self._out = ssl.MemoryBIO(), ssl.MemoryBIO()
        require_tls13(context)
        self.link = context.wrap_bio(
            self._in, self._out, server_side=server_name is None, server_hostname=server_name)
        self.established = False

    def shake(self, data: bytes) -> bytes:
        """Go on with the handshake, and return what to send. ssl.SSLError if it failed."""
        self._in.write(data)
        try:
            self.link.do_handshake()
            self.established = True
        except ssl.SSLWantReadError:
            pass
        return self._out.read()

    def rest(self) -> bytes:
        """Return what is left to send, such as an alert."""
        return self._out.read()

    def feed(self, data: bytes) -> None:
        """Take data that arrived after the handshake."""
        self._in.write(data)


class EapServer:
    """The Hub's side of one dialogue. It starts with the identity that the AMF asked for.

    ``decide`` gets the subject of a certificate that TLS has verified. It returns None to
    accept, or the reason to refuse.
    """

    def __init__(
        self, context: ssl.SSLContext, decide: Callable[[Mapping], str | None]
    ) -> None:
        if context.verify_mode is not ssl.CERT_REQUIRED:
            raise ValueError("devices must be required to show a certificate")
        self._tls, self._decide, self._pieces = _Tls(context, None), decide, _Pieces()
        self._identifier: int | None = None  # Of the request that waits for its answer
        self._stage = "identity"
        self.reason: str | None = None  # Why the dialogue failed
        self.ended = False

    def receive(self, data: bytes) -> bytes:
        """Take a response, and return the next request, Success, or Failure."""
        if self.ended:
            raise EapError("the dialogue has ended")
        packet = Packet(RESPONSE, self._identifier or 0)
        try:
            packet = read_packet(data)
            if packet.code != RESPONSE or self._identifier not in (None, packet.identifier):
                raise EapError("the answer belongs to another request")
            self._identifier = packet.identifier
            return self._next(packet)
        except EapError:
            return self._fail("eap_not_valid")

    def _next(self, packet: Packet) -> bytes:
        """Go one step on."""
        if self._stage == "identity":
            if packet.kind != IDENTITY:
                raise EapError("expected the identity")
            self._stage = "handshake"
            return self._request(bytes([_START]))
        if packet.kind == NAK:
            return self._fail("method_refused")
        if packet.kind != TLS:
            raise EapError("expected EAP-TLS")
        if self._pieces.waiting:
            if packet.data != b"\x00":
                raise EapError("expected a confirmation of the last piece")
            return self._request(self._pieces.next())
        data = self._pieces.take(packet.data)
        if data is None:
            return self._request(b"\x00")  # Confirms the piece
        if self._stage == "handshake":
            return self._shake(data)
        if data:
            raise EapError("expected an empty answer")
        if self._stage == "alert":
            return self._fail("device_not_authenticated")
        # Once more, because the clearance can have ended since the last message
        reason = self._decide(self._tls.link.getpeercert() or {})
        if reason:
            return self._fail(reason)
        self.ended = True
        return write_packet(Packet(SUCCESS, packet.identifier))

    def _shake(self, data: bytes) -> bytes:
        """Go on with the TLS handshake, and decide at its end."""
        if not data:
            raise EapError("expected TLS data")
        try:
            answer = self._tls.shake(data)
        except ssl.SSLError:
            alert = self._tls.rest()
            if not alert:  # The device sent the alert
                return self._fail("device_not_authenticated")
            self._stage = "alert"
            return self._request(self._pieces.send(alert))
        if self._tls.established:
            reason = self._decide(self._tls.link.getpeercert() or {})
            if reason:
                return self._fail(reason)
            self._stage = "accepted"
            self._tls.link.write(_ACCEPTED)
            answer += self._tls.rest()
        return self._request(self._pieces.send(answer))

    def _request(self, data: bytes) -> bytes:
        """Return a request with a new number."""
        self._identifier = ((self._identifier or 0) + 1) % 256
        return write_packet(Packet(REQUEST, self._identifier, TLS, data))

    def _fail(self, reason: str) -> bytes:
        """End the dialogue."""
        self.reason, self.ended = reason, True
        return write_packet(Packet(FAILURE, self._identifier or 0))


class EapPeer:
    """The device's side of one dialogue.

    ``identity`` is seen by everyone on the way, so it names only the realm (RFC 9190 clause
    2.1.8). The certificate, which names the device, is encrypted by TLS.
    """

    def __init__(
        self, context: ssl.SSLContext, server_name: str, identity: str = "@hub.example"
    ) -> None:
        if context.verify_mode is not ssl.CERT_REQUIRED or not context.check_hostname:
            raise ValueError("the device must check the certificate and the name of the Hub")
        self._tls, self._identity, self._pieces = _Tls(context, server_name), identity, _Pieces()
        self._started = False
        self._accepted = False  # Whether the encrypted byte arrived
        self.succeeded: bool | None = None  # None while the dialogue runs

    def receive(self, data: bytes) -> bytes | None:
        """Take a request and return the response, or None after Success or Failure."""
        packet = read_packet(data)
        if self.succeeded is not None or packet.code == RESPONSE:
            raise EapError("expected no such packet")
        if packet.kind is None:
            self.succeeded = packet.code == SUCCESS and self._accepted
            return None
        if packet.kind == IDENTITY:
            return self._answer(packet, IDENTITY, self._identity.encode())
        if packet.kind != TLS:
            return self._answer(packet, NAK, bytes([TLS]))
        return self._answer(packet, TLS, self._tls_answer(packet.data))

    def _tls_answer(self, data: bytes) -> bytes:
        """Return the flags and TLS data for a request of EAP-TLS."""
        if data[:1] and data[0] & _START:
            if self._started:
                raise EapError("the dialogue has already started")
            self._started = True
            return self._pieces.send(self._tls.shake(b""))
        if not self._started:
            raise EapError("the dialogue has not started")
        if self._pieces.waiting:
            if data != b"\x00":
                raise EapError("expected a confirmation of the last piece")
            return self._pieces.next()
        whole = self._pieces.take(data)
        if whole is None:
            return b"\x00"  # Confirms the piece
        try:
            if not self._tls.established:
                return self._pieces.send(self._tls.shake(whole))
            self._tls.feed(whole)
            self._accepted = self._tls.link.read(16) == _ACCEPTED
        except ssl.SSLError:
            # Either the Hub refused with an alert, or this device refuses the Hub with one
            return self._pieces.send(self._tls.rest())
        return b"\x00"

    @staticmethod
    def _answer(request: Packet, kind: int, data: bytes) -> bytes:
        """Return the response with the number of its request."""
        return write_packet(Packet(RESPONSE, request.identifier, kind, data))
