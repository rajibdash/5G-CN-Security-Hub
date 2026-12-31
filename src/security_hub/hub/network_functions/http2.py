#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Small HTTP/2 server and client with mutual TLS for network functions (sba extra).

3GPP requires HTTP/2 between network functions. The ``h2`` library handles the protocol; this
module adds the connections, the certificates, and the limits. HTTP/2 lets one peer cause a
lot of work with few bytes, for example by opening and cancelling requests. Each constant
below stops one such way.

This is one of the two modules that may open network connections. The other one is
``hub/service.py``, and ``agents/repository.py`` checks that there is no third.
"""

from __future__ import annotations

import logging
import selectors
import socket
import ssl
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions
import h2.settings
import hpack

from .nf_certificates import peer_identity
from .sba import NfIdentity, SbaError
from ..service import require_tls13, tls_context

MAXIMUM_BODY = 65_536
MAXIMUM_HEADERS = 32_768
MAXIMUM_CONNECTIONS = 64
MAXIMUM_FOR_ONE = 16  # So that one function cannot take every connection
_STREAMS = 32
_SILENT = 131_072  # Bytes that may arrive without forming anything complete
_Server = TypeVar("_Server", bound="TlsServer")
# The headers and the body of each request that is not complete yet, by its stream
_Requests = dict[int, tuple[dict[str, str], bytearray]]
_RESETS = 100  # More than this many cancelled requests end the connection


@dataclass(frozen=True)
class Request:
    """One complete request. Header names are in lower case."""

    method: str
    path: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""


@dataclass(frozen=True)
class Response:
    """One answer."""

    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""


Handler = Callable[[NfIdentity, Request], Response]


def function_context(
    certificate: str | Path, key: str | Path, authority: str | Path, *, server: bool,
    revoked: str | Path | None = None,
) -> ssl.SSLContext:
    """TLS 1.3 with certificates on both sides, and HTTP/2 only."""
    context = tls_context(certificate, key, authority, server=server, revoked=revoked)
    context.set_alpn_protocols(["h2"])
    return context


class _Encoder(hpack.Encoder):
    """Sends header text as it is. Huffman coding is optional in HTTP/2.

    In Python it takes about a millisecond for a proof, and saves a quarter of its length.
    """

    def encode(self, headers: Any, huffman: bool = False) -> bytes:
        """Return the encoded headers."""
        return super().encode(headers, huffman=False)


class _Link:
    """What a server and a client share: one TLS connection that carries HTTP/2."""

    def __init__(self, connection: ssl.SSLSocket, *, client: bool) -> None:
        self.socket = connection
        self.state = h2.connection.H2Connection(
            h2.config.H2Configuration(client_side=client, header_encoding="utf-8")
        )
        self.state.local_settings = h2.settings.Settings(client=client, initial_values={
            h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: _STREAMS,
            h2.settings.SettingCodes.MAX_HEADER_LIST_SIZE: MAXIMUM_HEADERS,
            h2.settings.SettingCodes.ENABLE_PUSH: 0,
        })
        self.state.encoder = _Encoder()
        # The setting only informs the other side; this is what refuses longer headers
        self.state.decoder.max_header_list_size = MAXIMUM_HEADERS
        self.state.initiate_connection()
        self._waiting: dict[int, bytes] = {}
        self._silent = 0
        self.send()

    def send(self) -> None:
        """Write what the protocol has ready."""
        if data := self.state.data_to_send():
            self.socket.sendall(data)

    def queue(self, stream: int, body: bytes) -> None:
        """Send a body, as far as the receiver has room for it."""
        self._waiting[stream] = body
        self.flush()

    def flush(self) -> None:
        """Send more of the waiting bodies. Call it when the receiver has made room."""
        for stream, body in list(self._waiting.items()):
            while body and (room := min(
                self.state.local_flow_control_window(stream), self.state.max_outbound_frame_size
            )) > 0:
                self.state.send_data(stream, body[:room])
                body = body[room:]
            if body:
                self._waiting[stream] = body
            else:
                self.state.end_stream(stream)
                del self._waiting[stream]

    def forget(self, stream: int) -> None:
        """Drop a body whose stream was cancelled."""
        self._waiting.pop(stream, None)

    def events(self) -> list[h2.events.Event] | None:
        """Wait for data and return what it means. None is the end of the connection."""
        data = self.socket.recv(65_536)
        if not data:
            return None
        events = self.state.receive_data(data)
        # h2 checks the length of a frame only after it has stored up to 16 MiB of it
        self._silent = 0 if events else self._silent + len(data)
        if self._silent > _SILENT:
            raise OSError("the other side sends a frame that is too long")
        return events


class Listener:
    """An open port whose end is certain: nothing is accepted after ``close`` has returned.

    Closing a socket while another thread is about to use it is not enough. The system gives
    its number to the next socket at once, and the old thread would then take a connection of
    another server.
    """

    def __init__(self, host: str, port: int) -> None:
        self._socket = socket.create_server((host, port))
        self._socket.setblocking(False)
        self.port: int = self._socket.getsockname()[1]
        self._wake, self._woken = socket.socketpair()
        self._thread: threading.Thread | None = None
        self._lock, self._closed = threading.Lock(), False

    def start(self, serve: Callable[[socket.socket], None]) -> None:
        """Give each new connection to ``serve``, in a thread of the listener."""
        self._thread = threading.Thread(target=self._accept, args=(serve,), daemon=True)
        self._thread.start()

    def close(self) -> None:
        """Stop, wait for the thread, and free the port."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._wake.close()  # The other end becomes readable
        if self._thread:
            self._thread.join()
        self._socket.close()
        self._woken.close()

    def _accept(self, serve: Callable[[socket.socket], None]) -> None:
        """Wait for a connection or for the end."""
        with selectors.DefaultSelector() as ready:
            ready.register(self._socket, selectors.EVENT_READ)
            ready.register(self._woken, selectors.EVENT_READ)
            while True:
                if any(key.fileobj is self._woken for key, _ in ready.select()):
                    return
                try:
                    raw, _ = self._socket.accept()
                except OSError:  # The client gave up, or there are too many open files
                    time.sleep(0.01)
                    continue
                raw.setblocking(True)
                serve(raw)


class TlsServer:
    """Give each caller that shows a certificate a thread of its own, up to a limit.

    A server for one protocol overrides ``_talk``. ``Http2Server`` and the RADIUS server of
    ``aaa.py`` do so.
    """

    def __init__(
        self, context: ssl.SSLContext, host: str, port: int, *, idle_s: float, maximum: int
    ) -> None:
        if context.verify_mode is not ssl.CERT_REQUIRED:
            raise ValueError("clients must be required to show a certificate")
        require_tls13(context)
        self._context, self._idle_s = context, idle_s
        self._listener = Listener(host, port)
        self.port: int = self._listener.port
        self._slots = threading.BoundedSemaphore(maximum)
        self._links: set[socket.socket] = set()
        self._lock, self._closed = threading.Lock(), False

    def start(self: _Server) -> _Server:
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

    def _talk(self, connection: ssl.SSLSocket, caller: NfIdentity) -> None:
        """Speak the protocol with one caller until the connection ends."""
        raise NotImplementedError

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
        """Find out who is calling, and talk until the connection ends or misbehaves."""
        connection = raw
        try:
            if not self._follow(raw):
                return
            raw.settimeout(5)  # For the handshake
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            connection = secured = self._context.wrap_socket(raw, server_side=True)
            # ``close`` can have run during the handshake, and then did not know this socket
            if not self._follow(connection):
                return
            caller = peer_identity(secured.getpeercert(binary_form=True))
            connection.settimeout(self._idle_s)
            self._talk(secured, caller)
        except (OSError, ValueError, SbaError):
            pass  # The peer went away, was refused by TLS, or sent something wrong
        finally:
            with self._lock:
                self._links -= {raw, connection}
            connection.close()
            self._slots.release()

    def _follow(self, link: socket.socket) -> bool:
        """Remember a connection, so that ``close`` ends it. Return False if it is too late."""
        with self._lock:
            if not self._closed:
                self._links.add(link)
            return not self._closed


class Http2Server(TlsServer):
    """Serve one network function. Every caller has shown a certificate.

    Connections, streams, headers, bodies, and idle time are limited. The requests of one
    connection are answered one after another. A failure inside the handler becomes
    status 500 without details.
    """

    def __init__(
        self, handler: Handler, context: ssl.SSLContext, host: str = "127.0.0.1",
        port: int = 0, *, idle_s: float = 60.0,
    ) -> None:
        super().__init__(context, host, port, idle_s=idle_s, maximum=MAXIMUM_CONNECTIONS)
        self._handler = handler
        self._callers: Counter[str] = Counter()

    def _talk(self, connection: ssl.SSLSocket, caller: NfIdentity) -> None:
        """Answer the requests of one caller, unless it has too many connections."""
        if connection.selected_alpn_protocol() != "h2":
            return
        with self._lock:
            if self._callers[caller.instance_id] >= MAXIMUM_FOR_ONE:
                return
            self._callers[caller.instance_id] += 1
        try:
            self._answer_all(_Link(connection, client=False), caller)
        except h2.exceptions.H2Error:
            pass  # The peer broke the protocol
        finally:
            with self._lock:
                self._callers[caller.instance_id] -= 1
                self._callers += Counter()  # Drops the names that are at zero

    def _answer_all(self, link: _Link, caller: NfIdentity) -> None:
        """Collect requests and answer each one when it is complete."""
        requests: _Requests = {}
        resets = 0
        while (events := link.events()) is not None:
            for event in events:
                if isinstance(event, h2.events.ConnectionTerminated):
                    return
                if isinstance(event, h2.events.StreamReset):
                    assert event.stream_id is not None
                    requests.pop(event.stream_id, None)
                    link.forget(event.stream_id)
                    resets += 1
                    if resets > _RESETS:
                        link.state.close_connection(h2.errors.ErrorCodes.ENHANCE_YOUR_CALM)
                        link.send()
                        return
                elif isinstance(event, h2.events.WindowUpdated):
                    link.flush()
                else:
                    self._collect(link, caller, requests, event)
            link.send()

    def _collect(
        self, link: _Link, caller: NfIdentity, requests: _Requests, event: h2.events.Event
    ) -> None:
        """Add an event to the request that it belongs to, and answer a complete request."""
        if isinstance(event, h2.events.RequestReceived):
            assert event.stream_id is not None
            requests[event.stream_id] = _headers(event.headers), bytearray()
        elif isinstance(event, h2.events.DataReceived):
            assert event.stream_id is not None
            link.state.acknowledge_received_data(
                event.flow_controlled_length or 0, event.stream_id
            )
            if event.stream_id not in requests:
                return  # Refused already, because it was too long
            body = requests[event.stream_id][1]
            body += event.data or b""
            if len(body) > MAXIMUM_BODY:
                del requests[event.stream_id]
                self._send(link, event.stream_id, Response(413), stop=True)
        elif isinstance(event, h2.events.StreamEnded) and event.stream_id in requests:
            headers, body = requests.pop(event.stream_id)
            self._send(link, event.stream_id, self._decide(caller, headers, bytes(body)))

    def _decide(self, caller: NfIdentity, headers: dict[str, str], body: bytes) -> Response:
        """Let the function answer."""
        try:
            return self._handler(caller, Request(
                headers.pop(":method", ""), headers.pop(":path", ""), headers, body
            ))
        except Exception:
            # For example a full disk under the audit log: no access
            logging.getLogger(__name__).exception("a request failed")
            return Response(500)

    @staticmethod
    def _send(link: _Link, stream: int, answer: Response, stop: bool = False) -> None:
        """Send one answer. ``stop`` tells the caller not to send the rest of its body."""
        try:
            link.state.send_headers(stream, [
                (":status", str(answer.status)), *answer.headers.items(),
                ("content-length", str(len(answer.body))),
            ])
            link.queue(stream, answer.body)
            if stop:
                link.state.reset_stream(stream, h2.errors.ErrorCodes.NO_ERROR)
        except (h2.exceptions.StreamClosedError, h2.exceptions.NoSuchStreamError):
            link.forget(stream)  # The caller cancelled the request in the meantime


class Http2Client:
    """One connection to one network function, whose identity it checks.

    A request that was sent is never repeated, because the other side may have acted on
    it. The next request opens a new connection if the old one has ended. ``timeout_s``
    limits the whole request, not only each step.
    """

    def __init__(
        self, host: str, port: int, context: ssl.SSLContext, server_id: str,
        timeout_s: float = 5.0, server_name: str = "localhost",
    ) -> None:
        require_tls13(context)
        self._address, self._context = (host, port), context
        self._server_id, self._timeout_s = server_id, timeout_s
        self._server_name = server_name
        self._link: _Link | None = None
        self._lock = threading.Lock()

    def request(
        self, method: str, path: str, headers: Mapping[str, str] | None = None,
        body: bytes = b"",
    ) -> Response:
        """Send a request and return the answer. Every fault is an OSError."""
        with self._lock:
            try:
                link = self._link = self._usable_link()
                return self._exchange(link, method, path, headers or {}, body)
            except (OSError, h2.exceptions.H2Error) as error:
                self._drop()
                raise OSError(f"no answer from the function: {error}") from error

    def close(self) -> None:
        """End the connection."""
        with self._lock:
            self._drop()

    def _drop(self) -> None:
        """Forget the connection after a fault."""
        if self._link:
            self._link.socket.close()
            self._link = None

    def _usable_link(self) -> _Link:
        """Return the open connection, or open a new one and check who answers."""
        if self._link and not self._ended(self._link):
            return self._link
        self._drop()
        raw = socket.create_connection(self._address, self._timeout_s)
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            connection = self._context.wrap_socket(raw, server_hostname=self._server_name)
        except BaseException:
            raw.close()
            raise
        try:
            if connection.selected_alpn_protocol() != "h2":
                raise OSError("the server does not speak HTTP/2")
            if peer_identity(connection.getpeercert(True)).instance_id != self._server_id:
                raise OSError("another function answered")
            return _Link(connection, client=True)
        except SbaError as error:
            connection.close()
            raise OSError(f"the server's certificate was refused: {error}") from error
        except BaseException:
            connection.close()
            raise

    @staticmethod
    def _ended(link: _Link) -> bool:
        """Read what arrived between two requests, and return whether the server left."""
        link.socket.setblocking(False)
        try:
            while True:
                events = link.events()
                if events is None or any(
                    isinstance(event, h2.events.ConnectionTerminated) for event in events
                ):
                    return True
        except ssl.SSLWantReadError:
            return False  # Open, and nothing to read
        except (OSError, h2.exceptions.H2Error):
            return True

    def _exchange(
        self, link: _Link, method: str, path: str, headers: Mapping[str, str], body: bytes
    ) -> Response:
        """Send one request and collect its answer."""
        deadline = time.monotonic() + self._timeout_s
        link.socket.settimeout(self._timeout_s)
        stream = link.state.get_next_available_stream_id()
        link.state.send_headers(stream, [
            (":method", method), (":scheme", "https"),
            (":authority", "{}:{}".format(*self._address)), (":path", path), *headers.items(),
        ], end_stream=not body)
        if body:
            link.queue(stream, body)
        link.send()
        answer: dict[str, str] = {}
        content = bytearray()
        while (events := link.events()) is not None:
            for event in events:
                if isinstance(event, h2.events.ResponseReceived):
                    answer = _headers(event.headers)
                elif isinstance(event, h2.events.DataReceived):
                    content += event.data or b""
                    if len(content) > MAXIMUM_BODY:
                        raise OSError("the answer is too long")
                    link.state.acknowledge_received_data(
                        event.flow_controlled_length or 0, stream
                    )
                elif isinstance(event, h2.events.WindowUpdated):
                    link.flush()
                elif isinstance(event, h2.events.StreamEnded):
                    link.send()
                    return Response(int(answer.pop(":status")), answer, bytes(content))
                elif isinstance(
                    event, (h2.events.StreamReset, h2.events.ConnectionTerminated)
                ):
                    raise OSError("the server ended the request")
            link.send()
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("the answer took too long")
            link.socket.settimeout(left)
        raise OSError("the server closed the connection")


def _headers(items: object) -> dict[str, str]:
    """Return headers by name. Repeated ones are joined, so that none is hidden."""
    result: dict[str, str] = {}
    for name, value in items or ():  # type: ignore[attr-defined]
        name, value = str(name), str(value)
        result[name] = f"{result[name]}, {value}" if name in result else value
    return result
