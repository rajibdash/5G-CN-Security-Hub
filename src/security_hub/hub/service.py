#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab Hub service over mutual TLS. The only module that uses the network.

This is the front door of the Hub and joins its folders. A request takes this way:

1. ``HubServer`` accepts a TLS connection and checks the client's certificate.
2. ``_Handler`` limits the size and reads the JSON. The name and the role come from the
   certificate, never from the request.
3. ``HubService.handle`` checks that this role may use this path, and calls one of the
   actions. They decide with ``access``, ``device``, and ``satellite``.
4. Every decision is in the audit log before the answer leaves.

``HubClient`` is the other end, for devices, monitors, and operators. ``HubGateway``,
``HubRevocations``, and ``HubEventSink`` wrap it for their users.
"""

from __future__ import annotations

import contextlib
import json
import re
import socket
import ssl
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
from http.client import HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol

from security_hub.agents.identity.revocations import MemoryRevocations, Revocations
from security_hub.checks import certificate_name, is_name, is_number, require_name
from security_hub.files import parse_json

from .satellite.ntn import AccessPath, AccessPathMonitor, RepeatedReport
from .device.on_device import PsDomainGateway
from .device.socket_filter import read_range
from .parts import HubParts, text_fields as _text
from .access.policy import AccessContext, AccessDecision, AccessOutcome
from .access.quarantine import DeviceState, QuarantineController
from .audit.witness import HUB_ROLE, Refused

MAXIMUM_BODY = 64 * 1024
MAXIMUM_CONNECTIONS = 32
HYBRID_GROUP = "X25519MLKEM768"
_TIMEOUT_S = 10
_REVOCATION_LIST = re.compile(
    r"-----BEGIN X509 CRL-----[A-Za-z0-9+/=\s]+-----END X509 CRL-----"
)


# These can take no clearance away, and some of them arrive every second from each device
_CHANGE_NO_DEVICE = frozenset({"/v1/state", "/v1/nonce", "/v1/event", "/v1/revoke", "/v1/revoked"})


class EventSink(Protocol):
    """A place where accepted simulation events are stored."""

    def publish(self, event: dict[str, object], *, event_id: str) -> None:
        """Store an event once, also if it is sent again with the same id."""
        ...


@dataclass(frozen=True)
class _Assessment:
    """The scores a monitor reported for a device, and when they arrived."""

    trust_score: float
    risk_score: float
    received_at: float


# TODO: N1 - Run instances on several hosts, and agree on rules for an outage (Q1, Q5).
class HubService:
    """Decide requests from clients whose name and role a certificate proved.

    A device speaks only for itself. Its trust and risk scores come from a separate
    monitor, never from the device, and must be recent. Attestation results are
    verified, so the service refuses a controller without an attestation policy.

    ``maintain`` returns a cleared device to quarantine when its monitor has stopped
    reporting. A ``HubServer`` calls it every second. Every ``slice_renewal_s`` it also
    renews the slices of cleared devices, which a ``SliceWatchdog`` withdraws otherwise.

    With ``access_paths``, the network reports how each device is connected, on the
    ground or over a satellite. A device without an acceptable path gets no access. A
    cleared device loses it when it moves to such a path, or when the evidence for its
    satellite path expires.

    With ``parts``, the Hub also decides about calls, AI agents, network functions, and
    incidents. A device that loses its clearance, for whatever reason, then loses its calls
    and the changes of its agents too. Emergency calls go on.
    """

    def __init__(
        self,
        devices: QuarantineController,
        gateway: PsDomainGateway,
        allowed_slices: Mapping[str, Collection[str]],
        events: EventSink,
        *,
        revocations: Revocations | None = None,
        maximum_assessment_age_s: float = 60.0,
        access_paths: AccessPathMonitor | None = None,
        slice_renewal_s: float = 5.0,
        parts: HubParts | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not devices.verifies_attestation:
            raise ValueError("the service needs an attestation policy")
        self._devices = devices
        self._gateway = gateway
        self._slices = _enrollment(allowed_slices)
        self._events = events
        self._revocations = revocations or MemoryRevocations()
        self._maximum_age_s = maximum_assessment_age_s
        self._clock = clock
        self._assessments: dict[str, _Assessment] = {}
        self._access_paths = access_paths
        self._requested: dict[str, str] = {}
        if not is_number(slice_renewal_s) or slice_renewal_s <= 0:
            raise ValueError("slice_renewal_s must be positive")
        self._slice_renewal_s = slice_renewal_s
        self._next_renewal = float("-inf")
        self._parts = parts
        self._routes = {
            "/v1/admit": ("device", self._admit),
            "/v1/nonce": ("device", self._nonce),
            "/v1/evidence": ("device", self._evidence),
            "/v1/connect": ("device", self._connect),
            "/v1/state": ("device", self._state),
            "/v1/assessment": ("monitor", self._assess),
            "/v1/path": ("network", self._path),
            "/v1/release": ("operator", self._release),
            "/v1/block": ("operator", self._block),
            "/v1/event": ("simulation", self._event),
            "/v1/revoke": ("issuer", self._revoke),
            "/v1/revoked": ("service", self._revoked),
        }

    def handle(
        self, name: str, role: str, path: str, body: object
    ) -> tuple[int, dict[str, object]]:
        """Return an HTTP status and an answer. Every failure means no access."""
        joined = self._parts is not None and path in self._parts.routes
        if not joined and path not in self._routes:
            return 404, {"error": "unknown path"}
        routes = self._parts.routes if self._parts and joined else self._routes
        expected_role, action = routes[path]
        if role != expected_role:
            return 403, {"error": f"only a {expected_role} may use this path"}
        if not isinstance(body, dict):
            return 400, {"error": "expected a JSON object"}
        try:
            if path in _CHANGE_NO_DEVICE:
                # A device waits for its state to renew its filter, so that must be quick
                with self._devices.hold(send=path != "/v1/state"):
                    return 200, action(name, body)
            with self._consequences():
                if joined:  # The parts lock themselves first, and the device states second
                    return 200, action(name, body)
                with self._devices.hold():
                    return 200, action(name, body)
        except ValueError as error:
            return 400, {"error": str(error)}
        except OSError:
            # For example, the audit log cannot be written
            return 503, {"error": "the Hub cannot decide at the moment"}

    @contextlib.contextmanager
    def _consequences(self) -> Iterator[None]:
        """Tell the parts which devices lost their clearance inside, also after a failure."""
        before = self._devices.in_production() if self._parts else []
        try:
            yield
        finally:
            if self._parts and before:
                still = set(self._devices.in_production())
                if lost := [name for name in before if name not in still]:
                    self._parts.lost(lost)

    def enroll(
        self,
        allowed_slices: Mapping[str, Collection[str]],
        agent_devices: Collection[str] | None,
    ) -> None:
        """Replace the operator's lists while the Hub runs.

        A cleared device whose slices changed, that was removed, or that may now run
        agents or no longer, goes back to quarantine and needs a new clearance. Only the
        program that runs the Hub can call this; no request leads here.
        """
        new = _enrollment(allowed_slices)
        with self._consequences(), self._devices.hold():
            cleared = self._devices.in_production()
            before = {name: (self._slices.get(name), self._gateway.allows_agents(name))
                      for name in cleared}
            self._gateway.enroll_agent_devices(agent_devices)  # Checks the list first
            self._slices = new
            self._devices.withdraw(
                [name for name in cleared
                 if before[name] != (new.get(name), self._gateway.allows_agents(name))],
                "enrollment_changed",
            )

    def withdraw(self, device_id: str, reason: str) -> None:
        """Return one cleared device to quarantine, because the core reported something."""
        with self._consequences(), self._devices.hold():
            if device_id in self._devices.in_production():
                self._devices.withdraw([device_id], reason)

    def maintain(self) -> None:
        """Withdraw access from devices without a recent assessment or a good path.

        The parts come last, so that they see the result, and also after a failure.
        """
        try:
            self._maintain_devices()
        finally:
            if self._parts:
                self._parts.maintain()

    def stand_down(self) -> None:
        """Take back what must not stay, because another Hub decides from now on."""
        if self._parts:
            self._parts.stand_down()

    def _maintain_devices(self) -> None:
        """Check every cleared device, and renew the slices of those that stay cleared."""
        with self._devices.hold():
            reasons: dict[str, list[str]] = {"no_recent_assessment": []}
            for name in self._devices.in_production():
                if not self._is_recent(name):
                    reasons["no_recent_assessment"].append(name)
                elif problem := self._path_problem(name):
                    reasons.setdefault(problem, []).append(name)
            failure = None
            for reason, names in reasons.items():
                try:
                    self._devices.withdraw(names, reason)
                except OSError as error:
                    failure = error  # The other devices must still lose their access
        if self._clock() >= self._next_renewal:
            self._devices.renew_slices()  # Without the lock: the core may answer slowly
            self._next_renewal = self._clock() + self._slice_renewal_s
        if failure:
            raise failure

    def _admit(self, name: str, body: dict) -> dict[str, object]:
        """Place an enrolled device in quarantine."""
        _text(body)
        self._enrolled(name)
        return {"nonce": self._devices.admit(name)}

    def _nonce(self, name: str, body: dict) -> dict[str, object]:
        """Give a device in quarantine a nonce for its evidence."""
        _text(body)
        return {"nonce": self._devices.next_nonce(name)}

    def _evidence(self, name: str, body: dict) -> dict[str, object]:
        """Decide whether a device may leave quarantine."""
        nonce, attestation, requested = _text(body, "nonce", "attestation", "slice")
        context = self._context(name, requested)
        self._require_path(name)
        decision = self._devices.submit_evidence(name, nonce, context, attestation)
        self._requested[name] = requested
        return self._answer(name, decision)

    def _connect(self, name: str, body: dict) -> dict[str, object]:
        """Decide whether an agent on this device may reach a network."""
        agent, grant, network = _text(body, "agent", "grant", "network")
        self._assessment(name)
        self._require_path(name)
        return self._answer(name, self._gateway.connect(name, agent, grant, network))

    def _state(self, name: str, body: dict) -> dict[str, object]:
        """Tell a device its own state and agents, so that it can set its socket filter."""
        _text(body)
        agents = self._gateway.cleared_agents(name) or {}
        return {
            "device_id": name,
            "state": self._devices.state(name).value,
            "agents_allowed": self._gateway.allows_agents(name),
            "agents": {agent: sorted(ranges) for agent, ranges in agents.items()},
        }

    def _assess(self, name: str, body: dict) -> dict[str, object]:
        """Store a monitor's scores, and check a cleared device again at once."""
        if set(body) != {"device_id", "trust_score", "risk_score"}:
            raise ValueError("expected device_id, trust_score, and risk_score")
        device_id = require_name(body["device_id"], "device_id")
        self._enrolled(device_id)
        scores = body["trust_score"], body["risk_score"]
        if not all(is_number(score) and 0 <= score <= 1 for score in scores):
            raise ValueError("scores must be between 0 and 1")
        self._assessments[device_id] = _Assessment(*scores, self._clock())
        try:
            state = self._devices.state(device_id)
        except ValueError:
            return {"state": "unknown"}
        if state is DeviceState.PRODUCTION:
            requested = self._requested.get(device_id, "")
            self._devices.recheck(self._context(device_id, requested))
        return {"state": self._devices.state(device_id).value}

    def _path(self, name: str, body: dict) -> dict[str, object]:
        """Judge how a device is connected, for example after a TN-NTN handover."""
        if self._access_paths is None:
            raise ValueError("this Hub does not check access paths")
        try:
            path = AccessPath.from_mapping(body)
            self._enrolled(path.device_id)
            decision = self._access_paths.report(path)
        except RepeatedReport:
            raise
        except ValueError:
            # The path has changed to something unknown, so the old one no longer counts
            device_id = body.get("device_id")
            if is_name(device_id) and device_id in self._slices:
                self._access_paths.invalidate(device_id, body.get("sequence"))
                if device_id in self._devices.in_production():
                    self._devices.withdraw([device_id], "path_report_not_valid")
            raise
        if not decision.accepted and path.device_id in self._devices.in_production():
            self._devices.withdraw([path.device_id], decision.reason)
        return {
            "accepted": decision.accepted,
            "reason": decision.reason,
            "transition": decision.transition.value,
        }

    def _path_problem(self, name: str) -> str:
        """Return why a device's path is not acceptable, if paths are checked."""
        return self._access_paths.problem(name) if self._access_paths else ""

    def _require_path(self, name: str) -> None:
        """Raise ValueError unless the network reported an acceptable path."""
        if problem := self._path_problem(name):
            raise ValueError(f"access path refused: {problem}")

    def _release(self, name: str, body: dict) -> dict[str, object]:
        """Return a blocked device to quarantine. The operator's name is recorded."""
        (device_id,) = _text(body, "device_id")
        self._devices.release(device_id, name)
        return {"state": self._devices.state(device_id).value}

    def _block(self, name: str, body: dict) -> dict[str, object]:
        """Block a device. Do this together with revoking its certificate."""
        (device_id,) = _text(body, "device_id")
        self._enrolled(device_id)
        self._devices.block(device_id, name)
        return {"state": self._devices.state(device_id).value}

    def _event(self, name: str, body: dict) -> dict[str, object]:
        """Store a simulation event together with the name of its sender."""
        event_id = require_name(body.get("event_id"), "event_id")
        if body.get("event_type") != "lab.ota_simulation.completed.v1":
            raise ValueError("unknown event type")
        self._events.publish({**body, "received_from": name}, event_id=event_id)
        return {"event_id": event_id}

    def _revoke(self, name: str, body: dict) -> dict[str, object]:
        """Revoke a grant."""
        if set(body) != {"grant_id", "expires_at"} or not is_number(body["expires_at"]):
            raise ValueError("expected grant_id and expires_at")
        grant_id = require_name(body["grant_id"], "grant_id")
        self._revocations.add(grant_id, float(body["expires_at"]), time.time())
        return {"revoked": True}

    def _revoked(self, name: str, body: dict) -> dict[str, object]:
        """Tell a service whether any of these grants is revoked."""
        ids = body.get("grant_ids")
        if set(body) != {"grant_ids"} or not isinstance(ids, list):
            raise ValueError("expected grant_ids")
        if not all(is_name(item) for item in ids):
            raise ValueError("expected a list of grant ids")
        return {"revoked": self._revocations.contains_any(ids)}

    def _context(self, device_id: str, requested: str) -> AccessContext:
        """Combine what the Hub knows about a device.

        Nothing here comes from the device except the name of the slice it asks for.
        """
        assessment = self._assessment(device_id)
        return AccessContext(
            device_id=device_id,
            requested_slice=requested,
            allowed_slices=self._enrolled(device_id),
            identity_verified=True,  # By the client certificate
            # Replaced by the signed result when the device submits evidence. A
            # recheck looks at the scores only.
            attestation_verified=True,
            trust_score=assessment.trust_score,
            risk_score=assessment.risk_score,
            evidence_age_s=0.0,
            # Set by the operator's list in the gateway, never by the device
            runs_agents=self._gateway.allows_agents(device_id),
        )

    def _assessment(self, device_id: str) -> _Assessment:
        """Return the scores of a device, or raise ValueError if they are too old."""
        if not self._is_recent(device_id):
            raise ValueError("no recent assessment of this device")
        return self._assessments[device_id]

    def _is_recent(self, device_id: str) -> bool:
        """Return whether a monitor has reported about this device in time."""
        found = self._assessments.get(device_id)
        return found is not None and (
            0 <= self._clock() - found.received_at <= self._maximum_age_s
        )

    def _enrolled(self, device_id: str) -> frozenset[str]:
        """Return the slices of an enrolled device."""
        if device_id not in self._slices:
            raise ValueError("the device is not enrolled")
        return self._slices[device_id]

    def _answer(self, name: str, decision: AccessDecision) -> dict[str, object]:
        """Return a decision in the form that clients receive."""
        return {
            "outcome": decision.outcome.value,
            "reason": decision.reason,
            "state": self._devices.state(name).value,
        }


def _enrollment(allowed: Mapping[str, Collection[str]]) -> dict[str, frozenset[str]]:
    """Check an operator's list of devices and the slices of each."""
    for device_id, slices in allowed.items():
        require_name(device_id, "device_id")
        if isinstance(slices, str) or not all(is_name(item) for item in slices):
            raise ValueError(f"{device_id}: expected a collection of slice names")
    return {name: frozenset(items) for name, items in allowed.items()}


def require_tls13(context: ssl.SSLContext) -> None:
    """Refuse settings that would allow a version of TLS before 1.3."""
    if context.minimum_version < ssl.TLSVersion.TLSv1_3:
        raise ValueError("TLS before version 1.3 must not be allowed")


def tls_context(
    certificate: str | Path,
    key: str | Path,
    authority: str | Path,
    *,
    server: bool,
    post_quantum: bool = False,
    revoked: str | Path | None = None,
) -> ssl.SSLContext:
    """TLS 1.3 in which both sides must show a certificate from one authority.

    With ``post_quantum``, the key exchange must combine X25519 with ML-KEM-768. A
    recording of the connection then stays secret unless both are broken. This needs
    Python 3.15 and OpenSSL 3.5, and there is no fallback. The certificates decide
    separately whether signatures are classical or post-quantum.

    With ``revoked``, a list signed by the authority, a revoked certificate is refused.
    So is everyone once that list has expired.
    """
    context = ssl.SSLContext(
        ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    )
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(authority)
    context.load_cert_chain(certificate, key)
    if server:
        # A resumed session would skip the check of the client's certificate
        context.num_tickets = 0
    if revoked:
        _load_revocations(context, revoked)
        context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    if post_quantum:
        try:
            # Looked up by name, because older Python versions do not have it
            getattr(context, "set_groups")(HYBRID_GROUP)
        except (AttributeError, ssl.SSLError, ValueError) as error:
            raise ValueError(
                "a post-quantum key exchange needs Python 3.15 and OpenSSL 3.5"
            ) from error
    return context


def _load_revocations(context: ssl.SSLContext, revoked: str | Path) -> None:
    """Load the revocation lists in a file, and nothing else from it.

    OpenSSL would also trust every certificate in the file as a new authority.
    """
    lists = _REVOCATION_LIST.findall(Path(revoked).read_text(encoding="ascii"))
    if not lists:
        raise ValueError(f"{revoked}: holds no revocation list")
    with tempfile.TemporaryDirectory() as folder:
        clean = Path(folder) / "revoked.pem"
        clean.write_text("\n".join(lists) + "\n", encoding="ascii")
        context.load_verify_locations(clean)


class RequestHandler(Protocol):
    """Decides requests: a ``HubService``, or a watcher of it on another host."""

    def handle(
        self, name: str, role: str, path: str, body: object
    ) -> tuple[int, dict[str, object]]:
        """Answer one request with a status and a body."""
        ...

    def maintain(self) -> None:
        """Called every second, also when no requests arrive."""


class HubServer(ThreadingHTTPServer):
    """Serve a HubService. It listens on this computer only unless told otherwise."""

    daemon_threads = True
    maintenance_interval_s = 1.0
    deadline_s = 30.0

    def __init__(
        self,
        service: RequestHandler,
        context: ssl.SSLContext,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        if context.verify_mode is not ssl.CERT_REQUIRED:
            raise ValueError("clients must be required to show a certificate")
        require_tls13(context)
        super().__init__((host, port), _Handler)
        self.service = service
        self._context = context
        self._slots = threading.BoundedSemaphore(MAXIMUM_CONNECTIONS)
        # The handshake runs in the client's own thread, so a slow client cannot
        # stop others from connecting.
        self.socket = context.wrap_socket(
            self.socket, server_side=True, do_handshake_on_connect=False
        )

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        """Answer requests, and maintain the service beside them, until the shutdown."""
        stop = threading.Event()
        threading.Thread(target=self._maintain, args=(stop,), daemon=True).start()
        try:
            super().serve_forever(poll_interval)
        finally:
            stop.set()

    def _maintain(self, stop: threading.Event) -> None:
        """Call the service regularly. One failure must not end the later calls."""
        while not stop.wait(self.maintenance_interval_s):
            try:
                self.service.maintain()
            except Exception as error:
                print(f"maintenance failed: {type(error).__name__}", file=sys.stderr)

    def load_revocations(self, revoked: str | Path) -> None:
        """Use a newer revocation list from the next connection on.

        The context must have been created with a list, or no list would be checked.
        """
        if not self._context.verify_flags & ssl.VERIFY_CRL_CHECK_LEAF:
            raise ValueError("this server was started without a revocation list")
        _load_revocations(self._context, revoked)

    def process_request(self, request, client_address) -> None:
        """Close the connection at once if too many clients are connected."""
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except RuntimeError:  # No further thread could be started
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        """Serve one client, then free its place.

        A client that sends one byte now and then never runs into the timeout of a single
        read, so the whole connection has a deadline too.
        """
        deadline = threading.Timer(self.deadline_s, _disconnect, args=(request,))
        deadline.daemon = True
        try:
            deadline.start()
            super().process_request_thread(request, client_address)
        finally:
            deadline.cancel()
            self._slots.release()

    def handle_error(self, request, client_address) -> None:
        """Print one line instead of a traceback, for example after a failed handshake."""
        error = sys.exc_info()[1]
        print(f"connection failed: {type(error).__name__}", file=sys.stderr)


def _disconnect(connection: socket.socket) -> None:
    """End a connection from another thread, without touching its TLS state."""
    try:
        socket.socket.shutdown(connection, socket.SHUT_RDWR)
    except OSError:
        pass  # Already closed


class _Handler(BaseHTTPRequestHandler):
    """Read one request, limited in size and time, and answer in JSON."""

    server: HubServer  # type: ignore[assignment]  # Only a HubServer uses this class
    timeout = _TIMEOUT_S

    def do_POST(self) -> None:
        """Check the request, then let the service decide under the certificate's name."""
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if not 0 <= length <= MAXIMUM_BODY:
            self._answer(413, {"error": f"expected at most {MAXIMUM_BODY} bytes"})
            return
        try:
            body = parse_json(self.rfile.read(length).decode())
        except ValueError:
            self._answer(400, {"error": "expected a JSON object"})
            return
        name, role = certificate_name(self.connection.getpeercert())
        self._answer(*self.server.service.handle(name, role, self.path, body))

    def _answer(self, status: int, answer: dict[str, object]) -> None:
        """Send a status and a JSON body."""
        content = json.dumps(answer, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format: str, *args: object) -> None:
        """Decisions are in the audit log; requests are not printed."""


class HubClient:
    """Send requests to a Hub. A refusal is raised, never returned as an answer.

    ``standby`` lists the addresses of the other Hubs. The next one is tried when no
    connection is possible, or when a Hub answers that it is not the active one. A request
    that got no answer is never repeated elsewhere, because the Hub may have acted on it.
    The next request then starts with the next address, and otherwise with the one that
    answered last.

    The server's certificate must state ``server_role``. Otherwise any other server of
    the same authority could pose as the Hub, for example during an outage.
    """

    def __init__(
        self,
        host: str,
        port: int,
        context: ssl.SSLContext,
        standby: Iterable[tuple[str, int]] = (),
        server_role: str = HUB_ROLE,
        timeout_s: float = _TIMEOUT_S,
    ) -> None:
        require_tls13(context)
        self._server_role, self._timeout_s = server_role, timeout_s
        self._addresses = [(host, port), *standby]
        self._first = 0  # Where the next request starts
        self._context = context

    def post(self, path: str, body: Mapping[str, object]) -> dict[str, Any]:
        """Send one request and return the active Hub's answer."""
        start = self._first
        failure = OSError("no address to connect to")
        for step in range(len(self._addresses)):
            index = (start + step) % len(self._addresses)
            try:
                connection = self._connect(self._addresses[index])
            except OSError as error:
                failure = error
                continue
            self._first = (index + 1) % len(self._addresses)  # In case no answer comes
            status, answer = self._ask(connection, path, body)
            if status == 503 and answer.get("active") is False:
                failure = Refused(str(answer.get("error", "this Hub is not active")))
                continue  # It has done nothing
            self._first = index
            if status == 200:
                return answer
            kind = {400: ValueError, 403: PermissionError}.get(status, Refused)
            raise kind(str(answer.get("error", f"status {status}")))
        raise failure

    def _ask(
        self, connection: HTTPSConnection, path: str, body: Mapping[str, object]
    ) -> tuple[int, dict[str, Any]]:
        """Send one request over a new connection. Return the status and the answer."""
        try:
            connection.request("POST", path, json.dumps(dict(body), allow_nan=False).encode())
            response = connection.getresponse()
            answer = parse_json(response.read(MAXIMUM_BODY).decode())
        except HTTPException as error:
            raise OSError(f"the Hub did not answer properly: {error}") from error
        finally:
            connection.close()
        if not isinstance(answer, dict):
            raise OSError("the Hub did not answer with a JSON object")
        return response.status, answer

    def _connect(self, address: tuple[str, int]) -> HTTPSConnection:
        """Connect to an address, and make sure that a Hub is there."""
        connection = HTTPSConnection(*address, context=self._context, timeout=self._timeout_s)
        try:
            connection.connect()
            certificate = getattr(connection.sock, "getpeercert")()
            if certificate_name(certificate)[1] != self._server_role:
                raise OSError(f"the server is not a {self._server_role}")
            return connection
        except OSError:
            connection.close()
            raise


class HubGateway:
    """The device's side of the Hub's ``PsDomainGateway``, for a ``BootstrapAgent``."""

    def __init__(self, client: HubClient) -> None:
        self._client = client

    def device_cleared(self, device_id: str) -> bool:
        """Ask whether this device is in production and may run agents."""
        return self.cleared_agents(device_id) is not None

    def cleared_agents(self, device_id: str) -> Mapping[str, Collection[str]] | None:
        """Ask which address ranges each agent may reach now. None means no clearance."""
        try:
            answer = self._client.post("/v1/state", {})
        except ValueError:
            return None  # Unknown to the Hub
        agents = answer.pop("agents", None)
        # The certificate decides whose state this is, so it must be the same device
        if answer != {
            "device_id": device_id,
            "state": DeviceState.PRODUCTION.value,
            "agents_allowed": True,
        } or not isinstance(agents, dict):
            return None
        if not all(is_name(name) and isinstance(ranges, list) for name, ranges in agents.items()):
            return None
        try:
            return {
                name: frozenset(str(read_range(text)) for text in ranges)
                for name, ranges in agents.items()
            }
        except ValueError:
            return None  # Not even the correct part counts

    def connect(
        self, device_id: str, agent_name: str, grant: str, network: str
    ) -> AccessDecision:
        """Ask whether an agent on this device may reach a network."""
        answer = self._client.post(
            "/v1/connect", {"agent": agent_name, "grant": grant, "network": network}
        )
        try:
            outcome = AccessOutcome(answer["outcome"])
            return AccessDecision(outcome, str(answer["reason"]), "decided-by-hub")
        except (KeyError, ValueError) as error:
            raise OSError("the Hub did not answer with a decision") from error


class HubRevocations:
    """Revocations kept by the Hub, for services on other hosts.

    Pass it to a ``GrantAuthority``. Every check asks the Hub, so a revocation
    applies at once, and no grant is accepted while the Hub cannot be reached.
    """

    def __init__(self, client: HubClient) -> None:
        self._client = client

    def add(self, grant_id: str, expires_at: float, now: float) -> None:
        """Ask the Hub to revoke a grant."""
        self._client.post("/v1/revoke", {"grant_id": grant_id, "expires_at": expires_at})

    def contains_any(self, grant_ids: Iterable[str]) -> bool:
        """Ask the Hub whether any of these grants is revoked."""
        answer = self._client.post("/v1/revoked", {"grant_ids": sorted(grant_ids)})
        # Anything but a clear "no" counts as revoked
        return answer.get("revoked") is not False


class HubEventSink:
    """Export simulation events to a Hub, which knows the sender by certificate."""

    def __init__(self, client: HubClient) -> None:
        self._client = client

    def publish(self, event: dict[str, object], *, event_id: str) -> None:
        """Send one event and check that the Hub confirms it."""
        answer = self._client.post("/v1/event", event)
        if answer.get("event_id") != event_id:
            raise OSError("the Hub did not confirm the event")
