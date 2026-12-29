#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab Hub service over mutual TLS. The only module that uses the network.
"""

from __future__ import annotations

import json
import ssl
import sys
import threading
import time
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from http.client import HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Protocol

from security_hub.agents.revocations import MemoryRevocations, Revocations
from security_hub.checks import is_name, is_number, require_name
from security_hub.files import parse_json

from .on_device import PsDomainGateway
from .policy import AccessContext, AccessDecision
from .quarantine import DeviceState, QuarantineController

MAXIMUM_BODY = 64 * 1024
MAXIMUM_CONNECTIONS = 32
HYBRID_GROUP = "X25519MLKEM768"
_TIMEOUT_S = 10


class EventSink(Protocol):
    """A place where accepted simulation events are stored."""

    def publish(self, event: dict[str, object], *, event_id: str) -> None: ...


@dataclass(frozen=True)
class _Assessment:
    """The scores a monitor reported for a device, and when they arrived."""

    trust_score: float
    risk_score: float
    received_at: float


# TODO: N1 - Run more than one instance, and agree on rules for an outage (Q5).
class HubService:
    """Decide requests from clients whose name and role a certificate proved.

    A device speaks only for itself. Its trust and risk scores come from a separate
    monitor, never from the device, and must be recent. Attestation results are
    verified, so the service refuses a controller without an attestation policy.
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
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not devices.verifies_attestation:
            raise ValueError("the service needs an attestation policy")
        for device_id, slices in allowed_slices.items():
            require_name(device_id, "device_id")
            if isinstance(slices, str) or not all(is_name(item) for item in slices):
                raise ValueError(f"{device_id}: expected a collection of slice names")
        self._devices = devices
        self._gateway = gateway
        self._slices = {name: frozenset(items) for name, items in allowed_slices.items()}
        self._events = events
        self._revocations = revocations or MemoryRevocations()
        self._maximum_age_s = maximum_assessment_age_s
        self._clock = clock
        self._assessments: dict[str, _Assessment] = {}
        self._requested: dict[str, str] = {}
        self._lock = threading.RLock()
        self._routes = {
            "/v1/admit": ("device", self._admit),
            "/v1/nonce": ("device", self._nonce),
            "/v1/evidence": ("device", self._evidence),
            "/v1/connect": ("device", self._connect),
            "/v1/assessment": ("monitor", self._assess),
            "/v1/release": ("operator", self._release),
            "/v1/event": ("simulation", self._event),
            "/v1/revoke": ("issuer", self._revoke),
            "/v1/revoked": ("service", self._revoked),
        }

    def handle(
        self, name: str, role: str, path: str, body: object
    ) -> tuple[int, dict[str, object]]:
        """Return an HTTP status and an answer. Every failure means no access."""
        if path not in self._routes:
            return 404, {"error": "unknown path"}
        expected_role, action = self._routes[path]
        if role != expected_role:
            return 403, {"error": f"only a {expected_role} may use this path"}
        if not isinstance(body, dict):
            return 400, {"error": "expected a JSON object"}
        try:
            with self._lock:
                return 200, action(name, body)
        except ValueError as error:
            return 400, {"error": str(error)}
        except OSError:
            # For example, the audit log cannot be written
            return 503, {"error": "the Hub cannot decide at the moment"}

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
        decision = self._devices.submit_evidence(name, nonce, context, attestation)
        self._requested[name] = requested
        return self._answer(name, decision)

    def _connect(self, name: str, body: dict) -> dict[str, object]:
        """Decide whether an agent on this device may reach a network."""
        agent, grant, network = _text(body, "agent", "grant", "network")
        self._assessment(name)
        return self._answer(name, self._gateway.connect(name, agent, grant, network))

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

    def _release(self, name: str, body: dict) -> dict[str, object]:
        """Return a blocked device to quarantine. The operator's name is recorded."""
        (device_id,) = _text(body, "device_id")
        self._devices.release(device_id, name)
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
        self._revocations.add(grant_id, body["expires_at"], time.time())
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
        )

    def _assessment(self, device_id: str) -> _Assessment:
        """Return the scores of a device, or raise ValueError if they are too old."""
        found = self._assessments.get(device_id)
        if found is None or not (
            0 <= self._clock() - found.received_at <= self._maximum_age_s
        ):
            raise ValueError("no recent assessment of this device")
        return found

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


def _text(body: dict, *names: str) -> list[str]:
    """Return the named text values. Missing and extra fields are refused."""
    if set(body) != set(names) or not all(isinstance(body[n], str) for n in names):
        raise ValueError(f"expected text for: {', '.join(names) or 'nothing'}")
    return [body[name] for name in names]


def tls_context(
    certificate: str | Path,
    key: str | Path,
    authority: str | Path,
    *,
    server: bool,
    post_quantum: bool = False,
) -> ssl.SSLContext:
    """TLS 1.3 in which both sides must show a certificate from one authority.

    With ``post_quantum``, the key exchange must combine X25519 with ML-KEM-768. A
    recording of the connection then stays secret unless both are broken. This needs
    Python 3.15 and OpenSSL 3.5, and there is no fallback. The certificates themselves
    still use classical signatures.
    """
    context = ssl.SSLContext(
        ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    )
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(authority)
    context.load_cert_chain(certificate, key)
    if post_quantum:
        try:
            context.set_groups(HYBRID_GROUP)
        except (AttributeError, ssl.SSLError, ValueError) as error:
            raise ValueError(
                "a post-quantum key exchange needs Python 3.15 and OpenSSL 3.5"
            ) from error
    return context


class RequestHandler(Protocol):
    """Decides requests: a ``HubService``, or an ``AuditWitness`` on another host."""

    def handle(
        self, name: str, role: str, path: str, body: object
    ) -> tuple[int, dict[str, object]]: ...


class HubServer(ThreadingHTTPServer):
    """Serve a HubService. It listens on this computer only unless told otherwise."""

    daemon_threads = True

    def __init__(
        self,
        service: RequestHandler,
        context: ssl.SSLContext,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        if context.verify_mode is not ssl.CERT_REQUIRED:
            raise ValueError("clients must be required to show a certificate")
        super().__init__((host, port), _Handler)
        self.service = service
        self._slots = threading.BoundedSemaphore(MAXIMUM_CONNECTIONS)
        # The handshake runs in the client's own thread, so a slow client cannot
        # stop others from connecting.
        self.socket = context.wrap_socket(
            self.socket, server_side=True, do_handshake_on_connect=False
        )

    def process_request(self, request, client_address) -> None:
        """Close the connection at once if too many clients are connected."""
        if self._slots.acquire(blocking=False):
            super().process_request(request, client_address)
        else:
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address) -> None:
        """Serve one client, then free its place."""
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address) -> None:
        """Print one line instead of a traceback, for example after a failed handshake."""
        error = sys.exc_info()[1]
        print(f"connection failed: {type(error).__name__}", file=sys.stderr)


class _Handler(BaseHTTPRequestHandler):
    """Read one request, limited in size and time, and answer in JSON."""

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
        name, role = _identity(self.connection.getpeercert())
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


def _identity(certificate: Mapping | None) -> tuple[str, str]:
    """Return the name and role in a client certificate. TLS has already verified it."""
    subject = [item for part in (certificate or {}).get("subject", ()) for item in part]
    names = [value for key, value in subject if key == "commonName"]
    roles = [value for key, value in subject if key == "organizationalUnitName"]
    if len(names) != 1 or len(roles) != 1 or not is_name(names[0]):
        return "", ""  # Matches no role
    return names[0], roles[0]


class HubClient:
    """Send requests to a Hub. A refusal is raised, never returned as an answer."""

    def __init__(self, host: str, port: int, context: ssl.SSLContext) -> None:
        self._address = host, port
        self._context = context

    def post(self, path: str, body: dict[str, object]) -> dict[str, object]:
        """Send one request and return the Hub's answer."""
        connection = HTTPSConnection(
            *self._address, context=self._context, timeout=_TIMEOUT_S
        )
        try:
            connection.request("POST", path, json.dumps(body, allow_nan=False).encode())
            response = connection.getresponse()
            answer = parse_json(response.read(MAXIMUM_BODY).decode())
        except HTTPException as error:
            raise OSError(f"the Hub did not answer properly: {error}") from error
        finally:
            connection.close()
        if not isinstance(answer, dict):
            raise OSError("the Hub did not answer with a JSON object")
        if response.status == 200:
            return answer
        kind = {400: ValueError, 403: PermissionError}.get(response.status, OSError)
        raise kind(str(answer.get("error", f"status {response.status}")))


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
