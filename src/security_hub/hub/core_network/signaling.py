#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Join a running Hub to the signaling of the RAN and the core.

``HubService`` decides about devices, but it hears and says nothing on the network of the
operator by itself. ``CoreSignaling`` gives it both directions:

- **Hears:** an HTTP/2 address for events of the AMF, SMF, NWDAF, and gNBs (H2 to H5), and
  the subscriptions that bring them.
- **Answers:** a RADIUS address over TLS, where the NSSAAF asks whether a device may have a
  slice (H1). ``AaaSlices`` sends the withdrawals in the other direction.

A Hub that hears nothing cannot tell a quiet network from a broken one. So each function
that cannot be reached is written to the audit log once, and once more when it is back.

Every connection has a thread of its own, so a silent AMF delays neither the SMF nor the
Hub's checks of its devices.

``ConnectedHub`` is the ``HubService`` and its ``CoreSignaling`` as one service. With several
Hubs, return it from the ``build`` function of a ``ClusterHub``: only the active Hub then talks
to the core, and a Hub that steps down closes both addresses.
"""

from __future__ import annotations

import ssl
import sys
import threading
import time
from collections.abc import Callable, Collection, Mapping
from typing import Protocol

from security_hub.agents.analysis.incidents import IncidentAgent
from security_hub.checks import is_number

from ..audit.audit_log import AuditLog
from ..network_functions.http2 import Http2Client, Http2Server
from ..network_functions.sba import NfIdentity
from ..parts import Subscribers
from .aaa import AaaServer, AaaSlices
from .events import CoreEvents, CoreEventService, CoreSubscription, EventPolicy
from .slice_authentication import SliceAuthenticator

_VERSION = "lab-core-signaling-v1"
_WITHDRAWALS = "withdrawals"
_STATUS = "/v1/signaling"
_POLICY = EventPolicy()


class Hub(Protocol):
    """What the signaling needs from ``HubService``."""

    def handle(
        self, name: str, role: str, path: str, body: object
    ) -> tuple[int, dict[str, object]]:
        """Answer one request with a status and a body."""
        ...

    def withdraw(self, device_id: str, reason: str) -> None:
        """Take the access of a device away."""
        ...

    def maintain(self) -> None:
        """Do what is due. It is called every second."""
        ...

    def stand_down(self) -> None:
        """Stop, because another Hub is active now."""
        ...


class CoreSignaling:
    """All signaling of one running Hub with the RAN and the core.

    ``functions`` maps each AMF, SMF, and NWDAF to a connection, and ``nrf`` is the one to
    the NRF. ``slices`` and ``authenticator`` are those of the Hub's ``QuarantineController``.
    ``incidents`` is the agent of the ``IncidentDesk``, so that a person sees the signs.
    ``root`` is the address under which the core reaches this Hub, such as
    ``https://hub.example``. ``contexts`` are the TLS settings of the HTTP/2 server and of the
    RADIUS server.
    """

    def __init__(
        self,
        hub: Hub,
        own: NfIdentity,
        *,
        contexts: tuple[ssl.SSLContext, ssl.SSLContext],
        nrf: Http2Client,
        functions: Mapping[NfIdentity, Http2Client],
        slices: AaaSlices,
        authenticator: SliceAuthenticator,
        subscribers: Subscribers,
        incidents: IncidentAgent,
        audit: AuditLog,
        protected: Collection[str],
        cells: Mapping[str, str],
        root: str,
        policy: EventPolicy = _POLICY,
        host: str = "127.0.0.1",
        ports: tuple[int, int] = (0, 0),
        interval_s: float = 1.0,
        lifetime_s: float = 600.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not is_number(interval_s) or interval_s <= 0:
            raise ValueError("interval_s must be positive")
        if not root.startswith("https://") or root.endswith("/"):
            raise ValueError("root must be an https address without a slash at its end")
        if isinstance(protected, str) or not protected:
            raise ValueError("protected must be a set of slices")
        self._audit, self._interval_s = audit, interval_s
        core_events = CoreEvents(
            subscribers, incidents, audit, frozenset(protected), withdraw=hub.withdraw,
            revoke=slices.revoke, policy=policy, clock=clock)
        service = CoreEventService(core_events.take, audit, cells, clock)
        self._subscriptions = {
            target.instance_id: CoreSubscription(
                own, target, nrf, client, service, root, min(protected),
                lifetime_s=lifetime_s, clock=clock)
            for target, client in functions.items()
        }
        self._steps: dict[str, Callable[[], None]] = {
            _WITHDRAWALS: core_events.maintain,
            **{name: item.maintain for name, item in self._subscriptions.items()},
        }
        self._silent = set(self._subscriptions)  # Nothing is known until the first answer
        self._told: set[str] = set()
        self._lock, self._stop = threading.Lock(), threading.Event()
        self._threads: list[threading.Thread] = []
        # Last, because each one takes a port
        self._events = Http2Server(service.handle, contexts[0], host, ports[0])
        try:
            self._aaa = AaaServer(authenticator.answer, contexts[1], host, ports[1])
        except OSError:
            self._events.close()
            raise
        self.event_port, self.aaa_port = self._events.port, self._aaa.port

    def start(self) -> CoreSignaling:
        """Open both addresses, and keep every subscription alive."""
        if self._threads or self._stop.is_set():
            raise RuntimeError("the signaling can be started once")
        self._events.start()
        self._aaa.start()
        for name in self._steps:
            thread = threading.Thread(target=self._repeat, args=(name,), daemon=True)
            thread.start()
            self._threads.append(thread)
        return self

    def close(self) -> None:
        """Stop. The core is asked to send nothing more, but the Hub does not depend on it."""
        self._stop.set()
        self._events.close()
        self._aaa.close()
        for thread in self._threads:
            thread.join(timeout=10)
        for item in self._subscriptions.values():
            try:
                item.end()
            except OSError:
                pass  # It ends by itself

    def silent(self) -> frozenset[str]:
        """Return the functions whose events the Hub does not get at the moment."""
        with self._lock:
            return frozenset(self._silent)

    def _repeat(self, name: str) -> None:
        """Do one task until the end. A failure must not end the later attempts."""
        while True:
            try:
                self._attempt(name)
            except Exception as error:
                print(f"core signaling failed: {type(error).__name__}", file=sys.stderr)
            if self._stop.wait(self._interval_s):
                return

    def _attempt(self, name: str) -> None:
        """Do one task once, and write it down if it starts or stops working."""
        reason = ""
        try:
            self._steps[name]()
        except Exception as error:  # Also an answer that makes no sense
            reason = type(error).__name__
        with self._lock:
            if reason and name != _WITHDRAWALS:
                self._silent.add(name)
            elif not reason:
                self._silent.discard(name)
            changed = (name in self._told) != bool(reason)
        if not changed or self._stop.is_set():
            return
        self._audit.append(
            event="core_signaling", subject=name, target="hub",
            outcome="lost" if reason else "restored", reason=reason or "works_again",
            policy_version=_VERSION)
        with self._lock:  # After the record, so that a failed one is written later
            (self._told.add if reason else self._told.discard)(name)


class ConnectedHub:
    """A Hub together with its signaling. Give it to a ``HubServer`` or a ``ClusterHub``."""

    def __init__(self, hub: Hub, signaling: CoreSignaling) -> None:
        self._hub, self._signaling = hub, signaling.start()

    def handle(
        self, name: str, role: str, path: str, body: object
    ) -> tuple[int, dict[str, object]]:
        """Answer a request, and tell an operator which functions are silent."""
        if path != _STATUS:
            return self._hub.handle(name, role, path, body)
        if role != "operator":
            return 403, {"error": "only an operator may use this path"}
        return 200, {"silent": sorted(self._signaling.silent())}

    def maintain(self) -> None:
        """Do the regular work of the Hub. The signaling has threads of its own."""
        self._hub.maintain()

    def stand_down(self) -> None:
        """Stop talking to the core, because another Hub decides from now on."""
        try:
            self._signaling.close()
        finally:
            self._hub.stand_down()
