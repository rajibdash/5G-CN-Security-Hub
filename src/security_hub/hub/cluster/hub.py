#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: A Hub that waits, takes over when the active one is gone, and steps down.

Start one ``ClusterHub`` on each host. All of them follow the log. One is active and decides;
the others answer that they are not active, so that a ``HubClient`` tries the next address.

A takeover builds the whole service again from the log, with the same function that the first
start uses. So there is no second way in which a Hub could begin, and no old state in memory
that nobody has checked. When the place is lost, the service is dropped and its log is closed.
"""

from __future__ import annotations

import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from security_hub.checks import require_name

from ..audit.audit_log import AuditLog
from .log_file import ACTIVE
from .seat import Seat
from .state import LogState, log_clock

_VERSION = "several-hubs-v1"
_STATUS = "/v1/hubs"


class Service(Protocol):
    """What the active Hub runs: a ``HubService``."""

    def handle(
        self, name: str, role: str, path: str, body: object
    ) -> tuple[int, dict[str, object]]:
        """Answer one request with a status and a body."""
        ...

    def maintain(self) -> None:
        """Do what is due. It is called every second."""
        ...

    def stand_down(self) -> None:
        """Stop, because another Hub is active now."""
        ...


@dataclass(frozen=True)
class Start:
    """What a new active Hub gets to build its service from.

    Use ``audit`` as the only audit log, ``LogDevices(state)`` as the store of the devices,
    ``LogRevocations(state, audit)``, ``Guardrails(guardrail_record(audit),
    stopped=state.stopped)``, ``state.now`` as the clock of the AI gate, and ``epoch`` for
    each ``RemoteSlices``.
    """

    audit: AuditLog
    state: LogState
    epoch: int


class ClusterHub:
    """One of several Hubs. Put it behind a ``HubServer``, call ``start``, and later ``stop``.

    ``build`` makes the service. It is called at each takeover. If it fails, this Hub gives
    the place back, and it or another one tries again.
    """

    def __init__(
        self, name: str, seat: Seat, key: bytes, build: Callable[[Start], Service]
    ) -> None:
        self._name, self._seat = require_name(name, "name"), seat
        self._key, self._build = key, build
        self._active: tuple[Service, AuditLog] | None = None
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self.problem = ""  # Why the last attempt failed

    # --- Requests -------------------------------------------------------------------------

    def handle(
        self, name: str, role: str, path: str, body: object
    ) -> tuple[int, dict[str, object]]:
        """Decide if this Hub is active, before and after the decision.

        The second check matters for a Hub that was frozen in between. Its answer could be
        out of date, for example that a device is cleared which was blocked meanwhile.
        """
        if path == _STATUS:
            return self._status(role)
        active = self._active
        if active is None or not self._seat.valid():
            return 503, {"error": "this Hub is not active", "active": False}
        status, answer = active[0].handle(name, role, path, body)
        if not self._seat.valid():
            return 503, {"error": "this Hub lost its place while it decided"}
        return status, answer

    def maintain(self) -> None:
        """Do the regular work of the service, if this Hub is active."""
        active = self._active
        if active and self._seat.valid():
            active[0].maintain()

    def _status(self, role: str) -> tuple[int, dict[str, object]]:
        """Tell an operator about this Hub, also while it only waits."""
        if role != "operator":
            return 403, {"error": "only an operator may use this path"}
        count, _ = self._seat.last()
        active = self.active
        answer: dict[str, Any] = {
            "hub": self._name, "active": active, "epoch": self._seat.epoch, "records": count,
            "confirmed": self._seat.committed, "problem": self.problem,
        }
        if active:
            answer["keepers_behind"] = self._seat.behind()
        return 200, answer

    @property
    def active(self) -> bool:
        """Return whether this Hub decides now."""
        return self._active is not None and self._seat.valid()

    # --- The place ------------------------------------------------------------------------

    def attempt(self) -> bool:
        """Do one step: follow the log, take over, or step down. Return whether it is active.

        Only one thread may call this.
        """
        if self._active:
            if self._seat.valid():
                return True
            self._step_down()
        if self._seat.follow() or not self._seat.claim():
            return False
        audit = None
        try:
            state = LogState()
            audit = AuditLog(self._seat.path, self._key, log_clock(state), witness=self._seat,
                             reader=state.take)
            epoch = self._seat.epoch
            audit.append(
                event=ACTIVE, subject=self._name, target="all-hubs", outcome="recorded",
                reason=f"epoch-{epoch}", policy_version=_VERSION,
            )
            self._active = self._build(Start(audit, state, epoch)), audit
        except Exception:
            if audit:
                audit.close()
            self._seat.release()
            raise
        return self.active

    def _step_down(self) -> None:
        """Drop the service. Its log is closed first, so that nothing more is decided."""
        active, self._active = self._active, None
        self._seat.lose()
        if active:
            active[1].close()
            active[0].stand_down()

    def start(self) -> None:
        """Take part from now on, in two threads: one renews the place, one does the rest.

        Building a service takes time. The place must be renewed meanwhile.
        """
        for work in (self._renew, self._take_part):
            thread = threading.Thread(target=work, daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        """Give the place back, so that another Hub takes over without a wait."""
        self._stop.set()
        for thread in self._threads:
            thread.join()
        active, self._active = self._active, None
        if active:
            active[1].close()
            active[0].stand_down()
        self._seat.close()

    def _renew(self) -> None:
        """Renew the place while it is held."""
        while not self._stop.wait(self._seat.renewal_s):
            if self._seat.epoch:
                self._seat.renew()

    def _take_part(self) -> None:
        """Follow and take over until the end. No failure may end this."""
        while not self._stop.wait(self._seat.pause_s()):
            try:
                self.attempt()
                problem = ""
            except Exception as error:
                problem = f"{type(error).__name__}: {error}"
            if problem and problem != self.problem:
                print(f"{self._name}: {problem}", file=sys.stderr)
            self.problem = problem
