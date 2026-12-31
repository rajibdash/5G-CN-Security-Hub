#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: What a Hub must know after it takes over, read from the audit log.

A Hub on one host keeps this in files of its own (``storage.py``). Files on one host do not
help a Hub on another one. The audit log is on every host, it is complete, and it is protected
by a key. So a Hub that takes over reads from it which devices are blocked, how often a device
has failed, which grants are revoked, and which agents are stopped.

What is not in the log starts anew, and always on the safe side: a device in production goes
back to quarantine, normal calls end, and the changes of AI agents are taken back.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from typing import Any

from security_hub.agents.identity.revocations import MemoryRevocations
from security_hub.storage import DeviceStore

from ..access.quarantine import DEVICE_EVENTS, DeviceState
from ..audit.audit_log import AuditLog
from ..device.on_device import DEADLINE_REASON

_VERSION = "several-hubs-v1"
_REVOKED, _GUARDRAIL = "grant_revoked", "agent_guardrail"
_TOO_MANY = "stopped:too_many_refusals"


class LogState:
    """Reads the records in their order, see ``take``. One object belongs to one takeover."""

    def __init__(self) -> None:
        self.devices: dict[str, tuple[str, int]] = {}
        self.revoked: dict[str, float] = {}
        self.stopped: set[str] = set()
        self.last = ""  # When the last record was written
        self.latest = float("-inf")  # The latest time in the log, in seconds since 1970

    def take(self, record: dict[str, Any]) -> None:
        """Take in the next record. It must have been verified."""
        event, subject = record["event"], str(record["subject"])
        self.last = str(record["recorded_at"])
        self.latest = max(self.latest, datetime.fromisoformat(self.last).timestamp())
        if event in DEVICE_EVENTS:
            self._device(str(event), subject, str(record["target"]), str(record["reason"]))
        elif event == _REVOKED:
            self.revoked[subject] = float(record["reason"])
        elif event == _GUARDRAIL:
            self._guardrail(subject, str(record["reason"]))

    def _device(self, event: str, name: str, state: str, reason: str) -> None:
        """Follow the state and the failures of a device as the controller counts them."""
        failures = self.devices.get(name, ("", 0))[1]
        if event in ("admitted", "released"):
            failures = 0
        elif event == "returned":
            failures = 1 if reason == DEADLINE_REASON else 0
        elif event == "evidence_evaluated":
            failures = 0 if state == DeviceState.PRODUCTION.value else failures + 1
        self.devices[name] = state, failures

    def _guardrail(self, who: str, what: str) -> None:
        """Follow which agents are stopped."""
        action, _, agent = what.partition(":")
        if what == _TOO_MANY:
            self.stopped.add(who)
        elif action == "stopped":
            self.stopped.add(agent)
        elif action == "resumed":
            self.stopped.discard(agent)

    def now(self) -> float:
        """Return seconds since 1970, never earlier than the last record.

        The clock of the last Hub may have been ahead. With an earlier time, this Hub would
        accept a request that the last one has already carried out. Pass this function to the
        ``AiDomainGate`` as its ``clock``.
        """
        return max(time.time(), self.latest)


class LogDevices(DeviceStore):
    """Gives the devices from the log to a ``QuarantineController``. It stores nothing."""

    def __init__(self, state: LogState) -> None:
        self._state = state

    def save(self, devices: Iterable[tuple[str, str, int]]) -> None:
        """Do nothing: each change is in the audit log before it counts."""

    def load(self) -> list[tuple[str, str, int]]:
        """Return the devices as they were at the last record."""
        return [(name, *found) for name, found in sorted(self._state.devices.items())]

    def from_log(self) -> tuple[set[str], str]:
        """Return the blocked devices and the last time, which are already known."""
        blocked = {name for name, (state, _) in self._state.devices.items()
                   if state == DeviceState.BLOCKED.value}
        return blocked, self._state.last


class LogRevocations(MemoryRevocations):
    """Revoked grants. Each one is in the audit log, so that every later Hub knows it."""

    def __init__(self, state: LogState, audit: AuditLog) -> None:
        super().__init__()
        self._audit = audit
        for grant_id, expires_at in state.revoked.items():
            super().add(grant_id, expires_at, time.time())

    def add(self, grant_id: str, expires_at: float, now: float) -> None:
        """Revoke a grant here at once, and then for all. An error means: ask again."""
        super().add(grant_id, expires_at, now)
        self._audit.append(
            event=_REVOKED, subject=grant_id, target="grants", outcome="deny",
            reason=repr(float(expires_at)), policy_version=_VERSION,
        )


def guardrail_record(audit: AuditLog) -> Callable[[str, str], object]:
    """Return the ``record`` function for ``Guardrails`` whose stops survive a takeover."""
    def record(who: str, what: str) -> object:
        """Write what happened to an agent, or what an operator did."""
        return audit.append(
            event=_GUARDRAIL, subject=who, target="agents", outcome="recorded",
            reason=what, policy_version=_VERSION,
        )
    return record


def log_clock(state: LogState) -> Callable[[], datetime]:
    """Return a clock for the audit log that never writes a time before the last record."""
    def clock() -> datetime:
        """Return the time in UTC."""
        return datetime.fromtimestamp(state.now(), timezone.utc)
    return clock
