#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab model of the quarantine-slice flow; it sends nothing to a network.
"""

from __future__ import annotations

import functools
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from security_hub.checks import is_number, require_name

from .audit import AuditLog
from .policy import AccessContext, AccessDecision, AccessOutcome, AccessPolicy


class DeviceState(str, Enum):
    QUARANTINED = "quarantined"
    PRODUCTION = "production"
    BLOCKED = "blocked"


def _locked(method):
    """Run one device change at a time."""

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


@dataclass
class _Device:
    state: DeviceState
    nonce: str
    entered_at: float
    failures: int = 0


# TODO: N5 - Change the slice through the 3GPP procedure, and verify real
# attestation instead of trusting the caller's flag (Q3, Q4).
class QuarantineController:
    """Hold each device in quarantine until fresh evidence satisfies the policy.

    Access is granted only after the audit record is written. Access is withdrawn
    first and recorded second, so a failing audit log never leaves a device in
    production. A device is blocked after too many failed attempts or too long in quarantine.
    Only an operator can release it. The limits are lab defaults.
    """

    def __init__(
        self,
        policy: AccessPolicy,
        audit: AuditLog,
        *,
        maximum_failures: int = 3,
        maximum_quarantine_s: float = 300.0,
        maximum_devices: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            maximum_failures < 1
            or maximum_devices < 1
            or not is_number(maximum_quarantine_s)
            or maximum_quarantine_s <= 0
        ):
            raise ValueError("quarantine limits must be positive")
        self._policy = policy
        self._audit = audit
        self._maximum_failures = maximum_failures
        self._maximum_quarantine_s = maximum_quarantine_s
        self._maximum_devices = maximum_devices
        self._clock = clock
        self._devices: dict[str, _Device] = {}
        self._lock = threading.RLock()

    def hold(self) -> threading.RLock:
        """Lock every device state, so that a decision can depend on it."""
        return self._lock

    def state(self, device_id: str) -> DeviceState:
        return self._get(device_id).state

    @_locked
    def admit(self, device_id: str) -> str:
        """Place a new device in quarantine and return the nonce for its evidence."""
        require_name(device_id, "device_id")
        if device_id in self._devices:
            raise ValueError("device is already known")
        if len(self._devices) >= self._maximum_devices:
            raise ValueError("the controller cannot hold more devices")
        return self._quarantine(device_id, "admitted", "new_device")

    @_locked
    def submit_evidence(
        self, device_id: str, nonce: str, context: AccessContext
    ) -> AccessDecision:
        """Evaluate evidence for a quarantined device. Each nonce works once."""
        device = self._get(device_id)
        if context.device_id != device_id:
            raise ValueError("the evidence belongs to another device")
        if device.state is not DeviceState.QUARANTINED:
            return self._refuse(device_id, f"device_{device.state.value}")
        # A clock that ran backwards cannot show that the time limit was kept
        if not 0 <= self._clock() - device.entered_at <= self._maximum_quarantine_s:
            device.state = DeviceState.BLOCKED
            return self._refuse(device_id, "quarantine_time_exceeded")
        expected, device.nonce = device.nonce, secrets.token_hex(16)
        if not secrets.compare_digest(expected.encode(), str(nonce).encode()):
            decision = AccessDecision(
                AccessOutcome.DENY, "nonce_not_valid", self._policy.version
            )
        else:
            decision = self._policy.evaluate(context)
        if decision.outcome is AccessOutcome.ALLOW:
            self._record(
                "evidence_evaluated", device_id, decision, DeviceState.PRODUCTION
            )
            device.state, device.failures = DeviceState.PRODUCTION, 0
            return decision
        device.failures += 1
        if device.failures >= self._maximum_failures:
            device.state = DeviceState.BLOCKED
        self._record("evidence_evaluated", device_id, decision)
        return decision

    def next_nonce(self, device_id: str) -> str:
        device = self._get(device_id)
        if device.state is not DeviceState.QUARANTINED:
            raise ValueError("only a quarantined device can submit evidence")
        return device.nonce

    @_locked
    def recheck(self, context: AccessContext) -> AccessDecision:
        """Re-evaluate a device in production and withdraw access if it fails."""
        device = self._get(context.device_id)
        if device.state is not DeviceState.PRODUCTION:
            return self._refuse(context.device_id, f"device_{device.state.value}")
        decision = self._policy.evaluate(context)
        if decision.outcome is AccessOutcome.QUARANTINE:
            self._quarantine(context.device_id, "returned", decision.reason)
        elif decision.outcome is AccessOutcome.DENY:
            device.state = DeviceState.BLOCKED
        self._record("production_recheck", context.device_id, decision)
        return decision

    @_locked
    def release(self, device_id: str, operator: str) -> str:
        """Return a blocked device to quarantine, never straight to production."""
        require_name(operator, "operator")
        if self._get(device_id).state is not DeviceState.BLOCKED:
            raise ValueError("only a blocked device can be released")
        return self._quarantine(device_id, "released", f"operator:{operator}")

    def _quarantine(self, device_id: str, event: str, reason: str) -> str:
        nonce = secrets.token_hex(16)
        self._devices[device_id] = _Device(
            DeviceState.QUARANTINED, nonce, self._clock()
        )
        self._record(
            event,
            device_id,
            AccessDecision(AccessOutcome.QUARANTINE, reason, self._policy.version),
        )
        return nonce

    def _refuse(self, device_id: str, reason: str) -> AccessDecision:
        decision = AccessDecision(AccessOutcome.DENY, reason, self._policy.version)
        self._record("request_refused", device_id, decision)
        return decision

    def _record(
        self,
        event: str,
        device_id: str,
        decision: AccessDecision,
        state: DeviceState | None = None,
    ) -> None:
        self._audit.append(
            event=event,
            subject=device_id,
            target=(state or self._devices[device_id].state).value,
            outcome=decision.outcome.value,
            reason=decision.reason,
            policy_version=decision.policy_version,
        )

    def _get(self, device_id: str) -> _Device:
        try:
            return self._devices[device_id]
        except KeyError:
            raise ValueError("unknown device") from None
