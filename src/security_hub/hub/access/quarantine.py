#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab model of the quarantine-slice flow; it sends nothing to a network.

The states of a device, and what moves it:

    unknown --admit--> QUARANTINED --good evidence--> PRODUCTION
                         |    ^                         |
       failed too often, |    +--- trust or path lost --+
       or too slow       v
                       BLOCKED <--- very low trust, or an operator
                         |
                         +--- release by an operator ---> QUARANTINED

There is no way from blocked to production, and none past the evidence. Two orders matter
everywhere below. Access is recorded first and granted second. It is withdrawn first and
recorded second. A failure in between then always leaves less access, never more.
"""

from __future__ import annotations

import contextlib
import functools
import itertools
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from enum import Enum

from security_hub.checks import is_number, require_name
from security_hub.storage import DeviceStore

from .attestation import AttestationError, AttestationPolicy
from ..audit.audit_log import AuditLog
from .policy import AccessContext, AccessDecision, AccessOutcome, AccessPolicy
from .slices import SliceControl


class DeviceState(str, Enum):
    """Where a device is. Only ``production`` gives access to the PS domain."""

    QUARANTINED = "quarantined"
    PRODUCTION = "production"
    BLOCKED = "blocked"


def _locked(method):
    """Run one device change at a time."""

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self.hold():
            try:
                return method(self, *args, **kwargs)
            finally:
                self._save()

    return wrapper


@dataclass
class _Device:
    """What the controller remembers about one device."""

    state: DeviceState
    nonce: str
    entered_at: float
    failures: int = 0


_WITHDRAWING_S = 1.0  # Longest time for slice withdrawals in one call
_BATCH = 200  # Devices in one withdrawal request
DEVICE_EVENTS = frozenset({
    "admitted", "evidence_evaluated", "production_recheck", "released", "request_refused",
    "returned",
})


# TODO: N5 - Connect ``slices`` to a real NSSAAF, and take attestation from a
# device's hardware (Q3, Q4).
class QuarantineController:
    """Hold each device in quarantine until fresh evidence satisfies the policy.

    Access is granted only after the audit record is written. Access is withdrawn
    first and recorded second, so a failing audit log never leaves a device in
    production. A device is blocked after too many failed attempts or too long in quarantine.
    Only an operator can release it. The limits are lab defaults.

    With an ``attestation`` policy, a signed result decides whether the device is
    attested and how old its evidence is. Without one, the caller's values count.

    With a ``store``, blocked devices and failure counts survive a restart. A device
    that was in production goes back to quarantine and needs fresh evidence.

    With ``slices``, the core allows the production slice only while a device is in
    production. A withdrawal that the core did not confirm is repeated at every later
    call, and the device cannot be cleared again before it succeeds. Withdrawals are sent
    after the device states are unlocked, so a slow core does not hold up other devices.
    """

    def __init__(
        self,
        policy: AccessPolicy,
        audit: AuditLog,
        *,
        maximum_failures: int = 3,
        maximum_quarantine_s: float = 300.0,
        maximum_devices: int = 10_000,
        attestation: AttestationPolicy | None = None,
        store: DeviceStore | None = None,
        slices: SliceControl | None = None,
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
        self._attestation = attestation
        self._clock = clock
        self._devices: dict[str, _Device] = {}
        self._lock = threading.RLock()
        self._depth = 0  # How often the current thread holds the lock
        self._sending = threading.Lock()  # One thread sends withdrawals at a time
        self._store = store
        self._unsaved: set[str] = set()
        self._slices = slices
        self._to_withdraw: set[str] = set()
        self._failed: dict[str, int] = {}
        self._failures = itertools.count(1)
        with audit.batch():  # One confirmation, however many devices there are
            self._restore()

    @_locked
    def _restore(self) -> None:
        """Load saved devices. None of them returns straight to production.

        Someone may have replaced the stored states with older ones while the Hub was
        down. The audit log is protected by a key, so a device that it shows as blocked
        stays blocked.
        """
        logged, last = set[str](), ""
        if self._store:
            logged, last = self._store.from_log() or self._last_in_the_log()
        saved = {name: (state, failures) for name, state, failures in (
            self._store.load() if self._store else ()
        )}
        # The audit log comes first: a start that is cut short cannot undo a block
        for device_id in sorted(logged):
            state, failures = saved.pop(device_id, ("", 0))
            self._devices[device_id] = _Device(
                DeviceState.BLOCKED, secrets.token_hex(16), self._clock(), failures
            )
            self._to_withdraw.add(device_id)
            if state != DeviceState.BLOCKED.value:
                self._refuse(device_id, "blocked_in_the_audit_log")
        for device_id, (state, failures) in saved.items():
            blocked = state == DeviceState.BLOCKED.value
            self._devices[device_id] = _Device(
                DeviceState.BLOCKED if blocked else DeviceState.QUARANTINED,
                secrets.token_hex(16),
                self._clock(),
                failures,
            )
            self._to_withdraw.add(device_id)  # The last run may have been cut short
            if state == DeviceState.PRODUCTION.value:
                reason = AccessDecision(
                    AccessOutcome.QUARANTINE, "hub_restarted", self._policy.version
                )
                self._record("returned", device_id, reason)
        if last:
            # Nothing was decided or recorded between these two times
            self._audit.append(
                event="hub_started", subject="security-hub", target="all-devices",
                outcome=AccessOutcome.QUARANTINE.value, reason=f"last_record_at_{last}",
                policy_version=self._policy.version,
            )

    def _last_in_the_log(self) -> tuple[set[str], str]:
        """Return the devices whose last state in the audit log is blocked, and its end."""
        blocked: set[str] = set()
        last = ""
        for record in self._audit.records():
            last = str(record["recorded_at"])
            if record["event"] in DEVICE_EVENTS:
                change = (
                    blocked.add if record["target"] == DeviceState.BLOCKED.value
                    else blocked.discard
                )
                change(str(record["subject"]))
        return blocked, last

    def _save(self) -> None:
        """Save the devices that changed during the current call."""
        if self._store is None or not self._unsaved:
            return
        changed, self._unsaved = self._unsaved, set()
        try:
            self._store.save(
                (name, self._devices[name].state.value, self._devices[name].failures)
                for name in changed
            )
        except OSError:
            # Not saved means not granted
            for name in changed:
                self._devices[name].state = DeviceState.BLOCKED
                self._to_withdraw.add(name)
            self._unsaved |= changed  # Try again at the next call
            raise

    def _withdraw_slices(self, slices: SliceControl) -> None:
        """Tell the core about every device that is no longer in production.

        Called without the lock. A device stays listed until the core confirms, and
        cannot be cleared before that, so an answer always describes its present state.
        """
        if not self._sending.acquire(blocking=False):
            return  # The thread that is sending also takes the new devices
        try:
            end = time.monotonic() + _WITHDRAWING_S
            tried: set[str] = set()
            while time.monotonic() < end:
                with self._lock:
                    # Those that failed last come last
                    batch = sorted(
                        self._to_withdraw - tried,
                        key=lambda item: (self._failed.get(item, 0), item),
                    )[:_BATCH]
                if not batch:
                    break
                tried.update(batch)
                try:
                    confirmed = set(slices.revoke_all(batch))
                except OSError:
                    confirmed = set()
                with self._lock:
                    for name in batch:
                        if name in confirmed:
                            self._to_withdraw.discard(name)
                            self._failed.pop(name, None)
                        else:
                            self._failed[name] = next(self._failures)  # Tried again later
        finally:
            self._sending.release()

    @property
    def unconfirmed_withdrawals(self) -> frozenset[str]:
        """Devices whose slice the core may still allow. An operator should watch this."""
        with self._lock:
            return frozenset(self._to_withdraw)

    @property
    def verifies_attestation(self) -> bool:
        """Whether signed attestation results are required."""
        return self._attestation is not None

    @contextlib.contextmanager
    def hold(self, send: bool = True) -> Iterator[None]:
        """Lock every device state, so that a decision can depend on it.

        Slice withdrawals from inside are sent at the end, after the states are unlocked.
        With ``send=False`` they are left to the next call, so that an answer which must
        be quick does not wait for the watchdog.
        """
        outermost = False
        try:
            with self._lock:
                self._depth += 1
                try:
                    yield
                finally:
                    self._depth -= 1
                    outermost = self._depth == 0
                    if self._slices is None:
                        self._to_withdraw.clear()
        finally:  # Also after a failure, for example of the audit log
            if send and outermost and self._slices and self._to_withdraw:
                self._withdraw_slices(self._slices)

    def clearance(self, device_id: str) -> str | None:
        """Return a value that is new for each clearance, or None outside production."""
        with self._lock:
            device = self._get(device_id)
            return device.nonce if device.state is DeviceState.PRODUCTION else None

    def state(self, device_id: str) -> DeviceState:
        """Return the state of a device. An unknown device raises ValueError."""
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
        self,
        device_id: str,
        nonce: str,
        context: AccessContext,
        attestation_result: str = "",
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
        # The nonce is replaced before it is compared, so each guess costs a new one
        expected, device.nonce = device.nonce, secrets.token_hex(16)
        if not secrets.compare_digest(expected.encode(), str(nonce).encode()):
            decision = AccessDecision(
                AccessOutcome.DENY, "nonce_not_valid", self._policy.version
            )
        else:
            decision = self._evaluate(context, nonce, attestation_result)
        if decision.outcome is AccessOutcome.ALLOW:
            # Record, then the core, then the state: a failure on the way leaves the
            # device in quarantine
            self._record(
                "evidence_evaluated", device_id, decision, DeviceState.PRODUCTION
            )
            self._authorize_slice(device_id, context.requested_slice)
            device.state, device.failures = DeviceState.PRODUCTION, 0
            return decision
        device.failures += 1
        if device.failures >= self._maximum_failures:
            device.state = DeviceState.BLOCKED
        self._record("evidence_evaluated", device_id, decision)
        return decision

    def _authorize_slice(self, device_id: str, s_nssai: str) -> None:
        """Let the core allow the slice. If it cannot, the device is not cleared."""
        if self._slices is None:
            return
        try:
            if device_id in self._to_withdraw:
                raise OSError("the core has not confirmed the last withdrawal")
            self._slices.authorize(device_id, s_nssai)
        except OSError:
            self._to_withdraw.add(device_id)  # It is unclear what the core did
            self._refuse(device_id, "slice_change_failed")
            raise

    def _evaluate(
        self, context: AccessContext, nonce: str, attestation_result: str
    ) -> AccessDecision:
        """Apply the policy, using the signed attestation result if one is required."""
        if self._attestation is None:
            return self._policy.evaluate(context)
        try:
            age = self._attestation.age(attestation_result, context.device_id, nonce)
        except AttestationError as error:
            return AccessDecision(
                AccessOutcome.QUARANTINE, str(error), self._policy.version
            )
        return self._policy.evaluate(
            replace(context, attestation_verified=True, evidence_age_s=age)
        )

    def next_nonce(self, device_id: str) -> str:
        """Return the nonce that the next evidence must contain."""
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
        if decision.outcome is not AccessOutcome.ALLOW:
            self._to_withdraw.add(context.device_id)
        if decision.outcome is AccessOutcome.QUARANTINE:
            self._quarantine(context.device_id, "returned", decision.reason)
        elif decision.outcome is AccessOutcome.DENY:
            device.state = DeviceState.BLOCKED
        self._record("production_recheck", context.device_id, decision)
        return decision

    def renew_slices(self) -> None:
        """Tell the core which devices are still cleared, and withdraw the others.

        The core may have withdrawn a slice while it had no contact with the Hub.
        """
        with self._lock:
            listed = {
                name: device for name, device in self._devices.items()
                if device.state is DeviceState.PRODUCTION
            }
        if self._slices and listed:
            self._end_slices(listed, self._slices.renew(list(listed)))

    @_locked
    def _end_slices(self, listed: dict[str, _Device], ended: Iterable[str]) -> None:
        """Withdraw devices whose slice ended, unless they were cleared again meanwhile."""
        self.withdraw(
            [name for name in ended if self._devices.get(name) is listed[name]],
            "slice_authorization_ended",
        )

    def in_production(self) -> list[str]:
        """Return the devices that are in production now."""
        with self._lock:
            return [
                name for name, device in self._devices.items()
                if device.state is DeviceState.PRODUCTION
            ]

    @_locked
    def withdraw(self, device_ids: Iterable[str], reason: str) -> None:
        """Return devices from production to quarantine, for example without a monitor.

        Every device loses its access, even if one of the records cannot be written.
        A call without devices only repeats the unconfirmed slice withdrawals.
        """
        failure = None
        for device_id in device_ids:
            if self._get(device_id).state is not DeviceState.PRODUCTION:
                continue
            self._to_withdraw.add(device_id)
            try:
                self._quarantine(device_id, "returned", reason)
            except OSError as error:
                failure = error
        if failure:
            raise failure

    @_locked
    def return_for_clearance(self, device_id: str, reason: str) -> None:
        """Strictly return a device in production to quarantine, as one failure.

        For a request that broke a rule rather than lacked evidence, for example a
        grant without a deadline. The device and all its agents must be cleared
        again, and fewer failed attempts then block it.
        """
        if self._get(device_id).state is not DeviceState.PRODUCTION:
            return
        self._to_withdraw.add(device_id)
        self._quarantine(device_id, "returned", reason, failures=1)

    @_locked
    def block(self, device_id: str, operator: str) -> None:
        """Block a device in any state, for example after its certificate was revoked.

        A device that was never here is blocked too, so it cannot be admitted later.
        """
        require_name(operator, "operator")
        require_name(device_id, "device_id")
        device = self._devices.setdefault(
            device_id, _Device(DeviceState.BLOCKED, secrets.token_hex(16), self._clock())
        )
        device.state = DeviceState.BLOCKED
        self._to_withdraw.add(device_id)
        self._refuse(device_id, f"operator:{operator}")

    @_locked
    def release(self, device_id: str, operator: str) -> str:
        """Return a blocked device to quarantine, never straight to production."""
        require_name(operator, "operator")
        if self._get(device_id).state is not DeviceState.BLOCKED:
            raise ValueError("only a blocked device can be released")
        return self._quarantine(device_id, "released", f"operator:{operator}")

    def _quarantine(
        self, device_id: str, event: str, reason: str, failures: int = 0
    ) -> str:
        """Put a device in quarantine with a new nonce and time limit."""
        nonce = secrets.token_hex(16)
        self._devices[device_id] = _Device(
            DeviceState.QUARANTINED, nonce, self._clock(), failures
        )
        self._record(
            event,
            device_id,
            AccessDecision(AccessOutcome.QUARANTINE, reason, self._policy.version),
        )
        return nonce

    def _refuse(self, device_id: str, reason: str) -> AccessDecision:
        """Record and return a refusal that does not depend on the policy."""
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
        """Write a decision to the audit log and mark the device for saving."""
        self._unsaved.add(device_id)
        self._audit.append(
            event=event,
            subject=device_id,
            target=(state or self._devices[device_id].state).value,
            outcome=decision.outcome.value,
            reason=decision.reason,
            policy_version=decision.policy_version,
        )

    def _get(self, device_id: str) -> _Device:
        """Return a known device or raise ValueError."""
        try:
            return self._devices[device_id]
        except KeyError:
            raise ValueError("unknown device") from None
