#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The guard between the IMS and the policy function, for voice over 5G and 6G.

A voice flow has priority and a guaranteed bit rate. So it is worth stealing, and a call is a
way to deceive a person. For each step the guard asks:

1. **Who?** The request comes from a known P-CSCF. The address belongs to this subscriber, as
   the core sees it, and the number that is shown belongs to the subscriber too.
2. **May it?** The Hub has cleared the device. The subscriber has not started too many calls.
3. **What for?** A flow needs a call, fits the media, and is asked for once.
4. **Is it used for that?** The counters of the UPF must fit speech, and the flow ends with
   the call.

**An emergency call that a known P-CSCF reports is never refused, limited, or ended here**,
not even without a registration or when the audit log fails. TS 23.501 clause 5.16.4 and the 6G study ask for
that. Whatever looks wrong is recorded for a person.

What the guard cannot see: the content of a call. A forged voice, or a lie told by a real
subscriber, passes. Calls that start in another network show a number that this guard cannot
check; that needs signed numbers (STIR/SHAKEN, in TS 33.203).
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections import deque
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol

from security_hub.checks import is_name, is_number, require_name

from ..audit.audit_log import AuditLog
from .traffic import FlowCounters, SpeechBaseline, SpeechWatch

_VERSION = "lab-voice-v1"
_LATE_S = 60.0  # Counters of a flow can arrive so long after its end


class VoiceError(ValueError):
    """A refused step. The text is the reason, as it appears in the audit log."""


class VoiceAccess(str, Enum):
    """The radio access of a subscriber, as the core reports it."""

    NR = "5G NR"
    SIX_G = "6G"
    LTE = "LTE"  # Where a call goes if the cell has no voice of its own


class Media(str, Enum):
    """The two kinds of media that get a flow of their own."""

    AUDIO = "audio"
    VIDEO = "video"


# TS 23.501 table 5.7.4-1: conversational voice, and conversational video. The study gives no
# numbers for 6G, only that voice uses a flow with a guaranteed bit rate
QOS = {Media.AUDIO: 1, Media.VIDEO: 2}


@dataclass(frozen=True)
class VoicePolicy:
    """The operator's limits. The numbers are choices of this lab, not of 3GPP."""

    calls_at_a_time: int = 2  # One active, one waiting
    attempts: int = 6
    attempts_period_s: float = 60.0
    people_per_hour: int = 40  # More different numbers than this are reported, not stopped
    maximum_bps: dict[Media, int] = field(default_factory=lambda: {
        Media.AUDIO: 64_000, Media.VIDEO: 2_000_000,
    })
    unanswered_s: float = 180.0
    fallbacks: int = 3  # To LTE, within the next number of seconds
    fallbacks_period_s: float = 600.0
    maximum: int = 100_000  # Subscribers

    def __post_init__(self) -> None:
        whole = (self.calls_at_a_time, self.attempts, self.people_per_hour, self.fallbacks, self.maximum)
        if any(type(value) is not int or value < 1 for value in whole):
            raise ValueError("a limit must be a whole number from 1")
        times = (self.attempts_period_s, self.unanswered_s, self.fallbacks_period_s)
        if not all(is_number(value) and value > 0 for value in times):
            raise ValueError("a time must be above 0")
        if set(self.maximum_bps) != set(Media) or any(
            type(value) is not int or value < 1 for value in self.maximum_bps.values()
        ):
            raise ValueError("each kind of media needs a bit rate above 0")


@dataclass(frozen=True)
class Flow:
    """One flow that the policy function opens for a call."""

    flow_id: str
    supi: str
    media: Media
    qos: int  # 5QI
    address: str  # Of the device
    remote: tuple[str, int]
    bps: int
    emergency: bool = False


class VoiceCore(Protocol):
    """What the guard needs from the core. Each call needs its own time limit."""

    def subscriber_at(self, address: str) -> str | None:
        """Return who has this address in a session for IMS, as the SMF knows it."""
        ...

    def open(self, flow: Flow) -> None:
        """Let this flow carry data."""
        ...

    def close(self, flow_id: str) -> None:
        """End a flow. An unknown one is no error."""
        ...

    def is_emergency(self, flow_id: str) -> bool:
        """Return whether the core opened this flow for an emergency call."""
        ...


@dataclass
class _Subscriber:
    """A registration in the IMS."""

    address: str
    numbers: frozenset[str]
    until: float


@dataclass
class _Call:
    """One call, its flows, and whether somebody has answered."""

    proxy: str
    supi: str
    address: str
    emergency: bool
    started: float
    answered: bool = False
    flows: dict[Media, Flow] = field(default_factory=dict)
    uncertain: set[str] = field(default_factory=set)  # Emergency flows that may be open
    watch: SpeechWatch | None = None


# TODO: N17 - Connect this to a real P-CSCF and PCF, and add 6G when it is specified.
class VoiceGuard:
    """Decide about registrations, calls, and flows.

    ``cleared`` tells whether the Hub has cleared a device. Each ``proxy`` is the name of a
    P-CSCF, taken from its certificate. Every refusal raises ``VoiceError`` after it was
    recorded. A flow that the core fails to close is tried again by ``tick``.
    """

    def __init__(
        self,
        *,
        proxies: Collection[str],
        core: VoiceCore,
        cleared: Callable[[str], bool],
        audit: AuditLog,
        speech: SpeechBaseline,
        policy: VoicePolicy = VoicePolicy(),
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(proxies, str):
            raise ValueError("expected a collection of names, not one string")
        self._proxies = frozenset(require_name(item, "proxy") for item in proxies)
        self._core, self._cleared, self._audit = core, cleared, audit
        self._speech, self._policy, self._clock = speech, policy, clock
        self._subscribers: dict[str, _Subscriber] = {}
        self._calls: dict[str, _Call] = {}
        self._attempts: dict[str, deque[float]] = {}
        self._people: dict[str, dict[str, float]] = {}
        self._fallbacks: dict[str, deque[float]] = {}
        self._access: dict[str, VoiceAccess] = {}
        self._closing: set[str] = set()  # Flows that the core has still to close
        self._ended: dict[str, float] = {}  # Flows whose last counters may still arrive
        self._unexplained: dict[str, float] = {}  # Emergency flows that no call explains
        self._lock = threading.RLock()

    # --- Registration ---------------------------------------------------------------------

    def register(
        self, proxy: str, supi: str, address: str, numbers: Collection[str], lasts_s: float,
        *, protected: bool,
    ) -> None:
        """Accept a registration that the IMS has authenticated.

        ``numbers`` are the public identities that the S-CSCF returned. ``protected`` tells
        whether IPsec or TLS protects the way to the device. Without it, anybody on the way
        could take over the calls.
        """
        with self._lock:
            subject = supi if is_name(supi) else "unknown"
            self._check("voice_registration", subject, proxy, [
                (proxy in self._proxies, "proxy_not_known"),
                (is_name(supi) and _is_address(address), "registration_not_valid"),
                (not isinstance(numbers, str) and bool(numbers) and all(map(is_name, numbers)),
                 "registration_not_valid"),
                (is_number(lasts_s) and lasts_s > 0, "registration_not_valid"),
                (protected is True, "signaling_not_protected"),
                (lambda: self._core.subscriber_at(address) == supi, "address_of_another_device"),
                (lambda: self._cleared(supi), "device_not_cleared"),
                (lambda: supi in self._subscribers or len(self._subscribers) < self._policy.maximum,
                 "no_room_for_subscribers"),
            ])
            before = self._subscribers.get(supi)
            if before and before.address != address:
                self._end_calls(supi, "address_changed")
            self._subscribers[supi] = _Subscriber(
                address, frozenset(numbers), self._clock() + lasts_s)

    def deregister(self, proxy: str, supi: str) -> None:
        """End a registration, and the calls with it."""
        with self._lock:
            self._check("voice_registration", supi, proxy, [(proxy in self._proxies, "proxy_not_known")])
            self._forget(supi, "deregistered")

    # --- Calls ----------------------------------------------------------------------------

    def start_call(
        self, proxy: str, call_id: str, address: str, shown: str, called: str,
        *, emergency: bool = False,
    ) -> None:
        """Accept a call that a device starts. ``shown`` is the number that the other side sees.

        ``emergency`` is the finding of the P-CSCF from the called number, never a claim of
        the device.
        """
        with self._lock:
            now = self._clock()
            supi = self._core_subscriber(address)
            name = supi or "unknown"
            known = [
                (proxy in self._proxies, "proxy_not_known"),
                (is_name(call_id) and _is_address(address), "call_not_valid"),
                (call_id not in self._calls, "call_exists_already"),
            ]
            if emergency is True:
                self._check("emergency_call", name, "emergency", known, urgent=True)
                self._calls[call_id] = _Call(proxy, name, address, True, now)
                self._look_at_emergency(name, shown)
                return
            self._check("voice_call", name, proxy, [
                *known,
                (is_name(shown) and is_name(called), "call_not_valid"),
                (lambda: self._registered(supi, address, now), "not_registered"),
                (lambda: self._cleared(name), "device_not_cleared"),
                (lambda: shown in self._subscribers[name].numbers, "number_of_another_subscriber"),
                (lambda: self._count(self._attempts, name, now, self._policy.attempts_period_s)
                 <= self._policy.attempts, "too_many_attempts"),
                (lambda: sum(call.supi == name and not call.emergency for call in self._calls.values())
                 < self._policy.calls_at_a_time, "too_many_calls"),
            ])
            self._calls[call_id] = _Call(proxy, name, address, False, now)
            self._count_people(name, called, now)

    def served_without_hub(self, proxy: str, call_id: str) -> None:
        """Record an emergency call that a P-CSCF served while the Hub was away.

        Raises OSError if the record cannot be written, so that the P-CSCF reports it again.
        """
        with self._lock:
            if proxy not in self._proxies or not is_name(call_id):
                self._record("emergency_call", "unknown", "unknown", "deny", "report_not_valid")
                raise VoiceError("report_not_valid")
            self._record("emergency_call", proxy, call_id, "review", "served_without_the_hub")

    def answered(self, proxy: str, call_id: str) -> None:
        """Note that the other side has answered."""
        with self._lock:
            self._own_call(proxy, call_id).answered = True

    def end_call(self, proxy: str, call_id: str) -> None:
        """End a call and its flows."""
        with self._lock:
            self._own_call(proxy, call_id)
            self._end(call_id, "call_ended")

    # --- Flows ----------------------------------------------------------------------------

    def open_flow(
        self, proxy: str, call_id: str, media: Media, remote: tuple[str, int], bps: int
    ) -> Flow:
        """Check the P-CSCF's request for a flow, and have the core open it.

        The flow comes before the answer, because the phone rings only when it is ready.
        """
        with self._lock:
            call = self._own_call(proxy, call_id)
            self._check("voice_flow", call.supi, call_id, [
                (isinstance(media, Media), "media_not_valid"),
                (_is_remote(remote) and type(bps) is int and bps > 0, "media_not_valid"),
                (lambda: bps <= self._policy.maximum_bps[media], "bit_rate_too_high"),
                (lambda: media not in call.flows, "flow_exists_already"),
                (lambda: call.emergency or self._registered(call.supi, call.address, self._clock()),
                 "not_registered"),
                (lambda: call.emergency or self._cleared(call.supi), "device_not_cleared"),
            ], urgent=call.emergency)
            flow = Flow(f"{call_id}/{media.value}", call.supi, media, QOS[media], call.address,
                        remote, bps, call.emergency)
            # An old flow of this name that is still closing would close the new one
            if call.emergency:
                self._closing.discard(flow.flow_id)
            elif flow.flow_id in self._closing and not self._close(flow.flow_id):
                self._record("voice_flow", call.supi, call_id, "error", "core_does_not_answer")
                raise VoiceError("core_does_not_answer")
            call.flows[media] = flow
            try:
                self._core.open(flow)
            except Exception:
                del call.flows[media]
                if call.emergency:
                    # The P-CSCF may now open it without the Hub, so it stays until the end
                    call.uncertain.add(flow.flow_id)
                else:
                    self._closing.add(flow.flow_id)  # It may be open after all
                self._record("voice_flow", call.supi, call_id, "error", "core_does_not_answer",
                             urgent=call.emergency)
                raise VoiceError("core_does_not_answer") from None
            if media is Media.AUDIO:
                call.watch = SpeechWatch(self._speech)
            return flow

    def counters(self, flow_id: str, counters: FlowCounters) -> str | None:
        """Judge what a flow carried. Return why the call was ended, or None.

        The counters come from the UPF, never from the device.
        """
        with self._lock:
            call_id, _, kind = flow_id.rpartition("/")
            call = self._calls.get(call_id)
            flow = next((item for item in call.flows.values() if item.flow_id == flow_id), None) if call else None
            if call is None or flow is None:
                if flow_id in self._ended or flow_id in self._closing:
                    return None  # The last counters of a call that is over
                if self._may_be_emergency(flow_id):
                    # After a restart, or opened by the P-CSCF while the Hub was away
                    if flow_id not in self._unexplained:
                        self._unexplained[flow_id] = self._clock()
                        self._record("emergency_call", "unknown", flow_id, "review",
                                     "flow_without_call", urgent=True)
                    return None
                # The core has a flow that no call explains
                self._closing.add(flow_id)
                self._close(flow_id)
                self._record("voice_misuse", "unknown", flow_id, "deny", "flow_without_call")
                return "flow_without_call"
            reason = counters.above(flow.bps)
            if reason is None and flow.media is Media.AUDIO and call.watch:
                reason = call.watch.add(counters, call.answered)
            if reason is None:
                return None
            if call.emergency:  # A person has to look at it, and the call goes on
                self._record("emergency_call", call.supi, call_id, "review", reason, urgent=True)
                return None
            self._end(call_id, reason)  # First, so that a failing log does not keep it open
            self._record("voice_misuse", call.supi, call_id, "deny", reason)
            return reason

    # --- Changes in the network -----------------------------------------------------------

    def moved(self, supi: str, access: VoiceAccess, address: str) -> None:
        """Follow a device to another access. A call goes on if the address stays.

        A fallback to LTE is normal where a cell has no voice. Many in a short time can mean
        that somebody pushes the device to an older network, so they are reported.
        """
        if not isinstance(access, VoiceAccess):
            raise ValueError("access must be a VoiceAccess")
        with self._lock:
            entry, before = self._subscribers.get(supi), self._access.get(supi)
            if entry and entry.address != address:
                self._forget(supi, "address_changed")
            if before is not None or len(self._access) < self._policy.maximum:
                self._access[supi] = access
            if access is VoiceAccess.LTE and before not in (None, VoiceAccess.LTE):
                count = self._count(self._fallbacks, supi, self._clock(), self._policy.fallbacks_period_s)
                if count >= self._policy.fallbacks:
                    self._record("voice_fallback", supi, access.value, "review", "repeated_fallback")

    def withdraw(self, supi: str) -> None:
        """Follow the Hub when a device loses its clearance. Emergency calls go on."""
        with self._lock:
            self._forget(supi, "device_not_cleared")

    def tick(self) -> None:
        """Do what is due: old registrations, unanswered calls, and flows still to close.

        The clearance of every registered device is asked for again. So a lost clearance
        ends the calls even if nobody called ``withdraw``, or if that failed. A record that
        cannot be written raises OSError, but only after everything else was done.
        """
        with self._lock:
            now = self._clock()
            failure = self._end_registrations(now)
            for call_id, call in list(self._calls.items()):
                if not call.answered and not call.emergency and now - call.started > self._policy.unanswered_s:
                    self._end(call_id, "not_answered")
            for flow_id in list(self._closing):
                self._close(flow_id)
            self._forget_old(now)
            if failure:
                raise failure

    def _end_registrations(self, now: float) -> OSError | None:
        """End the registrations that are over. Return the last failure of the log, if any."""
        failure = None
        for supi, entry in list(self._subscribers.items()):
            reason = (
                "registration_ended" if entry.until <= now
                else "" if self._is_cleared(supi) else "device_not_cleared"
            )
            if reason:
                try:
                    self._forget(supi, reason)
                except OSError as error:
                    failure = error
        return failure

    def _forget_old(self, now: float) -> None:
        """Remove what is too old to matter, so that no table grows without an end."""
        for table, oldest in ((self._ended, now - _LATE_S),
                              (self._unexplained, now - 3600)):  # Recorded again if still there
            for flow_id in [name for name, at in table.items() if at <= oldest]:
                del table[flow_id]
        for table, period in ((self._attempts, self._policy.attempts_period_s),
                              (self._fallbacks, self._policy.fallbacks_period_s)):
            for name in [name for name, times in table.items() if times[-1] <= now - period]:
                del table[name]
        for name in [name for name, seen in self._people.items()
                     if max(seen.values()) <= now - 3600]:
            del self._people[name]

    def flows(self) -> tuple[Flow, ...]:
        """Return the flows of all calls."""
        with self._lock:
            return tuple(flow for call in self._calls.values() for flow in call.flows.values())

    # --- Helpers --------------------------------------------------------------------------

    def _core_subscriber(self, address: str) -> str | None:
        """Ask the core who has an address. An emergency call must not depend on the answer."""
        try:
            found = self._core.subscriber_at(address) if _is_address(address) else None
        except Exception:
            return None
        return found if is_name(found) else None

    def _is_cleared(self, supi: str) -> bool:
        """Ask for the clearance of a device. No answer means no clearance."""
        try:
            return self._cleared(supi) is True
        except Exception:
            return False

    def _may_be_emergency(self, flow_id: str) -> bool:
        """Ask the core about a flow that is unknown here. In doubt, the flow stays open."""
        try:
            return self._core.is_emergency(flow_id) is not False
        except Exception:
            return True

    def _registered(self, supi: str | None, address: str, now: float) -> bool:
        """Return whether this subscriber is registered with this address now."""
        entry = self._subscribers.get(supi or "")
        return entry is not None and entry.address == address and entry.until > now

    def _look_at_emergency(self, supi: str, shown: str) -> None:
        """Report an emergency call whose number is not confirmed. It goes on."""
        entry = self._subscribers.get(supi)
        if entry is None or shown not in entry.numbers:
            self._record("emergency_call", supi, "emergency", "review", "number_not_confirmed", urgent=True)

    def _count(self, table: dict[str, deque[float]], name: str, now: float, period: float) -> int:
        """Count one more event of a name, and return how many there were in the period."""
        times = table.setdefault(name, deque(maxlen=1000))
        while times and times[0] <= now - period:
            times.popleft()
        times.append(now)
        return len(times)

    def _count_people(self, supi: str, called: str, now: float) -> None:
        """Report a subscriber who calls very many different numbers, as a robot does."""
        people = self._people.setdefault(supi, {})
        for number, last in list(people.items()):
            if last <= now - 3600:
                del people[number]
        new = called not in people
        if new and len(people) > self._policy.people_per_hour:
            return  # Reported already
        people[called] = now
        if new and len(people) == self._policy.people_per_hour + 1:
            self._record("voice_call", supi, "many", "review", "many_different_numbers")

    def _own_call(self, proxy: str, call_id: str) -> _Call:
        """Return a call, but only to the P-CSCF that started it."""
        call = self._calls.get(call_id) if isinstance(call_id, str) else None
        if call is None or call.proxy != proxy:
            self._record("voice_call", "unknown", proxy if is_name(proxy) else "unknown", "deny", "call_not_known")
            raise VoiceError("call_not_known")
        return call

    def _forget(self, supi: str, reason: str) -> None:
        """Remove a registration and end its calls. A failing log must not keep them open."""
        known = self._subscribers.pop(supi, None)
        self._end_calls(supi, reason)
        if known:
            self._record("voice_registration", supi, "ims", "allow", reason)

    def _end_calls(self, supi: str, reason: str) -> None:
        """End the calls of a subscriber, except emergency calls."""
        for call_id, call in list(self._calls.items()):
            if call.supi == supi and not call.emergency:
                self._end(call_id, reason)

    def _end(self, call_id: str, reason: str) -> None:
        """Forget a call first, then close its flows. Closing goes on when the log fails."""
        call = self._calls.pop(call_id)
        for flow_id in {flow.flow_id for flow in call.flows.values()} | call.uncertain:
            self._closing.add(flow_id)
            self._close(flow_id)
        self._record("voice_call", call.supi, call_id, "allow", reason, urgent=True)

    def _close(self, flow_id: str) -> bool:
        """Have the core close a flow. Return False if it has to be tried again."""
        try:
            self._core.close(flow_id)
        except Exception:
            return False
        self._closing.discard(flow_id)
        self._ended[flow_id] = self._clock()
        return True

    def _check(
        self, event: str, subject: str, target: str,
        rules: list[tuple[bool | Callable[[], bool], str]], *, urgent: bool = False,
    ) -> None:
        """Apply the rules in order, and record the result before anything happens."""
        for rule, reason in rules:
            if not (rule() if callable(rule) else rule):
                self._record(event, subject, target if is_name(target) else "unknown", "deny", reason,
                             urgent=urgent)
                raise VoiceError(reason)
        self._record(event, subject, target, "allow", "policy_allow", urgent=urgent)

    def _record(
        self, event: str, subject: str, target: str, outcome: str, reason: str, *, urgent: bool = False
    ) -> None:
        """Write an audit record. ``urgent`` steps go on when the log fails."""
        try:
            self._audit.append(event=event, subject=subject, target=target, outcome=outcome,
                               reason=reason, policy_version=_VERSION)
        except OSError:
            if not urgent:
                raise


def _is_address(text: object) -> bool:
    """Return whether the text is an IP address in its usual form."""
    try:
        return isinstance(text, str) and str(ipaddress.ip_address(text)) == text
    except ValueError:
        return False


def _is_remote(value: object) -> bool:
    """Return whether this is one address of a device or gateway, with a port."""
    if not (isinstance(value, tuple) and len(value) == 2 and _is_address(value[0])):
        return False
    address = ipaddress.ip_address(value[0])
    return type(value[1]) is int and 0 < value[1] < 65_536 and not (
        address.is_unspecified or address.is_multicast or address.is_loopback)
