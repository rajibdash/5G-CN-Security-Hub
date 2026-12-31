#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Join signs from different sources into one incident for a person.

One attack often leaves several traces: refused requests at the proxy, unusual telemetry, and
refused evidence at the Hub. Looked at one by one, each can be harmless. This agent puts the
signs of one device or network function together, ranks them, and proposes what to do.

The rules are fixed, so that the same signs always give the same result:

- One source alone asks for a review. A broken or false monitor must not be enough.
- Two independent sources make the priority high, and the agent proposes a strong action.
- The same sign at three or more places at once points to a shared cause, such as a wrong
  setting or an outage. The agent then proposes to look for it before cutting anything off.

It only proposes. ``hub/response/desk.py`` is where a person decides.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from security_hub.checks import is_number, require_name
from security_hub.models import AnomalyAssessment

WINDOW_S = 900.0  # A sign within this time after the last one belongs to the same incident
SHARED_CAUSE = 3  # Subjects with the same sign at once
MAXIMUM_OPEN = 1_000
MAXIMUM_SIGNALS = 100  # Kept with an incident; the number of all of them is counted
_REMEMBERED_IDS = 10_000
_CLOCK_SKEW_S = 5


class SubjectType(str, Enum):
    """What an incident is about."""

    DEVICE = "device"
    NETWORK_FUNCTION = "network_function"
    CELL = "cell"


class Source(str, Enum):
    """Who noticed a sign. Two signs from one source do not confirm each other."""

    TELEMETRY = "telemetry"
    SIGNALING = "signaling"
    HUB = "hub"
    CORE = "core"
    RAN = "ran"


class SignalKind(str, Enum):
    """The signs that the agent knows."""

    UNUSUAL_TELEMETRY = "unusual_telemetry"
    LOST_TRUST = "lost_trust"
    REQUEST_RATE = "request_rate"
    FORBIDDEN_REQUESTS = "forbidden_requests"
    SLOW_ATTEMPTS = "slow_attempts"
    NEW_OPERATION = "new_operation"
    REFUSED_EVIDENCE = "refused_evidence"
    REFUSED_CONNECTION = "refused_connection"
    AI_MISUSE = "ai_misuse"
    VOICE_MISUSE = "voice_misuse"
    RADIO_FAILURES = "radio_failures"
    MANY_REGISTRATIONS = "many_registrations"
    PROTECTION_REFUSED = "protection_refused"
    SESSION_WITHOUT_CLEARANCE = "session_without_clearance"
    ABNORMAL_BEHAVIOUR = "abnormal_behaviour"
    CELL_LOAD = "cell_load"
    RAN_SECURITY_ALARM = "ran_security_alarm"


class Priority(str, Enum):
    """How soon a person should look."""

    REVIEW = "review"
    HIGH = "high"


class Action(str, Enum):
    """What can be proposed or decided."""

    INVESTIGATE = "investigate"
    BLOCK_DEVICE = "block_device"
    ISOLATE_FUNCTION = "isolate_function"
    DISMISS = "dismiss"


# These alone never lead to a strong proposal: harmless load looks the same, a noisy call can
# look like hidden data, and a tunnel ends a radio link like a jammer does
_WEAK = frozenset({
    SignalKind.REQUEST_RATE, SignalKind.NEW_OPERATION, SignalKind.VOICE_MISUSE,
    SignalKind.RADIO_FAILURES, SignalKind.MANY_REGISTRATIONS, SignalKind.CELL_LOAD,
})
_STRONG_ACTION = {
    SubjectType.DEVICE: Action.BLOCK_DEVICE,
    SubjectType.NETWORK_FUNCTION: Action.ISOLATE_FUNCTION,
    # The Hub has no command for the RAN. Switching off a cell also cuts emergency calls
    SubjectType.CELL: Action.INVESTIGATE,
}


@dataclass(frozen=True)
class Signal:
    """One sign, noticed by one source at one time (seconds since 1970)."""

    signal_id: str
    at: float
    source: Source
    kind: SignalKind
    subject_type: SubjectType
    subject: str
    detail: str

    def __post_init__(self) -> None:
        require_name(self.signal_id, "signal id")
        require_name(self.subject, "subject")
        require_name(self.detail, "detail")
        if not is_number(self.at) or self.at < 0:
            raise ValueError("the time must be a number from 0")
        for value, kind in (
            (self.source, Source), (self.kind, SignalKind), (self.subject_type, SubjectType)
        ):
            if not isinstance(value, kind):
                raise ValueError(f"expected a {kind.__name__}")

    @classmethod
    def from_assessment(cls, assessment: AnomalyAssessment) -> Signal | None:
        """Turn a finding of ``local_inference.py`` into a sign, if it is unusual."""
        if not assessment.anomaly:
            return None
        return cls(
            f"telemetry:{assessment.nf_id}:{assessment.event_id}", assessment.occurred_at,
            Source.TELEMETRY, SignalKind.UNUSUAL_TELEMETRY, SubjectType.NETWORK_FUNCTION,
            assessment.nf_id, f"{assessment.metric} is {assessment.score:.1f} times the spread",
        )


@dataclass(frozen=True)
class Proposal:
    """What the agent suggests. It can never be executed."""

    action: Action
    reason: str
    human_approval_required: bool = True
    executable: bool = False


@dataclass(frozen=True)
class Incident:
    """Everything known about one incident at one moment."""

    incident_id: str
    subject_type: SubjectType
    subject: str
    opened_at: float
    last_at: float
    signals: tuple[Signal, ...]
    signal_count: int
    priority: Priority
    also_affected: tuple[str, ...]
    proposal: Proposal


@dataclass
class _Open:
    """The changing part of an incident."""

    incident_id: str
    subject_type: SubjectType
    subject: str
    opened_at: float
    last_at: float
    signals: list[Signal] = field(default_factory=list)
    count: int = 0
    seen: dict[tuple[Source, SignalKind], float] = field(default_factory=dict)
    told: Priority | None = None  # What a person was last told

    @property
    def sources(self) -> set[Source]:
        """Who noticed something. A weak sign does not confirm another one."""
        return {source for source, kind in self.seen if kind not in _WEAK}


class IncidentAgent:
    """Collect signs, and keep one open incident for each subject.

    ``notify`` tells a person about a new incident and about a higher priority. If it
    fails, the agent remembers that and tries again with the next sign, or when
    ``notify_pending`` is called. ``notify`` must not call the agent itself, but can put the
    incident in a queue.
    """

    def __init__(
        self, notify: Callable[[Incident], None] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._notify, self._clock = notify, clock
        self._open: dict[tuple[SubjectType, str], _Open] = {}
        # When each subject last showed each kind of sign, to find a shared cause quickly
        self._by_kind: dict[tuple[SubjectType, SignalKind], dict[str, float]] = {}
        self._to_tell: dict[tuple[SubjectType, str], None] = {}
        self._ids: OrderedDict[str, None] = OrderedDict()
        self._number = 0
        self._lock = threading.Lock()
        self._telling = threading.Lock()
        self.ignored = 0  # Signs that found no room. More than 0 means: look at the load

    def add(self, signal: Signal) -> Incident | None:
        """Take one sign, and return its incident. None means that nothing changed."""
        with self._lock:
            now = self._clock()
            if signal.at > now + _CLOCK_SKEW_S:
                raise ValueError("the signal lies in the future")
            if signal.signal_id in self._ids:
                return None
            key = signal.subject_type, signal.subject
            current = self._open.get(key)
            if current is None:
                if len(self._open) >= MAXIMUM_OPEN:
                    self.ignored += 1
                    return None
                current = self._start(signal)
            self._remember(signal.signal_id)
            self._update(current, signal)
            # The sign can also raise the priority of others with the same sign
            for name in (signal.subject, *self._near(current, signal.kind, signal.at)):
                key = signal.subject_type, name
                if self._open[key].told is not Priority.HIGH:
                    self._to_tell[key] = None
            incident = self._describe(current)
        self.notify_pending()
        return incident

    def _start(self, signal: Signal) -> _Open:
        """Open an incident for a subject that has none."""
        self._number += 1
        current = _Open(
            f"incident-{self._number}", signal.subject_type, signal.subject, signal.at, signal.at
        )
        self._open[signal.subject_type, signal.subject] = current
        return current

    def _update(self, current: _Open, signal: Signal) -> None:
        """Add a sign to an open incident. A late sign can also be older than the first."""
        current.count += 1
        current.opened_at = min(current.opened_at, signal.at)
        current.last_at = max(current.last_at, signal.at)
        name = signal.source, signal.kind
        current.seen[name] = max(current.seen.get(name, 0.0), signal.at)
        times = self._by_kind.setdefault((signal.subject_type, signal.kind), {})
        times[signal.subject] = max(times.get(signal.subject, 0.0), signal.at)
        # Signs that lie too far apart do not confirm each other. The incident stays open,
        # because only a person closes it
        current.seen = {
            key: at for key, at in current.seen.items() if at >= current.last_at - WINDOW_S
        }
        current.signals.append(signal)
        # Keep the first sign, which shows how it began, and the newest ones
        if len(current.signals) > MAXIMUM_SIGNALS:
            del current.signals[1]

    def _remember(self, signal_id: str) -> None:
        """Note an id, so that a sign that is sent twice counts once."""
        self._ids[signal_id] = None
        if len(self._ids) > _REMEMBERED_IDS:
            self._ids.popitem(last=False)

    def _describe(self, current: _Open) -> Incident:
        """Rank an incident and add a proposal, from what is known now."""
        shared = self._shared(current)
        confirmed = len(current.sources) >= 2
        if shared:
            proposal = Proposal(
                Action.INVESTIGATE,
                f"the same sign at {len(shared) + 1} places: look for a shared cause first",
            )
        elif confirmed:
            names = " and ".join(sorted(source.value for source in current.sources))
            proposal = Proposal(
                _STRONG_ACTION[current.subject_type],
                f"independent signs from {names}",
            )
        else:
            proposal = Proposal(Action.INVESTIGATE, "only one source noticed something")
        return Incident(
            current.incident_id, current.subject_type, current.subject,
            current.opened_at, current.last_at, tuple(current.signals), current.count,
            Priority.HIGH if confirmed or shared else Priority.REVIEW, shared, proposal,
        )

    def _shared(self, current: _Open) -> tuple[str, ...]:
        """Name the others with a sign of the same kind at about the same time."""
        largest = max(
            (self._near(current, kind, at) for (_, kind), at in current.seen.items()), key=len
        )
        return tuple(sorted(largest)) if len(largest) + 1 >= SHARED_CAUSE else ()

    def _near(self, current: _Open, kind: SignalKind, at: float) -> list[str]:
        """Name the others with this kind of sign at about this time."""
        times = self._by_kind.get((current.subject_type, kind), {})
        return [
            name for name, when in times.items()
            if name != current.subject and abs(when - at) <= WINDOW_S
        ]

    def incidents(self) -> tuple[Incident, ...]:
        """Return the open incidents: high priority first, then the oldest."""
        with self._lock:
            found = [self._describe(item) for item in self._open.values()]
        return tuple(sorted(
            found, key=lambda item: (item.priority is not Priority.HIGH, item.opened_at)
        ))

    def get(self, incident_id: str) -> Incident:
        """Return one open incident."""
        with self._lock:
            return self._describe(self._find(incident_id))

    def close(self, incident_id: str) -> None:
        """End an incident after a person decided. A later sign opens a new one."""
        with self._lock:
            item = self._find(incident_id)
            del self._open[item.subject_type, item.subject]
            self._to_tell.pop((item.subject_type, item.subject), None)
            for (subject_type, _), times in self._by_kind.items():
                if subject_type is item.subject_type:
                    times.pop(item.subject, None)

    def _find(self, incident_id: str) -> _Open:
        """Return an open incident, or raise KeyError."""
        for item in self._open.values():
            if item.incident_id == incident_id:
                return item
        raise KeyError(incident_id)

    def notify_pending(self) -> int:
        """Tell a person about everything new. Return how many messages failed."""
        if self._notify is None:
            return 0
        failed = 0
        with self._telling:  # One at a time, so that nobody is told twice
            with self._lock:
                waiting, self._to_tell = list(self._to_tell), {}
            for key in waiting:
                with self._lock:
                    item = self._open.get(key)
                    if item is None:
                        continue
                    incident = self._describe(item)
                    if item.told in (incident.priority, Priority.HIGH):
                        continue
                try:
                    self._notify(incident)
                except Exception:  # noqa: BLE001 - whatever fails outside must not stop this
                    failed += 1
                    with self._lock:
                        self._to_tell[key] = None
                else:
                    item.told = incident.priority
        return failed
