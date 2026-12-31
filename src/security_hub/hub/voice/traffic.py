#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Judge by simple counters whether a voice flow carries speech.

A UPF can count the packets and bytes of a flow (TS 29.244). That is all this module needs. It
sees neither the content of a call nor single packets.

People take turns: while one speaks, the other mostly listens. The codec then sends a small
packet now and then instead of 50 a second. So the average size and number of packets tell
how much of the time each side was active. Hidden data keeps both sides busy.

Two kinds of checks work together:

- **Fixed limits.** More packets or bytes than the codec can produce are never speech.
- **A learned limit.** ``SpeechBaseline`` learns from good calls how active both sides are
  together over a minute, and how active the quieter side is.

The learned limit is weak by nature. Data that is sent in turns, like speech, looks like
speech here. So does data in one direction only, because music on hold looks the same.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass

from security_hub.checks import is_number

PACKETS_PER_S = 50  # One each 20 ms while somebody speaks
WINDOWS = 6  # Of ten seconds each, that are judged together
_SPARE = 1.2  # Room for jitter, and for packets that a change of the cell has delayed
_EARLY_PACKETS = 250  # Five seconds from the device before anybody has answered


@dataclass(frozen=True)
class FlowCounters:
    """What one flow carried in a time: packets and bytes, from and to the device."""

    seconds: float
    packets_up: int
    bytes_up: int
    packets_down: int
    bytes_down: int

    def __post_init__(self) -> None:
        counts = (self.packets_up, self.bytes_up, self.packets_down, self.bytes_down)
        if not is_number(self.seconds) or self.seconds <= 0 or any(
            type(value) is not int or value < 0 for value in counts
        ):
            raise ValueError("counters must be whole numbers from 0, over a time above 0")

    def above(self, bps: int) -> str | None:
        """Return a reason if one direction carried more than the flow was opened for."""
        most = max(self.bytes_up, self.bytes_down) * 8 / self.seconds
        return "more_than_agreed" if most > bps * _SPARE else None

    def activity(self) -> tuple[float, float]:
        """Return the share of time in which each side sent at the rate of speech."""
        full = PACKETS_PER_S * self.seconds
        return self.packets_up / full, self.packets_down / full


@dataclass(frozen=True)
class SpeechBaseline:
    """The highest activity in a minute of a good call: of both sides together, and of the
    quieter side. Each is a share of the time, so the first can reach 2 and the second 1."""

    together: float
    quieter: float

    def __post_init__(self) -> None:
        if not all(is_number(value) and value > 0 for value in (self.together, self.quieter)):
            raise ValueError("a baseline needs two limits above 0")

    @classmethod
    def learn(
        cls, calls: Sequence[Sequence[FlowCounters]], false_alarms: float = 0.001
    ) -> SpeechBaseline:
        """Learn from good calls. ``false_alarms`` is the share of good calls to be ended.

        Each limit gets half of it. A share that is too small for the number of calls is
        refused, because the limits would then rest on one or two calls.
        """
        if not is_number(false_alarms) or not 0 < false_alarms < 1:
            raise ValueError("false_alarms must lie between 0 and 1")
        above = int(len(calls) * false_alarms / 2)
        if above < 5:
            raise ValueError("too few calls to learn from")
        rows = [_minutes(call) for call in calls]
        if not all(rows):
            raise ValueError("a call is shorter than a minute")
        limits = [sorted((max(row[i] for row in call) for call in rows), reverse=True)[above] for i in (0, 1)]
        return cls(limits[0], limits[1])

    def exceeded(self, row: tuple[float, float]) -> bool:
        """Return whether a minute is busier than in good calls. Silence is never suspicious."""
        return row[0] > self.together or row[1] > self.quieter


class SpeechWatch:
    """Follow the audio flow of one call."""

    def __init__(self, baseline: SpeechBaseline) -> None:
        self._baseline = baseline
        self._recent: deque[FlowCounters] = deque(maxlen=WINDOWS)
        self._early = 0

    def add(self, counters: FlowCounters, answered: bool) -> str | None:
        """Take the next counters. Return a reason if this is not speech."""
        if max(counters.activity()) > _SPARE:
            return "more_packets_than_speech"
        if not answered:
            # A free channel: data that is exchanged while the phone rings costs nothing
            self._early += counters.packets_up
            return "traffic_before_the_answer" if self._early > _EARLY_PACKETS else None
        self._recent.append(counters)
        rows = _minutes(self._recent)
        return "does_not_look_like_speech" if rows and self._baseline.exceeded(rows[-1]) else None


def _minutes(call: Sequence[FlowCounters]) -> list[tuple[float, float]]:
    """Return for each full minute the activity of both sides together, and of the quieter one."""
    items, rows = list(call), []
    for start in range(len(items) - WINDOWS + 1):
        part = [item.activity() for item in items[start:start + WINDOWS]]
        up, down = (sum(side) / WINDOWS for side in zip(*part, strict=True))
        rows.append((up + down, min(up, down)))
    return rows
