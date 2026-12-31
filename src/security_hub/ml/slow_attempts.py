#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Notice refused requests that are too rare to stand out in one time window.

An attacker who tries one forbidden service every ten seconds stays below the limit of each
window. Added up over minutes, the attempts still differ from the usual few mistakes.

The method is a cumulative sum (CUSUM) of log-likelihood ratios for counts with a Poisson
distribution. Each window raises the sum if it fits the suspicious rate better, and lowers it
if it fits the normal rate better. The sum never falls below zero, so a long quiet time gives
no credit for later. With this method the mean time between false alarms is at least
``false_alarm_every`` windows, if normal refusals really arrive at random at the normal rate
or below it. Real refusals can come in groups, which causes more false alarms.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Sequence

from security_hub.checks import is_number

# Ten seconds each: 12 days, if the normal rate is known exactly. Learned from ten minutes of
# traffic, it was about 6 days in ``measure_agents.py``
FALSE_ALARM_EVERY = 100_000
_LOWEST_RATE = 0.05  # Per window. Zero in training does not mean that it never happens


class SlowAttemptDetector:
    """Follow the refused requests of each function over many windows."""

    def __init__(
        self, normal: float, suspicious: float, false_alarm_every: float = FALSE_ALARM_EVERY
    ) -> None:
        """``normal`` and ``suspicious`` are refused requests in one window."""
        if not all(is_number(x) and x > 0 for x in (normal, suspicious)):
            raise ValueError("the rates must be positive")
        if suspicious < 2 * normal:
            raise ValueError("the suspicious rate must be at least twice the normal one")
        if not is_number(false_alarm_every) or false_alarm_every < 100:
            raise ValueError("false_alarm_every must be at least 100 windows")
        # One refusal adds _gain. One window without any takes _loss away
        self._gain = math.log(suspicious / normal)
        self._loss = suspicious - normal
        self._limit = math.log(false_alarm_every)
        self._sums: dict[str, float] = {}
        self._lock = threading.Lock()

    @classmethod
    def learn(
        cls, refusals: Sequence[int], suspicious: float = 1.0,
        false_alarm_every: float = FALSE_ALARM_EVERY,
    ) -> SlowAttemptDetector:
        """Take the normal rate from windows that are known to be good."""
        if len(refusals) < 20 or any(type(n) is not int or n < 0 for n in refusals):
            raise ValueError("at least 20 windows with whole numbers from 0 are required")
        normal = max(sum(refusals) / len(refusals), _LOWEST_RATE)
        return cls(normal, max(suspicious, 2 * normal), false_alarm_every)

    def observe(self, name: str, refusals: int) -> bool:
        """Add one window of a function. True means that the attempts are not normal.

        The sum then starts again, so that an attack that goes on is reported again.
        """
        if type(refusals) is not int or refusals < 0:
            raise ValueError("refusals must be a whole number from 0")
        with self._lock:
            total = max(0.0, self._sums.get(name, 0.0) + refusals * self._gain - self._loss)
            alarm = total >= self._limit
            if alarm or not total:
                self._sums.pop(name, None)  # Only functions with a sum take memory
            else:
                self._sums[name] = total
            return alarm
