#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Answer the read-only requests that the translator allows.

``translator.py`` decides whether an agent may ask. This store gives the answer. It stands in
for the telemetry system of an operator, and has no way to change anything in a network.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable

from security_hub.agents.identity.guardrails import require_identifier
from security_hub.agents.analysis.translator import ALL, window_seconds
from security_hub.models import NetworkEvent, ServiceRequest

MAXIMUM_EVENTS = 10_000  # Of one network function; the oldest are dropped first
MAXIMUM_FUNCTIONS = 1_000
_CLOCK_SKEW_S = 5  # The clocks of two hosts are never exactly equal


class TelemetryStore:
    """Keep the newest events of each network function in memory."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._clock = clock
        self._events: dict[str, OrderedDict[str, NetworkEvent]] = {}
        self._lock = threading.Lock()

    def add(self, event: NetworkEvent) -> bool:
        """Store one event. False means that it was already here.

        An event from the future is refused, because it would stay "recent" for too long. So
        is a name that holds a sentence, which could mislead whoever reads the result.
        """
        require_identifier(event.event_id, "event_id")
        require_identifier(event.nf_id, "nf_id")
        if event.occurred_at.timestamp() > self._clock() + _CLOCK_SKEW_S:
            raise ValueError("the event lies in the future")
        with self._lock:
            if event.nf_id not in self._events and len(self._events) >= MAXIMUM_FUNCTIONS:
                raise ValueError("the store cannot hold more network functions")
            events = self._events.setdefault(event.nf_id, OrderedDict())
            if event.event_id in events:
                return False
            events[event.event_id] = event
            if len(events) > MAXIMUM_EVENTS:
                events.popitem(last=False)
            return True

    def functions(self) -> frozenset[str]:
        """Name the network functions that sent telemetry."""
        with self._lock:
            return frozenset(self._events)

    def read(self, request: ServiceRequest) -> tuple[NetworkEvent, ...]:
        """Return the events that a request covers, oldest first."""
        if request.capability != "telemetry.query" or not request.read_only:
            raise ValueError("the store answers only read-only telemetry requests")
        earliest = self._clock() - window_seconds(request.parameters["window"])
        metric = request.parameters["metric"]
        with self._lock:
            events = list(self._events.get(request.target, {}).values())
        found = [event for event in events if event.occurred_at.timestamp() >= earliest]
        if metric != ALL:
            # Give no more than what was asked for
            found = [
                NetworkEvent(
                    event.event_id, event.occurred_at, event.nf_id,
                    {metric: event.metrics[metric]},
                )
                for event in found if metric in event.metrics
            ]
        return tuple(sorted(found, key=lambda event: event.occurred_at))
