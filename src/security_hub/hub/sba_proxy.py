#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab model of a proxy (SCP) that watches how network functions behave.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from statistics import median

from security_hub.checks import is_number

from .sba import LabProducer, NfAction, NfIdentity, SbaError, unverified_claim

MINIMUM_WINDOWS = 20
_REVIEW_TRUST = 0.80  # Asks for a review; not enough to isolate
Operation = tuple[str, str]  # Producer type and service


@dataclass(frozen=True)
class SignalingBaseline:
    """What is normal for one NF type in one time window."""

    request_limit: float
    refusal_limit: float
    operations: frozenset[Operation]

    @classmethod
    def learn(
        cls, requests: Sequence[int], refusals: Sequence[int],
        operations: Collection[Operation], threshold: float = 3.5,
    ) -> SignalingBaseline:
        """Learn limits from the counts of windows that are known to be good."""
        if min(len(requests), len(refusals)) < MINIMUM_WINDOWS:
            raise ValueError(f"at least {MINIMUM_WINDOWS} windows are required")
        if not is_number(threshold) or threshold <= 0:
            raise ValueError("threshold must be positive")
        return cls(
            _limit(requests, threshold), _limit(refusals, threshold), frozenset(operations)
        )


def _limit(counts: Sequence[int], threshold: float) -> float:
    """Return the largest normal count.

    The spread is never taken as smaller than that of random arrivals with the same
    mean, because a few even training windows would otherwise cause false alarms.
    """
    if any(type(count) is not int or count < 0 for count in counts):
        raise ValueError("counts must be whole numbers from 0")
    center = median(counts)
    spread = 1.4826 * median(abs(count - center) for count in counts)
    return center + threshold * max(spread, math.sqrt(center), 1.0)


@dataclass(frozen=True)
class SignalingReport:
    """The behavior of one function in one window, as scores for the Hub."""

    nf: NfIdentity
    trust_score: float
    reasons: tuple[str, ...]


@dataclass
class _Window:
    """What one function did in the current window."""

    nf: NfIdentity
    requests: int = 0
    refusals: int = 0
    unknown: set[Operation] = field(default_factory=set)


class SignalingWatch:
    """Count requests, refusals, and unusual operations of each function.

    Trust falls in proportion to how far the refusals are above their limit. This scale
    is a lab choice. Many requests or a new operation only lead to a review: when all
    devices register again after an outage, the numbers look like an attack. Requests at
    a normal rate for the usual services look normal, whoever sends them.
    """

    def __init__(self, baselines: Mapping[str, SignalingBaseline]) -> None:
        self._baselines = dict(baselines)
        self._windows: dict[str, _Window] = {}
        self._lock = threading.Lock()

    def observe(self, nf: NfIdentity, operation: Operation, refused: bool) -> None:
        """Count one request."""
        baseline = self._baselines.get(nf.nf_type)
        with self._lock:
            window = self._windows.setdefault(nf.instance_id, _Window(nf))
            window.requests += 1
            window.refusals += refused
            if baseline is None or operation not in baseline.operations:
                window.unknown.add(operation)

    def finish_window(self) -> tuple[SignalingReport, ...]:
        """Judge every function that was active, and start a new window."""
        with self._lock:
            windows, self._windows = self._windows, {}
        return tuple(self._judge(windows[name]) for name in sorted(windows))

    def _judge(self, window: _Window) -> SignalingReport:
        """Return the scores for one function."""
        baseline = self._baselines.get(window.nf.nf_type)
        if baseline is None:
            return SignalingReport(window.nf, _REVIEW_TRUST, ("no_baseline",))
        trust, reasons = 1.0, []
        if window.requests > baseline.request_limit:
            trust = _REVIEW_TRUST
            reasons.append("request_rate")
        if window.refusals > baseline.refusal_limit:
            trust = min(trust, baseline.refusal_limit / window.refusals)
            reasons.append("refusals")
        if window.unknown:
            trust = min(trust, _REVIEW_TRUST)
            reasons.append("unknown_operation")
        return SignalingReport(window.nf, trust, tuple(reasons))


class LabScp:
    """Forward requests, refuse isolated functions, and report behavior to the Hub.

    The proxy decides nothing about trust itself. It cannot answer for the consumer
    either: the producer still asks for the consumer's own assertion. The proxy passes
    on only an assertion of the function that sent the request. Otherwise a stolen token
    and assertion would work for another function, which the producer cannot see.
    """

    def __init__(
        self,
        identity: NfIdentity,
        watch: SignalingWatch,
        report: Callable[[NfIdentity, float, float], NfAction],
    ) -> None:
        self.identity, self._watch, self._report = identity, watch, report
        self._isolated: frozenset[str] = frozenset()
        self._lock = threading.Lock()

    def isolation_changed(self, instance_id: str, isolated: bool) -> None:
        """Stop forwarding for an isolated function."""
        with self._lock:
            name = {instance_id}
            self._isolated = self._isolated | name if isolated else self._isolated - name

    def forward(
        self, caller: NfIdentity, producer: LabProducer, token: str, service: str,
        s_nssai: str, assertion: str | None,
    ) -> str:
        """Pass one request on. ``caller`` is what the TLS connection has proved."""
        operation = producer.profile.identity.nf_type, service
        return self.watch_request(caller, operation, assertion, lambda: producer.handle(
            self.identity, token, service, s_nssai, assertion=assertion
        ))

    def watch_request(
        self, caller: NfIdentity, operation: Operation, assertion: str | None,
        send: Callable[[], str],
    ) -> str:
        """Send a request, however it travels, and count how it ends."""
        refused = True
        try:
            if caller.instance_id in self._isolated:
                raise SbaError("function_isolated")
            # The producer checks the seal, and refuses a request without an assertion
            if assertion is not None and (
                unverified_claim(assertion, "subject") != caller.instance_id
            ):
                raise SbaError("assertion_of_another_function")
            answer = send()
            refused = False
            return answer
        finally:
            self._watch.observe(caller, operation, refused)

    def finish_window(self) -> dict[str, tuple[NfAction, tuple[str, ...]]]:
        """Report every active function to the Hub, and return what it concluded.

        Good reports count too, because they end a row of bad ones.
        """
        return {
            item.nf.instance_id: (
                self._report(item.nf, item.trust_score, 1.0 - item.trust_score),
                item.reasons,
            )
            for item in self._watch.finish_window()
        }
