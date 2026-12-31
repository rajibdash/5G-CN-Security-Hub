#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The checks of a proxy (SCP) that watches how network functions behave.

Every request between two functions can pass the proxy, so it sees what no single producer
sees: how a function behaves in total. It counts requests, refusals, and unusual operations
in windows of time. ``judge`` compares a window with what is normal for that type of
function, and the Hub decides what follows.

Only refusals can lead to an isolation. Many requests alone cannot, because the whole core
sends many requests after an outage. Quiet misuse is not noticed: limitation L22.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from statistics import median
from typing import Protocol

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
    refusals: int = 0


@dataclass
class _Window:
    """What one function did in the current window."""

    nf: NfIdentity
    requests: int = 0
    refusals: int = 0
    unknown: bool = False  # The names come from the caller, so they are not kept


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
                window.unknown = True

    def finish_window(self) -> tuple[SignalingReport, ...]:
        """Judge every function that was active, and start a new window."""
        with self._lock:
            windows, self._windows = self._windows, {}
        return tuple(
            judge(self._baselines, item.nf, item.requests, item.refusals, item.unknown)
            for _, item in sorted(windows.items())
        )


def judge(
    baselines: Mapping[str, SignalingBaseline], nf: NfIdentity, requests: int, refusals: int,
    unusual: bool,
) -> SignalingReport:
    """Return the scores for what one function did in one window."""
    baseline = baselines.get(nf.nf_type)
    if baseline is None:
        return SignalingReport(nf, _REVIEW_TRUST, ("no_baseline",), refusals)
    trust, reasons = 1.0, []
    if requests > baseline.request_limit:
        trust = _REVIEW_TRUST
        reasons.append("request_rate")
    if refusals > baseline.refusal_limit:
        trust = min(trust, baseline.refusal_limit / refusals)
        reasons.append("refusals")
    if unusual:
        trust = min(trust, _REVIEW_TRUST)
        reasons.append("unknown_operation")
    return SignalingReport(nf, trust, tuple(reasons), refusals)


class Watch(Protocol):
    """Counts what functions do. The C++ proxy has its own, which ``RemoteWatch`` reads."""

    def observe(self, nf: NfIdentity, operation: Operation, refused: bool) -> None:
        """Count one operation of a function."""
        ...

    def finish_window(self) -> tuple[SignalingReport, ...]:
        """Judge what was counted, and start to count again."""
        ...


class RateLimit:
    """Allow a steady rate and a short burst for each function (token bucket)."""

    def __init__(
        self, rate_per_s: float, burst: int, clock: Callable[[], float] = time.monotonic
    ) -> None:
        if not is_number(rate_per_s) or rate_per_s <= 0 or type(burst) is not int or burst < 1:
            raise ValueError("the rate and the burst must be positive")
        self._rate, self._burst, self._clock = rate_per_s, burst, clock
        self._left: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, name: str) -> bool:
        """Use up one request of this function, if it has one left."""
        with self._lock:
            now = self._clock()
            left, last = self._left.get(name, (float(self._burst), now))
            left = min(self._burst, left + max(0.0, now - last) * self._rate)
            allowed = left >= 1
            self._left[name] = (left - allowed, now)
            return allowed


class LabScp:
    """Refuse isolated functions, limit rates, and report behavior to the Hub.

    The proxy decides nothing about trust itself. It cannot answer for the consumer
    either: the producer still asks for the consumer's own proof. The proxy passes on only
    a proof of the function that sent the request. Otherwise a stolen token and proof
    would work for another function, which the producer cannot see.
    """

    def __init__(
        self,
        identity: NfIdentity,
        watch: Watch,
        report: Callable[[NfIdentity, float, float], NfAction],
        limit: RateLimit | None = None,
    ) -> None:
        self.identity, self._watch, self._report = identity, watch, report
        self._limit = limit
        self._isolated: frozenset[str] = frozenset()
        self._lock = threading.Lock()

    def isolation_changed(self, instance_id: str, isolated: bool) -> None:
        """Stop forwarding for an isolated function."""
        with self._lock:
            name = {instance_id}
            self._isolated = self._isolated | name if isolated else self._isolated - name

    def check(self, caller: NfIdentity, proof: str | None) -> None:
        """Refuse a request that must not be forwarded.

        ``caller`` is what the TLS connection has proved.
        """
        if caller.instance_id in self._isolated:
            raise SbaError("function_isolated")
        if self._limit and not self._limit.allow(caller.instance_id):
            raise SbaError("too_many_requests")
        # The producer checks the signature, and refuses a request without a proof
        if proof is not None and unverified_claim(proof, "sub") != caller.instance_id:
            raise SbaError("proof_of_another_function")

    def observe(self, caller: NfIdentity, operation: Operation, refused: bool) -> None:
        """Count one request and whether it was refused."""
        self._watch.observe(caller, operation, refused)

    def forward(
        self, caller: NfIdentity, producer: LabProducer, token: str, service: str,
        s_nssai: str, proof: str | None,
    ) -> str:
        """Pass one request to a producer in the same process."""
        refused = True
        try:
            self.check(caller, proof)
            answer = producer.handle(self.identity, token, service, s_nssai, proof=proof)
            refused = False
            return answer
        finally:
            self.observe(caller, (producer.profile.identity.nf_type, service), refused)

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
