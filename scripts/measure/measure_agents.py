#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Measure what the agents notice, how often they are wrong, and how fast they are.

All traffic is synthetic: random (Poisson) arrivals at chosen rates. The telemetry of a
function is computed from the same traffic that the proxy counts, as it would be in a network.
The result shows how the rules behave, not how many real attacks they find.
"""

from __future__ import annotations

import math
import os
import platform
import random
import statistics
import sys
import time
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from security_hub.agents import IncidentAgent, LocalInferenceAgent, NetworkAnalysisAgent  # noqa: E402
from security_hub.agents.analysis.incidents import Action, Signal, SignalKind, Source, SubjectType  # noqa: E402
from security_hub.hub.network_functions.sba import NfIdentity  # noqa: E402
from security_hub.hub.network_functions.sba_proxy import SignalingBaseline, judge  # noqa: E402
from security_hub.hub.response.signals import SignalingSigns  # noqa: E402
from security_hub.ml.detector import RobustBaselineDetector  # noqa: E402
from security_hub.ml.slow_attempts import SlowAttemptDetector  # noqa: E402
from security_hub.models import NetworkEvent  # noqa: E402

WINDOW_S = 10
REQUESTS = 200.0  # Normal requests of one function in one window
MISTAKES = 0.2  # Normal refused requests in one window: about one a minute
TRAINING = 60  # Windows
LENGTH = 90  # Windows: 15 minutes
DAY = 24 * 360  # Windows
RUNS = 200
FUNCTIONS = 10
OPERATION = ("UDM", "nudm-sdm")
START = 1_800_000_000.0


def poisson(source: random.Random, mean: float) -> int:
    """Draw one count. Large means use the normal approximation, which is close enough."""
    if mean > 50:
        return max(0, round(source.gauss(mean, math.sqrt(mean))))
    limit, product, count = math.exp(-mean), source.random(), 0
    while product > limit:
        product *= source.random()
        count += 1
    return count


def train(source: random.Random) -> tuple[SignalingBaseline, SlowAttemptDetector]:
    """Learn both limits from ten minutes of normal traffic."""
    refusals = [poisson(source, MISTAKES) for _ in range(TRAINING)]
    requests = [poisson(source, REQUESTS) for _ in range(TRAINING)]
    return (
        SignalingBaseline.learn(requests, refusals, {OPERATION}),
        SlowAttemptDetector.learn(refusals),
    )


def slow_run(job: tuple[int, float]) -> tuple[float | None, float | None]:
    """Let one function try forbidden services; return the minutes until each method notices."""
    seed, attempts = job
    source = random.Random(seed)
    baseline, slow = train(source)
    by_window = by_sum = None
    for window in range(1, LENGTH + 1):
        refusals = poisson(source, MISTAKES + attempts)
        if by_window is None and refusals > baseline.refusal_limit:
            by_window = window * WINDOW_S / 60
        if by_sum is None and slow.observe("a", refusals):
            by_sum = window * WINDOW_S / 60
    return by_window, by_sum


def quiet_day(job: tuple[int, int]) -> tuple[int, int]:
    """Count the false alarms of one function in a normal day.

    With ``group`` 3, each mistake is tried three times, so refusals come in groups. The mean
    number stays the same.
    """
    seed, group = job
    source = random.Random(seed)
    refusals = [group * poisson(source, MISTAKES / group) for _ in range(TRAINING + DAY)]
    limit = SignalingBaseline.learn([1] * TRAINING, refusals[:TRAINING], ()).refusal_limit
    slow = SlowAttemptDetector.learn(refusals[:TRAINING])
    later = refusals[TRAINING:]
    return sum(n > limit for n in later), sum(slow.observe("a", n) for n in later)


@dataclass(frozen=True)
class Case:
    """What happens in one simulated quarter of an hour."""

    name: str
    harmful: bool
    everywhere: bool = False
    load: float = 1.0  # Times the normal requests
    attempts: float = 0.0  # Extra refused requests in one window
    all_refused: bool = False


CASES = (
    Case("Normal traffic", False),
    Case("Harmless: three times the load everywhere", False, True, load=3.0),
    Case("Harmless: a wrong setting everywhere", False, True, all_refused=True),
    Case("Harmless: a wrong setting at one function", False, all_refused=True),
    Case("Attack: one forbidden attempt a second", True, attempts=10.0),
    Case("Attack: one forbidden attempt in 10 seconds", True, attempts=1.0),
    Case("Attack: theft at the normal rate", True),
)


def telemetry(source: random.Random, requests: int, refusals: int) -> dict[str, float]:
    """Describe one minute of traffic as the telemetry system would."""
    total = max(requests + refusals, 1)
    return {
        "request_rate_per_s": total / 60,
        "error_rate": refusals / total,
        "latency_ms": max(1.0, source.gauss(30, 2)),
        "auth_failures_per_min": refusals,
        "resource_utilization": min(1.0, max(0.0, source.gauss(0.4, 0.02) * total / 1_200)),
        "unique_peers_per_min": 8,
    }


def chain_run(job: tuple[int, int]) -> tuple[bool, bool, bool]:
    """Run the agents over one case.

    Returns whether a person was told about function 0, whether the agents ever proposed to
    isolate it, and whether they ever proposed that for another function.
    """
    seed, number = job
    case, source = CASES[number], random.Random(seed)
    now = START
    agent = IncidentAgent(clock=lambda: now)
    baselines, signs = {}, {}
    for index in range(FUNCTIONS):
        baseline, slow = train(source)
        baselines[index], signs[index] = baseline, SignalingSigns({"AMF": slow})
    model = LocalInferenceAgent(RobustBaselineDetector.fit([
        telemetry(source, poisson(source, 6 * REQUESTS), poisson(source, 6 * MISTAKES))
        for _ in range(TRAINING)
    ]))
    names = [f"{index:08d}-0000-4000-8000-000000000000" for index in range(FUNCTIONS)]
    minute = [[0, 0] for _ in names]
    proposed: set[str] = set()
    for window in range(1, LENGTH + 1):
        now = START + window * WINDOW_S
        for index, name in enumerate(names):
            hit = case.everywhere or index == 0
            requests = poisson(source, REQUESTS * (case.load if hit else 1))
            refusals = poisson(source, MISTAKES + (case.attempts if hit else 0))
            if hit and case.all_refused:
                requests, refusals = 0, requests + refusals
            report = judge(
                {"AMF": baselines[index]}, NfIdentity(name, "AMF", "001-01"),
                requests + refusals, refusals, False,
            )
            found = signs[index].read(report, now)
            minute[index][0] += requests
            minute[index][1] += refusals
            if window % 6 == 0:
                when = datetime.fromtimestamp(now, timezone.utc)
                event = NetworkEvent(f"e{window}", when, name, telemetry(source, *minute[index]))
                minute[index] = [0, 0]
                sign = Signal.from_assessment(model.assess(event))
                found += [sign] if sign else []
            for item in found:
                agent.add(item)
        # A person who looks once in each window sees these proposals
        proposed |= {
            item.subject for item in agent.incidents()
            if item.proposal.action is Action.ISOLATE_FUNCTION
        }
    told = names[0] in {item.subject for item in agent.incidents()}
    return told, names[0] in proposed, bool(proposed - {names[0]})


def speed() -> None:
    """Time the agents in one thread, without a network."""
    source = random.Random(1)
    rows = [telemetry(source, poisson(source, 1_200), 1) for _ in range(100)]
    model = LocalInferenceAgent(RobustBaselineDetector.fit(rows))
    when = datetime.fromtimestamp(START, timezone.utc)
    events = [NetworkEvent(f"e{n}", when, f"nf-{n % 50}", rows[n % 100]) for n in range(20_000)]
    slow = SlowAttemptDetector(0.2, 1.0)
    findings = [  # All unusual, because the comparison skips normal ones
        model.assess(NetworkEvent(e.event_id, when, e.nf_id, {**e.metrics, "latency_ms": 900}))
        for e in events
    ]
    if not all(finding.anomaly for finding in findings):
        raise RuntimeError("the comparison would be timed without any work")
    agent = IncidentAgent(clock=lambda: START)
    signs = [
        Signal(f"s{n}", START, Source.SIGNALING, SignalKind.REQUEST_RATE,
               SubjectType.NETWORK_FUNCTION, f"nf-{n % 50}", "load")
        for n in range(5_000)
    ]
    analysis = NetworkAnalysisAgent()

    def each(work: Callable[[], object], count: int) -> float:
        """Return the median time of five runs for one item, in microseconds."""
        times = []
        for _ in range(5):
            begin = time.perf_counter()
            work()
            times.append((time.perf_counter() - begin) / count * 1e6)
        return statistics.median(times)

    def add_all() -> None:
        """Start with an empty agent, so that every sign is new."""
        nonlocal agent
        agent = IncidentAgent(clock=lambda: START)
        for sign in signs:
            agent.add(sign)

    results = {
        "Judge one telemetry event": each(lambda: [model.assess(e) for e in events], 20_000),
        "Compare one finding with others": each(lambda: analysis.analyze(findings), 20_000),
        "Follow one window of refusals": each(
            lambda: [slow.observe("a", n % 2) for n in range(20_000)], 20_000),
        "Add one sign, 50 open incidents": each(add_all, 5_000),
    }
    print("\n## Speed\n\nOne processor core, plain Python, no GPU.\n\n"
          "| Step | Time | Per second |\n| --- | --- | --- |")
    for name, micros in results.items():
        print(f"| {name} | {micros:.1f} µs | {1e6 / micros:,.0f} |")


def main() -> None:
    """Print all results as Markdown."""
    print(f"{platform.system()} {platform.machine()}, Python {platform.python_version()}")
    speed()  # First, while the computer is quiet
    with ProcessPoolExecutor(max(1, min(4, (os.cpu_count() or 2) - 1))) as pool:
        print(
            f"\n## Rare forbidden attempts\n\n{RUNS} runs of 15 minutes for each row. Normal: "
            "about one refused request a minute.\n\n"
            "| Attempts per minute | Each window alone | Median minutes | Sum over windows "
            "| Median minutes |\n| --- | --- | --- | --- | --- |"
        )
        for row, attempts in enumerate((0.0, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0)):
            runs = list(pool.map(
                slow_run, [(row * 10_000 + n, attempts) for n in range(RUNS)], chunksize=10
            ))
            cells = []
            for method in range(2):
                times = [value for run in runs if (value := run[method]) is not None]
                cells += [
                    f"{100 * len(times) / RUNS:.1f}%",
                    f"{statistics.median(times):.1f}" if len(times) > RUNS / 2 else "-",
                ]
            print(f"| {attempts * 60 / WINDOW_S:g} | {' | '.join(cells)} |")

        days = 100
        print(
            f"\n## False alarms\n\n{days} simulated days of one function, without any attack.\n\n"
            "| Normal refusals | Each window alone, per day | Sum over windows, per day |\n"
            "| --- | --- | --- |"
        )
        for group, label in ((1, "At random"), (3, "In groups of three")):
            runs = list(pool.map(quiet_day, [(n, group) for n in range(days)], chunksize=5))
            print(f"| {label} | {sum(r[0] for r in runs) / days:.2f} "
                  f"| {sum(r[1] for r in runs) / days:.2f} |")

        count = 100
        print(
            f"\n## The agents together\n\n{count} runs for each row, {FUNCTIONS} functions, "
            "15 minutes. Harmful cases concern one function.\n\n"
            "| Case | Person told | Proposes to isolate that function "
            "| Proposes to isolate another one |\n| --- | --- | --- | --- |"
        )
        for number, case in enumerate(CASES):
            jobs = [(number * 10_000 + n, number) for n in range(count)]
            runs = list(pool.map(chain_run, jobs, chunksize=5))
            shares = [f"{100 * sum(run[k] for run in runs) / count:.0f}%" for k in range(3)]
            print(f"| {case.name} | {' | '.join(shares)} |")


if __name__ == "__main__":
    main()
