#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Compare the validated training of the telemetry baseline with the simple one.

Simple: one normal value for each metric and a fixed limit of 3.5, as before. Validated: a
daily profile, the influence of the load, and a limit set on data that was not used to learn.
Both learn from the same synthetic traffic, one event a minute. The traffic is invented, so
the result shows how the methods differ, not how well they would work in a real network.
"""

from __future__ import annotations

import os
import platform
import random
import statistics
import sys
import time
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "scripts/data")]

from generate_telemetry import START, normal  # noqa: E402  # pyright: ignore[reportMissingImports]

from security_hub.ml.detector import RobustBaselineDetector  # noqa: E402
from security_hub.ml.train import Sample, is_outdated, large_changes, train_validated  # noqa: E402

DAY = 1_440  # Minutes
RUNS = 10
FALSE_ALARMS = 0.001  # Wanted: 1.4 a day for one function
Metrics = dict[str, float]


def traffic(
    seed: int, days: int, first_day: int = 0, growth: Callable[[int], float] = lambda day: 1.0
) -> list[Sample]:
    """Return one normal event for each minute."""
    rng = random.Random(seed)
    samples = []
    for minute in range(days * DAY):
        when = START + timedelta(days=first_day, minutes=minute)
        samples.append(Sample(normal(rng, when, growth(minute // DAY)), when))
    return samples


def simple(samples: list[Sample]) -> RobustBaselineDetector:
    """Train as this project did before."""
    return RobustBaselineDetector.fit([sample.metrics for sample in samples])


def share(model: RobustBaselineDetector, samples: list[Sample]) -> float:
    """Return the share of events that raise an alarm."""
    return sum(model.score(s.metrics, s.when).anomaly for s in samples) / len(samples)


def more(name: str, amount: float = 0.0, factor: float = 1.0) -> Callable[[Metrics], Metrics]:
    """Return an attack that raises one metric."""
    return lambda row: {**row, name: row[name] * factor + amount}


ATTACKS: tuple[tuple[str, Callable[[Metrics], Metrics]], ...] = (
    ("50% more requests", more("request_rate_per_s", factor=1.5)),
    ("Twice the requests", more("request_rate_per_s", factor=2.0)),
    ("Three times the requests", more("request_rate_per_s", factor=3.0)),
    ("Answers 10 ms slower", more("latency_ms", 10)),
    ("10 points more resource use", more("resource_utilization", 0.10)),
    ("3 more failed logins a minute", more("auth_failures_per_min", 3)),
    ("6 more failed logins a minute", more("auth_failures_per_min", 6)),
)
HOURS = (("night", 1), ("evening", 19))  # The quietest and the busiest hour, in UTC


def compare(seed: int) -> list[list[float]]:
    """Train both models on four weeks; return their false alarms and detection rates."""
    training, later = traffic(seed, 28), traffic(seed + 1_000, 7, 28)
    models = simple(training), train_validated(training, false_alarms=FALSE_ALARMS)
    result = [[share(model, later) * DAY for model in models]]
    for _, attack in ATTACKS:
        row = []
        for _, hour in HOURS:
            changed = [
                Sample(attack(s.metrics), s.when) for s in later if _hour(s.when) == hour
            ]
            row += [share(model, changed) for model in models]
        result.append(row)
    return result


def _hour(when: datetime | None) -> int:
    """Return the hour of an event, or -1 without a time."""
    return when.hour if when else -1


def poisoned(job: tuple[int, float]) -> tuple[float, float, bool]:
    """Hide failed logins in the training data. Return how often each model still sees them.

    The last value says whether the training stopped for a person: it refused the data, or the
    model differs too much from one that was trained before the attack.
    """
    seed, part = job
    rng = random.Random(seed)
    attack = more("auth_failures_per_min", 6)
    training = [
        Sample(attack(s.metrics), s.when) if rng.random() < part else s
        for s in traffic(seed, 28)
    ]
    test = [Sample(attack(s.metrics), s.when) for s in traffic(seed + 1_000, 2, 28)]
    before = share(simple(training), test)
    try:
        model = train_validated(training, false_alarms=FALSE_ALARMS)
    except ValueError:
        return before, 0.0, True
    previous = train_validated(traffic(seed + 2_000, 28), false_alarms=FALSE_ALARMS)
    return before, share(model, test), bool(large_changes(previous, model))


def changed_network(job: tuple[int, float]) -> tuple[bool, bool, bool]:
    """Let the traffic grow after the training.

    Returns whether one day of it shows that the model is outdated, whether a new training
    needs a person, and whether training on the time of the change is refused.
    """
    seed, growth = job
    model = train_validated(traffic(seed, 28), false_alarms=FALSE_ALARMS)
    outdated = is_outdated(model, traffic(seed + 1_000, 1, 28, lambda day: growth))
    new = _train(traffic(seed + 2_000, 28, 28, lambda day: growth))
    across = _train(traffic(seed + 3_000, 28, 0, lambda day: growth if day >= 14 else 1.0))
    return outdated, new is None or bool(large_changes(model, new)), across is None


def _train(samples: list[Sample]) -> RobustBaselineDetector | None:
    """Return the validated model, or nothing if the training refuses the data."""
    try:
        return train_validated(samples, false_alarms=FALSE_ALARMS)
    except ValueError:
        return None


def main() -> None:
    """Print all results as Markdown."""
    print(f"{platform.system()} {platform.machine()}, Python {platform.python_version()}")
    print("\n## Time to train\n\nOne processor core, plain Python, no GPU. Median of 3 runs.\n\n"
          "| Events | Simple | Validated |\n| --- | --- | --- |")
    for days in (14, 28, 84):
        samples = traffic(1, days)
        cells = []
        for train in (simple, lambda rows: train_validated(rows, false_alarms=FALSE_ALARMS)):
            times = []
            for _ in range(3):
                begin = time.perf_counter()
                train(samples)
                times.append(time.perf_counter() - begin)
            cells.append(f"{statistics.median(times):.2f} s")
        print(f"| {len(samples):,} | {' | '.join(cells)} |", flush=True)

    with ProcessPoolExecutor(max(1, min(6, (os.cpu_count() or 2) - 2))) as pool:
        runs = list(pool.map(compare, range(RUNS)))
        means = [
            [statistics.mean(cell) for cell in zip(*row)] for row in zip(*runs)
        ]
        print(f"\n## False alarms\n\n{RUNS} functions, trained on 4 weeks, then 1 new week. "
              f"The validated training was asked for at most {FALSE_ALARMS * DAY:.1f} a day."
              "\n\n| Training | False alarms per function and day | Highest of all functions |\n"
              "| --- | --- | --- |")
        for index, name in enumerate(("Simple", "Validated")):
            highest = max(run[0][index] for run in runs)
            print(f"| {name} | {means[0][index]:.1f} | {highest:.1f} |")
        print("\n## Detection\n\nShare of events that raise an alarm while the attack runs.\n\n"
              "| Attack | " + " | ".join(
                  f"{kind}, {hour}" for hour, _ in HOURS for kind in ("Simple", "Validated"))
              + " |\n| --- | --- | --- | --- | --- |")
        for (name, _), row in zip(ATTACKS, means[1:]):
            print(f"| {name} | {' | '.join(f'{value:.1%}' for value in row)} |")

        print(f"\n## Attack hidden in the training data\n\n{RUNS} runs for each row. "
              "The attack adds 6 failed logins a minute. Detection is measured on new events."
              "\n\n| Share of bad events | Simple: detected | Validated: stopped for a person "
              "| Validated: detected, if not stopped |\n| --- | --- | --- | --- |")
        for part in (0.0, 0.001, 0.01, 0.1, 0.3):
            jobs = list(pool.map(poisoned, [(seed, part) for seed in range(RUNS)]))
            seen = [after for _, after, stopped in jobs if not stopped]
            print(f"| {part:.2%} | {statistics.mean(job[0] for job in jobs):.1%} "
                  f"| {RUNS - len(seen)} of {RUNS} "
                  f"| {f'{statistics.mean(seen):.1%}' if seen else '-'} |")

        print(f"\n## The network changes\n\n{RUNS} runs for each row.\n\n"
              "| Growth of the traffic | Noticed after one day | New model needs a person "
              "| Training across the change is refused |\n| --- | --- | --- | --- |")
        for growth in (1.0, 1.1, 1.5):
            found = list(pool.map(changed_network, [(seed, growth) for seed in range(RUNS)]))
            cells = [f"{sum(run[k] for run in found)} of {RUNS}" for k in range(3)]
            print(f"| {growth - 1:.0%} | {' | '.join(cells)} |")


if __name__ == "__main__":
    main()
