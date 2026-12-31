#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Regenerate the synthetic telemetry examples.

One network function over two weeks: quiet nights, busy evenings, and less traffic at the
weekend. ``scripts/measure/measure_training.py`` uses the same traffic. All numbers are
invented; no real network was measured.
"""

from __future__ import annotations

import json
import math
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parents[2] / "examples/data"
START = datetime(2026, 11, 2, tzinfo=timezone.utc)  # A Monday


def usual_load(when: datetime) -> float:
    """Return the usual requests per second at a time: about 34 at night, 176 in the evening."""
    hour = when.hour + when.minute / 60
    day = 105 + 71 * math.sin((hour - 13) / 24 * 2 * math.pi)
    return day * (0.8 if when.weekday() >= 5 else 1.0)


def normal(rng: random.Random, when: datetime, growth: float = 1.0) -> dict[str, float]:
    """One minute of ordinary traffic, including the odd failed login."""
    rate = max(1.0, usual_load(when) * growth * rng.gauss(1.0, 0.05) + rng.gauss(0, 2))
    used = min(0.97, 0.08 + rate / 300)
    return {
        "request_rate_per_s": round(rate, 1),
        "error_rate": round(min(1.0, max(0.0, rng.gauss(0.009, 0.002))), 4),
        # Waiting time grows faster than the load, so no straight line fits exactly
        "latency_ms": round(max(1.0, 20 / (1 - used) ** 0.5 + rng.gauss(0, 1.5)), 1),
        "auth_failures_per_min": rng.choices((0, 1, 2), (80, 16, 4))[0],
        "resource_utilization": round(min(1.0, max(0.0, used + rng.gauss(0, 0.01))), 3),
        "unique_peers_per_min": rng.choice((7, 8, 8, 8, 9, 9, 10)),
    }


ATTACKS = {
    "signaling-storm": {"request_rate_per_s": 900.0, "resource_utilization": 0.97},
    "credential-guessing": {"auth_failures_per_min": 45},
    "scanning": {"unique_peers_per_min": 140, "error_rate": 0.21},
    "slow-responses": {"latency_ms": 480.0},
}


def write(name: str, rows: list[tuple[str, datetime, dict[str, float]]]) -> None:
    """Write one JSON line for each event."""
    with (EXAMPLES / name).open("w", encoding="utf-8") as stream:
        for event_id, when, metrics in rows:
            stream.write(json.dumps(
                {"event_id": event_id, "occurred_at": when.isoformat(), "metrics": metrics}
            ) + "\n")


def main() -> None:
    """Create both example files. The fixed seed makes them the same every time."""
    rng = random.Random(20261229)
    step = timedelta(minutes=20)
    times = [START + index * step for index in range(14 * 72)]
    write(
        "normal_telemetry.jsonl",
        [(f"normal-{n:04}", when, normal(rng, when)) for n, when in enumerate(times, 1)],
    )
    # A later day, never used for training: night, morning, noon, and evening
    later = [START + timedelta(days=15, hours=hour) for hour in (3, 9, 13, 19)]
    mixed = [(f"new-normal-{n}", when, normal(rng, when)) for n, when in enumerate(later, 1)]
    mixed += [
        (name, when, {**normal(rng, when), **change})
        for when, (name, change) in zip(later, ATTACKS.items())
    ]
    write("mixed_telemetry.jsonl", mixed)


if __name__ == "__main__":
    main()
