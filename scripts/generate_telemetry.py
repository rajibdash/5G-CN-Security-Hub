#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Regenerate the synthetic telemetry examples.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def normal(rng: random.Random) -> dict[str, float]:
    """One minute of ordinary load, including the odd failed login."""
    load = rng.gauss(1.0, 0.05)
    return {
        "request_rate_per_s": round(max(0.0, 110 * load + rng.gauss(0, 2)), 1),
        "error_rate": round(min(1.0, max(0.0, rng.gauss(0.009, 0.002))), 4),
        "latency_ms": round(max(1.0, 28 + 7 * load + rng.gauss(0, 1.5)), 1),
        "auth_failures_per_min": rng.choices((0, 1, 2), (80, 16, 4))[0],
        "resource_utilization": round(min(1.0, max(0.0, 0.42 * load)), 3),
        "unique_peers_per_min": rng.choice((7, 8, 8, 8, 9, 9, 10)),
    }


ATTACKS = {
    "signaling-storm": {"request_rate_per_s": 900.0, "resource_utilization": 0.97},
    "credential-guessing": {"auth_failures_per_min": 45},
    "scanning": {"unique_peers_per_min": 140, "error_rate": 0.21},
    "slow-responses": {"latency_ms": 480.0},
}


def write(name: str, rows: list[tuple[str, dict[str, float]]]) -> None:
    """Write one JSON line for each event."""
    with (EXAMPLES / name).open("w", encoding="utf-8") as stream:
        for event_id, metrics in rows:
            stream.write(json.dumps({"event_id": event_id, "metrics": metrics}) + "\n")


def main() -> None:
    """Create both example files. The fixed seed makes them the same every time."""
    rng = random.Random(20261229)
    write(
        "normal_telemetry.jsonl",
        [(f"normal-{index:03}", normal(rng)) for index in range(1, 241)],
    )
    # Fresh rows, never used for training
    mixed = [(f"new-normal-{index}", normal(rng)) for index in range(1, 5)]
    mixed += [(name, {**normal(rng), **change}) for name, change in ATTACKS.items()]
    write("mixed_telemetry.jsonl", mixed)


if __name__ == "__main__":
    main()
