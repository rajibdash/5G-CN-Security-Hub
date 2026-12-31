#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Attack the satellite location check with random orbits, places, and delays.
"""

import math
import os
import random
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "examples/demos")]

from run_ntn_demo import satellite  # noqa: E402

from security_hub.hub.satellite.ntn import (  # noqa: E402
    AccessPath,
    AccessPathMonitor,
    Beam,
    KeySource,
    Payload,
    RatType,
    SatelliteLink,
)
from security_hub.hub.satellite.orbit import LIGHT_KM_S, Place, RoundTrip, elevation_deg  # noqa: E402

RUNS = 2_000
NOW = 10_000.0


def shifted(place: Place, distance_km: float, direction: float) -> Place:
    """Return the place some kilometres away. Exact enough for up to a few 100 km."""
    north = distance_km * math.cos(direction) / 111.2
    east = distance_km * math.sin(direction) / (111.3 * math.cos(math.radians(place.latitude)))
    return Place(place.latitude + north, place.longitude + east)


def judge(case: tuple[int, float, float, float, float, float, float]) -> str:
    """Build one random satellite pass with an attack and return the reason of the answer."""
    seed, false_km, relay_us, noise_us, window_s, beam_km, height_km = case
    rng = random.Random(seed)
    while True:
        true = Place(rng.uniform(-60, 60), rng.uniform(-170, 170))
        # Somewhere within reach of a low satellite, at a random moment of its pass
        below = shifted(true, rng.uniform(0, 1_000), rng.uniform(0, 2 * math.pi))
        if abs(below.latitude) > 65 or abs(below.longitude) > 175:
            continue
        state = satellite(
            "leo", below, rng.uniform(500, 1_300), rng.uniform(0, 360), NOW - window_s
        )
        times = [NOW - window_s * step / 7 for step in range(7, -1, -1)]
        if all(elevation_deg(true, state.position_at(when)) > 15 for when in times):
            break
    trips = tuple(
        RoundTrip(
            when,
            2 * math.dist(true.vector, state.position_at(when)) / LIGHT_KM_S
            + (relay_us + rng.gauss(0, noise_us)) * 1e-6,
        )
        for when in times
    )
    claimed = shifted(true, false_km, rng.uniform(0, 2 * math.pi))
    claimed = replace(claimed, height_km=rng.uniform(0, height_km))
    centre = shifted(true, rng.uniform(0, beam_km * 0.8), rng.uniform(0, 2 * math.pi))
    path = AccessPath(
        "d", 1, NOW, RatType.NR_LEO, "gnb", "128-NEA2", "128-NIA2", KeySource.CORE,
        frozenset(),
        SatelliteLink(Payload.TRANSPARENT, state, "gw", Beam(centre, beam_km), claimed, trips),
    )
    return AccessPathMonitor(clock=lambda: NOW).report(replace(path)).reason


def main() -> None:
    """Print how often each kind of report is accepted, and why others are refused."""
    base = {"false_km": 0.0, "relay_us": 0.0, "noise_us": 0.1, "window_s": 60.0, "beam_km": 100.0,
            "height_km": 0.0}
    cases = [
        ("Honest", {}),
        ("Honest, 1 microsecond of measuring error", {"noise_us": 1.0}),
        ("Honest, measured for 10 s", {"window_s": 10.0}),
        ("Honest, beam of 500 km radius", {"beam_km": 500.0}),
        *((f"Claims a place {km} km away", {"false_km": float(km)}) for km in (5, 9, 11, 20, 50)),
        ("Claims a place 50 km away, beam of 500 km", {"false_km": 50.0, "beam_km": 500.0}),
        ("Claims a place 20 km away and any height up to 20 km",
         {"false_km": 20.0, "height_km": 20.0}),
        *((f"Relay adds {us} microseconds", {"relay_us": float(us)}) for us in (10, 30, 100, 1_000)),
    ]
    print(f"{RUNS:,} random passes per row, LEO at 500 to 1,300 km\n")
    print("| Report | Accepted | Most common reasons for a refusal |")
    print("| --- | --- | --- |")
    with ProcessPoolExecutor(max(1, min(4, (os.cpu_count() or 2) - 1))) as pool:
        for label, change in cases:
            values = {**base, **change}
            runs = [(seed, *values.values()) for seed in range(RUNS)]
            reasons = Counter(pool.map(judge, runs, chunksize=100))
            accepted = reasons.pop("path_accepted", 0)
            common = ", ".join(
                f"`{name}` {count / RUNS:.1%}" for name, count in reasons.most_common(2)
            )
            print(f"| {label} | {accepted / RUNS:.1%} | {common or 'none'} |")


if __name__ == "__main__":
    main()
