#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Measure how well the voice guard notices hidden data, and what it costs.

The calls are simulated: see ``security_hub/simulation/voice.py`` for the method and its
assumptions. The calls for learning and for the test are different ones.
"""

from __future__ import annotations

import platform
import random
import statistics
import sys
import tempfile
import time
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from security_hub.hub import AuditLog, FlowCounters, Media, SpeechBaseline, VoiceGuard  # noqa: E402
from security_hub.hub.voice.traffic import SpeechWatch  # noqa: E402
from security_hub.simulation.voice import HiddenData, good_call, hidden_data  # noqa: E402

LEARN, TEST, ATTACKS, BPS = 20_000, 20_000, 1_000, 64_000
GEO_S = 0.544  # Twice the longest one-way delay of TS 22.261 table 7.4.1-1
Call = list[FlowCounters]


def good_calls(job: tuple[int, int]) -> list[Call]:
    """Create good calls from one seed."""
    rng = random.Random(job[0])
    return [good_call(rng) for _ in range(job[1])]


def satellite_calls(job: tuple[int, int]) -> list[Call]:
    """Create good calls from one seed, over a geostationary satellite."""
    rng = random.Random(job[0])
    return [good_call(rng, round_trip_s=GEO_S) for _ in range(job[1])]


def attacks(job: tuple[int, HiddenData]) -> list[Call]:
    """Create flows with hidden data."""
    rng = random.Random(job[0])
    return [hidden_data(rng, job[1]) for _ in range(ATTACKS)]


def ended_after(baseline: SpeechBaseline, call: Call) -> float | None:
    """Return after how many seconds the guard ends this call, if it does."""
    watch, seconds = SpeechWatch(baseline), 0.0
    for item in call:
        seconds += item.seconds
        if item.above(BPS) or watch.add(item, True):
            return seconds
    return None


def row(name: str, baseline: SpeechBaseline, calls: Sequence[Call]) -> str:
    """Return one line of the table."""
    times = [ended_after(baseline, call) for call in calls]
    found = [value for value in times if value is not None]
    after = f"{statistics.median(found):.0f} s" if found else "-"
    # Payload of the device: without the 60 bytes of headers in each packet
    rate = statistics.median(
        sum(item.bytes_up - 60 * item.packets_up for item in call) * 8
        / sum(item.seconds for item in call) for call in calls
    )
    return f"| {name} | {len(calls):,} | {len(found):,} ({len(found) / len(calls):.2%}) | {after} | {rate / 1000:.1f} kbit/s |"


class Core:
    """A core that agrees to everything, so that only the guard is measured."""

    def subscriber_at(self, address: str) -> str:
        """Return the only subscriber."""
        return "device-a"

    def open(self, flow: object) -> None:
        """Open nothing."""

    def close(self, flow_id: str) -> None:
        """Close nothing."""

    def is_emergency(self, flow_id: str) -> bool:
        """Say no, because no emergency call is made."""
        return False


def cost(baseline: SpeechBaseline) -> tuple[float, float]:
    """Return the median time in µs of a whole call without counters, and of one report."""
    calls, reports = [], []
    speech = FlowCounters(10, 260, 21_000, 260, 21_000)
    with tempfile.TemporaryDirectory() as folder:
        now = [0.0]
        guard = VoiceGuard(
            proxies={"p-cscf"}, core=Core(), cleared=lambda _: True, speech=baseline,
            audit=AuditLog(Path(folder) / "audit.jsonl", b"k" * 32), clock=lambda: now[0],
        )
        guard.register("p-cscf", "device-a", "2001:db8::a", {"+491"}, 1e9, protected=True)
        for number in range(2_000):
            now[0] += 60
            call = f"c{number}"
            start = time.perf_counter()
            guard.start_call("p-cscf", call, "2001:db8::a", "+491", "+492")
            flow = guard.open_flow("p-cscf", call, Media.AUDIO, ("2001:db8:1::1", 4000), 49_000)
            guard.answered("p-cscf", call)
            middle = time.perf_counter()
            guard.counters(flow.flow_id, speech)
            last = time.perf_counter()
            guard.end_call("p-cscf", call)
            calls.append(middle - start + time.perf_counter() - last)
            reports.append(last - middle)
    return statistics.median(calls) * 1e6, statistics.median(reports) * 1e6


def main() -> None:
    """Learn, test, and print the tables."""
    parts = 4
    with ProcessPoolExecutor(parts) as pool:
        total = LEARN + TEST
        made = pool.map(good_calls, [(seed, total // parts) for seed in range(parts)])
        good = [call for part in made for call in part]
        made = pool.map(satellite_calls, [(seed, TEST // parts) for seed in range(200, 200 + parts)])
        satellite = [call for part in made for call in part]
        bad = dict(zip(HiddenData, pool.map(attacks, [(100 + n, kind) for n, kind in enumerate(HiddenData)])))
    baseline = SpeechBaseline.learn(good[:LEARN])
    print(f"{platform.system()} {platform.machine()}, Python {platform.python_version()}\n")
    print("Simulated calls of three minutes. The guard may end one good call in 1,000\n")
    print("| Flow | Calls | Ended by the guard | Time until then | Data from the device |")
    print("| --- | --- | --- | --- | --- |")
    print(row("Good calls", baseline, good[LEARN:]))
    print(row("Good calls over a geostationary satellite", baseline, satellite))
    for kind, calls in bad.items():
        print(row(f"Hidden data: {kind.value}", baseline, calls))
    print(f"\nLearned limits of a minute: {baseline.together:.2f} for both sides together,",
          f"{baseline.quieter:.2f} for the quieter side")
    whole, report = cost(baseline)
    print("\n| Step | Median |\n| --- | --- |")
    print(f"| All decisions of one call, with four audit records | {whole:.0f} µs |")
    print(f"| Judge the counters of ten seconds | {report:.1f} µs |")


if __name__ == "__main__":
    main()
