#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Show what the voice guard allows and stops, over 5G and over 6G.

The IMS, the core, and the calls are stand-ins inside this program. No sound is used.
"""

from __future__ import annotations

import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from security_hub.hub import (  # noqa: E402
    AuditLog, FlowCounters, Media, SpeechBaseline, VoiceAccess, VoiceError, VoiceGuard,
)
from security_hub.simulation.voice import HiddenData, good_call, hidden_data  # noqa: E402

PROXY, GATEWAY = "p-cscf-1", ("2001:db8:1::1", 40_000)
ALICE, BOB = ("alice-phone", "2001:db8::a", "+4910000001"), ("bob-phone", "2001:db8::b", "+4910000002")


class Core:
    """Stands for the SMF, which knows the addresses, and for the policy function."""

    def __init__(self) -> None:
        self.flows: set[str] = set()

    def subscriber_at(self, address: str) -> str | None:
        """Return the device that has this address."""
        return {ALICE[1]: ALICE[0], BOB[1]: BOB[0]}.get(address)

    def open(self, flow: object) -> None:
        """Open a flow with a guaranteed bit rate."""
        self.flows.add(getattr(flow, "flow_id"))

    def close(self, flow_id: str) -> None:
        """Close it."""
        self.flows.discard(flow_id)

    def is_emergency(self, flow_id: str) -> bool:
        """Return whether a flow belongs to an emergency call. This demo never asks."""
        return False


def carry(guard: VoiceGuard, call: str, items: list[FlowCounters]) -> str:
    """Send the counters of a flow to the guard, and say how the call went."""
    flow = guard.open_flow(PROXY, call, Media.AUDIO, GATEWAY, 49_000)
    guard.answered(PROXY, call)
    for number, item in enumerate(items, 1):
        if reason := guard.counters(flow.flow_id, item):
            return f"ended after {number * 10} s ({reason})"
    guard.end_call(PROXY, call)
    return "normal until its end"


def main() -> None:
    """Make good calls, attacks, and an emergency call."""
    rng, cleared, core = random.Random(7), {ALICE[0], BOB[0]}, Core()
    speech = SpeechBaseline.learn([good_call(rng, 90) for _ in range(1_000)], 0.01)
    with tempfile.TemporaryDirectory() as folder:
        guard = VoiceGuard(
            proxies={PROXY}, core=core, cleared=cleared.__contains__, speech=speech,
            audit=AuditLog(Path(folder) / "audit.jsonl", b"k" * 32),
        )
        for name, address, number in (ALICE, BOB):
            guard.register(PROXY, name, address, {number}, 3_600, protected=True)

        print("--- Good calls ---")
        for call, access in (("c1", VoiceAccess.NR), ("c2", VoiceAccess.SIX_G)):
            guard.moved(ALICE[0], access, ALICE[1])
            guard.start_call(PROXY, call, ALICE[1], ALICE[2], BOB[2])
            print(f"Alice calls Bob over {access.value}: {carry(guard, call, good_call(rng))}")

        print("\n--- Attacks ---")
        try:
            guard.start_call(PROXY, "c3", ALICE[1], BOB[2], "+4910000009")
        except VoiceError as error:
            print(f"Alice's phone shows Bob's number: refused ({error})")
        print(f"A flow that no call explains: {guard.counters('x/audio', FlowCounters(10, 1, 1, 1, 1))}")
        for number, kind in enumerate(HiddenData):
            call, who = f"h{number}", (ALICE, BOB)[number % 2]
            guard.start_call(PROXY, call, who[1], who[2], "+4910000009")
            print(f"Hidden data, {kind.value}: {carry(guard, call, hidden_data(rng, kind))}")

        print("\n--- Emergency ---")
        cleared.clear()
        guard.withdraw(ALICE[0])
        try:
            guard.start_call(PROXY, "c4", ALICE[1], ALICE[2], BOB[2])
        except VoiceError as error:
            print(f"The Hub no longer trusts Alice's phone. A normal call: refused ({error})")
        guard.start_call(PROXY, "sos", ALICE[1], ALICE[2], "urn:service:sos", emergency=True)
        guard.open_flow(PROXY, "sos", Media.AUDIO, GATEWAY, 49_000)
        print(f"An emergency call from the same phone: open ({', '.join(core.flows)})")


if __name__ == "__main__":
    main()
