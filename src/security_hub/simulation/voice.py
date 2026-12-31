#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Simulated conversations and hidden data, as counters of a voice flow.

Who speaks when follows the method of ITU-T P.59 clause 3 for artificial conversations. It has
four states: one side speaks, the other side speaks, both, or nobody. The packets are those of
the EVS codec at 13.2 kbit/s: 264 bits each 20 ms during speech, and 48 bits each 160 ms
otherwise (TS 26.445). Each packet has an IPv6, UDP, and RTP header of 60 bytes.

P.59 describes an average pair of people. Real calls differ, so three things are added here.
They are assumptions of this lab and were not measured:

- One side talks more than the other, by a random factor.
- In one call of ten, noise around one side sounds like speech to the codec.
- In one call of twenty, music on hold plays for a while.

No sound, no real call, and no radio is used.
"""

from __future__ import annotations

import math
import random
from enum import Enum

from security_hub.hub.voice.traffic import FlowCounters

SPEECH_BYTES, QUIET_BYTES = 60 + 33, 60 + 6
FRAME_S, QUIET_EVERY = 0.02, 8
WINDOW_S = 10.0
_FRAMES = int(WINDOW_S / FRAME_S)
Sides = tuple[list[bool], list[bool]]


class HiddenData(str, Enum):
    """Ways to send data through a voice flow, from careless to careful."""

    BULK = "large packets, as fast as possible"
    BOTH_WAYS = "speech-sized packets, both ways all the time"
    WHILE_LISTENING = "speech-sized packets from the device all the time, while the other side speaks normally"
    ONE_WAY = "speech-sized packets, one way all the time"
    IN_TURNS = "speech-sized packets, in turns like speech"


def conversation(rng: random.Random, seconds: float) -> Sides:
    """Return for each frame whether each side speaks, by the method of ITU-T P.59."""
    frames = int(seconds / FRAME_S)
    speaks: Sides = ([], [])
    talkative = math.exp(rng.gauss(0, 0.35))  # The first side speaks longer by this factor
    state = rng.choice(("a", "b"))
    while len(speaks[0]) < frames:
        if state in ("a", "b"):
            factor = talkative if state == "a" else 1 / talkative
            length, active = 0.854 * factor, (state == "a", state == "b")
            following = "both" if rng.random() < 0.4 else "nobody"
        else:
            length, active = (0.226, (True, True)) if state == "both" else (0.456, (False, False))
            following = rng.choice(("a", "b"))
        count = max(1, round(rng.expovariate(1 / length) / FRAME_S))
        for side, value in zip(speaks, active):
            side.extend([value] * count)
        state = following
    return speaks[0][:frames], speaks[1][:frames]


def good_call(
    rng: random.Random, seconds: float = 180.0, round_trip_s: float = 0.0
) -> list[FlowCounters]:
    """Return the counters of an honest call.

    ``round_trip_s`` is the way from the UPF to the device and back, for example over a
    satellite. The device then answers later by this time, as the UPF sees it. How people
    change their way of speaking on such a call is not modeled.
    """
    sides = conversation(rng, seconds)
    if late := round(round_trip_s / FRAME_S):
        sides[0][:] = [False] * late + sides[0][:-late]
    if rng.random() < 0.1:  # Noise that the codec takes for speech, in a part of the pauses
        side, share = rng.choice(sides), rng.uniform(0.1, 0.6)
        side[:] = [value or rng.random() < share for value in side]
    if rng.random() < 0.05:  # Music on hold: one side only
        start = rng.randrange(len(sides[0]) // 2)
        end = start + int(rng.uniform(20, 90) / FRAME_S)
        for number, side in enumerate(sides):
            side[start:end] = [number == 1] * len(side[start:end])
    return _count(sides, SPEECH_BYTES)


def hidden_data(rng: random.Random, kind: HiddenData, seconds: float = 180.0) -> list[FlowCounters]:
    """Return the counters of a voice flow that carries data."""
    frames = int(seconds / FRAME_S)
    if kind is HiddenData.IN_TURNS:
        return _count(conversation(rng, seconds), SPEECH_BYTES)
    if kind is HiddenData.WHILE_LISTENING:
        return _count(([True] * frames, conversation(rng, seconds)[1]), SPEECH_BYTES)
    size = 1_200 if kind is HiddenData.BULK else SPEECH_BYTES
    return _count(([True] * frames, [kind is not HiddenData.ONE_WAY] * frames), size)


def _count(sides: Sides, size: int) -> list[FlowCounters]:
    """Turn the activity of both sides into the counters of each ten seconds."""
    result = []
    for start in range(0, len(sides[0]) - _FRAMES + 1, _FRAMES):
        values: list[int] = []
        for side in sides:
            speech = sum(side[start:start + _FRAMES])
            quiet = (_FRAMES - speech) // QUIET_EVERY
            values += [speech + quiet, speech * size + quiet * QUIET_BYTES]
        result.append(FlowCounters(WINDOW_S, *values))
    return result
