"""
Author: Rajib Dash
Description: Deterministic synthetic traffic generation.

The same seed gives the same packets, so a run can be repeated exactly.
"""

from __future__ import annotations

import random
import struct
from collections.abc import Iterator

from .config import TrafficConfig
from .packets import (
    APP_AUTH_LAYOUT,
    BASELINE_LAYOUT,
    PacketFixture,
    build_authenticated_packet,
    build_packet,
)


class TrafficGenerator:
    """Generate synthetic, finite fixtures without exposing them to the planner."""

    def __init__(
        self, config: TrafficConfig, application_key: bytes | None = None
    ) -> None:
        self._config = config
        self._application_key = application_key

    def fixture(
        self, packet_id: int, values: tuple[float, float, float]
    ) -> PacketFixture:
        """Build one packet, authenticated by the sender when a key is set."""
        if self._application_key is None:
            return PacketFixture(packet_id, build_packet(values), values, BASELINE_LAYOUT)
        sdu = build_authenticated_packet(
            values, sequence=packet_id, key=self._application_key
        )
        return PacketFixture(packet_id, sdu, values, APP_AUTH_LAYOUT)

    def generate(self, *, start_id: int = 1) -> Iterator[PacketFixture]:
        """Yield the packets of one run. The same seed gives the same packets."""
        rng = random.Random(self._config.seed)
        for packet_id in range(start_id, start_id + self._config.packets_per_run):
            if self._config.distribution == "fixed_float3":
                values = (300.0, 25.0, 2.0)
            else:
                values = _float32_tuple(
                    (
                        rng.uniform(-1000.0, 1000.0),
                        rng.uniform(-100.0, 100.0),
                        rng.uniform(-20.0, 20.0),
                    )
                )
            yield self.fixture(packet_id, values)


def _float32_tuple(
    values: tuple[float, float, float],
) -> tuple[float, float, float]:
    """Round to float32, so that the expected values equal what a packet can hold."""
    return struct.unpack("!fff", struct.pack("!fff", *values))
