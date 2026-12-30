"""
Author: Rajib Dash
Description: Synthetic bit-flip attack planning.

The attacker knows the packet format, but neither the keys nor the data. It changes a value and
a second bit in the same column of the checksum, so that the checksum can still be right. The
planner gets only the layout, never the bytes, so it cannot cheat.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from .config import AttackConfig
from .packets import BASELINE_LAYOUT, PacketLayout, checksum_partner


@dataclass(frozen=True)
class AttackPlan:
    """The bit positions to flip in one packet, and the values they aim at."""

    family: str
    positions: tuple[int, ...]
    target_fields: tuple[str, ...] = ()

    @property
    def requested_flips(self) -> int:
        """The number of bits to flip."""
        return len(self.positions)

    @property
    def injection_applied(self) -> bool:
        """Whether this packet is attacked at all."""
        return bool(self.positions)


class AttackPlanner:
    """Select public, layout-derived positions without access to packet bytes."""

    # Field and bit offset inside that big-endian float32
    _TARGET_BITS = {
        "acceleration_exponent_lsb": ("acceleration", 8),
        "acceleration_fraction_msb": ("acceleration", 9),
        "acceleration_sign": ("acceleration", 0),
        "position_velocity_fraction_msb": ("position", 9),
    }

    def __init__(
        self, config: AttackConfig, layout: PacketLayout = BASELINE_LAYOUT
    ) -> None:
        self._config = config
        self._layout = layout
        self._validate_target()

    def select(self, packet_id: int) -> AttackPlan:
        """Choose the bits to flip. Only ``random_bits`` differs between packets."""
        if self._config.family == "none":
            return AttackPlan("none", ())
        if self._config.family == "random_bits":
            rng = random.Random(self._config.seed ^ packet_id)
            positions = rng.sample(
                self._layout.allowed_sdu_bits,
                self._config.total_flipped_bits,
            )
            return AttackPlan(
                "random_bits", tuple(sorted(positions)), ("position", "velocity", "acceleration")
            )
        if self._config.family == "checksum_payload":
            return self._checksum_payload()
        return self._payload_payload()

    def _checksum_payload(self) -> AttackPlan:
        """Pair each data bit with the checksum bit in the same column.

        Encryption hides the bit values, so the pair cancels out only when both bits
        have opposite effects on the sum. That is why about half of these attacks
        succeed.
        """
        start = self._target_bit()
        positions: list[int] = []
        for offset in range(self._config.total_flipped_bits // 2):
            payload_bit = start + offset
            positions.extend((checksum_partner(payload_bit, self._layout), payload_bit))
        return AttackPlan(
            "checksum_payload",
            tuple(sorted(positions)),
            (self._target_field(start),),
        )

    def _payload_payload(self) -> AttackPlan:
        """Pair a position bit with the velocity bit 32 places later.

        Both sit in the same checksum column, so their changes can cancel out without
        touching the checksum.
        """
        start = self._target_bit()
        positions: list[int] = []
        velocity_start = start + 8 * 4
        for offset in range(self._config.total_flipped_bits // 2):
            positions.extend((start + offset, velocity_start + offset))
        return AttackPlan(
            "payload_payload",
            tuple(sorted(positions)),
            ("position", "velocity"),
        )

    def _target_bit(self) -> int:
        """Return the position of the first target bit, counted from the packet start."""
        assert self._config.target is not None
        field, bit = self._TARGET_BITS[self._config.target]
        return 8 * self._layout.field_span(field)[0] + bit

    def _validate_target(self) -> None:
        """Fail before the run starts if the target does not fit the attack or packet."""
        if self._config.family == "checksum_payload":
            valid = set(self._TARGET_BITS) - {"position_velocity_fraction_msb"}
            if self._config.target not in valid:
                raise ValueError(
                    "checksum_payload target must name an acceleration bit profile"
                )
        elif self._config.family == "payload_payload":
            if self._config.target != "position_velocity_fraction_msb":
                raise ValueError(
                    "payload_payload target must be position_velocity_fraction_msb"
                )
        if self._config.total_flipped_bits > 0:
            available = self._layout.allowed_sdu_bits
            if any(position not in available for position in self._preview_positions()):
                raise ValueError("attack positions exceed the supported layout")

    def _preview_positions(self) -> tuple[int, ...]:
        """Return the fixed positions of a paired attack, for validation."""
        if self._config.family == "checksum_payload":
            return self._checksum_payload().positions
        if self._config.family == "payload_payload":
            return self._payload_payload().positions
        return ()

    def _target_field(self, bit: int) -> str:
        """Return the name of the value that contains a bit."""
        for field, (offset, length) in self._layout.fields.items():
            if offset * 8 <= bit < (offset + length) * 8:
                return field
        raise ValueError("target bit is outside a payload field")
