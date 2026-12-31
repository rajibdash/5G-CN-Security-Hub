"""
Author: Rajib Dash
Description: Packet fixtures, checksums, and bit operations.

The packets are IPv4 and UDP with three numbers as content: position, velocity, and
acceleration. The checksum functions matter most, because the attack in ``attacks.py`` works by
keeping the checksum right.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import math
import struct
from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterable, Mapping, Sequence


class PacketFormatError(ValueError):
    """The bytes do not satisfy the selected transport profile."""


class ApplicationSchemaError(ValueError):
    """The transport-valid payload does not satisfy the application profile."""


@dataclass(frozen=True)
class PacketLayout:
    """Where each part of a packet starts and how long it is, in bytes."""

    name: str
    sdu_length_bytes: int
    udp_offset_bytes: int
    udp_length_bytes: int
    checksum_offset_bytes: int
    payload_offset_bytes: int
    payload_length_bytes: int
    fields: Mapping[str, tuple[int, int]]

    @property
    def allowed_sdu_bits(self) -> range:
        """Every bit position that an attack may use."""
        return range(self.sdu_length_bytes * 8)

    def field_span(self, field: str) -> tuple[int, int]:
        """Return the offset and length of a named value."""
        try:
            return self.fields[field]
        except KeyError as error:
            raise ValueError(f"unknown packet field {field!r}") from error


BASELINE_LAYOUT = PacketLayout(
    name="ipv4_udp_float3_be_v1",
    sdu_length_bytes=40,
    udp_offset_bytes=20,
    udp_length_bytes=20,
    checksum_offset_bytes=26,
    payload_offset_bytes=28,
    payload_length_bytes=12,
    fields=MappingProxyType(
        {
            "position": (28, 4),
            "velocity": (32, 4),
            "acceleration": (36, 4),
        }
    ),
)

APP_AUTH_TAG_BYTES = 16
APP_AUTH_LAYOUT = PacketLayout(
    name="ipv4_udp_seq_float3_tag_v1",
    sdu_length_bytes=64,
    udp_offset_bytes=20,
    udp_length_bytes=44,
    checksum_offset_bytes=26,
    payload_offset_bytes=28,
    payload_length_bytes=36,
    fields=MappingProxyType(
        {
            "sequence": (28, 8),
            "position": (36, 4),
            "velocity": (40, 4),
            "acceleration": (44, 4),
            "tag": (48, APP_AUTH_TAG_BYTES),
        }
    ),
)


def layout_for(protection_mode: str) -> PacketLayout:
    """The authenticated record has its own offsets; baseline masks do not apply."""
    return APP_AUTH_LAYOUT if protection_mode == "cipher_app_auth" else BASELINE_LAYOUT


@dataclass(frozen=True)
class PacketFixture:
    """A synthetic packet together with the values it was built from."""

    packet_id: int
    sdu: bytes
    values: tuple[float, float, float]
    layout: PacketLayout = BASELINE_LAYOUT

    def __post_init__(self) -> None:
        if isinstance(self.packet_id, bool) or self.packet_id < 0:
            raise ValueError("packet_id must be a non-negative integer")
        if len(self.sdu) != self.layout.sdu_length_bytes:
            raise ValueError("fixture does not match the selected layout")
        if not all(math.isfinite(value) for value in self.values):
            raise ValueError("fixture values must be finite")


def folded_sum(data: bytes) -> int:
    """Add 16-bit words and add each carry back in (one's complement sum).

    Adding a carry back in keeps the remainder of a division by 65,535. So one division of
    the whole buffer gives the same result as adding word by word, only faster.
    """
    if len(data) % 2:
        data += b"\x00"
    total = int.from_bytes(data, "big")
    return total % 0xFFFF or (0xFFFF if total else 0)


def internet_checksum(data: bytes) -> int:
    """Return the checksum that IPv4 and UDP use (RFC 1071)."""
    return (~folded_sum(data)) & 0xFFFF


def pseudoheader(src: bytes, dst: bytes, udp_length: int) -> bytes:
    """Return the address data that the UDP checksum also covers.

    17 is the protocol number of UDP.
    """
    return src + dst + struct.pack("!BBH", 0, 17, udp_length)


def build_packet(
    values: tuple[float, float, float] = (300.0, 25.0, 2.0),
    *,
    src_port: int = 9850,
    dst_port: int = 10001,
    src_address: str = "192.0.2.1",
    dst_address: str = "198.51.100.2",
) -> bytes:
    """Build an IPv4/UDP packet with three float32 values.

    The default addresses are reserved for documentation (RFC 5737).
    """
    if not all(math.isfinite(value) for value in values):
        raise ValueError("application values must be finite")
    return _build_udp_packet(
        struct.pack("!fff", *values), src_port, dst_port, src_address, dst_address
    )


def build_authenticated_packet(
    values: tuple[float, float, float], *, sequence: int, key: bytes
) -> bytes:
    """Build ``sequence || three float32 || tag`` with a lab HMAC. This is not NIA."""
    if not all(math.isfinite(value) for value in values):
        raise ValueError("application values must be finite")
    record = struct.pack("!Qfff", sequence, *values)
    return _build_udp_packet(
        record + _application_tag(key, record), 9850, 10001, "192.0.2.1", "198.51.100.2"
    )


def verify_authenticated_record(packet: bytes, key: bytes) -> int | None:
    """Return the authenticated sequence number, or None if the tag is wrong."""
    payload = packet[APP_AUTH_LAYOUT.payload_offset_bytes :]
    record, tag = payload[:-APP_AUTH_TAG_BYTES], payload[-APP_AUTH_TAG_BYTES:]
    if not hmac.compare_digest(tag, _application_tag(key, record)):
        return None
    return int.from_bytes(record[:8], "big")


def _application_tag(key: bytes, record: bytes) -> bytes:
    """Return the authentication tag of an application record."""
    return hmac.new(
        key, b"packet-model-app-auth-v1" + record, hashlib.sha256
    ).digest()[:APP_AUTH_TAG_BYTES]


def _build_udp_packet(
    payload: bytes, src_port: int, dst_port: int, src_address: str, dst_address: str
) -> bytes:
    """Add UDP and IPv4 headers with correct checksums.

    A UDP checksum of zero means "not used", so zero is sent as 0xFFFF.
    """
    if not 0 < src_port <= 0xFFFF or not 0 < dst_port <= 0xFFFF:
        raise ValueError("UDP ports must be in 1..65535")

    src = ipaddress.IPv4Address(src_address).packed
    dst = ipaddress.IPv4Address(dst_address).packed
    udp_length = 8 + len(payload)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_length, 0) + payload
    udp_checksum = internet_checksum(
        pseudoheader(src, dst, udp_length) + udp
    ) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", udp_checksum) + udp[8:]
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + udp_length,
        1,
        0,
        64,
        17,
        0,
        src,
        dst,
    )
    ip = ip[:10] + struct.pack("!H", internet_checksum(ip)) + ip[12:]
    return ip + udp


def validate_baseline_transport(
    packet: bytes, layout: PacketLayout = BASELINE_LAYOUT
) -> None:
    """Check headers, lengths, and both checksums as a receiver would.

    Data followed by its own checksum adds up to 0xFFFF.
    """
    if len(packet) != layout.sdu_length_bytes:
        raise PacketFormatError(f"unsupported packet length for {layout.name}")
    if packet[0] != 0x45 or packet[9] != 17:
        raise PacketFormatError("unsupported IPv4 header")
    if int.from_bytes(packet[2:4], "big") != len(packet):
        raise PacketFormatError("IPv4 length mismatch")
    if int.from_bytes(packet[6:8], "big") & 0x3FFF:
        raise PacketFormatError("fragmented packet unsupported")
    if folded_sum(packet[:20]) != 0xFFFF:
        raise PacketFormatError("invalid IPv4 checksum")

    udp = packet[layout.udp_offset_bytes :]
    if int.from_bytes(udp[4:6], "big") != len(udp):
        raise PacketFormatError("UDP length mismatch")
    if udp[6:8] == b"\x00\x00":
        raise PacketFormatError("disabled UDP checksum")
    calculated = folded_sum(
        pseudoheader(packet[12:16], packet[16:20], len(udp)) + udp
    )
    if calculated != 0xFFFF:
        raise PacketFormatError("invalid UDP checksum")


def decode_float3(
    packet: bytes, layout: PacketLayout = BASELINE_LAYOUT
) -> tuple[float, float, float]:
    """Return the three values after checking the packet and that they are finite."""
    validate_baseline_transport(packet, layout)
    values = struct.unpack_from("!fff", packet, layout.field_span("position")[0])
    if not all(math.isfinite(value) for value in values):
        raise ApplicationSchemaError("application value is non-finite")
    return values


def flip_bits(data: bytes, positions: Iterable[int]) -> bytes:
    """Flip the given bits. Bit 0 is the highest bit of the first byte."""
    selected = list(positions)
    if len(set(selected)) != len(selected):
        raise ValueError("duplicate flip positions")
    if any(
        isinstance(position, bool)
        or not isinstance(position, int)
        or position < 0
        or position >= 8 * len(data)
        for position in selected
    ):
        raise ValueError("flip position outside buffer")
    result = bytearray(data)
    for position in selected:
        result[position // 8] ^= 1 << (7 - position % 8)
    return bytes(result)


def hamming_distance(left: bytes, right: bytes) -> int:
    """Count the bits in which two buffers differ."""
    if len(left) != len(right):
        raise ValueError("Hamming distance requires equal-length buffers")
    return (int.from_bytes(left, "big") ^ int.from_bytes(right, "big")).bit_count()


def checksum_partner(
    payload_bit: int, layout: PacketLayout = BASELINE_LAYOUT
) -> int:
    """Return the UDP checksum bit in the same 16-bit column as a data bit."""
    payload_start = layout.payload_offset_bytes * 8
    if payload_bit < payload_start or payload_bit >= 8 * layout.sdu_length_bytes:
        raise ValueError("position is not in the UDP payload")
    column = (payload_bit - 8 * layout.udp_offset_bytes) % 16
    return 8 * layout.checksum_offset_bytes + column


def xor_equal(left: bytes, right: bytes) -> bytes:
    """Combine two buffers of equal length with XOR."""
    if len(left) != len(right):
        raise ValueError("XOR requires equal-length buffers")
    combined = int.from_bytes(left, "big") ^ int.from_bytes(right, "big")
    return combined.to_bytes(len(left), "big")


def permute_bits(data: bytes, table: Sequence[int], *, inverse: bool = False) -> bytes:
    """Move every bit to the place the table gives, or back with ``inverse``."""
    size = 8 * len(data)
    if len(table) != size or sorted(table) != list(range(size)):
        raise ValueError("expected a bijection over all region bits")
    if not size:
        return b""
    bits = format(int.from_bytes(data, "big"), f"0{size}b")  # One character for each bit
    if inverse:
        moved = [bits[source] for source in table]
    else:
        moved = [""] * size
        for bit, target in zip(bits, table):
            moved[target] = bit
    return int("".join(moved), 2).to_bytes(len(data), "big")
