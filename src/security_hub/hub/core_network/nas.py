#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The three NAS messages in which a device proves itself for one slice (N1).

TS 24.501 clauses 8.2.31 to 8.2.33 define them. All three have the same form::

    7E        extended protocol discriminator: 5GS mobility management
    00        security header type: plain
    50/51/52  COMMAND (to the device), COMPLETE (from the device), RESULT (to the device)
    LV        S-NSSAI: length, slice type, and three bytes of slice differentiator
    LV-E      EAP message: length in two bytes, then the EAP packet

In a real network this content travels inside a protected NAS message, with a counter and a
code made with the NAS keys. AMF and device add that layer. It is not part of this project.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ..network_functions.sba import slice_claim

COMMAND, COMPLETE, RESULT = 0x50, 0x51, 0x52
_HEAD = b"\x7e\x00"
_EAP_SIZES = range(4, 1501)  # Clause 9.11.2.2, without the two bytes of the length


@dataclass(frozen=True)
class SliceMessage:
    """One of the three messages."""

    kind: int
    s_nssai: str
    eap: bytes


def write_message(message: SliceMessage) -> bytes:
    """Return the bytes of a message."""
    if message.kind not in (COMMAND, COMPLETE, RESULT) or len(message.eap) not in _EAP_SIZES:
        raise ValueError("expected a message of slice authentication")
    claim = slice_claim(message.s_nssai)
    place = bytes([int(str(claim["sst"]))]) + bytes.fromhex(str(claim.get("sd", "")))
    return (_HEAD + bytes([message.kind, len(place)]) + place
            + struct.pack("!H", len(message.eap)) + message.eap)


def read_message(data: bytes) -> SliceMessage:
    """Read a message. Nothing may be missing, and nothing may follow it."""
    if data[:2] != _HEAD or len(data) < 4 or data[2] not in (COMMAND, COMPLETE, RESULT):
        raise ValueError("expected a message of slice authentication")
    size = data[3]
    # The lengths 2, 5, and 8 add the slice of a home network. This lab has no roaming
    if size not in (1, 4) or len(data) < 6 + size:
        raise ValueError("expected one slice")
    place, rest = data[4:4 + size], data[4 + size:]
    eap = rest[2:]
    if struct.unpack("!H", rest[:2])[0] != len(eap) or len(eap) not in _EAP_SIZES:
        raise ValueError("expected one EAP message")
    s_nssai = str(place[0]) + (f"-{place[1:].hex()}" if size == 4 else "")
    return SliceMessage(data[2], s_nssai, eap)
