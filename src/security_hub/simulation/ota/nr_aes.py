#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The 5G algorithms 128-NEA2 and 128-NIA2 for the packet model (clearance extra).

These are the algorithms of a real 5G radio link, checked against published test vectors of
3GPP. They show that the results do not depend on the stand-ins in ``adapters.py``.
"""

from __future__ import annotations

import hmac

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC

from .adapters import PacketModelAdapter

BEARER = 0  # One data bearer
UPLINK = 0  # From the device to the network


def nea2(key: bytes, count: int, bearer: int, direction: int, data: bytes) -> bytes:
    """Encrypt or decrypt with 128-NEA2, which is AES-128 in counter mode.

    The first counter block holds COUNT, BEARER, and DIRECTION, then zeros
    (TS 33.501 Annex D.2.1.3, which refers to TS 33.401 Annex B.1.3).
    """
    start = _parameters(count, bearer, direction) + bytes(8)
    encryptor = Cipher(algorithms.AES128(key), modes.CTR(start)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def nia2(key: bytes, count: int, bearer: int, direction: int, message: bytes) -> bytes:
    """Return the 32-bit MAC-I of 128-NIA2, which is AES-128 in CMAC mode.

    The MAC covers COUNT, BEARER, and DIRECTION as well as the message
    (TS 33.501 Annex D.3.1.3, which refers to TS 33.401 Annex B.2.3).
    """
    mac = CMAC(algorithms.AES128(key))
    mac.update(_parameters(count, bearer, direction) + message)
    return mac.finalize()[:4]


def _parameters(count: int, bearer: int, direction: int) -> bytes:
    """Pack COUNT (32 bits), BEARER (5), DIRECTION (1), and 26 zero bits."""
    if not (0 <= count < 1 << 32 and 0 <= bearer < 32 and direction in (0, 1)):
        raise ValueError("COUNT, BEARER, or DIRECTION is out of range")
    return (count << 32 | bearer << 27 | direction << 26).to_bytes(8, "big")


class NrAesAdapter(PacketModelAdapter):
    """The packet model with real 5G algorithms instead of the HMAC stand-ins.

    It follows the PDCP order: the MAC-I covers the header and the plain data, and is
    then encrypted together with the data. It is still a model of one packet. It has no
    PDCP entity, key hierarchy, or radio.
    """

    def _seal(self, header: bytes, sdu: bytes) -> bytes:
        """Add the MAC-I if the mode asks for it, then encrypt."""
        count = int.from_bytes(header, "big")
        if self._has_integrity:
            sdu += nia2(self._key("integrity"), count, BEARER, UPLINK, header + sdu)
        sealed = nea2(self._key("cipher"), count, BEARER, UPLINK, sdu)
        return self._shuffle(header, sealed)

    def _open(self, header: bytes, body: bytes) -> bytes | None:
        """Decrypt, then check the MAC-I. Return None if it is wrong."""
        count = int.from_bytes(header, "big")
        body = self._shuffle(header, body, inverse=True)
        opened = nea2(self._key("cipher"), count, BEARER, UPLINK, body)
        if not self._has_integrity:
            return opened
        sdu, received = opened[: -self.MAC_I_BYTES], opened[-self.MAC_I_BYTES :]
        expected = nia2(self._key("integrity"), count, BEARER, UPLINK, header + sdu)
        return sdu if hmac.compare_digest(expected, received) else None

    def _key(self, role: str) -> bytes:
        """Return 128 bits of a session key: the last ones, as 5G shortens its keys."""
        return getattr(self._context, f"{role}_key")[-16:]
