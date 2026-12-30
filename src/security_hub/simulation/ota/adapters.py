"""
Author: Rajib Dash
Description: Socket-free packet-model protection and receive adapter.

This is where an attack succeeds or fails. ``protect`` is the sender, ``transmit_and_receive``
the receiver. With encryption alone, a flipped bit in the encrypted packet becomes the same
flipped bit in the data. Only an integrity tag or an authentication tag notices that.

The algorithms here are stand-ins that behave like the real ones for this question.
``nr_aes.py`` replaces them with those of 5G.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from functools import lru_cache
from typing import Protocol, TypeVar

from .config import ScenarioConfig
from .packets import (
    BASELINE_LAYOUT,
    ApplicationSchemaError,
    PacketFormatError,
    decode_float3,
    layout_for,
    permute_bits,
    validate_baseline_transport,
    verify_authenticated_record,
    xor_equal,
)


_Part = TypeVar("_Part")


def _opened(part: _Part | None) -> _Part:
    """Return a part of the open session, or fail if there is no session."""
    if part is None:
        raise RuntimeError("the adapter has no open session")
    return part


@dataclass(frozen=True)
class ProtectedPdu:
    """A packet as it travels: header, protected data, and an optional integrity tag.

    The attack may change only the data part, which starts at ``sdu_offset_bytes``.
    """

    wire: bytes
    sdu_offset_bytes: int
    sdu_length_bytes: int
    packet_id: int
    context_ref: str


@dataclass(frozen=True)
class ReceiveResult:
    """What the receiver did with one packet.

    ``final_stage`` names the check that stopped it, or ``application_accepted``.
    """

    delivered_payload: bytes | None
    final_stage: str
    evidence_ref: str
    latency_ms: float = 0.25
    attempt_count: int = 1


class StackAdapter(Protocol):
    """The five steps a protocol stack must offer to the runner.

    A real 5G stack could take the place of the packet model behind this interface.
    """

    def validate_capabilities(self, scenario: ScenarioConfig) -> None: ...

    def reset_session(self, private_context: PrivateContext) -> None: ...

    def protect(self, sdu: bytes, packet_id: int) -> ProtectedPdu: ...

    def transmit_and_receive(
        self, pdu: ProtectedPdu, deadline_s: float
    ) -> ReceiveResult: ...

    def close(self) -> None: ...


@dataclass(frozen=True)
class PrivateContext:
    """The secret keys of one session.

    Every role has its own key, so a leak or a flaw in one does not affect the others.
    """

    cipher_key: bytes
    integrity_key: bytes
    shuffle_key: bytes
    context_ref: str
    application_key: bytes | None = None  # Needed only by cipher_app_auth

    def __post_init__(self) -> None:
        for name, key in (
            ("cipher_key", self.cipher_key),
            ("integrity_key", self.integrity_key),
            ("shuffle_key", self.shuffle_key),
        ):
            if not isinstance(key, bytes) or len(key) < 16:
                raise ValueError(f"{name} must contain at least 16 bytes")
        if self.application_key is not None and (
            not isinstance(self.application_key, bytes)
            or len(self.application_key) < 16
        ):
            raise ValueError("application_key must contain at least 16 bytes")
        keys = [self.cipher_key, self.integrity_key, self.shuffle_key]
        if self.application_key is not None:
            keys.append(self.application_key)
        if len(set(keys)) != len(keys):
            raise ValueError("each role needs its own key")
        if not self.context_ref.strip():
            raise ValueError("context_ref must be non-empty")


class AdapterCapabilityError(RuntimeError):
    """The scenario asks for something that this adapter cannot do."""

    pass


# TODO: N12 - Model 6G radio protection when 3GPP has settled it.
class PacketModelAdapter:
    """Arithmetic-only PDCP fixture; it does not implement NEA, NIA, or PHY.

    ``NrAesAdapter`` replaces the two stand-in algorithms with 128-NEA2 and 128-NIA2.
    """

    PDCP_HEADER_BYTES = 3
    MAC_I_BYTES = 4
    LATENCY_MS = 0.25  # Fixed synthetic delivery latency, not a measurement

    def __init__(self) -> None:
        self._scenario: ScenarioConfig | None = None
        self._context: PrivateContext | None = None
        self._protected_ids: set[int] = set()
        self._received_ids: set[int] = set()
        self._received_sequences: set[int] = set()
        self._layout = BASELINE_LAYOUT
        self._closed = False

    def validate_capabilities(self, scenario: ScenarioConfig) -> None:
        """Accept a scenario and select the packet layout that its protection needs."""
        scenario.validate()
        if scenario.protection.mode not in {
            "cipher_only",
            "cipher_nia",
            "cipher_shuffle",
            "cipher_app_auth",
        }:
            raise AdapterCapabilityError("unsupported packet-model protection mode")
        self._scenario = scenario
        self._layout = layout_for(scenario.protection.mode)

    def reset_session(self, private_context: PrivateContext) -> None:
        """Start a session with new keys and forget all earlier packets."""
        if self._scenario is None:
            raise RuntimeError("validate_capabilities must run before reset_session")
        if private_context.context_ref != self._scenario.protection.private_context_ref:
            raise ValueError("private context reference does not match the scenario")
        if (
            self._scenario.protection.mode == "cipher_app_auth"
            and private_context.application_key is None
        ):
            raise ValueError("cipher_app_auth requires an application key")
        self._context = private_context
        self._protected_ids = set()
        self._received_ids = set()
        self._received_sequences = set()
        self._closed = False

    def protect(self, sdu: bytes, packet_id: int) -> ProtectedPdu:
        """Encrypt one packet, then shuffle its bits or add an integrity tag.

        ``packet_id`` stands in for the PDCP COUNT. Using it twice would repeat the key
        stream and expose the data, so it is refused.
        """
        self._ready()
        if (
            isinstance(packet_id, bool)
            or not isinstance(packet_id, int)
            or packet_id < 0
            or packet_id > 0xFFFFFF
        ):
            raise ValueError("packet_id must fit an unsigned 24-bit COUNT")
        if packet_id in self._protected_ids:
            raise ValueError("COUNT reused for a newly protected PDU")
        decode_float3(sdu, self._layout)
        header = packet_id.to_bytes(self.PDCP_HEADER_BYTES, "big")
        wire = header + self._seal(header, sdu)
        self._protected_ids.add(packet_id)
        assert self._context is not None
        return ProtectedPdu(
            wire=wire,
            sdu_offset_bytes=self.PDCP_HEADER_BYTES,
            sdu_length_bytes=self._layout.sdu_length_bytes,
            packet_id=packet_id,
            context_ref=self._context.context_ref,
        )

    def transmit_and_receive(
        self, pdu: ProtectedPdu, deadline_s: float
    ) -> ReceiveResult:
        """Undo the protection and run the receiver's checks in order: state, integrity,
        transport checksums, application tag, and value format.
        """
        self._ready()
        if deadline_s <= 0:
            raise ValueError("delivery deadline must be positive")
        assert self._scenario is not None and self._context is not None
        # 1. State: right session, a known packet, and not received before
        if pdu.context_ref != self._context.context_ref:
            return ReceiveResult(None, "pdcp_state_reject", "packet-model:context")
        if pdu.packet_id not in self._protected_ids:
            return ReceiveResult(None, "pdcp_state_reject", "packet-model:unknown-count")
        if pdu.packet_id in self._received_ids:
            return ReceiveResult(None, "pdcp_state_reject", "packet-model:duplicate")

        begin = self.PDCP_HEADER_BYTES
        end = begin + self._layout.sdu_length_bytes
        if (
            pdu.sdu_offset_bytes != begin
            or pdu.sdu_length_bytes != self._layout.sdu_length_bytes
            or len(pdu.wire) < end
            or pdu.wire[:begin] != pdu.packet_id.to_bytes(begin, "big")
        ):
            return ReceiveResult(None, "pdcp_state_reject", "packet-model:state")
        expected_length = end
        if self._has_integrity:
            expected_length += self.MAC_I_BYTES
        if len(pdu.wire) != expected_length:
            return ReceiveResult(None, "pdcp_state_reject", "packet-model:length")

        # 2. and 3. Check the integrity tag and decrypt. Without integrity protection
        # this cannot fail: a flipped bit simply arrives as a flipped bit.
        plaintext = self._open(pdu.wire[:begin], pdu.wire[begin:])
        if plaintext is None:
            return ReceiveResult(
                None, "pdcp_integrity_reject", f"packet-model:{pdu.packet_id}"
            )
        try:
            # 4. Transport and application checks
            validate_baseline_transport(plaintext, self._layout)
            if _opened(self._scenario).protection.mode == "cipher_app_auth":
                # Authenticate and check for replay before parsing any value
                sequence = verify_authenticated_record(
                    plaintext, _opened(_opened(self._context).application_key)
                )
                if sequence is None or sequence in self._received_sequences:
                    self._received_ids.add(pdu.packet_id)
                    return ReceiveResult(
                        None,
                        "application_auth_reject",
                        f"packet-model:{pdu.packet_id}",
                    )
                self._received_sequences.add(sequence)
            decode_float3(plaintext, self._layout)
        except PacketFormatError:
            self._received_ids.add(pdu.packet_id)
            return ReceiveResult(
                None, "transport_reject", f"packet-model:{pdu.packet_id}"
            )
        except ApplicationSchemaError:
            self._received_ids.add(pdu.packet_id)
            return ReceiveResult(
                None, "application_schema_reject", f"packet-model:{pdu.packet_id}"
            )
        self._received_ids.add(pdu.packet_id)
        # 5. Deadline
        if self.LATENCY_MS > deadline_s * 1000:
            return ReceiveResult(
                None, "delivery_timeout", f"packet-model:{pdu.packet_id}"
            )
        return ReceiveResult(
            delivered_payload=plaintext,
            final_stage="application_accepted",
            evidence_ref=f"packet-model:{pdu.packet_id}",
            latency_ms=self.LATENCY_MS,
        )

    def close(self) -> None:
        """End the session and drop the keys."""
        self._closed = True
        self._context = None

    @property
    def _has_integrity(self) -> bool:
        """Whether packets carry an integrity tag."""
        return _opened(self._scenario).protection.mode == "cipher_nia"

    def _seal(self, header: bytes, sdu: bytes) -> bytes:
        """Encrypt the data, then shuffle it or add a tag over the encrypted data."""
        sealed = self._shuffle(header, self._encrypt(header, sdu))
        return sealed + self._tag(header + sealed) if self._has_integrity else sealed

    def _open(self, header: bytes, body: bytes) -> bytes | None:
        """Undo ``_seal``. Return None if the integrity tag is wrong."""
        if self._has_integrity:
            body, received = body[: -self.MAC_I_BYTES], body[-self.MAC_I_BYTES :]
            if not hmac.compare_digest(self._tag(header + body), received):
                return None
        return self._encrypt(header, self._shuffle(header, body, inverse=True))

    def _encrypt(self, header: bytes, data: bytes) -> bytes:
        """Encrypt or decrypt with the stand-in key stream."""
        stream = _hmac_stream(
            _opened(self._context).cipher_key, b"packet-model-cipher-v1", header, len(data)
        )
        return xor_equal(data, stream)

    def _tag(self, wire: bytes) -> bytes:
        """Return the stand-in integrity tag, shortened to 32 bits as in 5G."""
        return hmac.new(
            _opened(self._context).integrity_key, b"packet-model-nia-v1" + wire, hashlib.sha256
        ).digest()[: self.MAC_I_BYTES]

    def _shuffle(self, header: bytes, data: bytes, *, inverse: bool = False) -> bytes:
        """Shuffle the bits, or put them back, if the mode asks for it."""
        if _opened(self._scenario).protection.mode != "cipher_shuffle":
            return data
        table = _keyed_permutation(_opened(self._context).shuffle_key, header, len(data) * 8)
        return permute_bits(data, table, inverse=inverse)

    def _ready(self) -> None:
        """Refuse to work without an open session."""
        if self._scenario is None or self._context is None or self._closed:
            raise RuntimeError("adapter session is not active")


def _hmac_stream(key: bytes, domain: bytes, count: bytes, length: int) -> bytes:
    """Derive a key stream from HMAC blocks.

    It behaves like a stream cipher, where flipping one encrypted bit flips the same bit
    of the data.
    """
    output = bytearray()
    block = 0
    while len(output) < length:
        output.extend(
            hmac.new(
                key,
                domain + count + block.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
        )
        block += 1
    return bytes(output[:length])


@lru_cache(maxsize=1)  # The receiver inverts the table the sender just used
def _keyed_permutation(key: bytes, count: bytes, size: int) -> tuple[int, ...]:
    """Shuffle the bit positions with a key, separately for each packet (Fisher-Yates).

    Samples above ``limit`` are skipped, because a plain modulo would favor some
    positions.
    """
    if size <= 0 or size > 0xFFFFFFFF:
        raise ValueError("permutation size is outside the supported range")
    table = list(range(size))
    random_values = _rejection_values(key, count)
    iterator = iter(random_values)
    for index in range(size - 1, 0, -1):
        upper = index + 1
        limit = (1 << 32) - ((1 << 32) % upper)
        sample = next(iterator)
        while sample >= limit:
            sample = next(iterator)
        swap = sample % upper
        table[index], table[swap] = table[swap], table[index]
    return tuple(table)


def _rejection_values(key: bytes, count: bytes):
    """Yield an endless stream of keyed 32-bit numbers for the shuffle."""
    block = 0
    while True:
        output = hmac.new(
            key,
            b"packet-model-shuffle-v1" + count + block.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        block += 1
        for offset in range(0, len(output), 4):
            yield int.from_bytes(output[offset : offset + 4], "big")
