#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: This module simulates the 5G Core Security Anchor 
or 'AI Domain Ingress Gateway'. It validates the cryptographic 
signature, isolates devices with invalid signatures, prevents replay 
attacks via nonces, checks token freshness, limits each device to its
allowed slices, and enforces minimum AI trust scores.
"""

from datetime import datetime, timezone
import json
import math
from typing import Dict, FrozenSet, Iterable, Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class FiveGCoreAIDomainGateway:
    """5G Core Security Gateway protecting the AI Domain (NWDAF / RIC / Core AI)."""

    def __init__(
        self, min_required_trust: float = 0.72, max_token_age_sec: int = 30
    ):
        self.min_required_trust = min_required_trust
        self.max_token_age_sec = max_token_age_sec
        self.registered_devices: Dict[str, ec.EllipticCurvePublicKey] = {}
        self.allowed_slices: Dict[str, FrozenSet[str]] = {}
        # Accepted (device, nonce) pairs and the time each token was issued
        self.used_nonces: Dict[Tuple[str, str], datetime] = {}

    def register_device_public_key(
        self, device_id: str, public_key_pem: bytes, allowed_slices: Iterable[str]
    ) -> None:
        """Onboards a 5G RAN node or UE public key and the slices it may use."""
        if isinstance(allowed_slices, str):
            raise ValueError("allowed_slices must be a collection of slice names")
        public_key = serialization.load_pem_public_key(public_key_pem)
        self.registered_devices[device_id] = public_key
        self.allowed_slices[device_id] = frozenset(allowed_slices)

    def verify_and_grant_clearance(
        self, signed_request: Mapping, observed_trust: float
    ) -> Tuple[bool, str]:
        """Verifies the signature, replay protection, slice, and behavioral trust.

        ``observed_trust`` is the network's own assessment of the device. A
        compromised device can sign any score about itself, so the lower of the
        two scores decides.
        """
        payload = (
            signed_request.get("payload")
            if isinstance(signed_request, Mapping)
            else None
        )
        if not isinstance(payload, Mapping):
            return False, "REJECTED: Malformed clearance request."
        signature_hex = signed_request.get("signature_hex")
        device_id = payload.get("device_id")
        target_slice = payload.get("target_ai_domain_slice")
        if not all(
            isinstance(value, str) and value
            for value in (signature_hex, device_id, target_slice)
        ):
            return False, "REJECTED: Malformed clearance request."

        # 1. Verify device registration
        if device_id not in self.registered_devices:
            return (
                False,
                f"REJECTED: Unregistered 5G device '{device_id}'.",
            )

        # 2. Replay attack protection (Nonce check)
        nonce = payload.get("nonce")
        if (
            not isinstance(nonce, str)
            or not nonce
            or (device_id, nonce) in self.used_nonces
        ):
            return (
                False,
                "REJECTED: Duplicate or missing nonce (Replay Attack detected).",
            )

        # 3. Timestamp freshness check
        try:
            token_time = datetime.fromisoformat(payload["timestamp"])
            now = datetime.now(timezone.utc)
            age = (now - token_time).total_seconds()
        except (KeyError, OverflowError, TypeError, ValueError):
            return False, "REJECTED: Missing or malformed timestamp."
        if age > self.max_token_age_sec or age < -5:
            return (
                False,
                f"REJECTED: Token expired or clock skew ({age:.1f}s).",
            )

        # 4. Cryptographic ECDSA signature verification
        public_key = self.registered_devices[device_id]
        try:
            canonical_bytes = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), allow_nan=False
            ).encode("utf-8")
            public_key.verify(
                bytes.fromhex(signature_hex),
                canonical_bytes,
                ec.ECDSA(hashes.SHA256()),
            )
        except (InvalidSignature, TypeError, ValueError):
            return (
                False,
                "REJECTED: Cryptographic ECDSA signature verification failed!",
            )

        # 5. Limit each device to the slices it was onboarded for
        if target_slice not in self.allowed_slices[device_id]:
            return (
                False,
                f"REJECTED: Slice '{target_slice}' is not allowed for this device.",
            )

        # 6. Enforce AI Behavioral Trust policy on the device's own score and the
        # network's. Maybe also re-register the device signature when the AI
        # security policy changes with the network state.
        scores = (payload.get("trust_score"), observed_trust)
        if not all(_is_trust_score(score) for score in scores):
            return False, "REJECTED: Missing or invalid trust score."
        if min(scores) < self.min_required_trust:
            return (
                False,
                f"REJECTED: Trust score {min(scores)} below Core policy.",
            )

        # Expired tokens fail the freshness check, so their nonces can be dropped
        self.used_nonces = {
            key: issued
            for key, issued in self.used_nonces.items()
            if (now - issued).total_seconds() <= self.max_token_age_sec
        }
        self.used_nonces[(device_id, nonce)] = token_time
        return (
            True,
            f"CLEARED: Access granted to 5G AI Domain slice '{target_slice}'.",
        )


def _is_trust_score(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and 0.0 <= value <= 1.0
    )
