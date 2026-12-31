#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: This module simulates the 5G Core Security Anchor
or 'AI Domain Ingress Gateway'. It validates the cryptographic
signature, isolates devices with invalid signatures, prevents replay
attacks via nonces, checks token freshness, limits each device to its
allowed slices, and enforces minimum AI trust scores.

The other side is ``device_agent.py``, which creates the requests. The checks run from cheap
to costly, and the first failure ends the request. The score that a device reports about
itself is never enough: the network's own score counts too, and the lower one decides.
"""

from datetime import datetime, timezone
import json
import threading
from typing import Dict, FrozenSet, Iterable, Mapping, Optional, Tuple, TypeGuard

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from security_hub.checks import is_name, is_number, require_name
from security_hub.clearance import post_quantum
from security_hub.clearance.certificates import read_device_certificate
from security_hub.storage import UsedTokens


class _Rejected(Exception):
    """A check has failed. The text says which one, for the answer to the device."""


# TODO: P2 - Take ``observed_trust`` from measurements in a real network. The lab
# monitor in ``ml/monitor.py`` scores synthetic telemetry (Q11).
# TODO: N11 - Connect to the 6G AI domain when its interfaces are final (Q8).
class FiveGCoreAIDomainGateway:
    """5G Core Security Gateway protecting the AI Domain (NWDAF / RIC / Core AI)."""

    def __init__(
        self,
        min_required_trust: float = 0.72,
        max_token_age_sec: int = 30,
        used_tokens: Optional[UsedTokens] = None,
    ):
        if not _is_trust_score(min_required_trust) or min_required_trust == 0:
            raise ValueError("min_required_trust must be above 0 and at most 1")
        if (
            isinstance(max_token_age_sec, bool)
            or not isinstance(max_token_age_sec, (int, float))
            or not 0 < max_token_age_sec <= 300
        ):
            raise ValueError("max_token_age_sec must be above 0 and at most 300")
        self.min_required_trust = min_required_trust
        self.max_token_age_sec = max_token_age_sec
        self.registered_devices: Dict[str, ec.EllipticCurvePublicKey] = {}
        self.allowed_slices: Dict[str, FrozenSet[str]] = {}
        self.certificate_expiry: Dict[str, datetime] = {}
        self.post_quantum_keys: Dict[str, bytes] = {}
        # A file that also survives a restart and is shared between gateways
        self._used_tokens = used_tokens
        # Accepted (device, nonce) pairs and the time each token was issued
        self.used_nonces: Dict[Tuple[str, str], datetime] = {}
        # Two copies of one token must not pass the replay check at the same time
        self._lock = threading.RLock()

    def register_device_public_key(
        self,
        device_id: str,
        public_key_pem: bytes,
        allowed_slices: Iterable[str],
        post_quantum_key: Optional[bytes] = None,
    ) -> None:
        """Onboards a 5G RAN node or UE public key and the slices it may use.

        With an ML-DSA-65 key as well, every request must carry both signatures.
        """
        if isinstance(allowed_slices, str):
            raise ValueError("allowed_slices must be a collection of slice names")
        slices = frozenset(allowed_slices)
        if not slices or not all(is_name(item) for item in slices):
            raise ValueError("allowed_slices needs at least one valid name")
        require_name(device_id, "device_id")
        public_key = serialization.load_pem_public_key(public_key_pem)
        if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
            public_key.curve, ec.SECP256R1
        ):
            raise ValueError("the device key must be an ECDSA P-256 key")
        if post_quantum_key is not None:
            post_quantum.check_public_key(post_quantum_key)
        with self._lock:
            if device_id in self.registered_devices:
                raise ValueError("device is already registered; revoke it first")
            self.registered_devices[device_id] = public_key
            self.allowed_slices[device_id] = slices
            if post_quantum_key is not None:
                self.post_quantum_keys[device_id] = post_quantum_key

    def register_device_certificate(
        self,
        certificate_pem: bytes,
        authority_pem: bytes,
        allowed_slices: Iterable[str],
        post_quantum_key: Optional[bytes] = None,
    ) -> str:
        """Onboards the device that a trusted authority named, until it expires."""
        device_id, public_key, expiry = read_device_certificate(
            certificate_pem, authority_pem
        )
        with self._lock:
            self.register_device_public_key(
                device_id, public_key, allowed_slices, post_quantum_key
            )
            self.certificate_expiry[device_id] = expiry
        return device_id

    def revoke_device(self, device_id: str) -> bool:
        """Removes a device, so that its key can no longer obtain clearance."""
        with self._lock:
            self.allowed_slices.pop(device_id, None)
            self.certificate_expiry.pop(device_id, None)
            self.post_quantum_keys.pop(device_id, None)
            return self.registered_devices.pop(device_id, None) is not None

    def verify_and_grant_clearance(
        self, signed_request: Mapping, observed_trust: float
    ) -> Tuple[bool, str]:
        """Verifies the signature, replay protection, slice, and behavioral trust.

        ``observed_trust`` is the network's own assessment of the device. A
        compromised device can sign any score about itself, so the lower of the
        two scores decides.
        """
        with self._lock:
            try:
                target_slice = self._verify(signed_request, observed_trust)
            except _Rejected as error:
                return False, f"REJECTED: {error}"
        return True, f"CLEARED: Access granted to 5G AI Domain slice '{target_slice}'."

    def _verify(self, signed_request: Mapping, observed_trust: float) -> str:
        """Run the checks in order while holding the lock, and return the slice.

        The first one that fails decides, and a token counts as used only after it has
        passed them all.
        """
        payload, signature_hex, device_id, target_slice = _read_request(signed_request)

        # 1. Verify device registration
        if device_id not in self.registered_devices:
            raise _Rejected(f"Unregistered 5G device '{device_id}'.")
        expiry = self.certificate_expiry.get(device_id)
        if expiry is not None and datetime.now(timezone.utc) >= expiry:
            raise _Rejected("The device certificate has expired.")

        # 2. Replay attack protection (Nonce check)
        nonce = payload.get("nonce")
        if not isinstance(nonce, str) or not nonce or (device_id, nonce) in self.used_nonces:
            raise _Rejected("Duplicate or missing nonce (Replay Attack detected).")

        # 3. Timestamp freshness check
        now, token_time = self._check_age(payload)

        # 4. The signature, or both of them
        self._check_signatures(
            device_id, payload, signature_hex, signed_request.get("post_quantum_signature_hex")
        )

        # 5. Limit each device to the slices it was onboarded for
        if target_slice not in self.allowed_slices[device_id]:
            raise _Rejected(f"Slice '{target_slice}' is not allowed for this device.")

        # 6. Enforce AI Behavioral Trust policy on the device's own score and the
        # network's. The trust limit is fixed for the life of the gateway: a stricter
        # policy needs a new gateway. To replace a device key, revoke the device
        # and register it again.
        claimed = payload.get("trust_score")
        if not _is_trust_score(claimed) or not _is_trust_score(observed_trust):
            raise _Rejected("Missing or invalid trust score.")
        lower = min(claimed, observed_trust)
        if lower < self.min_required_trust:
            raise _Rejected(f"Trust score {lower} below Core policy.")

        self._use_token(device_id, nonce, token_time, now)
        return target_slice

    def _check_age(self, payload: Mapping) -> Tuple[datetime, datetime]:
        """Refuse a token that is too old or from the future. Return now and its time."""
        try:
            token_time = datetime.fromisoformat(payload["timestamp"])
            now = datetime.now(timezone.utc)
            age = (now - token_time).total_seconds()
        except (KeyError, OverflowError, TypeError, ValueError):
            raise _Rejected("Missing or malformed timestamp.") from None
        if age > self.max_token_age_sec or age < -5:
            raise _Rejected(f"Token expired or clock skew ({age:.1f}s).")
        return now, token_time

    def _check_signatures(
        self, device_id: str, payload: Mapping, signature_hex: str, post_quantum_hex: object
    ) -> None:
        """Verify the ECDSA signature, and the post-quantum one if the device has such a key."""
        try:
            canonical_bytes = json.dumps(
                payload, sort_keys=True, separators=(",", ":"), allow_nan=False
            ).encode("utf-8")
            self.registered_devices[device_id].verify(
                bytes.fromhex(signature_hex), canonical_bytes, ec.ECDSA(hashes.SHA256())
            )
        except (InvalidSignature, RecursionError, TypeError, ValueError):
            raise _Rejected("Cryptographic ECDSA signature verification failed!") from None

        # A device enrolled with a post-quantum key cannot fall back to ECDSA alone
        post_quantum_key = self.post_quantum_keys.get(device_id)
        if post_quantum_key is not None and not post_quantum.verify(
            post_quantum_key, canonical_bytes, post_quantum_hex
        ):
            raise _Rejected("Post-quantum signature verification failed!")

    def _use_token(
        self, device_id: str, nonce: str, token_time: datetime, now: datetime
    ) -> None:
        """Make sure that this token cannot be used again."""
        if self._used_tokens is not None:
            try:
                first_use = self._used_tokens.claim(
                    device_id, nonce, token_time.timestamp(), now.timestamp()
                )
            except OSError:
                raise _Rejected("The list of used tokens is not available.") from None
            if not first_use:
                raise _Rejected("Duplicate nonce (Replay Attack detected).")

        # Expired tokens fail the freshness check, so their nonces can be dropped
        self.used_nonces = {
            key: issued
            for key, issued in self.used_nonces.items()
            if (now - issued).total_seconds() <= self.max_token_age_sec
        }
        self.used_nonces[(device_id, nonce)] = token_time


def _read_request(signed_request: object) -> Tuple[Mapping, str, str, str]:
    """Return the payload, the signature, the device, and the slice of a request."""
    if isinstance(signed_request, Mapping):
        payload = signed_request.get("payload")
        if isinstance(payload, Mapping):
            signature_hex = signed_request.get("signature_hex")
            device_id = payload.get("device_id")
            target_slice = payload.get("target_ai_domain_slice")
            if (
                isinstance(signature_hex, str) and signature_hex
                and isinstance(device_id, str) and device_id
                and isinstance(target_slice, str) and target_slice
            ):
                return payload, signature_hex, device_id, target_slice
    raise _Rejected("Malformed clearance request.")


def _is_trust_score(value: object) -> TypeGuard[float]:
    """Return whether a value is a number between 0 and 1."""
    return is_number(value) and 0.0 <= value <= 1.0
