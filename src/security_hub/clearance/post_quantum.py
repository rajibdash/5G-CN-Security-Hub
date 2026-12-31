#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: ML-DSA-65 signatures (FIPS 204) next to ECDSA, where the library has them.

A quantum computer could forge ECDSA signatures one day. A device can sign with both methods,
and the gateway then requires both. The library is loaded only when it is needed, because
older versions do not have ML-DSA.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # An older version of the library
    mldsa = None


def _library():
    """Return the ML-DSA module, or explain that it is not available."""
    if mldsa is None:
        raise ValueError("this version of cryptography has no ML-DSA support")
    return mldsa


def new_key():
    """Create an ML-DSA-65 private key."""
    try:
        return _library().MLDSA65PrivateKey.generate()
    except UnsupportedAlgorithm as error:
        raise ValueError(f"ML-DSA is not available: {error}") from error


def sign(private_key, message: bytes) -> str:
    """Return the signature of a message as hexadecimal text."""
    return private_key.sign(message).hex()


def check_public_key(public_key: bytes) -> None:
    """Raise ValueError unless this is a usable ML-DSA-65 public key."""
    try:
        _library().MLDSA65PublicKey.from_public_bytes(public_key)
    except (TypeError, UnsupportedAlgorithm) as error:
        raise ValueError(f"not a usable ML-DSA-65 public key: {error}") from error


def verify(public_key: bytes, message: bytes, signature_hex: object) -> bool:
    """Return whether a signature is valid. Malformed input counts as invalid."""
    if not isinstance(signature_hex, str):
        return False
    try:
        _library().MLDSA65PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(signature_hex), message
        )
    except (InvalidSignature, TypeError, UnsupportedAlgorithm, ValueError):
        return False
    return True
