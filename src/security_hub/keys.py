#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Keys that seal text: one shared secret, or a separate signing and checking key.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Protocol


class Key(Protocol):
    def seal(self, purpose: str, body: str) -> str:
        """Return a seal, or raise ValueError when this key can only check."""

    def check(self, purpose: str, body: str, seal: str) -> bool: ...


class SharedKey:
    """HMAC-SHA-256. Anyone who can check a seal can also create one."""

    def __init__(self, secret: bytes) -> None:
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("a shared key must contain at least 32 bytes")
        self._secret = secret

    def seal(self, purpose: str, body: str) -> str:
        return hmac.new(self._secret, _message(purpose, body), hashlib.sha256).hexdigest()

    def check(self, purpose: str, body: str, seal: str) -> bool:
        return hmac.compare_digest(self.seal(purpose, body).encode(), seal.encode())


class PublicKey:
    """Ed25519 public key: it checks seals and cannot create them."""

    def __init__(self, raw: bytes) -> None:
        # Imported here, so that the package works without the optional extra
        from cryptography.hazmat.primitives.asymmetric import ed25519

        self._public = ed25519.Ed25519PublicKey.from_public_bytes(raw)
        self.raw = raw

    def seal(self, purpose: str, body: str) -> str:
        raise ValueError("a public key can only check")

    def check(self, purpose: str, body: str, seal: str) -> bool:
        from cryptography.exceptions import InvalidSignature

        try:
            signature = bytes.fromhex(seal)
            # One spelling per signature, so that a sealed text has one form
            if signature.hex() != seal:
                return False
            self._public.verify(signature, _message(purpose, body))
        except (InvalidSignature, ValueError):
            return False
        return True


class PrivateKey(PublicKey):
    """Ed25519 private key. Keep it at the issuer and hand out ``public``."""

    def __init__(self) -> None:
        from cryptography.hazmat.primitives.asymmetric import ed25519

        self._private = ed25519.Ed25519PrivateKey.generate()
        super().__init__(self._private.public_key().public_bytes_raw())

    @property
    def public(self) -> PublicKey:
        return PublicKey(self.raw)

    def seal(self, purpose: str, body: str) -> str:
        return self._private.sign(_message(purpose, body)).hex()


def _message(purpose: str, body: str) -> bytes:
    # The purpose keeps a seal for one kind of text from being used for another
    return f"{purpose}\0{body}".encode()
