#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Keys that seal text: one shared secret, or a separate signing and checking key.

Agent grants (``agents/identity/grants.py``) and attestation results (``hub/access/attestation.py``)
carry a seal made here. The choice of key decides who can create one:

- ``SharedKey``: everybody who can check can also create. For small demos only.
- ``PrivateKey`` and ``PublicKey``: only the issuer can create.
- ``HybridPrivateKey`` and ``HybridPublicKey``: also safe if one of the two algorithms is
  broken, for example Ed25519 by a quantum computer.
- ``KeyRing``: several of these with names, to replace a key while everything runs.

A seal also covers its purpose, so a grant can never pass as an attestation result.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from typing import Protocol

from security_hub.checks import is_name


class Key(Protocol):
    """Anything that can check a seal. Only some keys can also create one."""

    def seal(self, purpose: str, body: str) -> str:
        """Return a seal, or raise ValueError when this key can only check."""
        ...

    def check(self, purpose: str, body: str, seal: str) -> bool:
        """Return whether the seal belongs to this purpose and body."""
        ...


class SharedKey:
    """HMAC-SHA-256. Anyone who can check a seal can also create one."""

    def __init__(self, secret: bytes) -> None:
        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError("a shared key must contain at least 32 bytes")
        self._secret = secret

    def seal(self, purpose: str, body: str) -> str:
        """Return the keyed hash of a text."""
        return hmac.new(self._secret, _message(purpose, body), hashlib.sha256).hexdigest()

    def check(self, purpose: str, body: str, seal: str) -> bool:
        """Compare in constant time, so that timing reveals nothing about the seal."""
        return hmac.compare_digest(self.seal(purpose, body).encode(), seal.encode())


class PublicKey:
    """Ed25519 public key: it checks seals and cannot create them."""

    def __init__(self, raw: bytes) -> None:
        # Imported here, so that the package works without the optional extra
        from cryptography.hazmat.primitives.asymmetric import ed25519

        self._public = ed25519.Ed25519PublicKey.from_public_bytes(raw)
        self.raw = raw

    def seal(self, purpose: str, body: str) -> str:
        """Always fail: creating a seal needs the private key."""
        raise ValueError("a public key can only check")

    def check(self, purpose: str, body: str, seal: str) -> bool:
        """Return whether the signature belongs to this text and purpose."""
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
        """The half of the key that may be handed out."""
        return PublicKey(self.raw)

    def seal(self, purpose: str, body: str) -> str:
        """Return the signature of a text."""
        return self._private.sign(_message(purpose, body)).hex()


class HybridPublicKey:
    """Ed25519 and ML-DSA-65 together. A seal counts only if both signatures do."""

    def __init__(self, classical: PublicKey, post_quantum: bytes) -> None:
        from security_hub.clearance.post_quantum import check_public_key

        check_public_key(post_quantum)
        self._classical = classical
        self._post_quantum = post_quantum

    def seal(self, purpose: str, body: str) -> str:
        """Always fail: creating a seal needs the private key."""
        raise ValueError("a public key can only check")

    def check(self, purpose: str, body: str, seal: str) -> bool:
        """Return whether both signatures are valid."""
        from security_hub.clearance.post_quantum import verify

        first, _, second = seal.partition("+")
        return (
            second == second.lower()
            and self._classical.check(purpose, body, first)
            and verify(self._post_quantum, _message(purpose, body), second)
        )


class HybridPrivateKey(HybridPublicKey):
    """The private half of a hybrid key. Keep it at the issuer."""

    def __init__(self) -> None:
        from security_hub.clearance.post_quantum import new_key

        self._first, self._second = PrivateKey(), new_key()
        super().__init__(
            self._first.public, self._second.public_key().public_bytes_raw()
        )

    @property
    def public(self) -> HybridPublicKey:
        """The half of the key that may be handed out."""
        return HybridPublicKey(self._first.public, self._post_quantum)

    def seal(self, purpose: str, body: str) -> str:
        """Return both signatures, joined with ``+``."""
        from security_hub.clearance.post_quantum import sign

        second = sign(self._second, _message(purpose, body))
        return f"{self._first.seal(purpose, body)}+{second}"


class KeyRing:
    """Several named keys, so that a key can be replaced without an interruption.

    First add the new public key at every service, then make it ``current`` at the
    issuer. Remove the old one when the last grant that it sealed has expired.
    """

    def __init__(self, keys: Mapping[str, Key], current: str) -> None:
        if current not in keys:
            raise ValueError("the current key is not in the ring")
        if not all(is_name(name) and "~" not in name and "." not in name for name in keys):
            raise ValueError("a key name must not contain '~' or '.'")
        self._keys = dict(keys)
        self._current = current

    def seal(self, purpose: str, body: str) -> str:
        """Seal with the current key and add its name."""
        return f"{self._current}~{self._keys[self._current].seal(purpose, body)}"

    def check(self, purpose: str, body: str, seal: str) -> bool:
        """Check with the key that the seal names. An unknown name is refused."""
        name, _, rest = seal.partition("~")
        return name in self._keys and self._keys[name].check(purpose, body, rest)


def _message(purpose: str, body: str) -> bytes:
    """Return the exact bytes that are sealed."""
    # The purpose keeps a seal for one kind of text from being used for another
    return f"{purpose}\0{body}".encode()
