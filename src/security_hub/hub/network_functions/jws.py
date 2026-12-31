#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Signed web tokens (JWS) in the form that TS 33.210 clause 6.3.3 requires.

The access tokens of the core are signed web tokens. Known attacks on such tokens use the
freedom of the format: a token that asks for no signature, one that brings its own key, or
one that has the public key used as a shared secret. Here the receiver's key fixes the
algorithm, and the header cannot change it.

This module knows nothing about 5G. ``sba.py`` checks what the claims mean.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping
from typing import Any, Protocol

from security_hub.checks import require_name
from security_hub.files import parse_json

MAXIMUM_LENGTH = 16_384


class JwsError(ValueError):
    """The text is not a valid token, or its signature is wrong."""


class VerifyKey(Protocol):
    """A key that can check a signature. It is bound to one algorithm."""

    alg: str
    kid: str

    def check(self, message: bytes, signature: bytes) -> bool:
        """Return whether the signature belongs to the message."""
        ...


class SignKey(VerifyKey, Protocol):
    """A key that can also sign."""

    def sign(self, message: bytes) -> bytes:
        """Return the signature of the message."""
        ...


class HmacKey:
    """HS256 with a key that two parties share. TS 33.501 allows it and advises against it.

    Whoever can check a token with it can also create one.
    """

    alg = "HS256"

    def __init__(self, secret: bytes, kid: str) -> None:
        if len(secret) < 32:
            raise ValueError("a shared key must contain at least 32 bytes")
        self._secret, self.kid = secret, require_name(kid, "kid")

    def sign(self, message: bytes) -> bytes:
        """Return the keyed hash."""
        return hmac.new(self._secret, message, hashlib.sha256).digest()

    def check(self, message: bytes, signature: bytes) -> bool:
        """Compare in constant time."""
        return hmac.compare_digest(self.sign(message), signature)


class Es256PublicKey:
    """ES256: ECDSA with P-256 and SHA-256. It checks signatures and cannot create them."""

    alg = "ES256"

    def __init__(self, key: Any, kid: str) -> None:
        # Imported here, so that the package works without the optional extra
        from cryptography.hazmat.primitives.asymmetric import ec

        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise ValueError("ES256 needs a P-256 key")
        self._public, self.kid = key, require_name(kid, "kid")

    @classmethod
    def from_pem(cls, pem: bytes, kid: str) -> Es256PublicKey:
        """Read a public key."""
        from cryptography.hazmat.primitives import serialization

        return cls(serialization.load_pem_public_key(pem), kid)

    def check(self, message: bytes, signature: bytes) -> bool:
        """Return whether the signature belongs to the message."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils

        if len(signature) != 64:  # JWS has both numbers side by side, not in ASN.1
            return False
        first, second = (int.from_bytes(part, "big") for part in (signature[:32], signature[32:]))
        try:
            self._public.verify(
                utils.encode_dss_signature(first, second), message, ec.ECDSA(hashes.SHA256())
            )
        except InvalidSignature:
            return False
        return True


class Es256Key(Es256PublicKey):
    """The private half. Keep it at the NRF, or at the function that proves its identity."""

    def __init__(self, private_pem: bytes, kid: str) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        key = serialization.load_pem_private_key(private_pem, None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("ES256 needs a P-256 key")
        super().__init__(key.public_key(), kid)
        self._private = key

    @property
    def public(self) -> Es256PublicKey:
        """The half that may be handed out."""
        return Es256PublicKey(self._public, self.kid)

    def sign(self, message: bytes) -> bytes:
        """Return the signature as two numbers of 32 bytes."""
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils

        signature = self._private.sign(message, ec.ECDSA(hashes.SHA256()))
        return b"".join(
            number.to_bytes(32, "big") for number in utils.decode_dss_signature(signature)
        )


def sign(claims: Mapping[str, object], key: SignKey, **header: object) -> str:
    """Return a signed token. ``header`` adds parameters such as ``x5c``."""
    head = {"alg": key.alg, "typ": "JWT", "kid": key.kid, **header}
    message = f"{_encode_json(head)}.{_encode_json(claims)}"
    return f"{message}.{encode(key.sign(message.encode()))}"


def read(text: object) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return the header and the claims WITHOUT checking the signature.

    Use them only to find the right key or to refuse, never to allow.
    """
    head, claims, _ = _parts(text)
    result = _decode_json(head), _decode_json(claims)
    # An embedded key would let the sender choose what the signature is checked with, and
    # an unknown critical parameter must not be ignored (RFC 7515 clause 4.1.11)
    if {"jwk", "crit"} & set(result[0]):
        raise JwsError("the header has a parameter that is not allowed")
    return result


def verify(text: object, keys: Mapping[str, VerifyKey]) -> dict[str, Any]:
    """Return the claims if the key that ``kid`` names has signed them.

    The key decides the algorithm, not the token. So a token cannot ask for ``none``,
    and a public key is never used as a shared one.
    """
    head, claims = read(text)
    kid = head.get("kid")
    key = keys.get(kid) if isinstance(kid, str) else None
    if key is None or head.get("alg") != key.alg:
        raise JwsError("unknown key, or another algorithm than the key has")
    check(text, key)
    return claims


def check(text: object, key: VerifyKey) -> None:
    """Raise JwsError unless this key has signed the text."""
    head, claims, signature = _parts(text)
    if not key.check(f"{head}.{claims}".encode(), decode(signature)):
        raise JwsError("the signature is wrong")


def encode(value: bytes) -> str:
    """Return base64url without padding."""
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def decode(text: str) -> bytes:
    """Read base64url without padding. Each value has only one valid spelling."""
    try:
        value = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise JwsError("not valid base64url") from None
    if encode(value) != text:
        raise JwsError("not valid base64url")
    return value


def _parts(text: object) -> tuple[str, str, str]:
    """Split a token into its three parts."""
    if not isinstance(text, str) or len(text) > MAXIMUM_LENGTH or text.count(".") != 2:
        raise JwsError("not a signed token")
    head, claims, signature = text.split(".")
    return head, claims, signature


def _encode_json(value: Mapping[str, object]) -> str:
    """Return an object as compact JSON in base64url."""
    return encode(json.dumps(value, separators=(",", ":"), allow_nan=False).encode())


def _decode_json(text: str) -> dict[str, Any]:
    """Read a JSON object. A repeated name is refused."""
    try:
        value = parse_json(decode(text).decode())
    except ValueError:
        raise JwsError("not a JSON object") from None
    if not isinstance(value, dict):
        raise JwsError("not a JSON object")
    return value
