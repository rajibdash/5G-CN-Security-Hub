#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Short-lived, narrowing, revocable agent grants for lab use.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
from collections.abc import Callable, Iterable

from security_hub.models import Principal

_CLAIMS = {
    "id", "issuer", "subject", "audience", "capabilities", "targets",
    "issued_at", "expires_at", "ancestors",
}


class GrantError(ValueError):
    """The grant is malformed, forged, expired, revoked, or not for this service."""


# TODO: N7 - Sign with asymmetric keys from a managed issuer (Q7).
# TODO: N8 - Share revocations between processes, and add agent discovery and
# sessions across protocols (Q7).
class GrantAuthority:
    """Issue and verify grants with one shared key.

    Anyone who can verify can also issue, because the key is symmetric. A real
    deployment needs asymmetric keys, managed identities, and shared revocation.
    """

    def __init__(
        self,
        issuer: str,
        key: bytes,
        *,
        maximum_lifetime_s: int = 300,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not issuer.strip():
            raise ValueError("issuer must be non-empty")
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("the grant key must contain at least 32 bytes")
        if maximum_lifetime_s <= 0:
            raise ValueError("maximum_lifetime_s must be positive")
        self._issuer = issuer
        self._key = key
        self._maximum_lifetime_s = maximum_lifetime_s
        self._clock = clock
        self._revoked: dict[str, float] = {}
        self._lock = threading.Lock()

    def issue(
        self,
        *,
        subject: str,
        audience: str,
        capabilities: Iterable[str],
        targets: Iterable[str],
        lifetime_s: int = 60,
    ) -> str:
        if not 0 < lifetime_s <= self._maximum_lifetime_s:
            raise ValueError(
                f"lifetime_s must be in 1..{self._maximum_lifetime_s}"
            )
        return self._sign(
            subject, audience, capabilities, targets, self._clock() + lifetime_s, []
        )

    def delegate(
        self,
        grant: str,
        *,
        subject: str,
        audience: str,
        capabilities: Iterable[str],
        targets: Iterable[str],
    ) -> str:
        """Derive a grant that is no broader and lasts no longer than its parent."""
        parent = self._claims(grant, audience)
        capabilities, targets = _texts(capabilities), _texts(targets)
        if not (
            set(capabilities) <= set(parent["capabilities"])
            and set(targets) <= set(parent["targets"])
        ):
            raise GrantError("a delegated grant cannot be broader than its parent")
        return self._sign(
            subject,
            audience,
            capabilities,
            targets,
            parent["expires_at"],
            [*parent["ancestors"], parent["id"]],
        )

    def verify(self, grant: str, audience: str) -> Principal:
        """Return a verified principal for GovernanceAgent, or raise GrantError."""
        claims = self._claims(grant, audience)
        return Principal(
            identity=claims["subject"],
            issuer=claims["issuer"],
            verified=True,
            capabilities=frozenset(claims["capabilities"]),
            targets=frozenset(claims["targets"]),
        )

    def revoke(self, grant: str) -> None:
        """Revoke a grant and everything delegated from it."""
        claims = self._authentic(grant)
        now = self._clock()
        # An expired grant is refused anyway, so its entry is no longer needed
        with self._lock:
            current = {k: end for k, end in self._revoked.items() if end > now}
            self._revoked = {**current, claims["id"]: claims["expires_at"]}

    def _claims(self, grant: str, audience: str) -> dict:
        claims = self._authentic(grant)
        if claims["issuer"] != self._issuer:
            raise GrantError("the grant has another issuer")
        if claims["audience"] != audience:
            raise GrantError("the grant is for another service")
        if not claims["issued_at"] <= self._clock() < claims["expires_at"]:
            raise GrantError("the grant is not valid at this time")
        if self._revoked.keys() & {claims["id"], *claims["ancestors"]}:
            raise GrantError("the grant is revoked")
        return claims

    def _authentic(self, grant: str) -> dict:
        try:
            body, mac = grant.rsplit(".", 1)
            valid = hmac.compare_digest(mac.encode(), self._mac(body).encode())
            claims = json.loads(bytes.fromhex(body)) if valid else None
        except (AttributeError, ValueError):
            claims = None
        if not isinstance(claims, dict) or set(claims) != _CLAIMS:
            raise GrantError("the grant is not authentic")
        return claims

    def _sign(
        self,
        subject: str,
        audience: str,
        capabilities: Iterable[str],
        targets: Iterable[str],
        expires_at: float,
        ancestors: list[str],
    ) -> str:
        if not subject.strip() or not audience.strip():
            raise ValueError("subject and audience must be non-empty")
        claims = {
            "id": secrets.token_hex(16),
            "issuer": self._issuer,
            "subject": subject,
            "audience": audience,
            "capabilities": _texts(capabilities),
            "targets": _texts(targets),
            "issued_at": self._clock(),
            "expires_at": expires_at,
            "ancestors": ancestors,
        }
        body = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode().hex()
        return f"{body}.{self._mac(body)}"

    def _mac(self, body: str) -> str:
        return hmac.new(
            self._key, b"security-hub-grant-v1" + body.encode(), hashlib.sha256
        ).hexdigest()


def _texts(values: Iterable[str]) -> list[str]:
    if isinstance(values, str):
        raise ValueError("expected a collection of names, not one string")
    result = sorted(set(values))
    if not result or any(not value.strip() for value in result):
        raise ValueError("at least one non-empty name is required")
    return result
