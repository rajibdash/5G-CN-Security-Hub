#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Short-lived, narrowing, revocable agent grants for lab use.

An AI agent acts by itself, so it must not hold a lasting password. It gets a grant instead:
a sealed text that names the agent, one service, what it may do, on which targets, and until
when. An agent can pass on a part of its grant to another agent, but never more than it has.

The path of a grant: ``issue`` or ``delegate`` -> the agent carries it -> ``verify`` at the
service -> ``GovernanceAgent.authorize``. ``revoke`` ends it early, with all grants derived
from it.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections.abc import Callable, Iterable

from security_hub.checks import is_name, is_number, require_name
from security_hub.keys import Key, SharedKey
from security_hub.models import Principal

from .revocations import MemoryRevocations, Revocations

_CLAIMS = {
    "id", "issuer", "subject", "audience", "capabilities", "targets",
    "issued_at", "expires_at", "ancestors",
}
MAXIMUM_DEPTH = 5
_PURPOSE = "security-hub-grant-v1"


class GrantError(ValueError):
    """The grant is malformed, forged, expired, revoked, or not for this service."""


class GrantDeadlineError(GrantError):
    """An authentic grant without a usable deadline: none, a past one, or one too far
    away. Its holder must be cleared again, not just refused.
    """


# TODO: N7 - Take the keys from a managed issuer (Q7).
# TODO: N8 - Carry one session across agent protocols (Q7).
class GrantAuthority:
    """Issue and verify grants.

    With a ``PrivateKey`` at the issuer and a ``PublicKey`` at each service, a
    service can verify a grant but not create one. With shared key bytes, anyone
    who can verify can also issue.
    """

    def __init__(
        self,
        issuer: str,
        key: bytes | Key,
        *,
        maximum_lifetime_s: int = 300,
        clock: Callable[[], float] = time.time,
        revocations: Revocations | None = None,
    ) -> None:
        require_name(issuer, "issuer")
        # The issuer and every service that checks its grants need the same value:
        # a grant that lasts longer than a service allows sends the device back
        if not is_number(maximum_lifetime_s) or maximum_lifetime_s <= 0:
            raise ValueError("maximum_lifetime_s must be positive")
        self._issuer = issuer
        self._key = SharedKey(key) if isinstance(key, bytes) else key
        self._maximum_lifetime_s = maximum_lifetime_s
        self._clock = clock
        self._latest = 0.0
        self._clock_lock = threading.Lock()
        self._revocations = revocations or MemoryRevocations()

    def _now(self) -> float:
        """The time, which never runs backwards.

        Otherwise an expired grant, or a revocation that was already dropped with
        its expired grant, could become valid again.
        """
        now = self._clock()
        if not is_number(now):
            raise GrantError("the clock does not give a valid time")
        with self._clock_lock:
            self._latest = max(self._latest, now)
            return self._latest

    def issue(
        self,
        *,
        subject: str,
        audience: str,
        capabilities: Iterable[str],
        targets: Iterable[str],
        lifetime_s: int = 60,
    ) -> str:
        """Create a signed grant for one agent, one service, and a short time."""
        if not is_number(lifetime_s) or not 0 < lifetime_s <= self._maximum_lifetime_s:
            raise ValueError(
                f"lifetime_s must be in 1..{self._maximum_lifetime_s}"
            )
        return self._sign(
            subject, audience, capabilities, targets, self._now() + lifetime_s, []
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
        if len(parent["ancestors"]) + 1 >= MAXIMUM_DEPTH:
            raise GrantError(f"a grant can be delegated {MAXIMUM_DEPTH - 1} times at most")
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
        return Principal.from_credential(
            identity=claims["subject"],
            issuer=claims["issuer"],
            capabilities=frozenset(claims["capabilities"]),
            targets=frozenset(claims["targets"]),
        )

    def revoke(self, grant: str) -> None:
        """Revoke a grant and everything delegated from it."""
        claims = self._authentic(grant)
        self._revocations.add(claims["id"], claims["expires_at"], self._now())

    def _claims(self, grant: str, audience: str) -> dict:
        """Return the content of a grant that this service may accept now."""
        claims = self._authentic(grant)
        if claims["issuer"] != self._issuer:
            raise GrantError("the grant has another issuer")
        if claims["audience"] != audience:
            raise GrantError("the grant is for another service")
        issued, deadline, now = claims["issued_at"], claims["expires_at"], self._now()
        if not is_number(deadline):
            raise GrantDeadlineError("the grant has no deadline")
        if not is_number(issued) or now < issued:
            raise GrantError("the grant is not valid yet")
        if now >= deadline:
            raise GrantDeadlineError("the deadline of the grant has passed")
        if deadline - issued > self._maximum_lifetime_s:
            raise GrantDeadlineError("the deadline of the grant is too far away")
        if self._revocations.contains_any({claims["id"], *claims["ancestors"]}):
            raise GrantError("the grant is revoked")
        return claims

    def _authentic(self, grant: str) -> dict:
        """Check the seal before reading the content, so that forged text is never
        interpreted.
        """
        try:
            body, seal = grant.rsplit(".", 1)
            valid = self._key.check(_PURPOSE, body, seal)
            claims = json.loads(bytes.fromhex(body)) if valid else None
        except (AttributeError, ValueError):
            claims = None
        if not isinstance(claims, dict):
            raise GrantError("the grant is not authentic")
        if set(claims) == _CLAIMS - {"expires_at"}:
            # Sealed by the issuer, but without a deadline: never accepted
            raise GrantDeadlineError("the grant has no deadline")
        if set(claims) != _CLAIMS:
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
        """Build and seal a grant.

        ``ancestors`` lists the grants it was derived from, so that revoking any one of
        them stops it too.
        """
        require_name(subject, "subject")
        require_name(audience, "audience")
        claims = {
            "id": secrets.token_hex(16),
            "issuer": self._issuer,
            "subject": subject,
            "audience": audience,
            "capabilities": _texts(capabilities),
            "targets": _texts(targets),
            "issued_at": self._now(),
            "expires_at": expires_at,
            "ancestors": ancestors,
        }
        body = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode().hex()
        return f"{body}.{self._key.seal(_PURPOSE, body)}"


def _texts(values: Iterable[str]) -> list[str]:
    """Return sorted names without duplicates.

    One string is refused, because it would be read as a list of letters.
    """
    if isinstance(values, str):
        raise ValueError("expected a collection of names, not one string")
    result = set(values)
    if not result or not all(is_name(value) for value in result):
        raise ValueError("at least one valid name is required")
    return sorted(result)
