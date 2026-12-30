#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Signed attestation results, so that the Hub does not trust a caller's flag.

A device that is compromised would simply claim to be healthy. So another party, the
verifier, signs what it measured, and the Hub checks that signature. The nonce comes from
``quarantine.py`` and is new for each attempt, so an old good result cannot be sent again.

``AttestationService`` stands for the verifier, ``AttestationPolicy`` for the Hub's side.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Collection

from security_hub.checks import is_number, require_name
from security_hub.files import parse_json
from security_hub.keys import Key

_PURPOSE = "security-hub-attestation-v1"
_CLAIMS = {"verifier", "device_id", "nonce", "measurement", "issued_at"}


class AttestationError(ValueError):
    """The result is forged, for another device or nonce, or not acceptable."""


class AttestationService:
    """Lab stand-in for the service that checks a device's hardware evidence.

    It signs whatever measurement it is given. A real one would first verify a
    quote from the device's root of trust, whose format is not chosen yet (Q3).
    """

    def __init__(
        self, name: str, key: Key, clock: Callable[[], float] = time.time
    ) -> None:
        self._name = require_name(name, "verifier name")
        self._key = key
        self._clock = clock

    def attest(self, device_id: str, nonce: str, measurement: str) -> str:
        """Sign what was measured on a device.

        The nonce ties the result to one request, so an old result cannot be used again.
        """
        claims = {
            "verifier": self._name,
            "device_id": require_name(device_id, "device_id"),
            "nonce": require_name(nonce, "nonce"),
            "measurement": require_name(measurement, "measurement"),
            "issued_at": self._clock(),
        }
        body = json.dumps(claims, sort_keys=True, allow_nan=False).encode().hex()
        return f"{body}.{self._key.seal(_PURPOSE, body)}"


class AttestationPolicy:
    """Which verifier the Hub trusts, and which device software it accepts."""

    def __init__(
        self,
        verifier: str,
        key: Key,
        accepted_measurements: Collection[str],
        clock: Callable[[], float] = time.time,
    ) -> None:
        if isinstance(accepted_measurements, str) or not accepted_measurements:
            raise ValueError("at least one accepted measurement is required")
        self._verifier = require_name(verifier, "verifier name")
        self._key = key
        self._accepted = frozenset(
            require_name(value, "measurement") for value in accepted_measurements
        )
        self._clock = clock

    def age(self, result: str, device_id: str, nonce: str) -> float:
        """Return the age of a valid result in seconds, or raise AttestationError."""
        try:
            body, seal = result.rsplit(".", 1)
            valid = self._key.check(_PURPOSE, body, seal)
            claims = parse_json(bytes.fromhex(body).decode()) if valid else None
        except (AttributeError, ValueError):
            claims = None
        if not isinstance(claims, dict) or set(claims) != _CLAIMS:
            raise AttestationError("attestation_not_authentic")
        if claims["verifier"] != self._verifier:
            raise AttestationError("attestation_from_another_verifier")
        if (claims["device_id"], claims["nonce"]) != (device_id, nonce):
            raise AttestationError("attestation_for_another_request")
        if claims["measurement"] not in self._accepted:
            raise AttestationError("device_software_not_accepted")
        now = self._clock()
        if not is_number(claims["issued_at"]) or not is_number(now):
            raise AttestationError("attestation_time_not_valid")
        return now - claims["issued_at"]
