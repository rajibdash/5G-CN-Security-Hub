#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Translate approved capabilities to read-only telemetry requests.

An agent may ask for a capability, but never write a request itself. This module holds the
short list of requests that exist. All of them only read.
"""

import re
from collections.abc import Mapping

from security_hub.agents.identity.governance import GovernanceAgent
from security_hub.ml.features import FEATURE_NAMES
from security_hub.models import DecisionOutcome, Principal, ServiceRequest

ALL = "all"
_WINDOW = re.compile(r"([1-9][0-9]{0,4})([smh])", re.ASCII)
_LONGEST_WINDOW_S = 86_400


def window_seconds(text: str) -> int:
    """Read a time window such as ``30s``, ``5m``, or ``2h``, up to one day."""
    match = _WINDOW.fullmatch(text)
    seconds = int(match[1]) * {"s": 1, "m": 60, "h": 3600}[match[2]] if match else 0
    if not 0 < seconds <= _LONGEST_WINDOW_S:
        raise ValueError("window must be 1s to 24h, for example 5m")
    return seconds


class CapabilityTranslatorAgent:
    """Translate approved capabilities to fixed, read-only telemetry request shapes."""

    _CAPABILITIES = {
        "telemetry.query": (
            "telemetry.read",
            frozenset({"metric", "window"}),
        ),
    }

    def __init__(self, governance: GovernanceAgent) -> None:
        self._governance = governance

    def translate(
        self,
        principal: Principal,
        capability: str,
        target: str,
        parameters: Mapping[str, str],
    ) -> ServiceRequest:
        """Return a read-only request if the capability, target, and parameters are all
        allowed.
        """
        capability_spec = self._CAPABILITIES.get(capability)
        if capability_spec is None:
            raise ValueError("capability is not registered")
        required_grant, allowed_parameters = capability_spec
        if not isinstance(target, str) or not target.strip():
            raise ValueError("target must be non-empty")
        decision = self._governance.authorize(principal, required_grant, target)
        if decision.outcome is DecisionOutcome.DENY:
            raise PermissionError(decision.reason)
        if not isinstance(parameters, Mapping) or set(parameters) != allowed_parameters:
            raise ValueError("parameters do not match the registered read-only schema")
        if any(not isinstance(value, str) or not value.strip() for value in parameters.values()):
            raise ValueError("parameter values must be non-empty strings")
        if parameters["metric"] not in (ALL, *FEATURE_NAMES):
            raise ValueError("metric is not one of the known metrics")
        window_seconds(parameters["window"])
        return ServiceRequest(capability, target, dict(parameters), read_only=True)
