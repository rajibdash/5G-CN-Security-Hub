#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Deterministic access policy over identity, posture, trust, risk, and slice.

One pure function decides: the same input always gives the same answer, and nothing is read
from the network or a clock. That makes each decision easy to test and to explain later.
Collecting the input safely is the task of the callers, ``quarantine.py`` and
``hub/service.py``.
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from enum import Enum
from pathlib import Path

from security_hub.checks import is_name, is_number, require_name
from security_hub.files import read_json_object


class AccessOutcome(str, Enum):
    """Full access, access to the quarantine slice only, or no access."""

    ALLOW = "allow"
    QUARANTINE = "quarantine"
    DENY = "deny"


@dataclass(frozen=True)
class AccessContext:
    """Verified inputs. The caller must establish them; this module does not."""

    device_id: str
    requested_slice: str
    allowed_slices: frozenset[str]
    identity_verified: bool
    attestation_verified: bool
    trust_score: float
    risk_score: float
    evidence_age_s: float
    # The stricter value unless a caller states otherwise; anything but False counts
    runs_agents: bool = True


@dataclass(frozen=True)
class AccessDecision:
    """The answer to an access request, with its reason and policy version."""

    outcome: AccessOutcome
    reason: str
    policy_version: str


@dataclass(frozen=True)
class AccessPolicy:
    """Lab defaults, not agreed values: an operator has to choose its own.

    Below ``deny_below_trust`` a device is refused. From there up to
    ``production_trust`` it stays in quarantine. A device that runs AI agents needs
    ``production_trust_with_agents``, because each of its agents can act on the
    network by itself.
    """

    deny_below_trust: float = 0.72
    production_trust: float = 0.90
    production_trust_with_agents: float = 0.95
    maximum_risk: float = 0.30
    maximum_evidence_age_s: float = 30.0
    version: str = "lab-access-policy-v2"

    def __post_init__(self) -> None:
        if not (
            _fraction(self.deny_below_trust)
            and _fraction(self.production_trust)
            and _fraction(self.production_trust_with_agents)
            and 0 < self.deny_below_trust <= self.production_trust
            <= self.production_trust_with_agents
        ):
            raise ValueError(
                "trust limits must satisfy 0 < deny <= production <= with agents <= 1"
            )
        if not _fraction(self.maximum_risk):
            raise ValueError("maximum_risk must be between 0 and 1")
        if not is_number(self.maximum_evidence_age_s) or self.maximum_evidence_age_s <= 0:
            raise ValueError("maximum_evidence_age_s must be positive")
        require_name(self.version, "policy version")

    @classmethod
    def load(cls, path: str | Path) -> AccessPolicy:
        """Read an operator's policy file. Every setting must be stated."""
        values = read_json_object(path)
        expected = {field.name for field in fields(cls)}
        if set(values) != expected:
            wrong = ", ".join(sorted(set(values) ^ expected))
            raise ValueError(f"{path}: missing or unknown settings: {wrong}")
        try:
            return cls(**values)
        except ValueError as error:
            raise ValueError(f"{path}: {error}") from error

    def evaluate(self, context: AccessContext) -> AccessDecision:
        """Decide from the verified inputs.

        Problems with identity, slice, or very low trust deny access. Weaker evidence
        means quarantine, where a device can try again.
        """
        deny, quarantine = AccessOutcome.DENY, AccessOutcome.QUARANTINE
        # Anything that is not a clear pass is denied or quarantined
        if not (_fraction(context.trust_score) and _fraction(context.risk_score)):
            return self._decide(deny, "invalid_score")
        if context.identity_verified is not True:
            return self._decide(deny, "identity_not_verified")
        if (
            not isinstance(context.allowed_slices, (set, frozenset))
            or not is_name(context.requested_slice)
            or context.requested_slice not in context.allowed_slices
        ):
            return self._decide(deny, "slice_not_allowed")
        if context.trust_score < self.deny_below_trust:
            return self._decide(deny, "trust_too_low")
        # From here on the device is known and not dangerous, but the evidence may be
        # too weak. It can try again from quarantine
        if context.attestation_verified is not True:
            return self._decide(quarantine, "attestation_not_verified")
        if (
            not is_number(context.evidence_age_s)
            or not 0 <= context.evidence_age_s <= self.maximum_evidence_age_s
        ):
            return self._decide(quarantine, "evidence_not_fresh")
        if context.risk_score > self.maximum_risk:
            return self._decide(quarantine, "risk_too_high")
        if context.trust_score < self.production_trust:
            return self._decide(quarantine, "trust_below_production")
        if context.runs_agents is not False and (
            context.trust_score < self.production_trust_with_agents
        ):
            return self._decide(quarantine, "trust_below_production_with_agents")
        return self._decide(AccessOutcome.ALLOW, "policy_allow")

    def _decide(self, outcome: AccessOutcome, reason: str) -> AccessDecision:
        """Return a decision that names this policy's version."""
        return AccessDecision(outcome, reason, self.version)


def _fraction(value: object) -> bool:
    """Return whether a value is a number between 0 and 1."""
    return is_number(value) and 0 <= value <= 1
