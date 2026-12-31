#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Shared data models for events, intents, plans, and decisions.

These classes have no behavior. The agents exchange them, so that every agent speaks of the
same things. Two rules are built into the defaults: an identity is not verified unless a
credential was checked, and a plan can never be executed without a person.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Mapping

from security_hub.checks import is_name, is_number, require_name


class DecisionOutcome(str, Enum):
    """The two possible answers to an authorization request."""

    ALLOW = "allow"
    DENY = "deny"


class IntentScope(str, Enum):
    """Whether a task concerns one network function or the whole network."""

    LOCAL_NF = "local_nf"
    NETWORK_WIDE = "network_wide"


class DeadlineClass(str, Enum):
    """How soon the result of a task is needed."""

    SHORT = "short"
    EXTENDED = "extended"


class ComputeClass(str, Enum):
    """Whether the network function has enough computing power for a task."""

    SUFFICIENT = "sufficient"
    CONSTRAINED = "constrained"


# TODO: P3 - Take identities from a managed identity provider (Q7).
@dataclass(frozen=True)
class Principal:
    """An identity. It is unverified unless ``from_credential`` created it.

    ``from_credential`` has two callers: ``GrantAuthority.verify``, and the gate of the AI
    domain after it has checked an agent's signature. The second one gives no rights.
    """

    identity: str
    issuer: str
    capabilities: frozenset[str]
    targets: frozenset[str]
    verified: bool = field(default=False, init=False)

    @classmethod
    def from_credential(
        cls,
        identity: str,
        issuer: str,
        capabilities: frozenset[str],
        targets: frozenset[str],
    ) -> Principal:
        """Create a verified identity. Call it only after checking a credential."""
        principal = cls(identity, issuer, capabilities, targets)
        object.__setattr__(principal, "verified", True)
        return principal

    def __post_init__(self) -> None:
        require_name(self.identity, "principal identity")
        require_name(self.issuer, "principal issuer")
        if not all(
            isinstance(items, (set, frozenset))
            for items in (self.capabilities, self.targets)
        ):
            raise ValueError("principal capabilities and targets must be sets of names")
        if not all(is_name(item) for item in self.capabilities | self.targets):
            raise ValueError("principal capabilities and targets must be non-empty strings")


@dataclass(frozen=True)
class AuthorizationDecision:
    """The answer to a request, with its reason and policy version."""

    outcome: DecisionOutcome
    reason: str
    policy_version: str


@dataclass(frozen=True)
class Intent:
    """A task that someone wants an AI agent to do."""

    intent_id: str
    capability: str
    scope: IntentScope
    deadline: DeadlineClass
    requires_current_nf_context: bool
    compute: ComputeClass
    target: str

    def __post_init__(self) -> None:
        require_name(self.intent_id, "intent id")
        require_name(self.capability, "capability")
        require_name(self.target, "target")


@dataclass(frozen=True)
class Placement:
    """Where a task should run, and why."""

    host: str
    reason: str


@dataclass(frozen=True)
class AgentPlan:
    """A proposal for a person to review. The defaults keep it from being executed.

    ``steps`` only read data. ``InvestigationAgent`` carries them out.
    """

    intent_id: str
    placement: Placement
    recommendation: str
    steps: tuple[str, ...] = ()
    human_approval_required: bool = True
    executable: bool = False


@dataclass(frozen=True)
class NetworkEvent:
    """Telemetry that one network function reported at one time."""

    event_id: str
    occurred_at: datetime
    nf_id: str
    metrics: Mapping[str, float]

    def __post_init__(self) -> None:
        require_name(self.event_id, "event_id")
        require_name(self.nf_id, "nf_id")
        if self.occurred_at.tzinfo is None or self.occurred_at.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        if not self.metrics:
            raise ValueError("metrics must not be empty")
        for name, value in self.metrics.items():
            if not is_name(name) or not is_number(value):
                raise ValueError("metric names must be non-empty and values finite numbers")
            if value < 0:
                raise ValueError(f"metric {name!r} must not be negative")


@dataclass(frozen=True)
class AnomalyAssessment:
    """The result of scoring one event. ``metric`` is the one furthest from normal."""

    event_id: str
    nf_id: str
    occurred_at: float  # Seconds since 1970
    metric: str
    anomaly: bool
    score: float
    threshold: float
    model_version: str
    reason: str


@dataclass(frozen=True)
class NetworkSignal:
    """A summary of the network functions that look unusual at the same time."""

    anomalous_nfs: tuple[str, ...]
    recommendation: str


@dataclass(frozen=True)
class ServiceRequest:
    """A read-only request for data from a network function."""

    capability: str
    target: str
    parameters: Mapping[str, str]
    read_only: bool = True
