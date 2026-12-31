#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Intent coordination agent producing non-executable plans.

An operator says what should be achieved, and this agent proposes how. The result is a text
for a person to review. Its steps only read data, and ``investigation.py`` carries them out.
"""

from security_hub.agents.identity.governance import GovernanceAgent
from security_hub.agents.analysis.placement import PlacementPolicy
from security_hub.models import (
    AgentPlan,
    AuthorizationDecision,
    DecisionOutcome,
    Intent,
    Placement,
    Principal,
)


DETECT = "anomaly.detect"
_STEPS = {
    DETECT: (
        "read telemetry of the target", "score each network function",
        "compare the network functions", "open or extend an incident",
    ),
}


class IntentCoordinatorAgent:
    """Interpret authorized intents and return plans without executing network actions."""

    def __init__(
        self, governance: GovernanceAgent, placement_policy: PlacementPolicy
    ) -> None:
        self._governance = governance
        self._placement_policy = placement_policy

    def plan(
        self, intent: Intent, principal: Principal
    ) -> tuple[AuthorizationDecision, AgentPlan | None]:
        """Return the decision and, only if it is "allow", a plan for review."""
        decision = self._governance.authorize(
            principal, intent.capability, intent.target
        )
        if decision.outcome is DecisionOutcome.DENY:
            return decision, None

        placement: Placement = self._placement_policy.select(intent)
        plan = AgentPlan(
            intent_id=intent.intent_id,
            placement=placement,
            recommendation=(
                f"Run {intent.capability} in {placement.host}; validate the result "
                "against NF procedures and operator policy before any action."
            ),
            steps=_STEPS.get(intent.capability, ()),
        )
        return decision, plan
