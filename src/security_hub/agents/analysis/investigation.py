#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Run the agents one after the other, from an intent to an incident.

An operator or another agent asks: "is something wrong with this function, or in the whole
network?" This agent does the steps that only read:

1. ``intent``: is the question allowed, and which steps does it need?
2. ``translator``: turn each step into a fixed request, and check the rights again.
3. ``telemetry``: read the events.
4. ``local_inference``: judge each network function on its own.
5. ``network_analysis``: compare the functions with each other.
6. ``incidents``: open or extend an incident for what was found.

``guardrails`` surround all of it: they check each question before and each answer after.

It stops there. What happens to an incident is decided by a person in ``hub/response``.
"""

from __future__ import annotations

from dataclasses import dataclass

from security_hub.agents.identity.guardrails import Guardrails
from security_hub.agents.analysis.incidents import Incident, IncidentAgent, Signal
from security_hub.agents.analysis.intent import DETECT, IntentCoordinatorAgent
from security_hub.agents.analysis.local_inference import LocalInferenceAgent
from security_hub.agents.analysis.network_analysis import NetworkAnalysisAgent
from security_hub.agents.analysis.telemetry import TelemetryStore
from security_hub.agents.analysis.translator import ALL, CapabilityTranslatorAgent
from security_hub.ml.features import FEATURE_NAMES
from security_hub.models import (
    AgentPlan,
    AnomalyAssessment,
    AuthorizationDecision,
    Intent,
    IntentScope,
    NetworkSignal,
    Principal,
)


@dataclass(frozen=True)
class Investigation:
    """What was asked, read, and found.

    ``not_read`` names functions that the asking identity may not read. ``without_data`` names
    functions with no usable telemetry. For both, "nothing found" would be wrong.
    """

    decision: AuthorizationDecision
    plan: AgentPlan | None = None
    assessments: tuple[AnomalyAssessment, ...] = ()
    signal: NetworkSignal | None = None
    incidents: tuple[Incident, ...] = ()
    not_read: tuple[str, ...] = ()
    without_data: tuple[str, ...] = ()


class InvestigationAgent:
    """Carry out the reading steps of a plan with the rights of the one who asks."""

    def __init__(
        self,
        coordinator: IntentCoordinatorAgent,
        translator: CapabilityTranslatorAgent,
        store: TelemetryStore,
        inference: LocalInferenceAgent,
        incidents: IncidentAgent,
        guardrails: Guardrails,
    ) -> None:
        self._coordinator, self._translator = coordinator, translator
        self._store, self._inference, self._incidents = store, inference, incidents
        self._analysis, self._guardrails = NetworkAnalysisAgent(), guardrails

    def investigate(
        self, intent: Intent, principal: Principal, window: str = "15m"
    ) -> Investigation:
        """Answer one intent. A refused intent reads nothing."""
        if intent.capability != DETECT:
            raise ValueError(f"only the capability {DETECT} can be investigated")
        self._guardrails.before(principal, {
            "intent_id": intent.intent_id, "target": intent.target, "window": window,
        })
        decision, plan = self._coordinator.plan(intent, principal)
        if plan is None:
            self._guardrails.refused(principal, decision.reason)
            return Investigation(decision)

        local = intent.scope is IntentScope.LOCAL_NF
        targets = {intent.target} if local else self._store.functions()
        assessments: list[AnomalyAssessment] = []
        not_read, without_data = [], []
        for target in sorted(targets):
            try:
                # The rights are checked for each function, not only for the question
                request = self._translator.translate(
                    principal, "telemetry.query", target, {"metric": ALL, "window": window}
                )
            except PermissionError:
                not_read.append(target)
                if local:  # For the whole network, a function out of reach is no offense
                    self._guardrails.refused(principal, "telemetry_not_granted")
                continue
            # An event without all metrics cannot be judged, and must not look normal
            usable = [
                event for event in self._store.read(request)
                if set(FEATURE_NAMES) <= set(event.metrics)
            ]
            if not usable:
                without_data.append(target)
            assessments += [self._inference.assess(event) for event in usable]

        found: dict[str, Incident] = {}
        for assessment in assessments:
            sign = Signal.from_assessment(assessment)
            incident = self._incidents.add(sign) if sign else None
            if incident:
                found[incident.incident_id] = incident
        result = Investigation(
            decision, plan, tuple(assessments), self._analysis.analyze(assessments),
            tuple(found.values()), tuple(not_read), tuple(without_data),
        )
        self._guardrails.after(principal, result)
        return result
