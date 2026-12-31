#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab demo of the agents, from telemetry to the decision of a person.

One AMF tries services that it may not use. Two sources notice it, the agents propose an
isolation, and an operator decides. All data is synthetic.
"""

import secrets
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from security_hub.agents import (
    CapabilityTranslatorAgent,
    GovernanceAgent,
    GrantAuthority,
    GuardrailError,
    Guardrails,
    IncidentAgent,
    IntentCoordinatorAgent,
    InvestigationAgent,
    LocalInferenceAgent,
    PlacementPolicy,
    TelemetryStore,
)
from security_hub.agents.analysis.incidents import Action, Incident
from security_hub.hub import AuditLog, LabNrf, NfIdentity, NfProfile, NfTrustController
from security_hub.hub.network_functions import jws
from security_hub.hub.network_functions.sba import SbaError
from security_hub.hub.network_functions.sba_proxy import SignalingReport
from security_hub.hub.response.desk import AUDIENCE, IncidentDesk
from security_hub.hub.response.signals import SignalingSigns
from security_hub.ml.detector import RobustBaselineDetector
from security_hub.ml.slow_attempts import SlowAttemptDetector
from security_hub.models import (
    ComputeClass,
    DeadlineClass,
    Intent,
    IntentScope,
    NetworkEvent,
)

AMF = NfIdentity("00000001-0000-4000-8000-000000000000", "AMF", "001-01")
SPARE = NfIdentity("00000002-0000-4000-8000-000000000000", "AMF", "001-01")
NRF = NfIdentity("00000003-0000-4000-8000-000000000000", "NRF", "001-01")
NORMAL = {
    "request_rate_per_s": 20.0, "error_rate": 0.001, "latency_ms": 30.0,
    "auth_failures_per_min": 1.0, "resource_utilization": 0.4, "unique_peers_per_min": 8.0,
}


def show(incident: Incident) -> None:
    """Print what an operator would see."""
    print(f"  {incident.incident_id}, priority {incident.priority.value}: "
          f"{incident.proposal.action.value} ({incident.proposal.reason})")


def main() -> None:
    """Run an attack through the agents and let an operator decide."""
    key = secrets.token_bytes(32)
    with tempfile.TemporaryDirectory() as directory:
        audit = AuditLog(Path(directory) / "audit.jsonl", key)
        slices = frozenset({"1"})
        nrf = LabNrf(
            NRF, jws.HmacKey(key, "nrf"), audit, [NfProfile(who, slices) for who in (AMF, SPARE)]
        )
        nrf.register(AMF)
        nrf.register(SPARE)

        # What the agents may do, and what only a person may do
        grants = GrantAuthority("lab-issuer", key)
        reading = GovernanceAgent({"lab-issuer"}, {"anomaly.detect", "telemetry.read"})
        deciding = GovernanceAgent({"lab-issuer"}, {"incident.isolate_function"})
        guardrails = Guardrails(lambda who, what: audit.append(
            event="agent_guardrail", subject=who, target="agents", outcome="recorded",
            reason=what, policy_version="lab-guardrails-v1",
        ))
        incidents, store = IncidentAgent(notify=show), TelemetryStore()
        analyst = InvestigationAgent(
            IntentCoordinatorAgent(reading, PlacementPolicy()),
            CapabilityTranslatorAgent(reading), store,
            LocalInferenceAgent(RobustBaselineDetector.fit([NORMAL] * 20)), incidents, guardrails,
        )
        desk = IncidentDesk(
            incidents, grants, deciding, audit, ["alice"],
            functions=NfTrustController(nrf, audit),
            signs=SignalingSigns({"AMF": SlowAttemptDetector(0.2, 1.0)}),
        )

        print("--- The proxy counts rare refusals: one in each window of 10 s ---")
        windows = 0
        while not incidents.incidents():
            desk.take_reports([SignalingReport(AMF, 1.0, (), refusals=1)])
            windows += 1
        print(f"  Noticed after {windows} windows. No single window was above its limit.")

        print("--- An agent looks at the telemetry of that AMF ---")
        store.add(NetworkEvent(
            "event-1", datetime.fromtimestamp(time.time(), timezone.utc), AMF.instance_id,
            NORMAL | {"auth_failures_per_min": 7.0},
        ))
        agent = grants.verify(grants.issue(
            subject="agent-7", audience="analysis",
            capabilities=["anomaly.detect", "telemetry.read"], targets=[AMF.instance_id],
        ), "analysis")
        intent = Intent(
            "intent-1", "anomaly.detect", IntentScope.LOCAL_NF, DeadlineClass.SHORT, True,
            ComputeClass.SUFFICIENT, AMF.instance_id,
        )
        analyst.investigate(intent, agent)
        (incident,) = incidents.incidents()

        def decide(subject: str) -> str:
            """Ask the desk to isolate the function in someone's name."""
            grant = grants.issue(
                subject=subject, audience=AUDIENCE, capabilities=["incident.isolate_function"],
                targets=[AMF.instance_id],
            )
            try:
                desk.decide(incident.incident_id, Action.ISOLATE_FUNCTION, grant)
            except PermissionError as error:
                return f"refused ({error})"
            return "done"

        print("--- Who may decide? ---")
        print(f"  agent-7: {decide('agent-7')}")
        print(f"  alice:   {decide('alice')}")
        try:
            nrf.register(AMF)
            print("  The AMF can still register.")
        except SbaError as error:
            print(f"  The AMF tries to register again: refused ({error})")

        print("--- An operator stops every agent ---")
        guardrails.stop("*", "alice")
        try:
            analyst.investigate(intent, agent)
        except GuardrailError as error:
            print(f"  agent-7: refused ({error})")


if __name__ == "__main__":
    main()
