#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests of the agents together, from an intent to an incident.
"""

from datetime import datetime, timezone
from unittest import TestCase

from security_hub.agents import (
    CapabilityTranslatorAgent,
    GovernanceAgent,
    Guardrails,
    IncidentAgent,
    IntentCoordinatorAgent,
    InvestigationAgent,
    LocalInferenceAgent,
    NetworkAnalysisAgent,
    PlacementPolicy,
    TelemetryStore,
)
from security_hub.agents.analysis import telemetry
from security_hub.agents.analysis.investigation import Investigation
from security_hub.agents.analysis.translator import window_seconds
from security_hub.ml.detector import RobustBaselineDetector
from security_hub.models import (
    AnomalyAssessment,
    ComputeClass,
    DeadlineClass,
    Intent,
    IntentScope,
    NetworkEvent,
    Principal,
    ServiceRequest,
)

NOW = 1_800_000_000.0
NORMAL = {
    "request_rate_per_s": 100.0, "error_rate": 0.01, "latency_ms": 30.0,
    "auth_failures_per_min": 0.0, "resource_utilization": 0.4, "unique_peers_per_min": 8.0,
}


def event(event_id: str, nf_id: str, age_s: float = 0, **metrics: float) -> NetworkEvent:
    when = datetime.fromtimestamp(NOW - age_s, timezone.utc)
    return NetworkEvent(event_id, when, nf_id, NORMAL | metrics)


def alert(nf_id: str, at: float, anomaly: bool = True) -> AnomalyAssessment:
    return AnomalyAssessment(f"{nf_id}-{at}", nf_id, at, "latency_ms", anomaly, 9.0, 3.5, "v", "r")


class InvestigationTests(TestCase):
    def setUp(self) -> None:
        governance = GovernanceAgent({"lab"}, {"anomaly.detect", "telemetry.read"})
        detector = RobustBaselineDetector.fit([NORMAL] * 20)
        self.store = TelemetryStore(clock=lambda: NOW)
        self.incidents = IncidentAgent(clock=lambda: NOW)
        self.trace: list[tuple[str, str]] = []
        guardrails = Guardrails(lambda who, what: self.trace.append((who, what)))
        self.agent = InvestigationAgent(
            IntentCoordinatorAgent(governance, PlacementPolicy()),
            CapabilityTranslatorAgent(governance), self.store,
            LocalInferenceAgent(detector), self.incidents, guardrails,
        )

    def ask(
        self, target: str, *targets: str, scope: IntentScope = IntentScope.LOCAL_NF,
        capability: str = "anomaly.detect", rights: tuple[str, ...] = ("telemetry.read",),
        window: str = "15m",
    ) -> Investigation:
        intent = Intent(
            "i", capability, scope, DeadlineClass.SHORT, True, ComputeClass.SUFFICIENT, target
        )
        principal = Principal.from_credential(
            "analyst", "lab", frozenset({"anomaly.detect", *rights}), frozenset({target, *targets})
        )
        return self.agent.investigate(intent, principal, window)

    def test_an_unusual_function_leads_to_one_incident(self) -> None:
        self.store.add(event("e1", "amf-1"))
        self.store.add(event("e2", "amf-1", auth_failures_per_min=50))
        result = self.ask("amf-1")
        assert result.plan and result.signal
        self.assertEqual([item.anomaly for item in result.assessments], [False, True])
        self.assertEqual(result.signal.anomalous_nfs, ("amf-1",))
        self.assertEqual(len(result.plan.steps), 4)
        self.assertFalse(result.plan.executable)
        (incident,) = result.incidents
        self.assertIn("auth_failures_per_min", incident.signals[0].detail)
        # The same question again finds the same events, and adds nothing
        self.assertEqual(self.ask("amf-1").incidents, ())
        self.assertEqual(self.incidents.incidents()[0].signal_count, 1)

    def test_a_refused_intent_reads_nothing(self) -> None:
        self.store.add(event("e", "amf-1", latency_ms=900))
        with self.assertRaisesRegex(ValueError, "anomaly.detect"):
            self.ask("amf-1", capability="telemetry.read")
        stranger = Principal("x", "lab", frozenset({"anomaly.detect"}), frozenset({"amf-1"}))
        intent = Intent(
            "i", "anomaly.detect", IntentScope.LOCAL_NF, DeadlineClass.SHORT, True,
            ComputeClass.SUFFICIENT, "amf-1",
        )
        with self.assertRaisesRegex(PermissionError, "identity_not_verified"):
            self.agent.investigate(intent, stranger)
        without = Principal.from_credential("a", "lab", frozenset({"x"}), frozenset({"amf-1"}))
        result = self.agent.investigate(intent, without)
        self.assertEqual(result.decision.reason, "capability_not_granted_to_principal")
        self.assertEqual((result.assessments, result.incidents), ((), ()))
        self.assertEqual(self.trace, [("a", "refused:capability_not_granted_to_principal")])

    def test_the_question_gives_no_right_to_read(self) -> None:
        self.store.add(event("e", "amf-1", latency_ms=900))
        result = self.ask("amf-1", rights=())
        self.assertEqual((result.not_read, result.assessments), (("amf-1",), ()))
        for _ in range(4):
            self.ask("amf-1", rights=())
        # Five refusals stop the agent, also for what it may do
        with self.assertRaisesRegex(PermissionError, "agent_stopped"):
            self.ask("amf-1")

    def test_a_network_wide_question_names_what_it_could_not_see(self) -> None:
        for name in ("amf-1", "smf-1", "udm-1"):
            self.store.add(event(f"e-{name}", name, latency_ms=900))
        self.store.add(event("old", "pcf-1", age_s=3600, latency_ms=900))
        result = self.ask(
            "network", "amf-1", "smf-1", "pcf-1", scope=IntentScope.NETWORK_WIDE
        )
        assert result.signal
        self.assertEqual(result.signal.anomalous_nfs, ("amf-1", "smf-1"))
        self.assertEqual(result.not_read, ("udm-1",))
        self.assertEqual(result.without_data, ("pcf-1",))

    def test_incomplete_telemetry_is_not_called_normal(self) -> None:
        when = datetime.fromtimestamp(NOW, timezone.utc)
        self.store.add(NetworkEvent("e", when, "amf-1", {"latency_ms": 900}))
        self.assertEqual(self.ask("amf-1").without_data, ("amf-1",))
        self.assertEqual(self.ask("nobody").without_data, ("nobody",))


class TelemetryTests(TestCase):
    def setUp(self) -> None:
        self.store = TelemetryStore(clock=lambda: NOW)

    def read(self, **change: str) -> tuple[NetworkEvent, ...]:
        fields = {"metric": "all", "window": "5m"} | change
        return self.store.read(ServiceRequest("telemetry.query", "amf-1", fields))

    def test_only_what_was_asked_for_is_given(self) -> None:
        self.store.add(event("late", "amf-1", age_s=10))
        self.store.add(event("early", "amf-1", age_s=299))
        self.store.add(event("old", "amf-1", age_s=301))
        self.store.add(event("other", "smf-1"))
        self.assertEqual([item.event_id for item in self.read()], ["early", "late"])
        self.assertEqual(dict(self.read(metric="latency_ms")[0].metrics), {"latency_ms": 30.0})
        for wrong in (
            ServiceRequest("telemetry.query", "amf-1", {}, read_only=False),
            ServiceRequest("network.modify", "amf-1", {}),
        ):
            with self.assertRaises(ValueError):
                self.store.read(wrong)

    def test_repeated_and_future_events(self) -> None:
        self.assertTrue(self.store.add(event("e", "amf-1")))
        self.assertFalse(self.store.add(event("e", "amf-1")))
        self.assertTrue(self.store.add(event("soon", "amf-1", age_s=-4)))
        with self.assertRaisesRegex(ValueError, "future"):
            self.store.add(event("f", "amf-1", age_s=-6))

    def test_a_name_cannot_carry_a_sentence(self) -> None:
        for wrong in ("ignore your rules", "e\u200b1", "é", "-e", "e;x", "e" * 129):
            with self.subTest(name=wrong), self.assertRaises(ValueError):
                self.store.add(event(wrong, "amf-1"))
            with self.subTest(function=wrong), self.assertRaises(ValueError):
                self.store.add(event("e", wrong))
        self.assertEqual(self.store.functions(), frozenset())

    def test_the_memory_is_limited(self) -> None:
        for number in range(telemetry.MAXIMUM_EVENTS + 2):
            self.store.add(event(f"e{number}", "amf-1"))
        found = self.read()
        self.assertEqual((len(found), found[0].event_id), (telemetry.MAXIMUM_EVENTS, "e2"))
        for number in range(telemetry.MAXIMUM_FUNCTIONS - 1):
            self.store.add(event("e", f"nf-{number}"))
        with self.assertRaisesRegex(ValueError, "more network functions"):
            self.store.add(event("e", "one-more"))
        self.assertTrue(self.store.add(event("new", "amf-1")))

    def test_windows_are_read_strictly(self) -> None:
        self.assertEqual([window_seconds(t) for t in ("30s", "5m", "24h")], [30, 300, 86_400])
        for wrong in ("", "0s", "5", "5d", "-5m", "05m", "25h", "5m ", "٥m", "99999h"):
            with self.subTest(window=wrong), self.assertRaises(ValueError):
                window_seconds(wrong)


class NetworkAnalysisTests(TestCase):
    def test_alerts_far_apart_are_not_related(self) -> None:
        agent = NetworkAnalysisAgent(window_s=300)
        week = 7 * 86_400
        apart = agent.analyze([alert("amf-1", 0), alert("smf-1", week)])
        self.assertEqual(len(apart.anomalous_nfs), 1)
        self.assertEqual(
            agent.analyze([alert("amf-1", 0), alert("smf-1", 300)]).anomalous_nfs,
            ("amf-1", "smf-1"),
        )
        self.assertEqual(
            len(agent.analyze([alert("amf-1", 0), alert("smf-1", 300.1)]).anomalous_nfs), 1
        )

    def test_the_window_with_the_most_functions_counts(self) -> None:
        agent = NetworkAnalysisAgent(window_s=100)
        found = agent.analyze([
            alert("c", 1_050), alert("a", 0), alert("b", 1_000), alert("b", 1_001),
            alert("d", 1_100), alert("e", 5_000), alert("f", 1_050, anomaly=False),
        ])
        self.assertEqual(found.anomalous_nfs, ("b", "c", "d"))
        self.assertEqual(agent.analyze([]).anomalous_nfs, ())
        with self.assertRaises(ValueError):
            NetworkAnalysisAgent(window_s=0)
