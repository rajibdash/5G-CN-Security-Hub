#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests of the way from a warning to the decision of a person.
"""

import time
from dataclasses import replace
from unittest import mock

from security_hub.agents import GovernanceAgent, GrantAuthority, GrantError, IncidentAgent
from security_hub.agents.analysis.incidents import Action, Priority, SignalKind
from security_hub.hub import DeviceState, NfIdentity
from security_hub.hub.network_functions.sba_proxy import SignalingReport
from security_hub.hub.response.desk import AUDIENCE, IncidentDesk
from security_hub.hub.response.signals import SignalingSigns, from_audit_record
from security_hub.ml.slow_attempts import SlowAttemptDetector
from tests.hub.lab import GOOD, KEY, HubTestCase

AMF = NfIdentity("00000001-0000-4000-8000-000000000000", "AMF", "001-01")
ACTIONS = {f"incident.{action.value}" for action in Action}


class ResponseTests(HubTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.grants = GrantAuthority("lab", KEY)
        self.functions = mock.Mock()
        self.desk = IncidentDesk(
            IncidentAgent(), self.grants, GovernanceAgent({"lab"}, ACTIONS), self.audit,
            ["alice"], devices=self.hub, functions=self.functions,
            signs=SignalingSigns({"AMF": SlowAttemptDetector(0.05, 1.0)}),
        )

    def grant(
        self, subject: str = "alice", action: str = "block_device", target: str = "d",
        audience: str = AUDIENCE,
    ) -> str:
        return self.grants.issue(
            subject=subject, audience=audience, capabilities=[f"incident.{action}"],
            targets=[target],
        )

    def attack(self) -> str:
        """Let a cleared device lose trust, and then show bad evidence."""
        self.clear()
        self.hub.recheck(replace(GOOD, trust_score=0.80))
        self.hub.submit_evidence("d", "wrong nonce", GOOD)
        self.desk.take_audit_records()
        (incident,) = self.desk.incidents.incidents()
        self.assertEqual(incident.priority, Priority.HIGH)
        self.assertEqual(incident.proposal.action, Action.BLOCK_DEVICE)
        return incident.incident_id

    def last(self) -> dict[str, str]:
        return list(self.audit.records())[-1]

    def test_a_person_blocks_an_attacked_device(self) -> None:
        name = self.attack()
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)  # Nothing happened yet
        self.desk.decide(name, Action.BLOCK_DEVICE, self.grant())
        self.assertIs(self.hub.state("d"), DeviceState.BLOCKED)
        self.assertEqual(self.desk.incidents.incidents(), ())
        record = self.last()
        self.assertEqual(
            (record["event"], record["subject"], record["target"], record["outcome"]),
            ("incident_decision", "alice", "d", "block_device"),
        )
        # The decision itself is no new sign of an attack
        self.assertGreater(self.desk.take_audit_records(), 0)
        self.assertEqual(self.desk.incidents.incidents(), ())
        self.assertEqual(self.desk.take_audit_records(), 0)

    def test_nobody_else_can_decide(self) -> None:
        name = self.attack()
        for grant, reason in (
            (self.grant("agent-7"), "not_an_operator"),
            (self.grant(action="dismiss"), "capability_not_granted_to_principal"),
            (self.grant(target="other"), "target_outside_principal_scope"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(PermissionError, reason):
                self.desk.decide(name, Action.BLOCK_DEVICE, grant)
            self.assertIn(reason, self.last()["reason"])
        used = self.grant()
        self.grants.revoke(used)
        for grant in (used, self.grant(audience="ps-domain-gateway"), "nonsense"):
            with self.assertRaises(GrantError):
                self.desk.decide(name, Action.BLOCK_DEVICE, grant)
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)
        self.assertEqual(len(self.desk.incidents.incidents()), 1)

    def test_a_person_may_decide_against_the_proposal(self) -> None:
        name = self.attack()
        self.desk.decide(name, Action.DISMISS, self.grant(action="dismiss"))
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)
        with self.assertRaises(KeyError):
            self.desk.decide(name, Action.DISMISS, self.grant(action="dismiss"))

    def test_an_action_must_fit_the_subject(self) -> None:
        name = self.attack()
        for action in (Action.ISOLATE_FUNCTION, Action.INVESTIGATE):
            with self.subTest(action=action), self.assertRaisesRegex(ValueError, "not possible"):
                self.desk.decide(name, action, self.grant(action=action.value))
        self.functions.isolate.assert_not_called()

    def test_a_failure_leaves_the_incident_open(self) -> None:
        name = self.attack()
        with mock.patch.object(self.audit, "append", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.desk.decide(name, Action.BLOCK_DEVICE, self.grant())
        self.assertIs(self.hub.state("d"), DeviceState.BLOCKED)  # The safe side
        self.desk.decide(name, Action.BLOCK_DEVICE, self.grant())
        self.assertEqual(self.desk.incidents.incidents(), ())

    def test_slow_attempts_of_a_function_are_noticed_and_it_is_isolated(self) -> None:
        now = time.time()
        with mock.patch.object(self.desk, "_clock", side_effect=lambda: now):
            for number in range(30):
                now = time.time() - 300 + 10 * number
                # One refusal in ten seconds stays below the limit of each window
                self.desk.take_reports([SignalingReport(AMF, 1.0, (), 1)])
        (incident,) = self.desk.incidents.incidents()
        self.assertEqual({s.kind for s in incident.signals}, {SignalKind.SLOW_ATTEMPTS})
        self.assertEqual(incident.proposal.action, Action.INVESTIGATE)
        grant = self.grant(action="isolate_function", target=AMF.instance_id)
        self.desk.decide(incident.incident_id, Action.ISOLATE_FUNCTION, grant)
        self.functions.isolate.assert_called_once_with(AMF.instance_id, "alice")

    def test_reports_of_the_proxy_become_signs(self) -> None:
        report = SignalingReport(AMF, 0.4, ("request_rate", "refusals", "unknown_operation"), 9)
        found = {item.kind for item in SignalingSigns().read(report, 1.0)}
        self.assertEqual(found, {
            SignalKind.REQUEST_RATE, SignalKind.FORBIDDEN_REQUESTS, SignalKind.NEW_OPERATION
        })
        self.assertEqual(SignalingSigns().read(SignalingReport(AMF, 1.0, ()), 1.0), [])

    def test_normal_steps_are_no_signs(self) -> None:
        self.clear()
        self.hub.block("d", "alice")
        self.hub.release("d", "alice")
        self.hub.withdraw(["d"], "hub_restarted")
        records = list(self.audit.records())
        self.assertGreaterEqual(len(records), 4)
        self.assertEqual([r for r in records if from_audit_record(r)], [])
        for reason in ("blocked_in_the_audit_log", "slice_change_failed"):
            record = records[0] | {"event": "request_refused", "outcome": "deny", "reason": reason}
            self.assertIsNone(from_audit_record(record))

    def test_an_agent_counts_for_its_device(self) -> None:
        record = next(iter(self.audit.records()), None) or self.audit.append(
            event="ps_domain_connect", subject="d/telemetry", target="ps", outcome="deny",
            reason="device_not_cleared", policy_version="v",
        )
        signal = from_audit_record(record)
        assert signal
        self.assertEqual((signal.subject, signal.kind), ("d", SignalKind.REFUSED_CONNECTION))

    def test_wrong_settings_are_refused(self) -> None:
        for operators in ("alice", [], [""]):
            with self.assertRaises(ValueError):
                IncidentDesk(
                    IncidentAgent(), self.grants, GovernanceAgent({"lab"}, ACTIONS), self.audit,
                    operators,
                )
