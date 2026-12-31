#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests of one running Hub with all its parts: devices, calls, AI agents, functions, incidents.

Each test sends requests as the Hub's server would hand them over: with a name and a role from
a certificate. ``phone-1`` is the device of the subscriber ``imsi-1``.
"""

import tempfile
import threading
import time
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import TestCase
from unittest.mock import Mock

from security_hub.agents import GovernanceAgent, GrantAuthority, IncidentAgent
from security_hub.agents.identity.guardrails import Guardrails
from security_hub.agents.analysis.incidents import Action
from security_hub.hub import (
    AccessPathMonitor,
    AccessPolicy,
    AgentRequest,
    AiDomainGate,
    AttestationPolicy,
    AttestationService,
    DeviceState,
    EnrolledAgent,
    HostKind,
    HubParts,
    LabCore,
    Media,
    NfIdentity,
    NfTrustController,
    NfTrustPolicy,
    PsDomainGateway,
    QuarantineController,
    Subscribers,
    VoiceGuard,
    VoiceProxy,
    sign_request,
)
from security_hub.hub.audit.witness import Refused
from security_hub.hub.network_functions.sba_proxy import SignalingReport
from security_hub.hub.response.desk import AUDIENCE, IncidentDesk
from security_hub.hub.service import HubService
from security_hub.keys import SharedKey
from security_hub.simulation.ota.reporting import LocalJsonlSink

from .lab import KEY
from tests.hub.ai_domain.test_ai_domain import RATE, RULES
from tests.hub.ai_domain.test_ai_domain import Core as AgentCore
from tests.hub.lab import NETWORKS
from tests.hub.satellite.test_ntn import NOW, as_json, lab
from tests.hub.voice.test_voice import BASELINE, BUSY, GATEWAY, PROXY, SPEECH, BrokenAudit
from tests.hub.voice.test_voice import Core as VoiceCore

PHONE, IMSI, ADDRESS, NUMBER = "phone-1", "imsi-1", "2001:db8::a", "+4910000001"
AGENT, AGENT_KEY = "phone-1/helper", SharedKey(b"a" * 32)
AMF = NfIdentity("00000000-0000-4000-8000-0000000000a1", "AMF", "001-01")


class JoinedTestCase(TestCase):
    """A Hub with every part, and one cleared phone that is registered for calls."""

    paths = False

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.now = Path(folder.name), float(NOW)
        self.audit = BrokenAudit(self.folder / "audit.jsonl", KEY)
        self.slices, self.calls, self.agents = LabCore(), VoiceCore(), AgentCore()
        self.slices.register(PHONE)
        self.calls.addresses = {ADDRESS: IMSI}
        self.verifier = AttestationService("v", SharedKey(KEY))
        self.grants = GrantAuthority("lab", KEY)
        self.enforcer = Mock()
        self.enforcer.isolate.return_value = True
        self.reports: list[SignalingReport] = []
        self.service = self.start()
        self.clear()
        self.now += 2  # The gate accepts nothing from before its start
        self.register()

    def start(self) -> HubService:
        """Build a Hub, as after a restart: only the audit log and the core remain."""
        def clock() -> float:
            return self.now

        self.devices = QuarantineController(
            AccessPolicy(), self.audit, slices=self.slices, clock=clock,
            attestation=AttestationPolicy("v", SharedKey(KEY), {"good"}))
        gateway = PsDomainGateway(
            self.devices, self.grants, GovernanceAgent({"lab"}, {"ps_domain.connect"}), self.audit, NETWORKS)
        subscribers = Subscribers(self.devices, {IMSI: PHONE})
        self.guard = VoiceGuard(
            proxies={PROXY}, core=self.calls, cleared=subscribers.cleared, audit=self.audit,
            speech=BASELINE, clock=clock)
        gate = AiDomainGate(
            translators={"translator-1"}, operators={"alice"}, rules=RULES, devices=self.devices,
            gateway=gateway, grants=self.grants, governance=GovernanceAgent({"lab"}, set(RULES)),
            guardrails=Guardrails(lambda *_: None, clock=clock), core=self.agents,
            audit=self.audit, present=lambda *_: True, clock=clock)
        gate.enroll({AGENT: EnrolledAgent(HostKind.DEVICE, AGENT_KEY)})
        functions = NfTrustController(
            self.enforcer, self.audit, NfTrustPolicy(automatic_types=frozenset({"AMF"})))
        self.desk = IncidentDesk(
            IncidentAgent(), self.grants,
            GovernanceAgent({"lab"}, {f"incident.{action.value}" for action in Action}),
            self.audit, ["alice"], devices=subscribers, functions=functions,
            device_of=subscribers.device_of)
        parts = HubParts(
            voice=self.guard, subscribers=subscribers, ai_domain=gate, functions=functions,
            enrolled_functions=[AMF], incidents=self.desk, signaling=self.finished)
        return HubService(
            self.devices, gateway, {PHONE: ["ps"]}, LocalJsonlSink(self.folder / "events"),
            parts=parts, clock=clock,
            access_paths=AccessPathMonitor(clock=clock) if self.paths else None)

    def finished(self) -> list[SignalingReport]:
        reports, self.reports = self.reports, []
        return reports

    def ask(self, name: str, role: str, path: str, status: int = 200, **body: Any) -> dict[str, Any]:
        actual, answer = self.service.handle(name, role, f"/v1/{path}", body)
        self.assertEqual(actual, status, answer)
        return answer

    def assess(self, trust: float = 0.95) -> str:
        return str(self.ask("m", "monitor", "assessment", device_id=PHONE, trust_score=trust,
                            risk_score=0.1)["state"])

    def clear(self) -> None:
        self.assess()
        try:
            self.devices.state(PHONE)
        except ValueError:
            self.ask(PHONE, "device", "admit")
        nonce = self.ask(PHONE, "device", "nonce")["nonce"]
        answer = self.ask(PHONE, "device", "evidence", nonce=nonce, slice="ps",
                          attestation=self.verifier.attest(PHONE, nonce, "good"))
        self.assertEqual(answer["state"], "production")

    def register(self, status: int = 200, **changes: Any) -> dict[str, Any]:
        return self.ask(PROXY, "proxy", "voice/register", status, **{
            "supi": IMSI, "address": ADDRESS, "numbers": [NUMBER], "lasts_s": 3_600,
            "protected": True, **changes})

    def call(self, call_id: str = "c", status: int = 200, **changes: Any) -> dict[str, Any]:
        return self.ask(PROXY, "proxy", "voice/call", status, **{
            "call_id": call_id, "address": ADDRESS, "shown": NUMBER, "called": "+4910000009",
            "emergency": False, **changes})

    def flow(self, call_id: str = "c", status: int = 200, **changes: Any) -> dict[str, Any]:
        return self.ask(PROXY, "proxy", "voice/flow", status, **{
            "call_id": call_id, "media": "audio", "remote": list(GATEWAY), "bps": 49_000, **changes})

    def talk(self, call_id: str = "c", **changes: Any) -> str:
        self.call(call_id, **changes)
        return str(self.flow(call_id)["flow_id"])

    def count(self, flow_id: str, counters: Any = SPEECH) -> object:
        return self.ask("upf", "network", "voice/counters", flow_id=flow_id, seconds=counters.seconds,
                        packets_up=counters.packets_up, bytes_up=counters.bytes_up,
                        packets_down=counters.packets_down, bytes_down=counters.bytes_down)["ended"]

    def agent_change(self, action: str = RATE, **parameters: Any) -> dict[str, Any]:
        grant = self.grants.issue(subject=AGENT, audience="ai-domain-gate",
                                  capabilities=list(RULES), targets=[PHONE])
        self.now += 0.001
        request = AgentRequest(f"r-{self.now}", AGENT, action, PHONE, self.now,
                               parameters or {"mbps": 10})
        return self.ask("translator-1", "translator", "agent/request",
                        request=sign_request(request, grant, AGENT_KEY), grant=grant)

    def reasons(self, event: str) -> list[str]:
        return [str(item["reason"]) for item in self.audit.records() if item["event"] == event]


class ConsequenceTests(JoinedTestCase):
    """One loss of trust reaches every part, in the same request."""

    def test_a_word_of_the_core_ends_calls_and_changes_of_agents(self) -> None:
        """``withdraw`` is what the signaling calls when a device left the network."""
        flow = self.talk()
        self.assertEqual(self.agent_change()["outcome"], "allow")
        self.service.withdraw(PHONE, "deregistered_in_the_core")
        self.assertIs(self.devices.state(PHONE), DeviceState.QUARANTINED)
        self.assertNotIn(flow, self.calls.open_flows)
        self.assertFalse(self.agents.effects)
        self.assertEqual(self.slices.allowed(PHONE), {"quarantine"})
        self.assertIn("deregistered_in_the_core", self.reasons("returned"))

    def test_the_core_cannot_change_a_device_without_clearance(self) -> None:
        """A blocked device must not come back to quarantine this way."""
        self.assess(0.1)
        before = len(list(self.audit.records()))
        for name in (PHONE, "never-seen"):
            self.service.withdraw(name, "deregistered_in_the_core")
        self.assertIs(self.devices.state(PHONE), DeviceState.BLOCKED)
        self.assertEqual(len(list(self.audit.records())), before)

    def test_lost_trust_ends_calls_and_changes_of_agents(self) -> None:
        for trust, state in ((0.80, "quarantined"), (0.10, "blocked")):
            with self.subTest(state=state):
                flow = self.talk()
                self.assertEqual(self.agent_change()["outcome"], "allow")
                self.assertTrue(self.agents.effects)
                self.assertEqual(self.assess(trust), state)
                self.assertNotIn(flow, self.calls.open_flows)
                self.assertFalse(self.agents.effects)
                self.assertEqual(self.slices.allowed(PHONE), {"quarantine"})
                self.call(status=400)
                if state == "quarantined":
                    self.now += 31  # The gate waits so long before the same change
                    self.clear()
                    self.call(status=400)  # The phone has to register again
                    self.register()

    def test_every_way_to_lose_the_clearance_ends_the_calls(self) -> None:
        def no_assessment() -> None:
            self.now += 61
            self.service.maintain()

        ways = {
            "no assessment": no_assessment,
            "slice ended in the core": lambda: (self.slices.revoke(PHONE), self.maintain_later()),
            "enrollment": lambda: self.service.enroll({PHONE: ["other"]}, None),
            "operator": lambda: self.ask("alice", "operator", "block", device_id=PHONE),
        }
        for label, lose in ways.items():
            with self.subTest(label):
                flow = self.talk()
                lose()
                self.assertNotIn(flow, self.calls.open_flows)
                if label != "operator":
                    self.service.enroll({PHONE: ["ps"]}, None)
                    self.clear()
                    self.register()

    def maintain_later(self) -> None:
        self.now += 6
        self.service.maintain()

    def test_a_request_that_ends_nothing_leaves_the_call_alone(self) -> None:
        flow = self.talk()
        self.assertEqual(self.agent_change()["outcome"], "allow")
        self.assertEqual(self.assess(0.97), "production")
        self.ask(PHONE, "device", "state")
        self.maintain_later()
        self.assertIn(flow, self.calls.open_flows)
        self.assertTrue(self.agents.effects)

    def test_a_failure_in_the_first_attempt_is_made_good_within_a_second(self) -> None:
        flow = self.talk()
        self.agent_change()
        self.calls.fails.add("close")
        self.agents.fails.add("remove")
        self.assertEqual(self.assess(0.80), "quarantined")  # The monitor gets its answer
        self.assertIn(flow, self.calls.open_flows)
        self.calls.fails.clear()
        self.agents.fails.clear()
        self.service.maintain()
        self.assertNotIn(flow, self.calls.open_flows)
        self.assertFalse(self.agents.effects)

    def test_calls_end_while_the_log_fails(self) -> None:
        flow = self.talk()
        self.audit.broken = True
        self.ask("m", "monitor", "assessment", 503, device_id=PHONE, trust_score=0.8, risk_score=0.1)
        self.assertNotIn(flow, self.calls.open_flows)

    def test_a_loss_that_nobody_reported_is_found(self) -> None:
        """A part of the program changes the state directly, without the service."""
        flow = self.talk()
        self.agent_change()
        self.devices.withdraw([PHONE], "test")
        self.assertIn(flow, self.calls.open_flows)
        self.service.maintain()
        self.assertNotIn(flow, self.calls.open_flows)
        self.assertFalse(self.agents.effects)

    def test_a_broken_part_does_not_stop_the_others(self) -> None:
        flow = self.talk()
        self.devices.withdraw([PHONE], "test")
        self.guard.tick = Mock(side_effect=RuntimeError("bug"))  # type: ignore[method-assign]
        self.reports = [SignalingReport(AMF, 0.5, ("refusals",), 9)]
        with self.assertRaisesRegex(RuntimeError, "bug"):
            self.service.maintain()
        self.assertEqual(len(self.desk.incidents.incidents()), 1)
        self.assertIn(flow, self.calls.open_flows)

    def test_many_requests_at_once_do_not_wait_for_each_other_forever(self) -> None:
        """The parts lock themselves and the devices. In the wrong order this would hang."""
        stop, failures = time.monotonic() + 1.0, []

        def repeat(step: Any) -> None:
            while time.monotonic() < stop:
                try:
                    step()
                except Exception as error:
                    failures.append(error)
                    return

        def handle(role: str, path: str, **body: Any) -> None:
            self.service.handle("m" if role == "monitor" else PROXY, role, f"/v1/{path}", body)

        steps = (
            lambda: handle("monitor", "assessment", device_id=PHONE, trust_score=0.8, risk_score=0.1),
            lambda: handle("proxy", "voice/call", call_id="x", address=ADDRESS, shown=NUMBER,
                           called="+491", emergency=False),
            lambda: handle("proxy", "voice/register", supi=IMSI, address=ADDRESS, numbers=[NUMBER],
                           lasts_s=9, protected=True),
            lambda: handle("translator", "agent/request", request="x", grant="y"),
            self.service.maintain,
        )
        threads = [threading.Thread(target=repeat, args=(step,), daemon=True) for step in steps]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(20)
        self.assertFalse(any(thread.is_alive() for thread in threads), "two requests wait for each other")
        self.assertEqual(failures, [])


class EmergencyTests(JoinedTestCase):
    """An emergency call goes on, whatever ends all other access."""

    paths = True

    def report(self, path: Any) -> dict[str, Any]:
        self.sequence = getattr(self, "sequence", 0) + 1
        body = as_json(replace(path, device_id=PHONE, sequence=self.sequence))
        return self.ask("amf", "network", "path", **body)

    def clear(self) -> None:
        self.report(lab.ground_path(self.now))
        super().clear()

    def emergency(self) -> str:
        self.slices.open_emergency_session(PHONE)
        return self.talk("sos", emergency=True, called="112")

    def test_it_survives_every_loss_of_access(self) -> None:
        normal, emergency = self.talk(), self.emergency()
        bad = replace(lab.leo_path(self.now), protected_links=frozenset())
        self.assertFalse(self.report(bad)["accepted"])  # A satellite without a safe way down
        self.assertNotIn(normal, self.calls.open_flows)
        self.assertIn(emergency, self.calls.open_flows)
        self.ask("alice", "operator", "block", device_id=PHONE)
        self.now += 4_000
        self.service.maintain()
        self.assertIsNone(self.count(emergency, BUSY))
        self.assertIn(emergency, self.calls.open_flows)
        self.assertTrue(self.slices.has_emergency_session(PHONE))
        self.assertEqual(self.slices.allowed(PHONE), {"quarantine"})

    def test_it_starts_for_a_blocked_phone_on_a_refused_path(self) -> None:
        self.report(replace(lab.leo_path(self.now), protected_links=frozenset()))
        self.ask("alice", "operator", "block", device_id=PHONE)
        self.call(status=400)
        self.assertIn(self.emergency(), self.calls.open_flows)

    def test_a_restart_of_the_hub_does_not_end_it(self) -> None:
        normal, emergency = self.talk(), self.emergency()
        self.service = self.start()
        self.assertEqual(self.count(normal), "flow_without_call")
        self.assertNotIn(normal, self.calls.open_flows)
        for _ in range(3):
            self.assertIsNone(self.count(emergency))
        self.assertIn(emergency, self.calls.open_flows)
        self.assertEqual(self.reasons("emergency_call")[-1], "flow_without_call")
        self.assertEqual(self.reasons("emergency_call").count("flow_without_call"), 1)

    def test_it_is_only_the_call_that_goes_on(self) -> None:
        """An emergency call is no way around the clearance."""
        self.emergency()
        self.assertEqual(self.assess(0.80), "quarantined")
        self.assertEqual(self.agent_change()["outcome"], "deny")
        self.assertFalse(self.slices.open_session(PHONE, "ps"))
        self.call("other", status=400)


class ProxyTests(JoinedTestCase):
    """The P-CSCF's client while the Hub works, hangs, refuses, and comes back."""

    def setUp(self) -> None:
        super().setUp()
        self.away: Exception | None = None
        self.lost_answers = False
        self.sent: list[str] = []
        self.proxy = VoiceProxy(self, self.calls)

    def post(self, path: str, body: Mapping[str, object]) -> dict[str, Any]:
        """Stand in for a ``HubClient``."""
        self.sent.append(path)
        if self.away:
            raise self.away
        status, answer = self.service.handle(PROXY, "proxy", path, dict(body))
        if self.lost_answers:
            raise TimeoutError("no answer")
        if status != 200:
            raise {400: ValueError, 403: PermissionError}.get(status, Refused)(answer["error"])
        return answer

    def begin(self, call_id: str = "sos", emergency: bool = True) -> str:
        self.proxy.start_call(call_id, ADDRESS, NUMBER, "112", emergency=emergency)
        return self.proxy.open_flow(call_id, Media.AUDIO, GATEWAY, 49_000)

    def test_with_a_working_hub_every_step_goes_through_it(self) -> None:
        for emergency in (False, True):
            with self.subTest(emergency=emergency):
                flow = self.begin(emergency=emergency)
                self.assertEqual(self.calls.open_flows[flow].supi, IMSI)
                self.proxy.answered("sos")
                self.proxy.end_call("sos")
                self.assertFalse(self.calls.open_flows)
                self.assertEqual(self.proxy.report_late(), 0)

    def test_without_the_hub_only_an_emergency_call_starts(self) -> None:
        for error in (ConnectionRefusedError(), TimeoutError(), Refused("busy"), ValueError("x"),
                      PermissionError("x"), KeyError("x")):
            with self.subTest(error=type(error).__name__):
                self.away = error
                with self.assertRaises(type(error)):
                    self.proxy.start_call("n", ADDRESS, NUMBER, "+491")
                with self.assertRaises(type(error)):
                    self.proxy.open_flow("n", Media.AUDIO, GATEWAY, 49_000)
                self.sent.clear()
                flow = self.begin()
                self.assertTrue(self.calls.open_flows[flow].emergency)
                self.assertEqual(len(self.sent), 1)  # The caller waits for the Hub only once
                self.proxy.answered("sos")
                self.proxy.end_call("sos")
                self.assertFalse(self.calls.open_flows)

    def test_the_hub_fails_in_the_middle_of_a_call(self) -> None:
        self.proxy.start_call("sos", ADDRESS, NUMBER, "112", emergency=True)
        self.away = TimeoutError()
        flow = self.proxy.open_flow("sos", Media.AUDIO, GATEWAY, 49_000)
        self.assertIn(flow, self.calls.open_flows)
        self.away = None
        self.assertIsNone(self.count(flow))
        self.assertIn(flow, self.calls.open_flows)

    def test_a_call_that_ends_while_the_hub_is_away_is_closed_and_reported(self) -> None:
        self.begin()
        self.away = TimeoutError()
        self.proxy.end_call("sos")
        self.assertFalse(self.calls.open_flows)
        self.assertEqual(self.proxy.report_late(), 1)
        self.assertTrue(self.guard.flows())  # The Hub still believes in the call
        self.away = None
        self.assertEqual(self.proxy.report_late(), 0)
        self.assertFalse(self.guard.flows())

    def test_a_lost_answer_leaves_nothing_behind(self) -> None:
        """The Hub has done everything, but the P-CSCF does not know that."""
        self.lost_answers = True
        flow = self.begin()
        self.assertIn(flow, self.calls.open_flows)
        self.lost_answers = False
        self.proxy.end_call("sos")
        self.assertFalse(self.calls.open_flows)
        self.assertFalse(self.guard.flows())
        self.begin()  # The name can be used again

    def test_late_reports_reach_a_person_and_do_not_block_each_other(self) -> None:
        self.away = TimeoutError()
        for name in ("sos-1", "sos-2"):
            self.begin(name)
            self.proxy.end_call(name)
        self.assertEqual(self.proxy.report_late(), 4)
        self.away, self.audit.broken = None, True
        self.assertEqual(self.proxy.report_late(), 4)  # Not recorded, so not reported
        self.audit.broken = False
        self.assertEqual(self.proxy.report_late(), 0)  # The Hub does not know their ends
        self.assertEqual(self.reasons("emergency_call"), ["served_without_the_hub"] * 2)

    def test_the_answer_to_an_emergency_call_does_not_need_the_hub(self) -> None:
        self.begin()
        self.begin("n", emergency=False)
        self.away = TimeoutError()
        self.proxy.answered("sos")
        with self.assertRaises(TimeoutError):
            self.proxy.answered("n")

    def test_the_end_of_a_call_that_a_new_hub_does_not_know(self) -> None:
        self.begin()
        self.service = self.start()
        self.proxy.end_call("sos")
        self.assertFalse(self.calls.open_flows)
        self.assertFalse(self.proxy._late)  # The Hub has answered, so nothing is left to say

    def test_the_core_fails_too(self) -> None:
        self.away = TimeoutError()
        self.calls.fails.add("open")
        with self.assertRaises(TimeoutError):
            self.begin()
        self.calls.fails.clear()
        flow = self.proxy.open_flow("sos", Media.AUDIO, GATEWAY, 49_000)
        self.calls.fails.add("close")
        with self.assertRaises(TimeoutError):
            self.proxy.end_call("sos")
        self.calls.fails.clear()
        self.proxy.end_call("sos")
        self.assertNotIn(flow, self.calls.open_flows)

    def test_the_hub_does_not_close_what_the_proxy_opened_after_its_failure(self) -> None:
        self.proxy.start_call("sos", ADDRESS, NUMBER, "112", emergency=True)
        self.calls.fails.add("open")  # At first for both
        with self.assertRaises(TimeoutError):
            self.proxy.open_flow("sos", Media.AUDIO, GATEWAY, 49_000)
        self.calls.fails.clear()
        flow = self.proxy.open_flow("sos", Media.AUDIO, GATEWAY, 49_000)
        self.assertEqual(self.sent.count("/v1/voice/flow"), 1)
        for _ in range(3):
            self.service.maintain()
            self.assertIsNone(self.count(flow))
        self.assertIn(flow, self.calls.open_flows)
        self.ask(PROXY, "proxy", "voice/end", call_id="sos")  # Also if only the Hub hears of it
        self.assertFalse(self.calls.open_flows)

    def test_a_call_id_is_used_once_at_a_time(self) -> None:
        self.begin()
        with self.assertRaisesRegex(ValueError, "exists already"):
            self.proxy.start_call("sos", ADDRESS, NUMBER, "112", emergency=True)


class RequestTests(JoinedTestCase):
    """Who may use which path, and with which content."""

    def test_each_path_belongs_to_one_role(self) -> None:
        parts = self.service._parts
        assert parts
        self.assertEqual(len(parts.routes), 18)
        for path, (role, _) in parts.routes.items():
            for other in ("device", "monitor", "network", "operator", "proxy", "translator", "hub", ""):
                if other != role:
                    with self.subTest(path=path, role=other):
                        self.assertEqual(self.service.handle("x", other, path, {})[0], 403)

    def test_wrong_content_is_refused_everywhere(self) -> None:
        parts = self.service._parts
        assert parts
        values = (None, 1, -1, 1.5, True, "", "x", [], ["x"], {}, "\ud800", 10**400)
        fields = {
            "/v1/voice/register": ("supi", "address", "numbers", "lasts_s", "protected"),
            "/v1/voice/call": ("call_id", "address", "shown", "called", "emergency"),
            "/v1/voice/flow": ("call_id", "media", "remote", "bps"),
            "/v1/voice/moved": ("supi", "access", "address"),
            "/v1/voice/counters": ("flow_id", "seconds", "packets_up", "bytes_up", "packets_down", "bytes_down"),
            "/v1/agent/request": ("request", "grant"),
            "/v1/function/assessment": ("instance_id", "trust_score", "risk_score"),
            "/v1/incident/decide": ("incident_id", "action", "grant"),
        }
        for path, (role, _) in parts.routes.items():
            names = fields.get(path, ("supi", "call_id", "reference", "instance_id"))
            bodies = [{"extra": 1}, {name: "x" for name in names}]
            bodies += [{name: value for name in names} for value in values]
            bodies += [{names[0]: value} for value in values]
            for body in bodies:
                with self.subTest(path=path, body=str(body)[:80]):
                    status, answer = self.service.handle(PROXY, role, path, body)
                    if status == 200:  # The gate always decides, and a stranger can be forgotten
                        self.assertIn((path, answer.get("outcome")), (
                            ("/v1/agent/request", "deny"), ("/v1/voice/deregister", None)))
                    else:
                        self.assertEqual(status, 400)
        self.assertFalse(self.calls.open_flows)

    def test_the_other_side_of_a_flow_must_be_an_address_and_a_port(self) -> None:
        self.call()
        for remote in (1, None, "x", {}, [], ["2001:db8::1"], ["x", 1], [[], {}], ["2001:db8::1", "1"]):
            with self.subTest(remote=remote):
                self.flow(status=400, remote=remote)
        self.flow()

    def test_a_proxy_that_is_not_enrolled(self) -> None:
        status, answer = self.service.handle("p-cscf-9", "proxy", "/v1/voice/call", {
            "call_id": "c", "address": ADDRESS, "shown": NUMBER, "called": "112", "emergency": True})
        self.assertEqual((status, answer["error"]), (400, "proxy_not_known"))
        self.assertEqual(self.service.handle("p-cscf-9", "proxy", "/v1/voice/late", {"call_id": "c"})[0], 400)

    def test_the_agent_learns_no_reason_but_the_person_does(self) -> None:
        answer = self.agent_change(mbps=5_000)
        self.assertEqual(answer, {"outcome": "deny", "reference": "", "result": None})
        waiting = self.agent_change("slice.change", slice="ps")
        self.assertEqual(waiting["outcome"], "review")
        shown = self.ask("alice", "operator", "agent/reviews")["reviews"]
        self.assertEqual(shown, {waiting["reference"]: {
            "agent": AGENT, "action": "slice.change", "target": PHONE, "parameters": {"slice": "ps"}}})
        self.ask("mallory", "operator", "agent/approve", 400, reference=waiting["reference"])
        answer = self.ask("alice", "operator", "agent/approve", reference=waiting["reference"])
        self.assertEqual((answer["outcome"], answer["reason"]), ("allow", "approved_by_a_person"))
        self.ask("alice", "operator", "agent/approve", 400, reference=waiting["reference"])

    def test_a_person_refuses_a_request(self) -> None:
        reference = self.agent_change("slice.change", slice="ps")["reference"]
        self.assertEqual(self.ask("alice", "operator", "agent/reject", reference=reference),
                         {"outcome": "rejected"})
        self.assertFalse(self.agents.effects)

    def test_what_the_core_reads_must_be_possible_to_send(self) -> None:
        self.assertEqual(self.agent_change("location.read", x=1)["outcome"], "deny")
        grant = self.grants.issue(subject=AGENT, audience="ai-domain-gate", capabilities=list(RULES),
                                  targets=[PHONE])
        for number, (value, status) in enumerate((({"cell": "17"}, 200), (object(), 503))):
            self.agents.answer = value
            request = AgentRequest(f"read-{number}", AGENT, "location.read", PHONE, self.now, {})
            answer = self.ask("translator-1", "translator", "agent/request", status, grant=grant,
                              request=sign_request(request, grant, AGENT_KEY))
            self.assertEqual(answer.get("result"), value if status == 200 else None)

    def test_a_monitor_cannot_choose_the_type_of_a_function(self) -> None:
        def report(name: str, status: int = 200) -> dict[str, Any]:
            return self.ask("m", "monitor", "function/assessment", status, instance_id=name,
                            trust_score=0.1, risk_score=0.9)

        report("00000000-0000-4000-8000-0000000000ff", 400)
        self.assertEqual([report(AMF.instance_id)["action"] for _ in range(2)], ["review", "isolate"])
        self.enforcer.isolate.assert_called_once_with(AMF.instance_id)
        self.ask("alice", "operator", "function/release", instance_id=AMF.instance_id)
        self.enforcer.release.assert_called_once_with(AMF.instance_id)
        self.ask("alice", "operator", "function/isolate", instance_id=AMF.instance_id)
        self.enforcer.isolate.assert_called_with(AMF.instance_id, keep_last=False)

    def test_the_parts_need_each_other(self) -> None:
        for options in ({"voice": self.guard}, {"signaling": list}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                HubParts(**options)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "one subscriber only"):
            Subscribers(self.devices, {"a": PHONE, "b": PHONE})
        self.assertFalse(Subscribers(self.devices, {"a": "never-seen"}).cleared("a"))
        self.assertFalse(Subscribers(self.devices, {}).cleared(PHONE))


class IncidentTests(JoinedTestCase):
    """Signs of all parts about one phone meet in one incident, and a person acts on it."""

    def decide(self, who: str, incident_id: str, status: int = 200, grant_for: str = "") -> dict[str, Any]:
        grant = self.grants.issue(subject=grant_for or who, audience=AUDIENCE,
                                  capabilities=["incident.block_device"], targets=[PHONE])
        return self.ask(who, "operator", "incident/decide", status, incident_id=incident_id,
                        action="block_device", grant=grant)

    def test_a_bad_call_and_lost_trust_are_one_incident_of_the_device(self) -> None:
        self.call(status=400, shown="+4999")  # Someone else's number, of the subscriber
        self.assertEqual(self.assess(0.80), "quarantined")  # Of the device
        self.service.maintain()
        (incident,) = self.ask("alice", "operator", "incidents")["incidents"]
        self.assertEqual((incident["subject"], incident["signs"]), (PHONE, ["lost_trust", "voice_misuse"]))
        self.decide("mallory", incident["incident_id"], 400)
        answer = self.decide("mallory", incident["incident_id"], 400, grant_for="alice")
        self.assertEqual(answer["error"], "grant_of_another_person")
        self.decide("alice", incident["incident_id"])
        self.assertEqual(self.devices.state(PHONE).value, "blocked")
        self.decide("alice", incident["incident_id"], 400)

    def test_blocking_a_device_from_an_incident_ends_its_calls(self) -> None:
        flow = self.talk()
        self.call("d", status=400, shown="+4999")
        self.service.maintain()
        (incident,) = self.ask("alice", "operator", "incidents")["incidents"]
        self.decide("alice", incident["incident_id"])
        self.assertNotIn(flow, self.calls.open_flows)

    def test_a_person_can_name_the_subscriber(self) -> None:
        Subscribers(self.devices, {IMSI: PHONE}).block(IMSI, "alice")
        self.assertEqual(self.devices.state(PHONE).value, "blocked")

    def test_signs_of_the_signaling_reach_the_desk_once(self) -> None:
        self.reports = [SignalingReport(AMF, 0.5, ("refusals",), 9)]
        self.service.maintain()
        self.service.maintain()
        (incident,) = self.desk.incidents.incidents()
        self.assertEqual((incident.subject, incident.signal_count), (AMF.instance_id, 1))
