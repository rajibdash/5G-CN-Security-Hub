#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Run every attack on the Python gates of the AI and PS domain against C++ too.

The classes here stand between a test and ``sba-native settings.json --check``. The test calls
the same methods as in Python, and the program decides. The Hub that clears devices, the
issuer of grants, and the core stay in Python.
"""

import hashlib
import importlib.util
import json
import math
import os
import random
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import SkipTest, TestCase

from security_hub.agents import GrantAuthority
from security_hub.hub import (
    ActionRule,
    AgentRequest,
    BootstrapAgent,
    DeviceState,
    sign_request,
    verify_audit_log,
)
from security_hub.hub.access.policy import AccessDecision, AccessOutcome
from security_hub.hub.ai_domain.gate import Effect, GateDecision, GateOutcome
from security_hub.keys import KeyRing, PrivateKey

from tests.hub.ai_domain import test_ai_domain as ai
from tests.hub.device import test_ps_domain as ps
from tests.hub.lab import GOOD, KEY, NETWORKS

ROOT = Path(__file__).resolve().parents[2]
PROGRAM = Path(os.environ.get("SBA_NATIVE", ROOT / "native/build/sba-native"))
if not PROGRAM.exists():
    raise SkipTest("requires the C++ programs, see native/README.md")
if not all(importlib.util.find_spec(name) for name in ("cryptography", "h2")):
    raise SkipTest("requires the sba extra")

from security_hub.clearance.certificates import LabCertificateAuthority  # noqa: E402
from security_hub.hub import AccessPolicy, AuditLog, NfIdentity, QuarantineController  # noqa: E402
from security_hub.hub.ai_domain.remote_gate import RemoteGate  # noqa: E402
from security_hub.hub.network_functions.http2 import Http2Client, Http2Server, Request, Response  # noqa: E402

from tests.native.test_sba_native import THREADS, Program  # noqa: E402
from tests.hub.network_functions.test_sba_service import AMF, HUB, SMF, UDM, Holder  # noqa: E402

DEVICES = ("phone-1", "phone-2", "phone-3", "edge-1", "d")


def as_settings(rule: ActionRule) -> dict[str, Any]:
    """Return a rule as the settings file has it."""
    value = {
        "kinds": sorted(kind.value for kind in rule.kinds),
        "numbers": {name: list(limits) for name, limits in rule.numbers.items()},
        "choices": {name: sorted(items) for name, items in rule.choices.items()},
        "amount": rule.amount or "", "group": rule.group or "", "lasts_s": rule.lasts_s,
        "pause_s": rule.pause_s, "needs_approval": rule.needs_approval,
        "only_reads": rule.only_reads, "per_host": rule.per_host, "total": rule.total,
    }
    return {name: item for name, item in value.items() if item != math.inf}


def text(value: object) -> str:
    """Return what a caller could send. Over the network, it is always a text in UTF-8."""
    return value.encode("utf-8", "replace").decode() if isinstance(value, str) else ""


class Gates:
    """The C++ program with both gates, and the state of the Hub that it is told."""

    def __init__(self, case: Any, settings: dict[str, Any], present: Callable = lambda *_: False) -> None:
        self.case, self.present, self.count = case, present, 0
        self.agents: dict[str, Any] = {}
        self.agent_devices: list[str] | None = None
        self.lock = threading.RLock()
        folder = case.path.parent
        self.log = folder / "native-gate.jsonl"
        self.copied = self.log.stat().st_size if self.log.exists() else 0
        self.told: tuple[Any, float] = (None, 0)
        (folder / "audit.key").write_bytes(KEY)
        file = folder / "gate.json"
        file.write_text(json.dumps({
            "tls": {name: str(TLS[name]) for name in TLS},
            "gate": {
                "issuer": "lab", "grant_keys": {"": {"secret": KEY.decode()}},
                "capabilities": ["ps_domain.connect"], "networks": NETWORKS, "translators": [], "operators": [ai.OPERATOR],
                "audit": {"path": str(self.log), "key": str(folder / "audit.key")}, **settings,
            },
        }))
        self.process = subprocess.Popen(
            [str(PROGRAM), str(file), "--check"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        case.addCleanup(self.close)
        if not self.exchange({"now": case.now}):
            assert self.process.stderr
            raise ValueError(self.process.stderr.read())

    def exchange(self, message: dict[str, Any]) -> dict[str, Any]:
        """Send one command, and return the answer. Nothing means that the program has ended."""
        assert self.process.stdin and self.process.stdout
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        return json.loads(line) if line else {}

    def close(self) -> None:
        """End the program. It must not have found an error in its memory."""
        if self.process.returncode is None:
            _, errors = self.process.communicate(timeout=10)
            if self.process.returncode:
                assert not errors or errors.startswith("sba-native: "), errors

    def ask(self, command: str, **values: Any) -> Any:
        """Run one command, and raise what the Python version would raise."""
        now = self.case.now
        with self.lock:
            answer = self.exchange({"command": command, "now": now if math.isfinite(now) else None, **values})
            self.copy_records()
        if "answer" in answer:
            return answer["answer"]
        if "wrong" in answer:
            raise ValueError(answer["wrong"])
        if "refused" in answer and "clock" not in answer["refused"]:
            raise PermissionError(answer["refused"])
        raise OSError(answer)

    def copy_records(self) -> None:
        """Put the new records of the program into the common log, where the tests look."""
        if not self.log.exists():
            return
        with self.log.open("rb") as file:
            file.seek(self.copied)
            new = file.read()
        self.copied += len(new)
        for line in new.splitlines():
            record = json.loads(line)
            self.case.audit.append(**{name: record[name] for name in (
                "event", "subject", "target", "outcome", "reason", "policy_version")})

    def update(self) -> None:
        """Tell the program what the Hub knows, as ``RemoteGate`` does every second."""
        with self.lock:
            self.count += 1
            hub = self.case.hub
            cleared = {}
            for device in DEVICES:
                try:
                    if found := hub.clearance(device):
                        cleared[device] = found
                except ValueError:
                    pass
            state = json.dumps({
                "cleared": cleared, "agent_devices": self.agent_devices, "agents": self.agents,
                "present": {"edge-1": [item for item in DEVICES if self.present("edge-1", item) is True]},
                "revoked": sorted(self.case.grants._revocations._entries),
            })
            if self.told == (state, self.case.now):
                return  # Nothing is new, and no time has passed
            sent_back = self.ask("update", number=[1, self.count], lease_s=60, **json.loads(state))
            assert sent_back is not None
            self.told = state, self.case.now


TLS: dict[str, Path] = {}


def setUpModule() -> None:
    """Make one certificate, because the program reads it also when it uses no network."""
    folder = Path(tempfile.mkdtemp())
    authority = LabCertificateAuthority()
    (folder / "ca.pem").write_bytes(authority.certificate_pem)
    TLS["certificate"], TLS["key"] = Holder(folder, authority, AMF).paths
    TLS["authority"] = folder / "ca.pem"


def tearDownModule() -> None:
    for file in {path.parent for path in TLS.values()}:
        for item in file.iterdir():
            item.unlink()
        file.rmdir()
    TLS.clear()


class NativeGuardrails:
    """The guardrails inside the program. They belong to the gate that is made next."""

    def __init__(self, case: Any, **limits: Any) -> None:
        self.case, self.limits = case, limits
        self.file = case.path.parent / f"stopped-{id(self)}"
        self.gates: Gates | None = None

    def ask(self, command: str, agent: str, operator: str = "") -> Any:
        assert self.gates
        return self.gates.ask(command, agent=agent, operator=operator)

    def stop(self, agent: str, operator: str) -> None:
        self.ask("stop", agent, operator)

    def resume(self, agent: str, operator: str) -> None:
        self.ask("resume", agent, operator)

    def is_stopped(self, agent: str) -> bool:
        return self.ask("is_stopped", agent)


class NativeGate:
    """The methods of ``AiDomainGate``, decided by the program."""

    def __init__(self, gates: Gates, core: Any) -> None:
        self.gates, self.core = gates, core
        core.remove_all()

    def enroll(self, agents: Any) -> None:
        before, self.gates.agents = self.gates.agents, {
            name: {"kind": item.kind.value, "key": {"secret": item.key._secret.decode()}}
            for name, item in agents.items()
        }
        try:
            self.gates.update()
        except ValueError:
            self.gates.agents = before
            raise
        self.end()

    def submit(self, translator: object, signed: object, grant: object) -> GateDecision:
        self.gates.update()
        return self.carry_out(self.gates.ask(
            "submit", translator=text(translator), request=text(signed), grant=text(grant)
        ), text(signed))

    def carry_out(self, answer: dict[str, Any], signed: str = "") -> GateDecision:
        """Ask the core as the network part of the program does."""
        if answer["next"] == "answer":
            return self.decision(answer)
        value = json.loads(bytes.fromhex(signed.partition(".")[0])) if signed else self.approved
        request = AgentRequest(value["id"], value["agent"], value["action"], value["target"],
                               value["created_at"], value["parameters"])
        if answer["next"] == "read":
            try:
                found: dict[str, Any] = {"answered": True, "result": self.core.read(request)}
            except TimeoutError:
                found = {"answered": False}
            return self.decision(self.gates.ask(
                "read_done", agent=request.agent, target=request.target, **found))
        try:
            self.core.apply(Effect(answer["reference"], request, answer["ends_at"]))
            confirmed = True
        except TimeoutError:
            confirmed = False
        done = self.gates.ask("applied", reference=answer["reference"], confirmed=confirmed)
        if not confirmed:
            self.end()
        return self.decision(done)

    @staticmethod
    def decision(answer: dict[str, Any]) -> GateDecision:
        return GateDecision(GateOutcome(answer["outcome"]), answer["reason"], answer["reference"],
                            answer["result"])

    def end(self) -> None:
        """Remove what has to end. The other changes end too if one cannot be recorded."""
        failure = None
        for reference in self.gates.ask("maintain"):
            try:
                self.core.remove(reference)
                confirmed = True
            except TimeoutError:
                confirmed = False
            try:
                self.gates.ask("removed", reference=reference, confirmed=confirmed)
            except OSError as error:
                failure = error
        if failure:
            raise failure

    def maintain(self) -> list[str]:
        self.gates.update()
        self.end()
        return self.gates.ask("ending")

    def reviews(self) -> dict[str, AgentRequest]:
        return {key: AgentRequest("", "", "", "", 0, value)
                for key, value in self.gates.ask("reviews").items()}

    @property
    def _waiting(self) -> dict[str, AgentRequest]:
        return self.reviews()

    def approve(self, reference: str, operator: str) -> GateDecision:
        self.gates.update()
        waiting = self.reviews().get(reference)
        self.approved = {"id": "", "agent": "", "action": "", "target": "", "created_at": 0,
                         "parameters": waiting.parameters if waiting else {}}
        return self.carry_out(self.gates.ask("approve", reference=reference, operator=operator))

    def reject(self, reference: str, operator: str) -> None:
        self.gates.ask("reject", reference=reference, operator=operator)


class NativeGateway:
    """The methods of ``PsDomainGateway``, decided by the program."""

    def __init__(self, gates: Gates) -> None:
        self.gates = gates

    def connect(self, device: str, agent: str, grant: object, network: str) -> AccessDecision:
        self.gates.update()
        reason = self.gates.ask("connect", device=device, agent=agent, grant=text(grant), network=network)
        if reason == "grant_deadline_missing_or_passed":
            self.gates.case.hub.return_for_clearance(device, reason)
        allowed = reason == "policy_allow"
        return AccessDecision(AccessOutcome.ALLOW if allowed else AccessOutcome.DENY, reason, "lab-ps-access-v3")

    def cleared_agents(self, device: str) -> dict[str, frozenset[str]] | None:
        self.gates.update()
        found = self.gates.ask("cleared_agents", device=device)
        return None if found is None else {name: frozenset(ranges) for name, ranges in found.items()}

    def device_cleared(self, device: str) -> bool:
        return self.cleared_agents(device) is not None


class NativeAiDomain(ai.AiDomainTestCase):
    """The same lab, but the program decides."""

    gates: Gates | None = None

    def new_guardrails(self, **limits: Any) -> Any:
        return NativeGuardrails(self, **limits)

    def new_gate(self, **changes: Any) -> Any:
        if self.gates:
            self.gates.close()
        rules = changes.get("rules", ai.RULES)
        limits = self.guardrails.limits  # type: ignore[attr-defined]
        names = {key: sorted(changes.get(key, value)) if not isinstance(changes.get(key), str) else changes[key]
                 for key, value in (("translators", {ai.TRANSLATOR}), ("operators", {ai.OPERATOR}))}
        self.gates = self.guardrails.gates = Gates(self, {  # type: ignore[attr-defined]
            **names, "capabilities": [*ai.RULES, "unknown.action", "ps_domain.connect"],
            "rules": {name: as_settings(rule) for name, rule in rules.items()},
            "stopped": str(self.guardrails.file), **limits,  # type: ignore[attr-defined]
        }, changes.get("present", lambda site, device: (site, device) in self.sites))
        self.gateway: Any = NativeGateway(self.gates)
        gate = NativeGate(self.gates, self.core)
        gate.enroll({name: ai.EnrolledAgent(kind, ai.KEYS[name]) for name, kind in ai.AGENTS.items()})
        return gate


class IdentityTests(NativeAiDomain, ai.IdentityTests):
    """Who asks, and whether somebody in between has changed something."""

    def test_other_kinds_of_keys(self) -> None:
        """An agent with a key pair, which is what the Hub sends over the network."""
        key = PrivateKey()
        assert self.gates
        self.gates.agents[ai.HELPER]["key"] = {"public": key.raw.hex()}
        grant = self.grant()
        self.assertEqual(self.gate.submit(ai.TRANSLATOR, sign_request(self.request(), grant, key), grant).reason,
                         "policy_allow")
        other = sign_request(self.request(), grant, PrivateKey())
        self.assertEqual(self.gate.submit(ai.TRANSLATOR, other, grant).reason, "request_not_authentic")
        for wrong in ({"public": key.raw.hex()[:-2]}, {"public": "é"}, {"secret": "short"}, {}, {"public": 1},
                      {"public": key.raw.hex().upper()}, {"public": key.raw.hex(), "secret": "k" * 32}):
            self.gates.agents[ai.HELPER]["key"] = wrong
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                self.gates.update()


class RightsTests(NativeAiDomain, ai.RightsTests):
    """What an authentic agent may do, and on whom."""


class StandingTests(NativeAiDomain, ai.StandingTests):
    """What happens when trust is lost, before and after a decision."""

    def test_a_stopped_agent_stays_stopped_after_a_restart(self) -> None:
        self.guardrails.stop(ai.HELPER, ai.OPERATOR)
        self.gate = self.new_gate()
        self.now += 2
        self.assertEqual(self.ask(), "agent_stopped")
        self.guardrails.resume(ai.HELPER, ai.OPERATOR)
        self.gate = self.new_gate()
        self.now += 2
        self.assertEqual(self.ask(), "policy_allow")

    def test_only_an_operator_can_stop_or_resume(self) -> None:
        for who in (ai.HELPER, ai.TRANSLATOR, ""):
            for change in (self.guardrails.stop, self.guardrails.resume):
                with self.assertRaises(PermissionError):
                    change(ai.HELPER, who)

    def test_an_old_message_of_the_hub_changes_nothing(self) -> None:
        """Otherwise an earlier Hub could clear a device again that the present one has blocked."""
        assert self.gates
        self.lose("phone-1")
        self.gates.update()
        old = {"lease_s": 60, "cleared": {"phone-1": "x"}, "agent_devices": None, "present": {},
               "revoked": [], "agents": {}}
        for number in ([1, self.gates.count], [1, 0], [0, 999]):
            self.assertIsNone(self.gates.ask("update", number=number, **old))
        self.assertEqual(self.ask(), "host_not_cleared")

    def test_damaged_messages_of_the_hub_are_refused(self) -> None:
        assert self.gates
        good = {"number": [9, 9], "lease_s": 60, "cleared": {"phone-1": "x"}, "agent_devices": None,
                "present": {"edge-1": ["phone-1"]}, "revoked": [], "agents": self.gates.agents}
        for change in ({"number": [9]}, {"number": [-1, 9]}, {"number": [9, 1.5]}, {"number": 9},
                       {"lease_s": 0}, {"lease_s": 61}, {"lease_s": "5"}, {"lease_s": True},
                       {"cleared": ["phone-1"]}, {"cleared": {"phone-1": ""}}, {"cleared": {"": "x"}},
                       {"cleared": {"phone-1": 1}}, {"agent_devices": "phone-1"}, {"agent_devices": [1]},
                       {"present": {"edge-1": "phone-1"}}, {"present": []}, {"revoked": None},
                       {"agents": []}, {"agents": {ai.HELPER: {"kind": "robot", "key": {"secret": "k" * 32}}}},
                       {"agents": {ai.HELPER: {"kind": "device"}}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.gates.ask("update", **(good | change))
        self.assertEqual(self.gates.ask("update", **good), [])


    def test_wrong_networks_are_refused_like_in_python(self) -> None:
        for number, wrong in enumerate(({}, *ps.WRONG_NETWORKS)):
            with self.subTest(wrong=wrong):
                if not number:  # No network at all is no mistake
                    Gates(self, {"networks": wrong}).close()
                    continue
                with self.assertRaises(ValueError):
                    Gates(self, {"networks": wrong})


class LimitTests(NativeAiDomain, ai.LimitTests):
    """Many small requests, many agents, and agents that work against each other."""


class ApprovalTests(NativeAiDomain, ai.ApprovalTests):
    """Actions with great impact, and attempts to get around the person."""


class FailureTests(NativeAiDomain, ai.FailureTests):
    """Failures of the core, the log, and the clock."""

    def test_nothing_changes_without_an_audit_record(self) -> None:
        assert self.gates
        self.ask(ai.PLANNER, ai.ROUTE, "phone-1", to="edge")
        self.ask(ai.PLANNER, ai.ROUTE, "phone-2", to="edge")
        self.gates.log.write_text("", encoding="utf-8")
        with self.assertRaises(OSError):
            self.ask()
        self.assertEqual(len(self.core.effects), 2)
        self.now += 60  # But access ends, also without a record
        with self.assertRaises(OSError):
            self.gate.maintain()
        self.assertFalse(self.core.effects)

    def test_a_gate_that_stands_down_takes_its_changes_back(self) -> None:
        """The program has no such order. A Hub that is silent has the same effect."""
        self.assertEqual(self.ask(), "policy_allow")
        grant = self.grant()
        signed = sign_request(self.request(ai.OTHER, ai.RATE, "phone-2"), grant, ai.KEYS[ai.OTHER])
        assert self.gates
        self.now += 59
        self.gate.end()  # type: ignore[attr-defined]
        self.assertEqual(len(self.core.effects), 1)
        self.now += 1
        self.gate.end()  # type: ignore[attr-defined]
        self.assertFalse(self.core.effects)
        del signed

    def test_a_gate_stands_down_even_if_the_core_does_not_answer(self) -> None:
        """Without the Hub, no device is cleared, whatever was decided before."""
        assert self.gates
        self.now += 60
        grant = self.grant()
        signed = sign_request(self.request(), grant, ai.KEYS[ai.HELPER])
        answer = self.gates.ask("submit", translator=ai.TRANSLATOR, request=signed, grant=grant)
        self.assertEqual(answer["reason"], "host_not_cleared")

    def test_wrong_rules_are_refused(self) -> None:
        good: dict[str, Any] = {"kinds": ["device"]}
        for case in (
            {"kinds": []}, {"kinds": ["robot"]}, {"kinds": "device"}, {"numbers": {"x": [2, 1]}},
            {"numbers": {"x": [0]}}, {"numbers": {"x": 1}}, {"amount": "x"},
            {"numbers": {"x": [-1, 1]}, "amount": "x"}, {"total": 0}, {"per_host": -1}, {"total": True},
            {"lasts_s": 0}, {"pause_s": -1}, {"only_reads": True, "needs_approval": True},
            {"numbers": {"x": [0, 1]}, "choices": {"x": ["a"]}}, {"maximum": 1},
        ):
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, "sba-native: "):
                Gates(self, {"rules": {"a": good | case}})
        for names in ({"translators": ai.TRANSLATOR}, {"translators": [""]}, {"grant_keys": {}},
                      {"valid_s": 0}, {"longest_grant_s": 0}, {"requests_per_minute": 0},
                      {"reviews_per_host": 0}, {"grant_keys": {"": {"secret": "short"}}}, {"other": 1}):
            with self.subTest(names=names), self.assertRaisesRegex(ValueError, "sba-native: "):
                Gates(self, {"rules": {}, **names})

    def test_python_can_verify_the_log(self) -> None:
        self.ask()
        self.ask(ai.HELPER, ai.RATE, "phone-2")
        assert self.gates
        self.assertGreater(verify_audit_log(self.gates.log, KEY)[0], 2)


class PsDomainTests(ps.PsDomainTests):
    """Agents on a device that open a connection, decided by the program."""

    def setUp(self) -> None:
        super().setUp()
        self.gates = Gates(self, {})
        self.gateway: Any = NativeGateway(self.gates)
        self.bootstrap = BootstrapAgent(
            "d", {"telemetry": hashlib.sha256(self.CODE).hexdigest()}, self.gateway
        )

    def test_a_wrong_list_of_agent_devices_is_refused(self) -> None:
        """Here the list comes with the state of the Hub. Wrong ones are in ``StandingTests``."""
        self.clear()
        for devices, expected in ((["e"], "device_not_enrolled_for_agents"), ([], "device_not_enrolled_for_agents"),
                                  (["d"], "policy_allow"), (None, "policy_allow")):
            self.gates.agent_devices = devices
            with self.subTest(devices=devices):
                reason = self.gateway.connect("d", "telemetry", self.grant(), "enterprise-ps").reason
                self.assertEqual(reason, expected)

    def test_a_grant_from_a_ring_of_keys(self) -> None:
        """The issuer changes its key, and both the old and the new one count."""
        old, new = PrivateKey(), PrivateKey()
        gates = Gates(self, {"grant_keys": {name: {"public": key.raw.hex()}
                                            for name, key in (("old", old), ("new", new))}})
        self.clear()
        gateway = NativeGateway(gates)
        for name, expected in (("old", "policy_allow"), ("new", "policy_allow"), ("other", "grant_not_valid")):
            ring = KeyRing({"old": old, "new": new, "other": PrivateKey()}, name)
            grants = type(self.grants)("lab", ring, clock=lambda: self.now)
            grant = grants.issue(subject="d/telemetry", audience="ps-domain-gateway",
                                 capabilities=["ps_domain.connect"], targets=["enterprise-ps"])
            with self.subTest(name=name):
                self.assertEqual(gateway.connect("d", "telemetry", grant, "enterprise-ps").reason, expected)

    def test_a_device_that_was_sent_back_waits_for_the_hub(self) -> None:
        """The clearance ends at the gate at once, and the Hub is told until it has acted."""
        self.clear()
        expired = self.grant(lifetime_s=1)
        good = self.grant()
        self.now = 1.0
        self.gates.update()
        ask = self.gates.ask
        reason = ask("connect", device="d", agent="telemetry", grant=expired, network="enterprise-ps")
        self.assertEqual(reason, "grant_deadline_missing_or_passed")
        self.assertIs(self.hub.state("d"), DeviceState.PRODUCTION)  # It does not know yet
        connect = {"device": "d", "agent": "telemetry", "grant": good, "network": "enterprise-ps"}
        self.assertEqual(ask("connect", **connect), "device_not_cleared")
        state = {"lease_s": 60, "agent_devices": None, "present": {}, "revoked": [], "agents": {}}
        old = self.hub.clearance("d")
        for number in (8, 9):  # The same clearance again does not help
            self.assertEqual(ask("update", number=[2, number], cleared={"d": old}, **state), ["d"])
            self.assertEqual(ask("connect", **connect), "device_not_cleared")
        self.hub.return_for_clearance("d", reason)
        nonce = self.hub.next_nonce("d")
        self.hub.submit_evidence("d", nonce, replace(GOOD, device_id="d"))
        self.assertEqual(ask("update", number=[3, 0], cleared={"d": self.hub.clearance("d")}, **state), [])
        self.assertEqual(ask("connect", **connect), "policy_allow")


class SameDecisionTests(NativeAiDomain):
    """The Python gate and the C++ gate get the same input, and must say the same."""

    def test_random_requests_get_the_same_answer_from_both(self) -> None:
        chance = random.Random(11)
        native = self.gate
        python_core, native_core = ai.Core(), self.core
        python_rails = ai.AiDomainTestCase.new_guardrails(self)
        self.core, self.guardrails = python_core, python_rails
        self.gateway = ai.PsDomainGateway(
            self.hub, self.grants, ai.GovernanceAgent({"lab"}, {"ps_domain.connect"}), self.audit, NETWORKS)
        python = ai.AiDomainTestCase.new_gate(self)
        assert self.gates
        self.now += 2
        native.maintain()
        # The same moment of the start, so that both refuse the same early requests
        seen: dict[str, int] = {}
        grants: dict[str, str] = {}
        actions = (*ai.RULES, "unknown.action", "core.delete", "a sentence")
        values: tuple[dict[str, Any], ...] = (
            {"mbps": 10}, {"mbps": 50}, {"mbps": 51}, {"mbps": "10"}, {"to": "edge"}, {"to": "x"},
            {"slice": "ps"}, {}, {"mbps": 1, "to": "edge"},
        )
        for step in range(700):
            name = chance.choice(list(ai.AGENTS))
            action = chance.choice(actions) if chance.random() < 0.3 else ai.RATE
            target = chance.choice(("phone-1", "phone-2", "phone-3", "phone-9", name.partition("/")[0]))
            request = self.request(name, action, target, **(
                chance.choice(values) if chance.random() < 0.4 else {
                    ai.RATE: {"mbps": chance.randint(1, 50)}, ai.ROUTE: {"to": "edge"},
                    ai.SLICE: {"slice": "ps"}}.get(action, {})))
            request = replace(request, created_at=self.now + chance.choice((0, 0, 0, 0, -11, 2)))
            if name not in grants or chance.random() < 0.1:
                grants[name] = self.grant(name, lifetime_s=chance.choice((5, 300)))
            grant = grants[chance.choice(list(grants))] if chance.random() < 0.05 else grants[name]
            signed = sign_request(request, grant, ai.KEYS[name if chance.random() < 0.97 else ai.HELPER])
            who = ai.TRANSLATOR if chance.random() < 0.97 else "translator-2"
            answers = [gate.submit(who, signed, grant) for gate in (python, native)]
            with self.subTest(step=step, request=request):
                self.assertEqual(answers[0].reason, answers[1].reason)
                self.assertEqual(answers[0].for_agent()[0], answers[1].for_agent()[0])
            seen[answers[0].reason] = seen.get(answers[0].reason, 0) + 1
            if chance.random() < 0.1:
                self.grants.revoke(grants.pop(name))
            if chance.random() < 0.05:
                self.sites ^= {("edge-1", chance.choice(("phone-1", "phone-2")))}
            if chance.random() < 0.03:
                self.lose(chance.choice(("phone-1", "phone-2")))
            for device in ("phone-1", "phone-2"):
                if self.hub.state(device) is DeviceState.QUARANTINED and chance.random() < 0.3:
                    nonce = self.hub.next_nonce(device)
                    self.hub.submit_evidence(device, nonce, replace(GOOD, device_id=device))
                elif self.hub.state(device) is DeviceState.BLOCKED:
                    self.hub.release(device, ai.OPERATOR)
            if chance.random() < 0.1:
                self.gates.ask("resume", agent=name, operator=ai.OPERATOR)
                python_rails.resume(name, ai.OPERATOR)
            self.now += chance.choice((0, 0, 1, 7, 40))
            python.maintain()
            native.maintain()
            self.assertEqual(
                sorted((e.request.agent, e.request.target, e.ends_at) for e in python_core.effects.values()),
                sorted((e.request.agent, e.request.target, e.ends_at) for e in native_core.effects.values()))
        # Many different decisions, or the comparison would say little
        self.assertGreater(len(seen), 18, seen)
        self.assertGreater(seen["policy_allow"], 25)


class SameConnectionTests(NativeAiDomain):
    """The Python gateway and the C++ gateway get the same connections."""

    def test_random_connections_get_the_same_answer_from_both(self) -> None:
        chance = random.Random(5)
        native = self.gateway
        python = ai.PsDomainGateway(
            self.hub, self.grants, ai.GovernanceAgent({"lab"}, {"ps_domain.connect"}), self.audit,
            NETWORKS, agent_stopped=self.guardrails.is_stopped)
        networks = (*NETWORKS, "elsewhere")
        used: list[str] = []
        reasons: set[str] = set()
        sizes: set[int] = set()
        for step in range(400):
            agent = chance.choice(("a", "b"))
            network = chance.choice(networks)
            grant = self.grants.issue(
                subject=f"phone-1/{agent}", audience="ps-domain-gateway",
                capabilities=["ps_domain.connect"], lifetime_s=chance.choice((20, 60, 300)),
                targets=[network if chance.random() < 0.9 else chance.choice(networks)])
            answers = [item.connect("phone-1", agent, grant, network).reason for item in (python, native)]
            used.append(grant)
            if chance.random() < 0.3:
                self.grants.revoke(used.pop(chance.randrange(len(used))))
            if chance.random() < 0.03:
                self.hub.withdraw(["phone-1"], "test")
                self.hub.submit_evidence("phone-1", self.hub.next_nonce("phone-1"),
                                         replace(GOOD, device_id="phone-1"))
            self.now += chance.choice((0, 0, 1, 7))
            allowed = [item.cleared_agents("phone-1") for item in (python, native)]
            with self.subTest(step=step):
                self.assertEqual(*answers)
                self.assertEqual(*allowed)
            reasons.add(answers[0])
            sizes.add(sum(map(len, allowed[0] or {})))
        self.assertGreaterEqual(reasons, {
            "policy_allow", "network_has_no_addresses", "target_outside_principal_scope"})
        self.assertGreater(len(sizes), 2)


CORE, ACCESS, TRANSLATOR = (NfIdentity(f"{number:08x}-0000-4000-8000-000000000000", kind, "001-01")
                            for number, kind in ((20, "AF"), (21, "SMF"), (22, "AF")))


class NetworkTests(TestCase):
    """The gate as a service: HTTP/2 and mutual TLS, the Hub in Python, and a core."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.authority = LabCertificateAuthority()
        (self.folder / "ca.pem").write_bytes(self.authority.certificate_pem)
        self.revoked = self.folder / "revoked.pem"
        self.revoked.write_bytes(self.authority.revocation_list())
        self.holders = {who: Holder(self.folder, self.authority, who)
                        for who in (HUB, UDM, CORE, ACCESS, TRANSLATOR, AMF, SMF)}
        self.changes: dict[str, Any] = {"left over": {}}
        self.calls: list[tuple[str, str]] = []
        self.status, self.reading = 204, b'{"cell": "cell-17"}'
        self.core = Http2Server(self.answer_as_core, self.holders[CORE].context(server=True)).start()
        self.addCleanup(self.core.close)
        self.hub = QuarantineController(AccessPolicy(), AuditLog(self.folder / "hub.jsonl", KEY))
        for device in ("phone-1", "phone-2", "edge-1"):
            self.hub.submit_evidence(device, self.hub.admit(device), replace(GOOD, device_id=device))
        self.issuer = PrivateKey()
        self.grants = GrantAuthority("lab", self.issuer)
        self.keys = {ai.HELPER: PrivateKey(), ai.PLANNER: PrivateKey()}
        (self.folder / "audit.key").write_bytes(KEY)
        self.program = self.start()
        self.gate = self.remote()
        self.gate.maintain()
        time.sleep(max(0.0, self.started + 1.1 - time.time()))  # Requests from before do not count

    def settings(self) -> dict[str, Any]:
        certificate, key = self.holders[UDM].paths  # The gate has the certificate of any function
        return {
            "tls": {"certificate": str(certificate), "key": str(key),
                    "authority": str(self.folder / "ca.pem"), "revoked": str(self.revoked)},
            "threads": THREADS, "request_ms": 1000,
            "gate": {
                "hub_id": HUB.instance_id, "translators": [TRANSLATOR.instance_id],
                "access": [ACCESS.instance_id], "operators": ["alice"], "issuer": "lab",
                "grant_keys": {"": {"public": self.issuer.raw.hex()}},
                "capabilities": [*ai.RULES, "ps_domain.connect"], "networks": NETWORKS,
                "rules": {name: as_settings(rule) for name, rule in ai.RULES.items()},
                "core": {"host": "127.0.0.1", "port": self.core.port, "id": CORE.instance_id},
                "stopped": str(self.folder / "stopped"),
                "audit": {"path": str(self.folder / "gate.jsonl"), "key": str(self.folder / "audit.key")},
            },
        }

    def start(self) -> Program:
        program = Program(self.settings(), self.folder)
        self.started = time.time()
        self.addCleanup(program.close)
        self.until(lambda: not self.changes)
        return program

    def until(self, condition: Any) -> None:
        for _ in range(250):
            if condition():
                return
            time.sleep(0.02)
        self.fail("it did not happen in five seconds")

    def remote(self, **options: Any) -> RemoteGate:
        gate = RemoteGate(self.client(HUB), self.hub, present=lambda: {"edge-1": ["phone-1", "phone-2"]},
                          revoked=self.grants._revocations.ids, **options)  # type: ignore[attr-defined]
        gate.enroll({name: ai.EnrolledAgent(ai.AGENTS[name], key.public) for name, key in self.keys.items()})
        return gate

    def client(self, who: NfIdentity) -> Http2Client:
        client = Http2Client("127.0.0.1", self.program.port, self.holders[who].context(server=False),
                             UDM.instance_id)
        self.addCleanup(client.close)
        return client

    def answer_as_core(self, caller: NfIdentity, request: Request) -> Response:
        """Play the core: remember changes, and answer as the test wants."""
        self.calls.append((request.method, request.path))
        if caller != UDM:
            return Response(403)
        reference = request.path.removeprefix("/lab-core/v1/changes").strip("/")
        if request.path == "/lab-core/v1/readings":
            return Response(self.status if self.status != 204 else 200, {}, self.reading)
        if request.method == "PUT":
            self.changes[reference] = json.loads(request.body)
        elif not reference:
            self.changes.clear()
        elif self.status == 204:
            return Response(204 if self.changes.pop(reference, None) else 404)
        return Response(self.status)

    def grant(self, agent: str = ai.HELPER, audience: str = "ai-domain-gate", **changes: Any) -> str:
        return self.grants.issue(**{
            "subject": agent, "audience": audience, "capabilities": [*ai.RULES, "ps_domain.connect"],
            "targets": ["phone-1", "phone-2", "internet"], "lifetime_s": 60, **changes})

    def send(self, agent: str = ai.HELPER, action: str = ai.RATE, target: str = "phone-1",
             parameters: Any = None, who: NfIdentity = TRANSLATOR) -> Any:
        """Send a request of an agent, and return the status and the answer."""
        grant = self.grant(agent)
        request = AgentRequest(os.urandom(8).hex(), agent, action, target, time.time(),
                               {"mbps": 10} if parameters is None else parameters)
        return self.post(who, "/lab-ai/v1/requests",
                         {"request": sign_request(request, grant, self.keys[agent]), "grant": grant})

    def post(self, who: NfIdentity, path: str, body: Any, method: str = "POST") -> tuple[int, Any]:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        client = self.client(who)
        try:
            answer = client.request(method, path, {"content-type": "application/json"}, data)
        finally:
            client.close()  # One function may have only 16 connections
        return answer.status, json.loads(answer.body) if answer.body else None

    def reasons(self) -> list[str]:
        return [json.loads(line)["reason"] for line in (self.folder / "gate.jsonl").read_text().splitlines()]

    def test_a_change_reaches_the_core_and_ends_with_the_clearance(self) -> None:
        status, answer = self.send()
        self.assertEqual((status, answer["outcome"]), (200, "allow"))
        change = self.changes[answer["reference"]]
        self.assertEqual({key: change[key] for key in ("agent", "action", "target", "parameters")},
                         {"agent": ai.HELPER, "action": ai.RATE, "target": "phone-1", "parameters": {"mbps": 10}})
        self.hub.block("phone-1", "alice")
        self.gate.maintain()
        self.until(lambda: not self.changes)
        self.until(lambda: "host_not_cleared" in self.reasons())

    def test_a_refused_agent_does_not_learn_the_reason(self) -> None:
        for arguments in ((ai.HELPER, ai.RATE, "phone-2"), (ai.PLANNER, ai.RATE, "phone-9")):
            self.assertEqual(self.send(*arguments), (403, {"outcome": "deny", "reference": ""}))
        self.assertIn("target_is_another_device", self.reasons())

    def test_data_from_the_core_passes_unless_it_holds_a_secret(self) -> None:
        status, answer = self.send(action=ai.LOCATION, parameters={})
        self.assertEqual((status, answer["result"]), (200, {"cell": "cell-17"}))
        for text, reason in ((b'{"id": "imsi-001010000000001"}', "output_holds_a_secret"),
                             (b"not JSON", "core_did_not_answer")):
            self.reading = text
            status, answer = self.send(action=ai.LOCATION, parameters={})
            self.assertEqual((status, "result" in answer), (403, False))
            self.assertEqual(self.reasons()[-1], reason)

    def test_a_change_that_the_core_does_not_confirm_is_taken_back(self) -> None:
        self.status = 500
        self.assertEqual(self.send()[0], 403)
        self.assertEqual(len(self.changes), 1)  # It was made all the same
        self.status = 204
        self.until(lambda: not self.changes)  # And is removed as soon as the core works again

    def test_a_silent_hub_ends_everything(self) -> None:
        self.assertEqual(self.send()[0], 200)
        short = self.remote(lease_s=0.3)
        short.maintain()
        self.until(lambda: not self.changes)
        self.assertEqual(self.send()[0], 403)
        self.assertEqual(self.reasons()[-1], "host_not_cleared")

    def test_each_caller_may_do_only_its_own_work(self) -> None:
        paths = [("PUT", "/lab-ai/v1/state"), ("GET", "/lab-ai/v1/reviews"),
                 ("POST", "/lab-ai/v1/reviews/x/approve"), ("POST", "/lab-ai/v1/reviews/x/reject"),
                 ("POST", "/lab-ai/v1/agents/stop"), ("POST", "/lab-ai/v1/agents/resume")]
        for who in (TRANSLATOR, ACCESS, AMF):
            for method, path in paths:
                with self.subTest(who=who.nf_type, path=path):
                    self.assertIn(self.post(who, path, {"operator": "alice", "agent": "*"}, method)[0], (403, 404))
        for who in (TRANSLATOR, HUB, AMF):
            for path in ("/lab-ps/v1/connections", "/lab-ps/v1/agents"):
                with self.subTest(who=who.nf_type, path=path):
                    self.assertIn(self.post(who, path, {"device": "phone-1"})[0], (403, 404))
        for who in (HUB, ACCESS, AMF):
            self.assertEqual(self.send(who=who)[0], 403)
            self.assertEqual(self.reasons()[-1], "translator_not_known")
        self.assertFalse(self.changes)

    def test_damaged_messages_are_refused(self) -> None:
        for who, path in ((TRANSLATOR, "/lab-ai/v1/requests"), (ACCESS, "/lab-ps/v1/connections"),
                          (HUB, "/lab-ai/v1/agents/stop"), (HUB, "/lab-ai/v1/reviews/x/approve")):
            for body in (b"", b"[]", b"{", b"null", b"[" * 5000, b'{"request": 1}', b"\xff",
                         b'{"device": 1}', b'{"agent": [], "operator": {}}'):
                with self.subTest(path=path, body=body[:20]):
                    self.assertEqual(self.post(who, path, body)[0], 400)
        for body in (b"{}", b'{"agents": {}}', b"[]"):
            self.assertEqual(self.post(HUB, "/lab-ai/v1/state", body, "PUT")[0], 400)
        for method, path, expected in (("GET", "/lab-ai/v1/requests", 405), ("POST", "/lab-ai/v1/state", 405),
                                       ("POST", "/lab-ai/v1/reviews", 405), ("POST", "/x", 404)):
            who = TRANSLATOR if "requests" in path else HUB
            self.assertEqual(self.post(who, path, {"agents": {}}, method)[0], expected)
        self.assertEqual(self.send()[0], 200)  # And the program still works

    def test_a_person_decides_about_a_slice(self) -> None:
        status, answer = self.send(action=ai.SLICE, parameters={"slice": "urllc"})
        self.assertEqual((status, answer["outcome"]), (200, "review"))
        self.assertFalse(self.changes)
        self.assertEqual(self.gate.reviews()[answer["reference"]]["parameters"], {"slice": "urllc"})
        for wrong in ((answer["reference"], "mallory"), ("guess", "alice"), ("", "alice"), ("../x", "alice")):
            with self.subTest(wrong=wrong), self.assertRaises(PermissionError):
                self.gate.approve(*wrong)
        self.assertTrue(self.gate.approve(answer["reference"], "alice"))
        self.assertEqual([item["parameters"] for item in self.changes.values()], [{"slice": "urllc"}])
        second = self.send(ai.PLANNER, ai.SLICE, "phone-2", {"slice": "ps"})[1]["reference"]
        self.gate.reject(second, "alice")
        self.assertEqual(self.gate.reviews(), {})
        third = self.send(ai.PLANNER, ai.SLICE, "phone-2", {"slice": "ps"})[1]["reference"]
        self.hub.block("phone-2", "alice")
        self.gate.maintain()
        self.assertFalse(self.gate.approve(third, "alice"))

    def test_an_operator_stops_an_agent_and_a_restart_does_not_free_it(self) -> None:
        self.assertEqual(self.send()[0], 200)
        with self.assertRaises(PermissionError):
            self.gate.stop(ai.HELPER, "mallory")
        self.gate.stop(ai.HELPER, "alice")
        self.until(lambda: not self.changes)
        self.changes["left over"] = {}  # A change that the next process does not know
        self.program.close()
        self.program = self.start()
        gate = self.remote()
        gate.maintain()
        time.sleep(max(0.0, self.started + 1.1 - time.time()))
        self.assertEqual(self.send()[0], 403)
        self.assertEqual(self.reasons()[-1], "agent_stopped")
        self.assertGreater(verify_audit_log(self.folder / "gate.jsonl", KEY)[0], 4)

    def test_nothing_is_decided_before_the_core_has_forgotten_old_changes(self) -> None:
        self.program.close()
        self.changes["left over"], self.status = {}, 503
        original = self.changes
        self.changes = type("Stubborn", (dict,), {"clear": lambda _: None})(original)
        program = Program(self.settings(), self.folder)
        self.addCleanup(program.close)
        self.program = program
        self.assertEqual(self.send()[0], 503)
        self.changes, self.status = {}, 204
        self.until(lambda: self.send()[0] != 503)

    def test_a_connection_of_an_agent_and_a_device_that_is_sent_back(self) -> None:
        def connect(grant: str) -> tuple[int, Any]:
            return self.post(ACCESS, "/lab-ps/v1/connections",
                             {"device": "phone-1", "agent": "helper", "grant": grant, "network": "internet"})

        good = self.grant(audience="ps-domain-gateway")
        self.assertEqual(connect(good), (200, {"allowed": True, "reason": "policy_allow"}))
        agents = {"device": "phone-1"}
        self.assertEqual(self.post(ACCESS, "/lab-ps/v1/agents", agents), (200, {"agents": {"helper": ["203.0.113.0/24"]}}))
        self.grants.revoke(good)
        self.gate.maintain()
        self.assertEqual(self.post(ACCESS, "/lab-ps/v1/agents", agents), (200, {"agents": {}}))
        ended = self.grant(audience="ps-domain-gateway", lifetime_s=0.01)
        time.sleep(0.05)
        self.assertEqual(connect(ended)[1]["reason"], "grant_deadline_missing_or_passed")
        self.assertEqual(self.post(ACCESS, "/lab-ps/v1/agents", agents), (200, {"agents": None}))
        self.assertIs(self.hub.state("phone-1"), DeviceState.PRODUCTION)
        self.gate.maintain()
        self.assertIs(self.hub.state("phone-1"), DeviceState.QUARANTINED)
        self.gate.maintain()

    def test_an_earlier_hub_can_no_longer_give_orders(self) -> None:
        self.remote(term=2**50).maintain()
        with self.assertRaisesRegex(OSError, "409"):
            self.gate.maintain()

    def test_only_keys_that_cannot_sign_are_sent(self) -> None:
        with self.assertRaises(ValueError):
            self.gate.enroll({ai.HELPER: ai.EnrolledAgent(ai.DEVICE, ai.KEYS[ai.HELPER])})
        for lease in (0, 61, float("nan"), "5"):
            with self.assertRaises(ValueError):
                self.remote(lease_s=lease)

    def test_many_agents_at_once_do_not_pass_a_limit_together(self) -> None:
        """Requests on several connections, and with several threads in the program."""
        answers: list[int] = []

        def work(target: str) -> None:
            answers.append(self.send(ai.PLANNER, ai.RATE, target, {"mbps": 40})[0])

        threads = [threading.Thread(target=work, args=(target,)) for target in ("phone-1", "phone-2") * 4]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual((len(answers), len(self.changes)), (8, 1))
        self.assertEqual(answers.count(200), 1)


# The classes that these tests extend must not run a second time here
del Callable
