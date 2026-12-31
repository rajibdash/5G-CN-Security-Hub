#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for on-device agents and their access to the PS domain.
"""

import hashlib
import json
import sys
import threading
import time
from dataclasses import replace
from typing import Any, cast
from unittest.mock import Mock, patch

try:
    import resource
except ModuleNotFoundError:  # Windows
    resource = None

from security_hub.agents import GovernanceAgent, GrantAuthority
from security_hub.hub import (
    AuditLog,
    BootstrapAgent,
    DeviceState,
    PsDomainGateway,
    agent_subject,
    verify_audit_log,
)
from security_hub.hub.device.socket_filter import SocketFilter

from tests.hub.lab import GOOD, KEY, HubTestCase


# The eBPF filter itself is tested in a Linux kernel by bpf/test_filter.py.
# TODO: N6 - Test the filter on a target device.
class PsDomainTests(HubTestCase):
    CODE = b"agent v1"

    def setUp(self) -> None:
        super().setUp()
        self.grants = GrantAuthority("lab", KEY, clock=lambda: self.now)
        self.gateway = PsDomainGateway(
            self.hub, self.grants,
            GovernanceAgent({"lab"}, {"ps_domain.connect"}), self.audit,
        )
        self.bootstrap = BootstrapAgent(
            "d", {"telemetry": hashlib.sha256(self.CODE).hexdigest()}, self.gateway
        )

    def grant(self, agent: str = "telemetry", device: str = "d", **changes) -> str:
        return self.grants.issue(**{
            "subject": agent_subject(device, agent),
            "audience": "ps-domain-gateway",
            "capabilities": ["ps_domain.connect"],
            "targets": ["enterprise-ps"],
            **changes,
        })

    def reason(self, grant: str, agent: Any = "telemetry", code: Any = CODE,
               network: Any = "enterprise-ps") -> str:
        return self.bootstrap.connect(agent, code, grant, network).reason

    def test_agents_are_locked_until_the_device_is_cleared(self) -> None:
        grant = self.grant()
        self.assertEqual(self.reason(grant), "sockets_locked")
        self.clear()
        self.assertEqual(self.reason(grant), "policy_allow")
        self.hub.recheck(replace(GOOD, trust_score=0.8))
        self.assertEqual(self.reason(grant), "sockets_locked")

    def test_each_agent_needs_its_own_valid_grant(self) -> None:
        self.clear()
        revoked = self.grant()
        self.grants.revoke(revoked)
        self.now = 2.0
        good = self.grant()
        for expected, arguments in list[Any]([
            ("policy_allow", {"grant": good}),
            ("agent_not_approved", {"grant": good, "agent": "miner"}),
            ("agent_code_changed", {"grant": good, "code": b"agent v2"}),
            ("target_outside_principal_scope", {"grant": good, "network": "internet"}),
            ("grant_belongs_to_another_agent", {"grant": self.grant("other")}),
            ("grant_belongs_to_another_agent", {"grant": self.grant(device="e")}),
            ("grant_not_valid", {"grant": revoked}),
            ("grant_not_valid", {"grant": self.grant(audience="hub")}),
            ("grant_not_valid", {"grant": None}),
            ("capability_not_granted_to_principal",
             {"grant": self.grant(capabilities=["telemetry.read"])}),
        ]):
            with self.subTest(expected=expected):
                self.assertEqual(self.reason(**arguments), expected)

    def test_a_grant_past_its_deadline_sends_the_device_back(self) -> None:
        """Strict: the device and every agent on it must be cleared again."""
        self.clear()
        expired, good = self.grant(lifetime_s=1), self.grant()
        self.now = 1.0
        self.assertEqual(self.reason(good), "policy_allow")
        self.assertEqual(self.reason(expired), "grant_deadline_missing_or_passed")
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)
        # Also the agent with a good grant is locked out until clearance
        self.assertEqual(self.reason(good), "sockets_locked")
        self.assertEqual(
            self.gateway.connect("d", "telemetry", good, "enterprise-ps").reason,
            "device_not_cleared",
        )
        # The refusal counts: two failed attempts block it now, not three
        for _ in range(2):
            nonce = self.hub.next_nonce("d")
            self.hub.submit_evidence("d", nonce, replace(GOOD, trust_score=0.8))
        self.assertIs(self.hub.state("d"), DeviceState.BLOCKED)
        records = [record["reason"] for record in AuditLog(self.path, KEY).records()]
        self.assertEqual(records.count("grant_deadline_missing_or_passed"), 2)

    def test_a_grant_past_its_deadline_from_a_device_in_quarantine(self) -> None:
        expired = self.grant(lifetime_s=1)
        self.now = 1.0
        self.hub.admit("d")
        decision = self.gateway.connect("d", "telemetry", expired, "enterprise-ps")
        self.assertEqual(decision.reason, "device_not_cleared")
        self.assertIs(self.hub.state("d"), DeviceState.QUARANTINED)

    def test_the_network_decides_even_if_the_device_skips_its_check(self) -> None:
        self.hub.admit("d")
        grant = self.grant()
        for device in ("d", "unknown"):
            decision = self.gateway.connect(device, "telemetry", grant, "enterprise-ps")
            self.assertEqual(decision.reason, "device_not_cleared")
        self.assertEqual(verify_audit_log(self.path, KEY)[0], 3)

    def test_no_connection_without_an_audit_record(self) -> None:
        self.clear()
        self.path.write_text("damaged", encoding="utf-8")
        with self.assertRaises(OSError):
            self.reason(self.grant())

    def test_clearance_lost_during_a_decision_stops_the_connection(self) -> None:
        test = self

        class LateGovernance(GovernanceAgent):
            def authorize(self, principal, capability, target):
                test.hub.recheck(replace(GOOD, trust_score=0.1))
                return super().authorize(principal, capability, target)

        self.clear()
        gateway = PsDomainGateway(
            self.hub, self.grants,
            LateGovernance({"lab"}, {"ps_domain.connect"}), self.audit,
        )
        decision = gateway.connect("d", "telemetry", self.grant(), "enterprise-ps")
        self.assertEqual(decision.reason, "device_not_cleared")

    def test_a_block_and_a_connection_never_overlap(self) -> None:
        for number in range(30):
            device = f"d{number}"
            self.clear(device)
            grant = self.grant(device=device)
            block = threading.Thread(
                target=self.hub.recheck,
                args=(replace(GOOD, device_id=device, trust_score=0.1),),
            )
            block.start()
            self.gateway.connect(device, "telemetry", grant, "enterprise-ps")
            block.join()
        # In the log, no connection is allowed after its device was blocked
        blocked = set()
        for line in self.path.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            if record["target"] == "blocked":
                blocked.add(record["subject"])
            elif record["event"] == "ps_domain_connect":
                if record["outcome"] == "allow":
                    self.assertNotIn(record["subject"].split("/")[0], blocked)

    def test_the_bootstrap_agent_sets_the_filter(self) -> None:
        calls = []

        class Filter(SocketFilter):
            def withdraw_all(self):
                pass

            def set_cleared(self, cleared, age_s=0.0):
                calls.append(cleared)

            def approve(self, cgroup):
                calls.append(f"approve {cgroup}")

            def withdraw(self, cgroup):
                calls.append(f"withdraw {cgroup}")

        approved = {"telemetry": hashlib.sha256(self.CODE).hexdigest()}
        agent = BootstrapAgent("d", approved, self.gateway, Filter("/maps"))
        agent.sync()
        self.clear()
        agent.sync()
        self.hub.recheck(replace(GOOD, trust_score=0.1))
        agent.sync()
        with patch.object(self.gateway, "cleared_agents", side_effect=OSError("down")):
            with self.assertRaises(OSError):
                agent.sync()
        self.assertEqual(calls, [False, True, False, False])
        calls.clear()
        for name, code in (("telemetry", self.CODE), ("telemetry", b"new"), ("x", self.CODE)):
            agent.start_agent(name, code, "g")
        self.assertEqual(calls, ["withdraw g"] * 3)  # Closed until a connection is allowed
        self.assertEqual(agent._cgroups, {})  # Neither may ever be opened

    def test_the_filter_follows_the_grant_of_each_agent(self) -> None:
        opened: set[str] = set()
        broken = False

        class Filter(SocketFilter):
            cleared = False

            def withdraw_all(self):
                pass

            def set_cleared(self, cleared, age_s=0.0):
                self.cleared = cleared

            def approve(self, cgroup):
                opened.add(str(cgroup))

            def withdraw(self, cgroup):
                if broken:
                    raise OSError("bpftool failed")
                opened.discard(str(cgroup))

        digest = hashlib.sha256(self.CODE).hexdigest()
        socket_filter = Filter("/maps")
        agent = BootstrapAgent(
            "d", {"telemetry": digest, "other": digest}, self.gateway, socket_filter
        )
        agent.start_agent("telemetry", self.CODE, "t")
        agent.start_agent("other", self.CODE, "o")
        self.clear()
        self.assertTrue(agent.sync())
        self.assertEqual(opened, set())  # Cleared, but no agent has shown a grant

        def connect(name: str, grant: str, network: str = "enterprise-ps") -> str:
            return agent.connect(name, self.CODE, grant, network).reason

        first, other = self.grant(lifetime_s=100), self.grant("other", lifetime_s=50)
        self.assertEqual(connect("telemetry", first, "internet"), "target_outside_principal_scope")
        self.assertEqual(opened, set())
        self.assertEqual(connect("telemetry", first), "policy_allow")
        self.assertEqual(opened, {"t"})  # At once
        connect("other", other)
        agent.sync()
        self.assertEqual(opened, {"t", "o"})
        # A revoked grant closes the open connection of its agent, and of no other
        self.grants.revoke(first)
        agent.sync()
        self.assertEqual(opened, {"o"})
        self.assertEqual(connect("telemetry", first), "grant_not_valid")
        agent.sync()
        self.assertEqual(opened, {"o"})
        # A grant that ends does the same. Unlike showing it again, that is no offence.
        self.now = 50.0
        agent.sync()
        self.assertEqual(opened, set())
        self.assertIs(self.hub.state("d"), DeviceState.PRODUCTION)
        # A new grant in time keeps the connection open
        connect("telemetry", self.grant(lifetime_s=10))
        connect("telemetry", self.grant(lifetime_s=100))
        self.now = 61.0
        agent.sync()
        self.assertEqual(opened, {"t"})
        # The filter cannot tell networks apart: one lost grant ends all access
        second = self.grant(targets=["n2"])
        self.assertEqual(connect("telemetry", second, "n2"), "policy_allow")
        self.grants.revoke(second)
        self.assertEqual(self.gateway.cleared_agents("d"), frozenset())
        # A new clearance does not bring back the connections of the old one
        connect("telemetry", self.grant())
        self.hub.withdraw(["d"], "test")
        self.assertFalse(agent.sync())
        nonce = self.hub.next_nonce("d")
        self.hub.submit_evidence("d", nonce, replace(GOOD, device_id="d"))
        self.assertTrue(agent.sync())
        self.assertEqual(opened, set())
        self.assertEqual(self.gateway.cleared_agents("d"), frozenset())  # And stays so
        # If the filter cannot close one agent, it locks them all and tries again
        third = self.grant()
        connect("telemetry", third)
        self.grants.revoke(third)
        broken = True
        with self.assertRaises(OSError):
            agent.sync()
        self.assertFalse(socket_filter.cleared)
        broken = False
        self.assertTrue(agent.sync())
        self.assertEqual(opened, set())
        # Restarting an agent closes its place until its next connection
        connect("telemetry", self.grant())
        agent.start_agent("telemetry", self.CODE, "t")
        self.assertEqual(opened, set())
        self.hub.recheck(replace(GOOD, trust_score=0.1))
        self.assertIsNone(self.gateway.cleared_agents("d"))
        self.assertIsNone(self.gateway.cleared_agents("unknown"))

    def test_the_filter_changes_only_when_needed(self) -> None:
        socket_filter = Mock()
        approved = {"telemetry": hashlib.sha256(self.CODE).hexdigest()}
        agents = [
            BootstrapAgent("d", approved, self.gateway, item) for item in (socket_filter, None)
        ]
        self.clear()
        grant = self.grant()
        for agent in agents:  # Also without a filter
            agent.sync()
            refused = agent.start_agent("telemetry", b"changed", "c")
            self.assertEqual(refused.outcome.value, "deny")
            self.assertEqual(
                agent.start_agent("telemetry", self.CODE, "c").reason, "agent_approved"
            )
            for _ in range(2):
                decision = agent.connect("telemetry", self.CODE, grant, "enterprise-ps")
                self.assertEqual(decision.reason, "policy_allow")
                self.assertTrue(agent.sync())
        socket_filter.approve.assert_called_once_with("c")

    def test_a_failed_filter_change_is_not_forgotten(self) -> None:
        approved = {"telemetry": hashlib.sha256(self.CODE).hexdigest()}
        failing: set[str] = set()
        flags = {"left over": 1}  # From an earlier bootstrap agent
        leases: list[bool] = []

        class Filter(SocketFilter):
            def _write(self, action: str, cgroup, value: int) -> None:
                if cgroup == "gone":
                    raise FileNotFoundError(cgroup)
                flags[cgroup] = value  # The change may have worked all the same
                if action in failing:
                    raise OSError("no answer in time")

            def approve(self, cgroup):
                self._write("approve", cgroup, 1)

            def withdraw(self, cgroup):
                if "withdraw" in failing:
                    raise OSError("failed")
                self._write("withdraw", cgroup, 0)

            def withdraw_all(self):
                if "withdraw_all" in failing:
                    raise OSError("failed")
                flags.clear()

            def set_cleared(self, cleared, age_s=0.0):
                leases.append(cleared)

        agent = BootstrapAgent("d", approved, self.gateway, Filter("/maps"))

        def fails(action: str) -> None:
            """The filter locks for everyone while one change is not confirmed."""
            failing.add(action)
            with self.assertRaises(OSError):
                agent.sync()
            self.assertFalse(leases[-1])
            failing.clear()

        def connect(grant: str) -> None:
            agent.connect("telemetry", self.CODE, grant, "enterprise-ps")

        self.clear()
        fails("withdraw_all")
        self.assertTrue(agent.sync())
        self.assertEqual(flags, {})
        agent.start_agent("telemetry", self.CODE, "t")
        # The filter was opened, but the answer got lost, and then the grant ends
        grant = self.grant()
        failing.add("approve")
        with self.assertRaises(OSError):
            connect(grant)
        failing.clear()
        self.assertEqual(flags["t"], 1)
        self.grants.revoke(grant)
        agent.sync()
        self.assertEqual(flags["t"], 0)
        # An agent comes back with other code while the filter cannot be changed
        connect(self.grant())
        self.assertEqual(flags["t"], 1)
        failing.add("withdraw")
        with self.assertRaises(OSError):
            agent.start_agent("telemetry", b"changed", "t")
        fails("withdraw")
        self.assertTrue(agent.sync())
        self.assertEqual(flags["t"], 0)
        # An agent whose cgroup is gone does not lock out the others
        agent.start_agent("telemetry", self.CODE, "t")
        agent._cgroups["gone"] = "telemetry"
        connect(self.grant())
        self.assertTrue(agent.sync())
        self.assertEqual((flags["t"], set(agent._cgroups)), (1, {"t"}))
        with self.assertRaises(FileNotFoundError):
            agent.start_agent("telemetry", self.CODE, "gone")
        self.assertTrue(agent.sync())
        self.assertEqual(set(agent._open), {"t"})

    def test_connections_belong_to_one_clearance(self) -> None:
        self.clear()
        grant = self.grant()
        self.assertEqual(self.reason(grant), "policy_allow")
        self.assertEqual(self.gateway.cleared_agents("d"), {"telemetry"})
        # Nobody asks between the loss of clearance and the next one
        self.hub.withdraw(["d"], "test")
        self.assertIsNone(self.hub.clearance("d"))
        self.hub.submit_evidence("d", self.hub.next_nonce("d"), GOOD)
        self.assertEqual(self.gateway.cleared_agents("d"), frozenset())
        self.assertEqual(self.reason(grant), "policy_allow")
        self.assertEqual(self.gateway.cleared_agents("d"), {"telemetry"})

    def test_a_late_answer_shortens_the_lease(self) -> None:
        socket_filter = Mock()
        agent = BootstrapAgent("d", {}, self.gateway, socket_filter)

        def slow(device_id: str) -> frozenset[str]:
            time.sleep(0.05)
            return frozenset()

        with patch.object(self.gateway, "cleared_agents", side_effect=slow):
            agent.sync()
        cleared, age = socket_filter.set_cleared.call_args.args
        self.assertTrue(cleared)
        self.assertGreaterEqual(age, 0.05)
        with patch.object(SocketFilter, "_change") as change:
            before = time.monotonic_ns()
            SocketFilter("/maps", lease_s=5).set_cleared(True, 4)
        until = int.from_bytes(change.call_args.args[2], sys.byteorder)
        self.assertTrue(before + 1e9 <= until <= time.monotonic_ns() + 1e9)

    def test_entries_of_an_earlier_process_are_removed(self) -> None:
        socket_filter = SocketFilter("/maps")
        dump = json.dumps([{"key": ["0x01", "0xff"], "value": ["0x01"]}] * 2).encode()
        with patch("security_hub.hub.device.socket_filter.subprocess.run") as run:
            run.return_value.stdout = dump
            socket_filter.withdraw_all()
            self.assertEqual(
                [call.args[0][3:] for call in run.call_args_list],
                [["dump", "pinned", "/maps/approved_agents"]]
                + [["delete", "pinned", "/maps/approved_agents", "key", "hex", "01", "ff"]] * 2,
            )
            for answer in (b"", b"[{}]", b"[1]", b'[{"key": ["x"]}]'):
                run.return_value.stdout = answer
                with self.subTest(answer=answer), self.assertRaises(OSError):
                    socket_filter.withdraw_all()

    def test_a_wrong_list_of_agent_devices_is_refused(self) -> None:
        self.gateway.enroll_agent_devices(["d"])
        for names in list[Any](["d", ["d", ""], [1]]):
            with self.subTest(names=names), self.assertRaisesRegex(ValueError, "agent_devices"):
                self.gateway.enroll_agent_devices(names)
        self.assertTrue(self.gateway.allows_agents("d"))
        self.assertFalse(self.gateway.allows_agents("e"))

    def test_the_filter_opens_for_a_short_time_only(self) -> None:
        with patch("security_hub.hub.device.socket_filter.subprocess.run") as run:
            socket_filter = SocketFilter("/maps", lease_s=2)
            before = time.monotonic_ns()
            socket_filter.set_cleared(True)
            socket_filter.set_cleared(False)
            socket_filter.set_cleared(cast(Any, "yes"))
        values = [
            int.from_bytes(bytes.fromhex("".join(call.args[0][-8:])), sys.byteorder)
            for call in run.call_args_list
        ]
        self.assertTrue(before + 2e9 <= values[0] <= time.monotonic_ns() + 2e9)
        self.assertEqual(values[1:], [0, 0])
        for lease in list[Any]([0, -1, 61, True, None]):
            with self.subTest(lease=lease), self.assertRaises(ValueError):
                SocketFilter("/maps", lease_s=lease)

    def test_the_bootstrap_agent_survives_an_outage_and_locks_at_the_end(self) -> None:
        calls, stop = [], threading.Event()

        class Filter(SocketFilter):
            def withdraw_all(self):
                pass

            def set_cleared(self, cleared, age_s=0.0):
                calls.append(cleared)

        answers = iter([True, OSError("down"), True])

        def cleared(device_id):
            answer = next(answers, None)
            if answer is None:
                stop.set()
                return frozenset()
            if isinstance(answer, OSError):
                raise answer
            return frozenset()

        with patch.object(self.gateway, "cleared_agents", side_effect=cleared):
            BootstrapAgent("d", {}, self.gateway, Filter("/maps")).run(stop, 0.001)
        self.assertEqual(calls, [True, False, True, True, False])

    def test_a_failed_filter_command_is_an_error(self) -> None:
        for tool in ("false", "/does/not/exist"):
            with self.subTest(tool=tool), self.assertRaises(OSError):
                SocketFilter("/maps", tool).set_cleared(True)

    def test_wrong_types_from_an_agent_are_refused(self) -> None:
        self.clear()
        grant = self.grant()
        for name in (None, [], 5):
            self.assertEqual(self.reason(grant, agent=name), "agent_not_approved")
        for arguments in ({"code": "text"}, {"network": ""}, {"network": None}):
            with self.assertRaises(ValueError):
                self.reason(grant, **arguments)
        with self.assertRaises(ValueError):
            BootstrapAgent("d", cast(Any, {"telemetry": None}), self.gateway)

    def test_ambiguous_names_and_digests_are_refused(self) -> None:
        for device, agent in list[Any]([("a/b", "c"), ("a", "b/c"), ("", "c"), ("a", None)]):
            with self.subTest(agent=agent), self.assertRaises(ValueError):
                agent_subject(device, agent)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            BootstrapAgent("d", {"telemetry": "abc"}, self.gateway)
