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
from security_hub.hub.device.socket_filter import SocketFilter, read_range

from tests.hub.lab import GOOD, KEY, NETWORKS, HubTestCase, LabKernel


# The eBPF filter itself is tested in a Linux kernel by bpf/test_filter.py.
# TODO: N6 - Test the filter on a target device.
# Also the C++ gate refuses these
WRONG_NETWORKS: tuple[Any, ...] = (
    {"": ["10.0.0.0/8"]}, {"a": []}, {"a": "10.0.0.0/8"}, {"a": [1]}, {"a": [None]},
    *({"a": [text]} for text in (
        "", "/", "10.0.0.0", "10.0.0.1/8", "10.0.0.0/33", "10.0.0.0/-1", "10.0.0.0/08", "10.0.0.0/+8",
        "10.0.0.0/8 ", " 10.0.0.0/8", "10.0.0/8", "010.0.0.0/8", "10.0.0.0/255.0.0.0", "10.0.0.0/8/8",
        "2001:DB8::/32", "2001:db8:0::/32", "2001:db8::1/32", "2000::/129", "fe80::%1/64", "example/8",
        "::/0", "::/80", "::ffff:0:0/96", "::ffff:10.0.0.0/104")),
    {"a": ["10.0.0.0/8"], "b": ["10.0.0.0/8"]}, {"a": ["10.0.0.0/8"], "b": ["10.1.0.0/16"]},
    {"a": ["0.0.0.0/0"], "b": ["192.0.2.0/24"]}, {"a": ["2001:db8:1::/48"], "b": ["1.0.0.0/8", "2000::/3"]},
)
ADDRESS = {"enterprise-ps": "10.1.2.3", "n2": "10.2.0.1", "internet": "203.0.113.9"}


class PsDomainTests(HubTestCase):
    CODE = b"agent v1"

    def setUp(self) -> None:
        super().setUp()
        self.grants = GrantAuthority("lab", KEY, clock=lambda: self.now)
        self.gateway = PsDomainGateway(
            self.hub, self.grants,
            GovernanceAgent({"lab"}, {"ps_domain.connect"}), self.audit, NETWORKS,
        )
        self.bootstrap = BootstrapAgent(
            "d", {"telemetry": hashlib.sha256(self.CODE).hexdigest()}, self.gateway
        )

    def lab_agent(self, *names: str) -> tuple[BootstrapAgent, LabKernel, Any]:
        """Start agents with a filter. Return also what tells who reaches which network."""
        kernel, digest = LabKernel(), hashlib.sha256(self.CODE).hexdigest()
        agent = BootstrapAgent("d", dict.fromkeys(names, digest), self.gateway, kernel)
        for name in names:
            (self.path.parent / name).mkdir()
            agent.start_agent(name, self.CODE, self.path.parent / name)

        def reached() -> set[str]:
            return {
                f"{name} {network}" for name in names for network, address in ADDRESS.items()
                if kernel.reaches(self.path.parent / name, address)
            }

        return agent, kernel, reached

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
            LateGovernance({"lab"}, {"ps_domain.connect"}), self.audit, NETWORKS,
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
        agent, kernel, _ = self.lab_agent()
        agent.sync()
        self.clear()
        agent.sync()
        self.hub.recheck(replace(GOOD, trust_score=0.1))
        agent.sync()
        with patch.object(self.gateway, "cleared_agents", side_effect=OSError("down")):
            with self.assertRaises(OSError):
                agent.sync()
        self.assertEqual(kernel.leases, [False, True, False, False])

    def test_the_filter_follows_the_grant_of_each_agent(self) -> None:
        agent, kernel, reached = self.lab_agent("telemetry", "other")
        self.clear()
        self.assertTrue(agent.sync())
        self.assertEqual(reached(), set())  # Cleared, but no agent has shown a grant

        def connect(name: str, grant: str, network: str = "enterprise-ps") -> str:
            return agent.connect(name, self.CODE, grant, network).reason

        first, other = self.grant(lifetime_s=100), self.grant("other", lifetime_s=50)
        self.assertEqual(connect("telemetry", first, "internet"), "target_outside_principal_scope")
        self.assertEqual(reached(), set())
        self.assertEqual(connect("telemetry", first), "policy_allow")
        self.assertEqual(reached(), {"telemetry enterprise-ps"})  # At once
        connect("other", other)
        self.assertEqual(reached(), {"telemetry enterprise-ps", "other enterprise-ps"})
        # A revoked grant closes the open connection of its agent, and of no other
        self.grants.revoke(first)
        agent.sync()
        self.assertEqual(reached(), {"other enterprise-ps"})
        self.assertEqual(connect("telemetry", first), "grant_not_valid")
        agent.sync()
        self.assertEqual(reached(), {"other enterprise-ps"})
        # A grant that ends does the same. Unlike showing it again, that is no offence.
        self.now = 50.0
        agent.sync()
        self.assertEqual(reached(), set())
        self.assertIs(self.hub.state("d"), DeviceState.PRODUCTION)
        # A new grant in time keeps the connection open
        connect("telemetry", self.grant(lifetime_s=10))
        connect("telemetry", self.grant(lifetime_s=100))
        self.now = 61.0
        agent.sync()
        self.assertEqual(reached(), {"telemetry enterprise-ps"})
        # A new clearance does not bring back the connections of the old one
        self.hub.withdraw(["d"], "test")
        self.assertFalse(agent.sync())
        self.hub.submit_evidence("d", self.hub.next_nonce("d"), GOOD)
        self.assertTrue(agent.sync())
        self.assertEqual(reached(), set())
        self.assertEqual(self.gateway.cleared_agents("d"), {})  # And stays so
        # Restarting an agent closes its place at once, and changed code keeps it closed
        connect("telemetry", self.grant())
        self.assertEqual(reached(), {"telemetry enterprise-ps"})
        for name, code in (("telemetry", b"new"), ("x", self.CODE)):
            refused = agent.start_agent(name, code, self.path.parent / "telemetry")
            self.assertEqual(refused.outcome.value, "deny")
            agent.sync()
            self.assertEqual(reached(), set())
        self.hub.recheck(replace(GOOD, trust_score=0.1))
        self.assertIsNone(self.gateway.cleared_agents("d"))
        self.assertIsNone(self.gateway.cleared_agents("unknown"))

    def test_each_network_opens_and_closes_on_its_own(self) -> None:
        agent, kernel, reached = self.lab_agent("telemetry", "other")
        self.clear()
        grants = {name: self.grant(targets=[name]) for name in ADDRESS}
        for number, (network, grant) in enumerate(grants.items(), 1):
            self.assertEqual(
                agent.connect("telemetry", self.CODE, grant, network).reason, "policy_allow")
            self.assertEqual(reached(), {f"telemetry {name}" for name in [*ADDRESS][:number]})
        place = self.path.parent / "telemetry"
        self.assertTrue(kernel.reaches(place, "2001:db8:1::5"))
        self.assertTrue(kernel.reaches(place, "::ffff:10.1.2.3"))  # The same address as IPv4
        for outside in ("10.3.0.1", "192.0.2.1", "2001:db8:2::5", "::a01:203", "::1", "127.0.0.1"):
            with self.subTest(outside=outside):
                self.assertFalse(kernel.reaches(place, outside))
        # Nothing changes for the other networks, not even for a moment
        self.grants.revoke(grants["n2"])
        kernel.actions.clear()
        agent.sync()
        self.assertEqual(reached(), {"telemetry enterprise-ps", "telemetry internet"})
        self.assertEqual(kernel.actions, ["delete"])
        self.assertEqual(self.gateway.cleared_agents("d"), {
            "telemetry": {*NETWORKS["enterprise-ps"], *NETWORKS["internet"]}})
        # The network that is left goes on until its own grant ends
        self.grants.revoke(grants["enterprise-ps"])
        self.grants.revoke(grants["internet"])
        self.assertEqual(self.gateway.cleared_agents("d"), {})
        agent.sync()
        self.assertEqual(kernel.places, {})

    def test_a_network_without_addresses_is_refused(self) -> None:
        self.clear()
        grant = self.grant(targets=["elsewhere"])
        self.assertEqual(self.reason(grant, network="elsewhere"), "network_has_no_addresses")
        self.assertEqual(self.gateway.cleared_agents("d"), {})
        # Without a grant, an agent does not learn which networks have addresses
        self.assertEqual(
            self.reason(grant, network="hidden"), "target_outside_principal_scope")

    def test_wrong_networks_are_refused(self) -> None:
        def build(networks: Any) -> PsDomainGateway:
            return PsDomainGateway(self.hub, self.grants, GovernanceAgent({"lab"}, {"x"}),
                                   self.audit, networks)

        build({})  # Every connection is refused
        build({"a": ["10.0.0.0/8", "10.1.0.0/16"], "b": ["2000::/3", "11.0.0.0/8"]})
        for wrong in WRONG_NETWORKS:
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                build(wrong)
        for text in (None, 5, b"10.0.0.0/8", ("10.0.0.0", 8), "fe80::%eth0/64"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                read_range(text)

    def test_the_filter_changes_only_when_needed(self) -> None:
        agent, kernel, reached = self.lab_agent("telemetry")
        self.clear()
        grant = self.grant()
        kernel.actions.clear()
        for item in (agent, self.bootstrap):  # Also without a filter
            for _ in range(2):
                decision = item.connect("telemetry", self.CODE, grant, "enterprise-ps")
                self.assertEqual(decision.reason, "policy_allow")
                self.assertTrue(item.sync())
        self.assertEqual(kernel.actions, ["update"] * 2)  # One for each range
        self.assertEqual(
            self.bootstrap.start_agent("telemetry", self.CODE, "c").reason, "agent_approved")

    def test_a_failed_filter_change_is_not_forgotten(self) -> None:
        agent, kernel, reached = self.lab_agent("telemetry")
        place = self.path.parent / "telemetry"
        self.clear()

        def connect(grant: str) -> None:
            agent.connect("telemetry", self.CODE, grant, "enterprise-ps")

        for kind in ("failing", "useless"):  # The change worked all the same, or it did not
            with self.subTest(kind=kind):
                broken = getattr(kernel, kind)
                grant = self.grant()
                broken.add("update")
                with self.assertRaises(OSError):
                    connect(grant)
                self.assertFalse(kernel.leases[-1])  # Locked for everyone
                broken.clear()
                self.grants.revoke(grant)
                self.assertTrue(agent.sync())
                self.assertEqual(kernel.places, {})
                # The grant ends, but the filter does not confirm that it is closed
                grant = self.grant()
                connect(grant)
                self.grants.revoke(grant)
                broken.add("delete")
                for _ in range(2 if kind == "useless" else 1):
                    with self.assertRaises(OSError):
                        agent.sync()
                    self.assertFalse(kernel.leases[-1])
                broken.clear()
                self.assertTrue(agent.sync())
                self.assertEqual(kernel.places, {})
                # An agent comes back with other code while the filter cannot be changed
                grant = self.grant()
                connect(grant)
                broken.add("delete")
                with self.assertRaises(OSError):
                    agent.start_agent("telemetry", b"changed", place)
                broken.clear()
                self.assertTrue(agent.sync())
                self.assertEqual(kernel.places, {})
                agent.start_agent("telemetry", self.CODE, place)
                agent.sync()
                self.assertEqual(reached(), {"telemetry enterprise-ps"})
                self.grants.revoke(grant)
                agent.sync()

    def test_an_agent_that_has_ended_does_not_lock_out_the_others(self) -> None:
        agent, kernel, reached = self.lab_agent("telemetry", "other")
        self.clear()
        for name in ("telemetry", "other"):
            agent.connect(name, self.CODE, self.grant(name), "enterprise-ps")
        gone = self.path.parent / "other"
        gone.rmdir()
        self.assertTrue(agent.sync())
        self.assertEqual(set(agent._cgroups), {str(self.path.parent / "telemetry")})
        self.assertEqual(len(kernel.places), 2)  # Only those of the agent that still runs
        self.assertTrue(kernel.reaches(self.path.parent / "telemetry", "10.1.0.1"))
        with self.assertRaises(FileNotFoundError):
            agent.start_agent("other", self.CODE, gone)
        self.assertTrue(agent.sync())

    def test_an_older_answer_does_not_open_the_filter_again(self) -> None:
        agent, kernel, reached = self.lab_agent("telemetry")
        self.clear()
        grant = self.grant()
        agent.connect("telemetry", self.CODE, grant, "enterprise-ps")
        real = self.gateway.cleared_agents

        def late(device_id: str) -> Any:
            answer = real(device_id)
            # While this answer is on its way, the grant ends and another thread asks
            with patch.object(self.gateway, "cleared_agents", side_effect=real):
                self.grants.revoke(grant)
                agent.sync()
            return answer

        with patch.object(self.gateway, "cleared_agents", side_effect=late):
            agent.sync()
        self.assertEqual(reached(), set())

    def test_connections_belong_to_one_clearance(self) -> None:
        self.clear()
        grant = self.grant()
        allowed = {"telemetry": frozenset(NETWORKS["enterprise-ps"])}
        self.assertEqual(self.reason(grant), "policy_allow")
        self.assertEqual(self.gateway.cleared_agents("d"), allowed)
        # Nobody asks between the loss of clearance and the next one
        self.hub.withdraw(["d"], "test")
        self.assertIsNone(self.hub.clearance("d"))
        self.hub.submit_evidence("d", self.hub.next_nonce("d"), GOOD)
        self.assertEqual(self.gateway.cleared_agents("d"), {})
        self.assertEqual(self.reason(grant), "policy_allow")
        self.assertEqual(self.gateway.cleared_agents("d"), allowed)

    def test_a_late_answer_shortens_the_lease(self) -> None:
        socket_filter = Mock(follow=Mock(return_value=set()))
        agent = BootstrapAgent("d", {}, self.gateway, socket_filter)

        def slow(device_id: str) -> dict[str, list[str]]:
            time.sleep(0.05)
            return {}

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
        dump = json.dumps([{"key": ["0x01", "0xff"], "value": ["0x01"]}]).encode()
        with patch("security_hub.hub.device.socket_filter.subprocess.run") as run:
            run.return_value.stdout = dump
            socket_filter = SocketFilter("/maps")
            for _ in range(2):  # The second time, nothing is left to do
                socket_filter.follow({})
            self.assertEqual(
                [call.args[0][3:] for call in run.call_args_list],
                [["dump", "pinned", "/maps/agent_networks"],
                 ["delete", "pinned", "/maps/agent_networks", "key", "hex", "01", "ff"]])
            for answer in (b"", b"[{}]", b"[1]", b'[{"key": ["x"]}]'):
                run.return_value.stdout = answer
                with self.subTest(answer=answer), self.assertRaises(OSError):
                    SocketFilter("/maps").follow({})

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
            def follow(self, allowed):
                return set()

            def set_cleared(self, cleared, age_s=0.0):
                calls.append(cleared)

        answers = iter([True, OSError("down"), True])

        def cleared(device_id):
            answer = next(answers, None)
            if answer is None:
                stop.set()
                return {}
            if isinstance(answer, OSError):
                raise answer
            return {}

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
