#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the Hub service, its certificates, and event export (clearance extra).
"""

import contextlib
import io
import json
import math
import random
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Collection, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

try:
    from security_hub.clearance.certificates import (
        LabCertificateAuthority,
        new_key,
        read_device_certificate,
    )
except ModuleNotFoundError as error:
    if error.name not in {"cryptography", "river"}:
        raise
    raise unittest.SkipTest("requires the optional clearance extra") from error

from security_hub.agents import GovernanceAgent, GrantAuthority, GrantError
from security_hub.agents.identity.grants import _PURPOSE as GRANT_PURPOSE
from security_hub.agents.identity.revocations import MemoryRevocations, SharedRevocations
from security_hub.hub import (
    AccessPolicy,
    AttestationPolicy,
    AttestationService,
    AuditLog,
    AuditWitness,
    BootstrapAgent,
    LabCore,
    PsDomainGateway,
    QuarantineController,
    RemoteSlices,
    RemoteWitness,
    SliceWatchdog,
    agent_subject,
    verify_audit_log,
)
from security_hub.hub.service import (
    HYBRID_GROUP,
    MAXIMUM_BODY,
    HubClient,
    HubEventSink,
    HubGateway,
    HubRevocations,
    HubServer,
    HubService,
    tls_context,
)
from security_hub.hub.device.socket_filter import SocketFilter
from security_hub.keys import PrivateKey
from security_hub.simulation.ota.cli import demo_context
from security_hub.simulation.ota.config import ScenarioConfig
from security_hub.simulation.ota.reporting import LocalJsonlSink, persist_and_export
from security_hub.simulation.ota.runner import ExperimentRunner
from security_hub.storage import ActiveLock, DeviceStore

from tests.hub.lab import NETWORKS

ROOT = Path(__file__).resolve().parents[2]
# What each device in the high-load test is and does
KINDS = (
    "good", "changed_software", "low_trust", "very_low_trust", "loses_trust",
    "grant_of_another_agent", "revoked_grant", "grant_for_another_network", "high_risk",
)
# Why the evidence of each kind is refused, and the state that each kind ends in
REFUSAL = {
    "changed_software": "device_software_not_accepted", "low_trust": "trust_below_production",
    "very_low_trust": "trust_too_low", "high_risk": "risk_too_high",
}
FINAL_STATE = {**dict.fromkeys(REFUSAL, "quarantined"), "loses_trust": "blocked"}


class RecordingFilter(SocketFilter):
    """Stands in for the kernel filter and remembers every state it was given."""

    def __init__(self) -> None:
        super().__init__("/maps")
        self.states: list[bool] = []

    def follow(self, allowed: Mapping[str, Collection[str]]) -> set[str]:
        """Do nothing: no agent has a cgroup here."""
        return set()

    def set_cleared(self, cleared: bool, age_s: float = 0.0) -> None:
        """Remember the state."""
        self.states.append(cleared)


# TODO: N1 - Test instances on several hosts.
class ServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        self.now = 1_000.0
        self.authority = LabCertificateAuthority()
        self.attestation_key, self.grant_key = PrivateKey(), PrivateKey()
        self.verifier = AttestationService("v", self.attestation_key)
        self.issuer = GrantAuthority("lab", self.grant_key)
        self.audit = AuditLog(self.folder / "audit.jsonl", b"a" * 32)
        self.devices = QuarantineController(
            AccessPolicy(), self.audit,
            attestation=AttestationPolicy("v", self.attestation_key.public, {"good"}),
        )
        self.gateway = PsDomainGateway(
            self.devices, GrantAuthority("lab", self.grant_key.public),
            GovernanceAgent({"lab"}, {"ps_domain.connect"}), self.audit, NETWORKS,
        )
        self.service = HubService(
            self.devices, self.gateway, {"d": ["ps"]},
            LocalJsonlSink(self.folder / "events.jsonl"), clock=lambda: self.now,
        )
        self.port = self.serve(self.service, self.context("hub", "hub", server=True))

    def serve(self, service, context) -> int:
        server = HubServer(service, context)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def context(
        self, name, role, *, server=False, authority=None, post_quantum=False,
        revoked=None, **options
    ):
        issuer = authority or self.authority
        private, public = new_key()
        base = self.folder / f"{name}-{role}"
        base.with_suffix(".key").write_bytes(private)
        base.with_suffix(".pem").write_bytes(
            issuer.issue(name, role, public, server=server, **options)
        )
        trusted = self.folder / "authority.pem"
        trusted.write_bytes(self.authority.certificate_pem)
        return tls_context(
            base.with_suffix(".pem"), base.with_suffix(".key"), trusted, server=server,
            post_quantum=post_quantum, revoked=revoked,
        )

    def clear(self) -> None:
        """Take the device from quarantine to production."""
        self.assess()
        nonce = self.client().post("/v1/nonce", {})["nonce"]
        answer = self.client().post("/v1/evidence", self.evidence(nonce))
        self.assertEqual(answer["state"], "production")

    def client(self, name="d", role="device", **options) -> HubClient:
        return HubClient("127.0.0.1", self.port, self.context(name, role, **options))

    def assess(self, trust=0.95) -> dict:
        return self.client("m", "monitor").post(
            "/v1/assessment", {"device_id": "d", "trust_score": trust, "risk_score": 0.1}
        )

    def evidence(self, nonce, measurement="good", requested="ps") -> dict:
        result = self.verifier.attest("d", nonce, measurement)
        return {"nonce": nonce, "attestation": result, "slice": requested}

    def connection(self) -> dict:
        grant = self.issuer.issue(
            subject=agent_subject("d", "a"), audience="ps-domain-gateway",
            capabilities=["ps_domain.connect"], targets=["n"],
        )
        return {"agent": "a", "grant": grant, "network": "n"}

    def test_devices_with_agents_need_more_trust_at_the_hub(self) -> None:
        """The operator's list decides which devices run agents, not the device."""
        devices = QuarantineController(
            AccessPolicy(), self.audit,
            attestation=AttestationPolicy("v", self.attestation_key.public, {"good"}),
        )
        gateway = PsDomainGateway(
            devices, GrantAuthority("lab", self.grant_key.public),
            GovernanceAgent({"lab"}, {"ps_domain.connect"}), self.audit, NETWORKS,
            agent_devices=["agents"],
        )
        service = HubService(
            devices, gateway, {"agents": ["ps"], "plain": ["ps"]},
            LocalJsonlSink(self.folder / "other.jsonl"), clock=lambda: self.now,
        )

        def ask(name, path, body, role="device"):
            status, answer = service.handle(name, role, path, body)
            self.assertEqual(status, 200, answer)
            return answer

        def assess(name, trust):
            body = {"device_id": name, "trust_score": trust, "risk_score": 0.1}
            return ask("m", "/v1/assessment", body, role="monitor")

        def submit(name):
            nonce = ask(name, "/v1/nonce", {})["nonce"]
            result = self.verifier.attest(name, str(nonce), "good")
            body = {"nonce": nonce, "attestation": result, "slice": "ps"}
            return ask(name, "/v1/evidence", body)

        for name in ("agents", "plain"):
            assess(name, 0.92)
            ask(name, "/v1/admit", {})
        self.assertEqual(
            (submit("agents")["reason"], submit("plain")["reason"]),
            ("trust_below_production_with_agents", "policy_allow"),
        )
        # A device that is not on the list may not use agents at all
        grant = self.issuer.issue(
            subject=agent_subject("plain", "a"), audience="ps-domain-gateway",
            capabilities=["ps_domain.connect"], targets=["n"],
        )
        answer = ask("plain", "/v1/connect", {"agent": "a", "grant": grant, "network": "n"})
        self.assertEqual(answer["reason"], "device_not_enrolled_for_agents")
        # Its own filter stays locked too
        self.assertFalse(gateway.device_cleared("plain"))
        self.assertTrue(gateway.device_cleared("agents") is False)  # Not cleared yet
        self.assertEqual(ask("plain", "/v1/state", {}), {
            "device_id": "plain", "state": "production", "agents_allowed": False,
            "agents": {},
        })
        # Cleared above the higher limit, an agent device loses it when trust drops
        assess("agents", 0.97)
        self.assertEqual(submit("agents")["state"], "production")
        self.assertEqual(assess("agents", 0.93)["state"], "quarantined")
        self.assertEqual(assess("plain", 0.93)["state"], "production")
        for wrong in list[Any](["agents", [1], ["", "x"]]):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                PsDomainGateway(
                    devices, GrantAuthority("lab", self.grant_key.public),
                    GovernanceAgent({"lab"}, {"ps_domain.connect"}), self.audit, NETWORKS,
                    agent_devices=wrong,
                )

    def test_a_device_learns_that_a_grant_was_revoked(self) -> None:
        self.client().post("/v1/admit", {})
        self.clear()
        remote = HubGateway(self.client())
        self.assertEqual(remote.cleared_agents("d"), {})
        request = self.connection()
        self.client().post("/v1/connect", request)
        self.assertEqual(remote.cleared_agents("d"), {"a": frozenset(NETWORKS["n"])})
        self.gateway._grants.revoke(request["grant"])
        self.assertEqual(remote.cleared_agents("d"), {})
        self.assertIsNone(remote.cleared_agents("e"))  # Another device's state
        good = {"device_id": "d", "state": "production", "agents_allowed": True, "agents": {}}
        for wrong in list[Any]([
            {"agents": "a"}, {"agents": ["a"]}, {"agents": None}, {"agents_allowed": 0},
            {"agents": {"": []}}, {"agents": {"a": None}}, {"agents": {"a": "10.0.0.0/8"}},
            {"agents": {"a": ["10.0.0.0/8", "::/0"]}}, {"agents": {"a": [1]}},
            {"agents": {"a": ["10.0.0.1/8"]}},
            {"state": "quarantined"}, {"more": 1},
        ]):
            with self.subTest(wrong=wrong), patch.object(
                HubClient, "post", return_value={**good, **wrong}
            ):
                self.assertIsNone(remote.cleared_agents("d"))
                self.assertFalse(remote.device_cleared("d"))

    def test_a_state_answer_does_not_wait_for_a_withdrawal(self) -> None:
        self.client().post("/v1/admit", {})
        with patch.object(
            self.service._devices, "hold", wraps=self.service._devices.hold
        ) as hold:
            self.client().post("/v1/state", {})
            self.assertEqual(hold.call_args_list[0].kwargs, {"send": False})
            hold.reset_mock()
            self.client().post("/v1/nonce", {})
            self.assertEqual(hold.call_args_list[0].kwargs, {"send": True})

    def test_the_lists_change_while_the_hub_runs(self) -> None:
        self.client().post("/v1/admit", {})

        def state() -> str:
            return self.client().post("/v1/state", {})["state"]

        slices = {"d": ["ps"], "new": ["ps"]}
        self.clear()
        self.service.enroll(slices, None)
        self.assertEqual(state(), "production")  # Nothing changed for this device
        for change in (
            ({"d": ["ps", "more"]}, None),  # Other slices
            (slices, None),
            (slices, []),  # No agents any more
            (slices, ["d"]),  # Agents again
        ):
            with self.subTest(change=change):
                if state() != "production":
                    self.clear()
                self.service.enroll(*change)
                self.assertEqual(state(), "quarantined")
        self.clear()
        for wrong in list[Any]([({"d": "ps"}, None), (slices, "d"), ({"": ["ps"]}, None)]):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                self.service.enroll(*wrong)
        self.assertEqual(state(), "production")  # A wrong list changes nothing
        self.assertIn("nonce", self.client("new").post("/v1/admit", {}))
        self.service.enroll({"new": ["ps"]}, None)  # d is removed
        self.assertEqual(state(), "quarantined")
        with self.assertRaisesRegex(ValueError, "not enrolled"):
            self.assess()
        self.assertIn("enrollment_changed", (self.folder / "audit.jsonl").read_text())

    def test_a_grant_without_a_deadline_sends_the_device_back(self) -> None:
        self.client().post("/v1/admit", {})
        self.clear()
        claims = json.loads(bytes.fromhex(self.connection()["grant"].split(".")[0]))
        del claims["expires_at"]
        body = json.dumps(claims).encode().hex()
        grant = f"{body}.{self.grant_key.seal(GRANT_PURPOSE, body)}"
        answer = self.client().post("/v1/connect", {**self.connection(), "grant": grant})
        self.assertEqual(
            (answer["reason"], answer["state"]),
            ("grant_deadline_missing_or_passed", "quarantined"),
        )
        self.assertEqual(self.client().post("/v1/connect", self.connection())["reason"],
                         "device_not_cleared")

    def test_a_device_is_cleared_connected_and_blocked(self) -> None:
        device = self.client()
        self.assess()
        nonce = device.post("/v1/admit", {})["nonce"]
        self.assertEqual(
            device.post("/v1/connect", self.connection())["reason"], "device_not_cleared"
        )
        answer = device.post("/v1/evidence", self.evidence(nonce, "changed"))
        self.assertEqual(answer["reason"], "device_software_not_accepted")
        nonce = device.post("/v1/nonce", {})["nonce"]
        self.assertEqual(
            device.post("/v1/evidence", self.evidence(nonce))["state"], "production"
        )
        self.assertEqual(device.post("/v1/connect", self.connection())["outcome"], "allow")
        self.assertEqual(self.assess(0.95)["state"], "production")
        self.now += 61
        with self.assertRaisesRegex(ValueError, "no recent assessment"):
            device.post("/v1/connect", self.connection())
        # The monitor has stopped: access ends, and does not return with its next report
        self.service.maintain()
        self.assertEqual(self.assess()["state"], "quarantined")
        self.assertEqual(device.post("/v1/connect", self.connection())["outcome"], "deny")
        self.clear()
        self.service.maintain()
        self.assertEqual(device.post("/v1/state", {})["state"], "production")
        self.assertEqual(self.assess(0.2)["state"], "blocked")
        self.assertEqual(device.post("/v1/connect", self.connection())["outcome"], "deny")
        answer = self.client("alice", "operator").post("/v1/release", {"device_id": "d"})
        self.assertEqual(answer["state"], "quarantined")

    def test_roles_and_bodies_are_checked(self) -> None:
        device = self.client()
        for path in ("/v1/assessment", "/v1/release", "/v1/event"):
            with self.subTest(path=path), self.assertRaises(PermissionError):
                device.post(path, {})
        with self.assertRaises(PermissionError):
            self.client("d", "Device").post("/v1/admit", {})
        for path, body in (
            ("/v1/admit", {"device_id": "other"}), ("/v1/nonce", {}),
            ("/v1/evidence", {"nonce": 5, "attestation": "", "slice": "ps"}),
            ("/v1/connect", {}),
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                device.post(path, body)
        with self.assertRaisesRegex(ValueError, "not enrolled"):
            self.client("stranger").post("/v1/admit", {})
        monitor = self.client("m", "monitor")
        for scores in ((2, 0), (True, 0), ("1", 0), (0.9, None)):
            body = {"device_id": "d", "trust_score": scores[0], "risk_score": scores[1]}
            with self.subTest(scores=scores), self.assertRaises(ValueError):
                monitor.post("/v1/assessment", body)
        with self.assertRaisesRegex(OSError, "unknown path"):
            device.post("/v2/admit", {})
        self.assertEqual(self.service.handle("d", "device", "/v1/admit", [])[0], 400)

    def test_only_certificates_from_the_authority_connect(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            for options in list[Any]([
                {"authority": LabCertificateAuthority()},
                {"lifetime": timedelta(seconds=-1)},
            ]):
                with self.subTest(options=options), self.assertRaises(OSError):
                    self.client(**options).post("/v1/admit", {})
            # Without any certificate, and without TLS
            context = ssl.create_default_context(cafile=self.folder / "authority.pem")
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            with self.assertRaises(OSError):
                HubClient("127.0.0.1", self.port, context).post("/v1/admit", {})
            with socket.create_connection(("127.0.0.1", self.port), 5) as link:
                link.sendall(b"POST /v1/admit HTTP/1.0\r\n\r\n")
                with contextlib.suppress(ConnectionError):
                    self.assertNotIn(b"200", link.recv(100))
            # The service still works, also while a silent client is connected
            with socket.create_connection(("127.0.0.1", self.port), 5):
                self.assertIn("nonce", self.client().post("/v1/admit", {}))
        with self.assertRaises(ValueError):
            HubServer(self.service, ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))

    def test_an_older_version_of_tls_is_refused(self) -> None:
        for version, allowed in ((ssl.TLSVersion.TLSv1_2, False), (ssl.TLSVersion.TLSv1_3, True)):
            for side in (ssl.PROTOCOL_TLS_SERVER, ssl.PROTOCOL_TLS_CLIENT):
                context = ssl.SSLContext(side)
                context.verify_mode, context.minimum_version = ssl.CERT_REQUIRED, version
                with self.subTest(version=version, side=side), (
                    contextlib.nullcontext() if allowed else self.assertRaisesRegex(ValueError, "1.3")
                ):
                    if side is ssl.PROTOCOL_TLS_SERVER:
                        HubServer(self.service, context).server_close()
                    else:
                        HubClient("127.0.0.1", 1, context)

    def test_unusual_requests_get_an_error(self) -> None:
        context = self.context("d", "device")
        for head, body, expected in (
            (b"Content-Length: 0", b"", b"400"),
            (b"Content-Length: 12", b'{"a":1,"a":2', b"400"),
            (b"Content-Length: 2", b"[]", b"400"),
            (b"Content-Length: -1", b"", b"413"),
            (b"X: y", b"", b"413"),
            (b"Content-Length: %d" % (MAXIMUM_BODY + 1), b"", b"413"),
        ):
            with self.subTest(head=head):
                with socket.create_connection(("127.0.0.1", self.port), 5) as plain:
                    with context.wrap_socket(plain, server_hostname="127.0.0.1") as link:
                        link.sendall(b"POST /v1/admit HTTP/1.0\r\n" + head + b"\r\n\r\n" + body)
                        self.assertIn(expected, link.recv(200).split(b"\r\n")[0])

    def test_no_access_when_the_audit_log_fails(self) -> None:
        self.assess()
        device = self.client()
        nonce = device.post("/v1/admit", {})["nonce"]
        (self.folder / "audit.jsonl").write_text("changed")
        with self.assertRaisesRegex(OSError, "cannot decide"):
            device.post("/v1/evidence", self.evidence(nonce))
        self.assertNotEqual(self.devices.state("d").value, "production")

    def test_a_revoked_certificate_is_refused_from_the_next_connection_on(self) -> None:
        revoked = self.folder / "revoked.pem"
        revoked.write_bytes(self.authority.revocation_list())
        context = self.context("hub", "hub", server=True, revoked=revoked)
        server = HubServer(self.service, context)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.port = server.server_address[1]
        stolen, other = self.client(), self.client("e")
        self.assertIn("nonce", stolen.post("/v1/admit", {}))
        certificate = (self.folder / "d-device.pem").read_bytes()
        # Also when two lists are issued within the same second
        self.authority.revoke(certificate)
        revoked.write_bytes(self.authority.revoke(certificate))
        server.load_revocations(revoked)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(OSError):
                stolen.post("/v1/nonce", {})
        with self.assertRaisesRegex(ValueError, "not enrolled"):  # Reaches the Hub
            other.post("/v1/admit", {})
        # The same device with a new certificate
        self.assertIn("nonce", self.client().post("/v1/nonce", {}))
        with self.assertRaisesRegex(ValueError, "another issuer"):
            LabCertificateAuthority().revoke(certificate)
        with self.assertRaisesRegex(ValueError, "without a revocation list"):
            with HubServer(
                self.service, self.context("hub", "hub", server=True)
            ) as plain:
                plain.load_revocations(revoked)

    def test_a_revocation_file_cannot_add_an_authority(self) -> None:
        other = LabCertificateAuthority("other")
        revoked = self.folder / "revoked.pem"
        revoked.write_bytes(
            self.authority.revocation_list() + other.certificate_pem + other.revocation_list()
        )
        context = self.context("hub", "hub", server=True, revoked=revoked)
        self.assertEqual(len(context.get_ca_certs()), 1)
        self.port = self.serve(self.service, context)
        self.assertIn("nonce", self.client().post("/v1/admit", {}))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(OSError):
            self.client("o", "operator", authority=other).post("/v1/release", {})
        revoked.write_bytes(other.certificate_pem)
        with self.assertRaisesRegex(ValueError, "no revocation list"):
            self.context("hub", "hub", server=True, revoked=revoked)

    def test_a_slow_client_is_disconnected(self) -> None:
        with patch.object(HubServer, "deadline_s", 0.3):
            port = self.serve(self.service, self.context("hub", "hub", server=True))
            with contextlib.redirect_stderr(io.StringIO()):
                with socket.create_connection(("127.0.0.1", port), 5) as link:
                    start = time.monotonic()
                    with self.assertRaises(OSError):
                        # The start of a TLS record, one byte at a time
                        for byte in b"\x16\x03\x01\x02\x00" + bytes(100):
                            link.sendall(bytes([byte]))
                            time.sleep(0.05)
                    self.assertLess(time.monotonic() - start, 3)

    def test_a_failed_thread_does_not_cost_a_place(self) -> None:
        with patch("security_hub.hub.service.MAXIMUM_CONNECTIONS", 1):
            server = HubServer(self.service, self.context("hub", "hub", server=True))
        self.addCleanup(server.server_close)
        request = socket.socket()
        self.addCleanup(request.close)
        for _ in range(2):  # The second one would find no free place
            with patch("threading.Thread.start", side_effect=RuntimeError("no thread")):
                with self.assertRaisesRegex(RuntimeError, "no thread"):
                    server.process_request(request, ("127.0.0.1", 1))

    def test_a_revocation_with_a_huge_time_is_stored(self) -> None:
        self.service._revocations = SharedRevocations(self.folder / "revoked.db")
        body = {"grant_id": "g", "expires_at": 10**30}
        self.assertEqual(self.service.handle("i", "issuer", "/v1/revoke", body)[0], 200)

    def test_a_connection_cannot_be_resumed(self) -> None:
        # Resuming would skip the check of the certificate, also of a revoked one
        context = self.context("d", "device")
        with socket.create_connection(("127.0.0.1", self.port), 5) as plain:
            with context.wrap_socket(plain, server_hostname="127.0.0.1") as link:
                link.sendall(b"POST /v1/state HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}")
                self.assertIn(b"400", link.recv(200))
                self.assertFalse(link.session and link.session.has_ticket)

    def test_a_revocation_list_that_is_missing_or_expired_refuses_everyone(self) -> None:
        revoked = self.folder / "revoked.pem"
        for content in (
            self.authority.revocation_list(timedelta(seconds=-3)),
            LabCertificateAuthority("other").revocation_list(),
        ):
            revoked.write_bytes(content)
            self.port = self.serve(
                self.service, self.context("hub", "hub", server=True, revoked=revoked)
            )
            with self.subTest(), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(OSError):
                    self.client().post("/v1/admit", {})

    def test_a_device_over_the_network_is_cut_off_soon(self) -> None:
        times: list[tuple[float, bool]] = []

        class Filter(SocketFilter):
            def follow(self, allowed):
                return set()

            def set_cleared(self, cleared, age_s=0.0):
                times.append((time.monotonic(), cleared))

        def wait_for(cleared) -> float:
            end = time.monotonic() + 5
            while time.monotonic() < end:
                if times and times[-1][1] is cleared:
                    return times[-1][0]
                time.sleep(0.005)
            self.fail(f"the filter was not set to {cleared}")

        gateway = HubGateway(self.client())
        self.assertFalse(gateway.device_cleared("d"))  # Not admitted yet
        self.client().post("/v1/admit", {})
        agent = BootstrapAgent("d", {}, gateway, Filter("/maps"))
        stop = threading.Event()
        worker = threading.Thread(target=agent.run, args=(stop, 0.05), daemon=True)
        worker.start()
        self.addCleanup(stop.set)
        wait_for(False)
        self.clear()
        wait_for(True)
        self.assertFalse(gateway.device_cleared("e"))  # The certificate is for "d"
        self.assertEqual(
            gateway.connect("d", "a", self.connection()["grant"], "n").reason, "policy_allow"
        )
        self.assess(0.2)
        lost = time.monotonic()
        self.assertLess(wait_for(False) - lost, 2)
        stop.set()
        worker.join(5)
        self.assertFalse(times[-1][1])

    def test_the_server_keeps_maintaining_after_a_failure(self) -> None:
        calls, failures = threading.Semaphore(0), []

        class Broken:
            def handle(self, *_):
                return 200, {}

            def maintain(self):
                calls.release()
                if len(failures) < 2:
                    failures.append(1)
                    raise RuntimeError

        with contextlib.redirect_stderr(io.StringIO()):
            with patch.object(HubServer, "maintenance_interval_s", 0.01):
                self.serve(Broken(), self.context("hub", "hub", server=True))
                for _ in range(3):
                    self.assertTrue(calls.acquire(timeout=5))

    def test_a_standby_takes_over(self) -> None:
        def start(port: int = 0) -> HubServer:
            """What each instance does once it holds the lock."""
            audit = AuditLog(folder / "audit.jsonl", b"a" * 32)
            devices = QuarantineController(
                AccessPolicy(), audit, store=DeviceStore(folder / "devices.db"),
                attestation=AttestationPolicy("v", self.attestation_key.public, {"good"}),
            )
            gateway = PsDomainGateway(
                devices, GrantAuthority("lab", self.grant_key.public),
                GovernanceAgent({"lab"}, {"ps_domain.connect"}), audit, NETWORKS,
            )
            service = HubService(
                devices, gateway, {"d": ["ps"], "bad": ["ps"]},
                LocalJsonlSink(folder / "events.jsonl"),
            )
            server = HubServer(
                service, self.context("hub", "hub", server=True), port=port
            )
            threading.Thread(
                target=server.serve_forever, args=(0.01,), daemon=True
            ).start()
            return server

        folder = self.folder / "shared"
        folder.mkdir()
        first_lock, second_lock = (ActiveLock(folder / "active.lock") for _ in range(2))
        self.assertTrue(first_lock.acquire(0))
        self.assertFalse(second_lock.acquire(0.1))
        first = start()
        # Reserve the standby's address without listening on it
        with socket.create_server(("127.0.0.1", 0)) as reserved:
            standby = "127.0.0.1", reserved.getsockname()[1]
        port = first.server_address[1]
        device, bad, monitor = (
            HubClient("127.0.0.1", port, self.context(name, role), standby=[standby])
            for name, role in (("d", "device"), ("bad", "device"), ("m", "monitor"))
        )
        for name, client, trust in (("d", device, 0.95), ("bad", bad, 0.95), ("bad", bad, 0.1)):
            monitor.post(
                "/v1/assessment", {"device_id": name, "trust_score": trust, "risk_score": 0.1}
            )
            if trust > 0.9:
                nonce = client.post("/v1/admit", {})["nonce"]
                result = self.verifier.attest(name, str(nonce), "good")
                client.post(
                    "/v1/evidence", {"nonce": nonce, "attestation": result, "slice": "ps"}
                )
        self.assertEqual(bad.post("/v1/state", {})["state"], "blocked")
        self.assertEqual(device.post("/v1/state", {})["state"], "production")
        first.shutdown()
        first.server_close()
        with self.assertRaises(OSError):  # An outage: no Hub, no access
            HubGateway(device).device_cleared("d")
        first_lock.release()
        self.assertTrue(second_lock.acquire(5))
        self.addCleanup(second_lock.release)
        second = start(standby[1])
        self.addCleanup(second.server_close)
        self.addCleanup(second.shutdown)
        self.assertEqual(bad.post("/v1/state", {})["state"], "blocked")
        self.assertEqual(device.post("/v1/state", {})["state"], "quarantined")
        # The first instance, if it still ran, could not write to the log any more
        with self.assertRaisesRegex(OSError, "changed by something else"):
            getattr(first.service, "_devices").release("bad", "alice")
        verify_audit_log(folder / "audit.jsonl", b"a" * 32)

    def test_attestation_is_required(self) -> None:
        plain = QuarantineController(AccessPolicy(), self.audit)
        with self.assertRaisesRegex(ValueError, "attestation policy"):
            HubService(plain, self.gateway, {}, LocalJsonlSink(self.folder / "e"))

    def test_simulation_events_need_an_authenticated_sender(self) -> None:
        scenario = json.loads((ROOT / "examples/data/ota_packet_scenario.json").read_text())
        scenario["traffic"]["packets_per_run"] = 5
        config = ScenarioConfig.from_mapping(scenario)
        report = ExperimentRunner().run(
            config, demo_context("lab-context-01"), enforce_pacing=False
        )
        sender = HubEventSink(self.client("lab-1", "simulation"))
        for _ in range(2):  # The second copy is not stored again
            result = persist_and_export(report, self.folder / "reports", sender)
            self.assertEqual(result["state"], "published")
        events = (self.folder / "events.jsonl").read_text().splitlines()
        self.assertEqual([json.loads(line)["received_from"] for line in events], ["lab-1"])
        with contextlib.redirect_stderr(io.StringIO()):
            for sink in (
                HubEventSink(self.client("d", "device")),
                HubEventSink(self.client("x", "simulation", authority=LabCertificateAuthority())),
            ):
                result = persist_and_export(report, tempfile.mkdtemp(dir=self.folder), sink)
                self.assertEqual(result["state"], "export_failed")
        self.assertEqual(len((self.folder / "events.jsonl").read_text().splitlines()), 1)

    def test_a_revocation_reaches_another_host(self) -> None:
        issuer = GrantAuthority(
            "lab", self.grant_key, revocations=HubRevocations(self.client("i", "issuer"))
        )
        service = GrantAuthority(
            "lab", self.grant_key.public,
            revocations=HubRevocations(self.client("s", "service")),
        )
        grant = GrantAuthority("lab", self.grant_key).issue(
            subject="a", audience="hub", capabilities=["read"], targets=["amf"]
        )
        self.assertEqual(service.verify(grant, "hub").identity, "a")
        with self.assertRaises(PermissionError):  # A service cannot revoke
            service.revoke(grant)
        issuer.revoke(grant)
        with self.assertRaisesRegex(GrantError, "revoked"):
            service.verify(grant, "hub")
        unreachable = HubRevocations(HubClient("127.0.0.1", 1, self.context("s", "service")))
        with self.assertRaises(OSError):
            GrantAuthority(
                "lab", self.grant_key.public, revocations=unreachable
            ).verify(grant, "hub")

    def test_a_post_quantum_key_exchange_can_be_required(self) -> None:
        try:
            context = self.context("pq", "hub", server=True, post_quantum=True)
        except ValueError as error:
            self.assertIn("Python 3.15", str(error))  # Refused, not silently weaker
            return
        port = self.serve(self.service, context)
        client = self.context("d", "device", post_quantum=True)
        with socket.create_connection(("127.0.0.1", port), 5) as plain:
            with client.wrap_socket(plain, server_hostname="127.0.0.1") as link:
                self.assertEqual(getattr(link, "group")(), HYBRID_GROUP)
                self.assertEqual(link.version(), "TLSv1.3")
        self.assertIn("nonce", HubClient("127.0.0.1", port, client).post("/v1/admit", {}))
        classical = self.context("d", "device")
        getattr(classical, "set_groups")("X25519")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(OSError):
            HubClient("127.0.0.1", port, classical).post("/v1/nonce", {})

    def test_post_quantum_certificates(self) -> None:
        try:
            self.authority = LabCertificateAuthority(post_quantum=True)
        except ValueError as error:
            self.assertRegex(str(error), "ML-DSA")  # Refused, not silently weaker
            self.skipTest("this cryptography version cannot create ML-DSA certificates")
        _, public = new_key(post_quantum=True)
        certificate = self.authority.issue("d", "device", public)
        trusted = self.authority.certificate_pem
        self.assertEqual(read_device_certificate(certificate, trusted)[:2], ("d", public))
        with self.assertRaises(ValueError):
            read_device_certificate(
                certificate, LabCertificateAuthority(post_quantum=True).certificate_pem
            )
        if ssl.OPENSSL_VERSION_INFO < (3, 5):
            self.skipTest("TLS with ML-DSA certificates needs OpenSSL 3.5")
        revoked = self.folder / "revoked.pem"
        revoked.write_bytes(self.authority.revocation_list())
        (self.folder / "authority.pem").write_bytes(trusted)

        def context(name, role, server=False):
            key, public = new_key(post_quantum=True)
            base = self.folder / f"pq-{name}"
            base.with_suffix(".key").write_bytes(key)
            base.with_suffix(".pem").write_bytes(
                self.authority.issue(name, role, public, server=server)
            )
            return tls_context(
                base.with_suffix(".pem"), base.with_suffix(".key"),
                self.folder / "authority.pem", server=server,
                revoked=revoked if server else None,
            )

        port = self.serve(self.service, context("hub", "hub", server=True))
        device = HubClient("127.0.0.1", port, context("d", "device"))
        self.assertIn("nonce", device.post("/v1/admit", {}))
        revoked.write_bytes(self.authority.revoke((self.folder / "pq-d.pem").read_bytes()))
        port = self.serve(self.service, context("hub", "hub", server=True))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(OSError):
            HubClient("127.0.0.1", port, device._context).post("/v1/nonce", {})

    def test_an_audit_witness_on_another_host(self) -> None:
        port = self.serve(
            AuditWitness(self.folder / "witness.jsonl"),
            self.context("witness", "witness", server=True),
        )
        with self.assertRaisesRegex(OSError, "not a hub"):
            # A witness cannot pose as the Hub while the Hub is down
            HubGateway(
                HubClient("127.0.0.1", port, self.context("d", "device"))
            ).device_cleared("d")
        remote = RemoteWitness(
            HubClient("127.0.0.1", port, self.context("h", "hub"), server_role="witness")
        )
        audit = AuditLog(self.folder / "own.jsonl", b"a" * 32, witness=remote)
        fields = dict.fromkeys(
            ("event", "subject", "target", "outcome", "reason", "policy_version"), "x"
        )
        audit.append(**fields)
        self.assertEqual(remote.last(), (1, audit.head))
        (self.folder / "own.jsonl").write_text("")
        with self.assertRaisesRegex(ValueError, "missing"):
            AuditLog(self.folder / "own.jsonl", b"a" * 32, witness=remote)
        device = RemoteWitness(
            HubClient("127.0.0.1", port, self.context("d", "device"), server_role="witness")
        )
        with self.assertRaises(PermissionError):
            device.last()

    def test_a_device_cannot_pose_as_the_hub(self) -> None:
        port = self.serve(self.service, self.context("d2", "device", server=True))
        real = "127.0.0.1", self.port
        client = HubClient("127.0.0.1", port, self.context("d", "device"))
        with self.assertRaisesRegex(OSError, "not a hub"):
            client.post("/v1/admit", {})
        # The client goes on to the real Hub if it knows a second address
        client = HubClient("127.0.0.1", port, self.context("d", "device"), standby=[real])
        self.assertIn("nonce", client.post("/v1/admit", {}))

    def test_a_slice_watchdog_on_another_host(self) -> None:
        core = LabCore()
        core.register("d")
        watchdog = SliceWatchdog(core, self.folder / "slices.json", lease_s=1.0)
        self.addCleanup(watchdog.close)
        quick = patch.object(HubServer, "maintenance_interval_s", 0.05)
        quick.start()
        self.addCleanup(quick.stop)
        port = self.serve(watchdog, self.context("w", "watchdog", server=True))
        slices = RemoteSlices(HubClient(
            "127.0.0.1", port, self.context("h", "hub"), server_role="watchdog", timeout_s=2
        ))
        self.devices._slices = slices
        self.assess()
        self.client().post("/v1/admit", {})
        self.clear()
        for _ in range(15):
            self.now += 5
            self.assess()
            self.service.maintain()
            time.sleep(0.1)
        self.assertIn("ps", core.allowed("d"))
        # The renewal is not repeated before its time, so the lease ends
        self.service.maintain()
        deadline = time.monotonic() + 5
        while "ps" in core.allowed("d") and time.monotonic() < deadline:
            self.service.maintain()
            time.sleep(0.05)
        self.assertEqual(core.allowed("d"), {"quarantine"})
        self.now += 5
        self.service.maintain()
        self.assertEqual(self.client().post("/v1/state", {})["state"], "quarantined")

    def test_the_renewal_interval_is_checked(self) -> None:
        for wrong in list[Any]([0, -1, math.nan, math.inf, "5", None]):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                HubService(
                    self.devices, self.gateway, {"d": ["ps"]},
                    LocalJsonlSink(self.folder / "x.jsonl"), slice_renewal_s=wrong,
                )

    def test_renewals_continue_when_a_record_cannot_be_written(self) -> None:
        self.assess()
        self.client().post("/v1/admit", {})
        self.clear()
        self.now += 61
        with patch.object(self.devices, "renew_slices") as renew:
            with patch.object(self.audit, "append", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(OSError, "disk full"):
                    self.service.maintain()
            renew.assert_called_once()
            self.now += 5
            renew.side_effect = OSError("no answer")
            for _ in range(2):  # A failed renewal is tried again at once
                with self.assertRaisesRegex(OSError, "no answer"):
                    self.service.maintain()

    def test_no_check_is_skipped_under_high_load(self) -> None:
        """Nine kinds of device at once, with far more clients than the Hub accepts."""
        names = [f"L{number}" for number in range(6 * len(KINDS))]
        kind = {name: KINDS[number % len(KINDS)] for number, name in enumerate(names)}
        revocations = MemoryRevocations()
        audit = AuditLog(self.folder / "load.jsonl", b"a" * 32)
        devices = QuarantineController(
            AccessPolicy(), audit,
            attestation=AttestationPolicy("v", self.attestation_key.public, {"good"}),
        )
        gateway = PsDomainGateway(
            devices, GrantAuthority("lab", self.grant_key.public, revocations=revocations),
            GovernanceAgent({"lab"}, {"ps_domain.connect"}), audit, NETWORKS,
        )
        service = HubService(
            devices, gateway, {name: ["ps"] for name in names},
            LocalJsonlSink(self.folder / "load-events.jsonl"), revocations=revocations,
            clock=lambda: self.now,
        )
        # Four places for about 90 busy clients, and maintenance all the time
        often = patch.object(HubServer, "maintenance_interval_s", 0.01)
        often.start()
        self.addCleanup(often.stop)
        with patch("security_hub.hub.service.MAXIMUM_CONNECTIONS", 4):
            port = self.serve(service, self.context("hub", "hub", server=True))
        overloaded: list[int] = []

        def call(client: HubClient, path: str, body: dict) -> dict:
            """Send a request again whenever the overloaded Hub drops it."""
            for _ in range(400):
                try:
                    return client.post(path, body)
                except (PermissionError, ValueError):
                    raise
                except OSError:
                    overloaded.append(1)
                    time.sleep(random.uniform(0.005, 0.03))
            raise AssertionError("the Hub never answered")

        # Certificates first: the threads below must not write files at the same time
        contexts = {name: self.context(name, "device") for name in [*names, "stranger"]}

        def hub(name: str, role: str = "device") -> HubClient:
            context = contexts[name] if role == "device" else self.context(name, role)
            return HubClient("127.0.0.1", port, context)

        monitor, issuing = hub("m", "monitor"), hub("i", "issuer")
        issuer = GrantAuthority("lab", self.grant_key, revocations=HubRevocations(issuing))
        seen: dict[str, list[str]] = {name: [] for name in names}
        reasons: dict[str, str] = {}

        def connect(device: HubClient, name: str, grant: str, network: str = "n") -> None:
            """Ask for PS access, and note the outcome. A refusal counts as a denial."""
            try:
                answer = call(device, "/v1/connect", {"agent": "a", "grant": grant, "network": network})
                seen[name].append(answer["outcome"])
            except ValueError:
                seen[name].append("refused")

        def grant(name: str, agent: str = "a", targets: tuple = ("n",)) -> str:
            return issuer.issue(
                subject=agent_subject(name, agent), audience="ps-domain-gateway",
                capabilities=["ps_domain.connect"], targets=list(targets),
            )

        def visit(name: str) -> None:
            """Take one device as far as its kind allows, then try to reach the PS domain."""
            device, what = hub(name), kind[name]
            trust = {"low_trust": 0.8, "very_low_trust": 0.5}.get(what, 0.95)
            risk = 0.5 if what == "high_risk" else 0.1
            body = {"device_id": name, "trust_score": trust, "risk_score": risk}
            call(monitor, "/v1/assessment", body)
            nonce = call(device, "/v1/admit", {})["nonce"]
            measurement = "changed" if what == "changed_software" else "good"
            evidence = {
                "nonce": nonce, "slice": "ps",
                "attestation": self.verifier.attest(name, nonce, measurement),
            }
            reasons[name] = call(device, "/v1/evidence", evidence)["reason"]
            again = call(device, "/v1/evidence", evidence)  # A nonce works once
            self.assertEqual(again["outcome"], "deny")
            token = grant(name)
            if what == "loses_trust":
                connect(device, name, token)
                call(monitor, "/v1/assessment", {**body, "trust_score": 0.1})
                seen[name].append("--- trust lost ---")
            elif what == "grant_of_another_agent":
                token = grant(name, agent="b")
            elif what == "revoked_grant":
                for _ in range(400):
                    try:
                        issuer.revoke(token)
                        break
                    except OSError:
                        time.sleep(0.01)
            elif what == "grant_for_another_network":
                token = grant(name, targets=("other",))
            for _ in range(3):
                connect(device, name, token)

        filters = {name: RecordingFilter() for name in names}
        stop = threading.Event()
        agents = [
            threading.Thread(
                target=BootstrapAgent(name, {}, HubGateway(hub(name)), filters[name]).run,
                args=(stop, 0.05),
            )
            for name in names
        ]
        for agent in agents:
            agent.start()
        try:
            with ThreadPoolExecutor(32) as pool:
                list(pool.map(visit, names))
            # Strangers are refused however busy the Hub is
            with self.assertRaisesRegex(ValueError, "not enrolled"):
                call(hub("stranger"), "/v1/admit", {})
        finally:
            stop.set()
            for agent in agents:
                agent.join()

        self.assertTrue(overloaded, "the test did not overload the Hub")
        for name in names:
            with self.subTest(name=name, kind=kind[name]):
                outcomes = seen[name]
                if kind[name] == "good":
                    self.assertEqual(outcomes, ["allow"] * 3)
                elif kind[name] == "loses_trust":
                    self.assertEqual(outcomes[:2], ["allow", "--- trust lost ---"])
                    self.assertNotIn("allow", outcomes[2:])
                else:
                    self.assertNotIn("allow", outcomes)
                # The kernel filter opened only for a device that the Hub had cleared
                if kind[name] in ("changed_software", "low_trust", "very_low_trust", "high_risk"):
                    self.assertNotIn(True, filters[name].states)
                self.assertEqual(reasons[name], REFUSAL.get(kind[name], "policy_allow"))
                state = devices.state(name).value
                self.assertEqual(state, FINAL_STATE.get(kind[name], "production"))
                self.assertFalse(filters[name].states[-1])  # Locked at the end
        # Every recorded grant of access belongs to a cleared device
        allowed = [
            record["subject"].split("/")[0] for record in audit.records()
            if record["event"] == "ps_domain_connect" and record["outcome"] == "allow"
        ]
        self.assertTrue(allowed)
        self.assertTrue(all(kind[name] in ("good", "loses_trust") for name in allowed))
        verify_audit_log(self.folder / "load.jsonl", b"a" * 32)

    def test_device_certificates(self) -> None:
        _, public = new_key()
        trusted = self.authority.certificate_pem
        valid = self.authority.issue("d", "device", public)
        self.assertEqual(read_device_certificate(valid, trusted)[:2], ("d", public))
        for certificate in (
            LabCertificateAuthority().issue("d", "device", public),
            self.authority.issue("d", "monitor", public),
            self.authority.issue("d", "device", public, timedelta(seconds=-1)),
            b"nonsense",
        ):
            with self.subTest(), self.assertRaises(ValueError):
                read_device_certificate(certificate, trusted)

    def test_the_demo_shows_the_complete_path(self) -> None:
        sys.path.insert(0, str(ROOT / "examples/demos"))
        self.addCleanup(sys.path.remove, str(ROOT / "examples/demos"))
        import run_hub_service_demo

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            run_hub_service_demo.main()
        for line in (
            "Agent before clearance: deny", "Agent after clearance: allow",
            "Device rates itself: refused", "revoked: deny (grant_not_valid)",
            "device is blocked", "exported for a SIEM",
        ):
            self.assertIn(line, output.getvalue())
