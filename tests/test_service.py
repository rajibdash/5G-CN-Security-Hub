#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the Hub service, its certificates, and event export (clearance extra).
"""

import contextlib
import io
import json
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from datetime import timedelta
from pathlib import Path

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
from security_hub.hub import (
    AccessPolicy,
    AttestationPolicy,
    AttestationService,
    AuditLog,
    AuditWitness,
    PsDomainGateway,
    QuarantineController,
    RemoteWitness,
    agent_subject,
)
from security_hub.hub.service import (
    HYBRID_GROUP,
    MAXIMUM_BODY,
    HubClient,
    HubEventSink,
    HubRevocations,
    HubServer,
    HubService,
    tls_context,
)
from security_hub.keys import PrivateKey
from security_hub.simulation.ota.cli import demo_context
from security_hub.simulation.ota.config import ScenarioConfig
from security_hub.simulation.ota.reporting import LocalJsonlSink, persist_and_export
from security_hub.simulation.ota.runner import ExperimentRunner

ROOT = Path(__file__).resolve().parents[1]


# TODO: N1 - Test a second instance of the service and an outage.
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
            GovernanceAgent({"lab"}, {"ps_domain.connect"}), self.audit,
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
        self, name, role, *, server=False, authority=None, post_quantum=False, **options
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
            post_quantum=post_quantum,
        )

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
            for options in (
                {"authority": LabCertificateAuthority()},
                {"lifetime": timedelta(seconds=-1)},
            ):
                with self.subTest(options=options), self.assertRaises(OSError):
                    self.client(**options).post("/v1/admit", {})
            # Without any certificate, and without TLS
            context = ssl.create_default_context(cafile=self.folder / "authority.pem")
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

    def test_attestation_is_required(self) -> None:
        plain = QuarantineController(AccessPolicy(), self.audit)
        with self.assertRaisesRegex(ValueError, "attestation policy"):
            HubService(plain, self.gateway, {}, LocalJsonlSink(self.folder / "e"))

    def test_simulation_events_need_an_authenticated_sender(self) -> None:
        scenario = json.loads((ROOT / "examples/ota_packet_scenario.json").read_text())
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
                self.assertEqual(link.group(), HYBRID_GROUP)
                self.assertEqual(link.version(), "TLSv1.3")
        self.assertIn("nonce", HubClient("127.0.0.1", port, client).post("/v1/admit", {}))
        classical = self.context("d", "device")
        classical.set_groups("X25519")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(OSError):
            HubClient("127.0.0.1", port, classical).post("/v1/nonce", {})

    def test_an_audit_witness_on_another_host(self) -> None:
        port = self.serve(
            AuditWitness(self.folder / "witness.jsonl"),
            self.context("witness", "witness", server=True),
        )
        remote = RemoteWitness(HubClient("127.0.0.1", port, self.context("h", "hub")))
        audit = AuditLog(self.folder / "own.jsonl", b"a" * 32, witness=remote)
        fields = dict.fromkeys(
            ("event", "subject", "target", "outcome", "reason", "policy_version"), "x"
        )
        audit.append(**fields)
        self.assertEqual(remote.last(), (1, audit.head))
        (self.folder / "own.jsonl").write_text("")
        with self.assertRaisesRegex(ValueError, "missing"):
            AuditLog(self.folder / "own.jsonl", b"a" * 32, witness=remote)
        device = RemoteWitness(HubClient("127.0.0.1", port, self.context("d", "device")))
        with self.assertRaises(PermissionError):
            device.last()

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
        sys.path.insert(0, str(ROOT / "examples"))
        self.addCleanup(sys.path.remove, str(ROOT / "examples"))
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
