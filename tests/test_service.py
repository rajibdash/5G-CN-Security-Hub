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
import time
import unittest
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
from security_hub.agents.revocations import SharedRevocations
from security_hub.hub import (
    AccessPolicy,
    AttestationPolicy,
    AttestationService,
    AuditLog,
    AuditWitness,
    BootstrapAgent,
    PsDomainGateway,
    QuarantineController,
    RemoteWitness,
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
from security_hub.hub.socket_filter import SocketFilter
from security_hub.keys import PrivateKey
from security_hub.simulation.ota.cli import demo_context
from security_hub.simulation.ota.config import ScenarioConfig
from security_hub.simulation.ota.reporting import LocalJsonlSink, persist_and_export
from security_hub.simulation.ota.runner import ExperimentRunner
from security_hub.storage import ActiveLock, DeviceStore

ROOT = Path(__file__).resolve().parents[1]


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
            def set_cleared(self, cleared):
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
                GovernanceAgent({"lab"}, {"ps_domain.connect"}), audit,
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
                result = self.verifier.attest(name, nonce, "good")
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
