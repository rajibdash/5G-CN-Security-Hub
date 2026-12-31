#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for two Hubs and three keepers over mutual TLS (clearance extra).

The time is real here, with a short lease. ``test_cluster.py`` covers the rare orders of events.
"""

import tempfile
import threading
import time
import unittest
from pathlib import Path

try:
    from security_hub.clearance.certificates import LabCertificateAuthority, new_key
except ModuleNotFoundError as error:
    if error.name not in {"cryptography", "river"}:
        raise
    raise unittest.SkipTest("requires the optional clearance extra") from error

from security_hub.agents import GovernanceAgent, GrantAuthority
from security_hub.hub import (
    AccessPolicy,
    AttestationPolicy,
    AttestationService,
    PsDomainGateway,
    QuarantineController,
)
from security_hub.hub.cluster.hub import ClusterHub, Start
from security_hub.hub.cluster.keeper import LogKeeper
from security_hub.hub.cluster.seat import Seat
from security_hub.hub.cluster.state import LogDevices, LogRevocations
from security_hub.hub.service import HubClient, HubServer, HubService, tls_context
from security_hub.keys import PrivateKey
from security_hub.simulation.ota.reporting import LocalJsonlSink

from tests.hub.lab import NETWORKS

LEASE = 1.0
WAIT_S = 20.0


# TODO: N1 - Test instances on real, separate hosts.
class ClusterServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        self.authority, self.attestation, self.grants = (
            LabCertificateAuthority(), PrivateKey(), PrivateKey())
        (self.folder / "authority.pem").write_bytes(self.authority.certificate_pem)
        self.keepers = [
            self.serve(LogKeeper(self.folder / f"keeper-{index}", ["hub-1", "hub-2"],
                                 new_group=True, lease_s=LEASE),
                       self.context(f"keeper-{index}", "keeper", server=True))
            for index in range(3)
        ]
        self.hubs: dict[str, tuple[ClusterHub, HubServer]] = {}
        for name in ("hub-1", "hub-2"):
            hub = ClusterHub(name, self.seat(name), b"a" * 32, self.build)
            self.hubs[name] = hub, self.serve(hub, self.context(name, "hub", server=True))
            self.addCleanup(hub.stop)
            hub.start()

    def seat(self, name: str) -> Seat:
        context = self.context(f"{name}-client", "hub", common_name=name)
        clients = [HubClient("127.0.0.1", server.server_address[1], context,
                             server_role="keeper", timeout_s=1.0) for server in self.keepers]
        return Seat(self.folder / name / "log.jsonl", clients, lease_s=LEASE)

    def build(self, start: Start) -> HubService:
        """Make the service, the same way at each takeover."""
        devices = QuarantineController(
            AccessPolicy(), start.audit, store=LogDevices(start.state),
            attestation=AttestationPolicy("v", self.attestation.public, {"good"}))
        gateway = PsDomainGateway(
            devices, GrantAuthority("lab", self.grants.public),
            GovernanceAgent({"lab"}, {"ps_domain.connect"}), start.audit, NETWORKS)
        return HubService(
            devices, gateway, {"d": ["ps"], "bad": ["ps"]},
            LocalJsonlSink(self.folder / f"events-{start.epoch}.jsonl"),
            revocations=LogRevocations(start.state, start.audit))

    def serve(self, service, context) -> HubServer:
        server = HubServer(service, context)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def context(self, file, role, *, server=False, common_name=None):
        private, public = new_key()
        base = self.folder / file
        base.with_suffix(".key").write_bytes(private)
        base.with_suffix(".pem").write_bytes(
            self.authority.issue(common_name or file, role, public, server=server))
        return tls_context(base.with_suffix(".pem"), base.with_suffix(".key"),
                           self.folder / "authority.pem", server=server)

    def client(self, name: str, role: str) -> HubClient:
        first, second = (server.server_address[1] for _, server in self.hubs.values())
        return HubClient("127.0.0.1", first, self.context(name, role),
                         standby=[("127.0.0.1", second)])

    def active(self, among: tuple[str, ...] = ("hub-1", "hub-2")) -> str:
        """Wait until one of these Hubs is active, and return its name."""
        end = time.monotonic() + WAIT_S
        while time.monotonic() < end:
            for name in among:
                if self.hubs[name][0].active:
                    return name
            time.sleep(0.02)
        raise AssertionError([hub.problem for hub, _ in self.hubs.values()])

    def clear(self, device: HubClient, monitor: HubClient, path: str) -> str:
        """Report good scores, show good evidence, and return the state."""
        monitor.post("/v1/assessment", {"device_id": "d", "trust_score": 0.95, "risk_score": 0.1})
        nonce = device.post(path, {})["nonce"]
        result = AttestationService("v", self.attestation).attest("d", nonce, "good")
        return device.post("/v1/evidence", {
            "nonce": nonce, "attestation": result, "slice": "ps"})["state"]

    def test_the_second_hub_takes_over_with_everything_that_was_decided(self) -> None:
        first = self.active()
        (second,) = set(self.hubs) - {first}
        device, monitor = self.client("d", "device"), self.client("m", "monitor")
        operator, issuer = self.client("alice", "operator"), self.client("i", "issuer")
        service = self.client("s", "service")
        self.assertEqual(self.clear(device, monitor, "/v1/admit"), "production")
        operator.post("/v1/block", {"device_id": "bad"})
        issuer.post("/v1/revoke", {"grant_id": "g1", "expires_at": time.time() + 300})

        # The first Hub dies: it renews nothing, gives nothing back, and answers nobody
        hub, server = self.hubs[first]
        hub._stop.set()
        server.shutdown()
        server.server_close()

        self.assertEqual(self.active((second,)), second)
        self.assertEqual(device.post("/v1/state", {})["state"], "quarantined")
        self.assertIs(service.post("/v1/revoked", {"grant_ids": ["g1"]})["revoked"], True)
        with self.assertRaisesRegex(ValueError, "already known"):
            self.client("bad", "device").post("/v1/admit", {})
        self.assertEqual(self.clear(device, monitor, "/v1/nonce"), "production")

    def test_a_keeper_accepts_only_the_hubs_of_its_group(self) -> None:
        port = self.keepers[0].server_address[1]
        for name, role in (("d", "device"), ("hub-9", "hub")):
            client = HubClient("127.0.0.1", port, self.context(name, role), server_role="keeper")
            with self.assertRaises(PermissionError):
                client.post("/v1/keeper/read", {"after": 0})

    def test_no_hub_decides_without_most_keepers(self) -> None:
        self.active()
        for server in self.keepers[:2]:
            server.shutdown()
            server.server_close()
        end = time.monotonic() + WAIT_S
        while any(hub.active for hub, _ in self.hubs.values()) and time.monotonic() < end:
            time.sleep(0.02)
        with self.assertRaisesRegex(OSError, "not active"):
            self.client("d", "device").post("/v1/admit", {})


if __name__ == "__main__":
    unittest.main()
