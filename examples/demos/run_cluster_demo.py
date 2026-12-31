#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Two Hubs and three keepers over mutual TLS; the active Hub fails (clearance extra).

On real hosts, each of these five programs runs on a computer of its own. Here they are servers
in one program. An operator blocks a phone, then the active Hub falls silent. The other Hub
takes over, and the phone is still blocked.
"""

import tempfile
import threading
import time
from pathlib import Path

from security_hub.agents import GovernanceAgent, GrantAuthority
from security_hub.clearance.certificates import LabCertificateAuthority, new_key
from security_hub.hub import AccessPolicy, AttestationPolicy, PsDomainGateway, QuarantineController
from security_hub.hub.cluster.hub import ClusterHub, Start
from security_hub.hub.cluster.keeper import LogKeeper
from security_hub.hub.cluster.seat import Seat
from security_hub.hub.cluster.state import LogDevices, LogRevocations
from security_hub.hub.service import HubClient, HubServer, HubService, tls_context
from security_hub.keys import PrivateKey
from security_hub.simulation.ota.reporting import LocalJsonlSink

NAMES = ("hub-1", "hub-2")


def main() -> None:
    """Run the demo in a temporary folder that is deleted afterwards."""
    with tempfile.TemporaryDirectory() as folder:
        run(Path(folder))


def run(folder: Path) -> None:
    """Start the group, block a phone, and let the active Hub fail."""
    authority = LabCertificateAuthority()
    (folder / "authority.pem").write_bytes(authority.certificate_pem)
    attestation, grants = PrivateKey(), PrivateKey()

    def context(name: str, role: str, server: bool = False):
        """Issue a certificate and return the TLS settings."""
        private, public = new_key()
        base = folder / f"{name}-{'server' if server else 'client'}"
        base.with_suffix(".key").touch(mode=0o600)
        base.with_suffix(".key").write_bytes(private)
        base.with_suffix(".pem").write_bytes(authority.issue(name, role, public, server=server))
        return tls_context(base.with_suffix(".pem"), base.with_suffix(".key"),
                           folder / "authority.pem", server=server)

    def serve(handler, name: str, role: str) -> HubServer:
        """Start a server for a keeper or a Hub."""
        server = HubServer(handler, context(name, role, server=True))
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        return server

    def build(start: Start) -> HubService:
        """Make the service of a new active Hub from what the log says."""
        devices = QuarantineController(
            AccessPolicy(), start.audit, store=LogDevices(start.state),
            attestation=AttestationPolicy("lab-verifier", attestation.public, {"good"}))
        gateway = PsDomainGateway(
            devices, GrantAuthority("lab-issuer", grants.public),
            GovernanceAgent({"lab-issuer"}, {"ps_domain.connect"}), start.audit)
        return HubService(devices, gateway, {"phone-1": ["production-ps"]},
                          LocalJsonlSink(folder / "events.jsonl"),
                          revocations=LogRevocations(start.state, start.audit))

    # new_group only at the very first start of all keepers
    keepers = [serve(LogKeeper(folder / f"keeper-{number}", NAMES, new_group=True),
                     f"keeper-{number}", "keeper") for number in (1, 2, 3)]
    hubs: dict[str, ClusterHub] = {}
    servers: dict[str, HubServer] = {}
    for name in NAMES:
        settings = context(name, "hub")
        links = [HubClient("127.0.0.1", keeper.server_address[1], settings,
                           server_role="keeper", timeout_s=1.0) for keeper in keepers]
        hubs[name] = ClusterHub(name, Seat(folder / name / "log.jsonl", links),
                                b"lab audit key that is 32 bytes..", build)
        servers[name] = serve(hubs[name], name, "hub")
        hubs[name].start()
    first, second = (servers[name].server_address[1] for name in NAMES)
    alice = HubClient("127.0.0.1", first, context("alice", "operator"),
                      standby=[("127.0.0.1", second)])

    def ask(path: str, body: dict) -> dict:
        """Ask until a Hub is active."""
        while True:
            try:
                return alice.post(path, body)
            except OSError:
                time.sleep(0.05)

    def active() -> str:
        """Return which Hub decides."""
        while True:
            for name, hub in hubs.items():
                if hub.active:
                    return name
            time.sleep(0.05)

    ask("/v1/block", {"device_id": "phone-1"})
    before = active()
    print(f"{before} is active. Alice blocks phone-1.")

    failed = time.monotonic()
    servers[before].shutdown()
    servers[before].server_close()
    hubs[before]._stop.set()  # It renews nothing any more, as if its host had lost power
    print(f"{before} fails without a word.")
    while (after := active()) == before:
        time.sleep(0.05)
    print(f"{after} takes over after {time.monotonic() - failed:.0f} seconds.")

    answer = ask("/v1/release", {"device_id": "phone-1"})
    print(f"It knows that phone-1 is blocked, so Alice can release it: {answer['state']}")
    for name in NAMES:
        hubs[name].stop()
    for server in (*keepers, servers[after]):
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
