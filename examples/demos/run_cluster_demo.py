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
from security_hub.clearance.certificates import LabCertificateAuthority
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


class Lab:
    """The certificates and servers of the demo."""

    def __init__(self, folder: Path) -> None:
        self.folder, self._authority = folder, LabCertificateAuthority()
        self._attestation, self._grants = PrivateKey(), PrivateKey()

    def context(self, name: str, role: str, server: bool = False):
        """Issue a certificate and return the TLS settings."""
        files = self._authority.write(self.folder, name, role, server=server)
        return tls_context(*files, server=server)

    def serve(self, handler, name: str, role: str) -> HubServer:
        """Start a server for a keeper or a Hub."""
        server = HubServer(handler, self.context(name, role, server=True))
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        return server

    def build(self, start: Start) -> HubService:
        """Make the service of a new active Hub from what the log says."""
        devices = QuarantineController(
            AccessPolicy(), start.audit, store=LogDevices(start.state),
            attestation=AttestationPolicy("lab-verifier", self._attestation.public, {"good"}))
        gateway = PsDomainGateway(
            devices, GrantAuthority("lab-issuer", self._grants.public),
            GovernanceAgent({"lab-issuer"}, {"ps_domain.connect"}), start.audit, {"production-ps": ["10.1.0.0/16"]})
        return HubService(devices, gateway, {"phone-1": ["production-ps"]},
                          LocalJsonlSink(self.folder / "events.jsonl"),
                          revocations=LogRevocations(start.state, start.audit))


def active(hubs: dict[str, ClusterHub]) -> str:
    """Wait until a Hub decides, and return its name."""
    while True:
        for name, hub in hubs.items():
            if hub.active:
                return name
        time.sleep(0.05)


def run(folder: Path) -> None:
    """Start the group, block a phone, and let the active Hub fail."""
    lab = Lab(folder)
    # new_group only at the very first start of all keepers
    keepers = [lab.serve(LogKeeper(folder / f"keeper-{number}", NAMES, new_group=True),
                         f"keeper-{number}", "keeper") for number in (1, 2, 3)]
    hubs: dict[str, ClusterHub] = {}
    servers: dict[str, HubServer] = {}
    for name in NAMES:
        settings = lab.context(name, "hub")
        links = [HubClient("127.0.0.1", keeper.server_address[1], settings,
                           server_role="keeper", timeout_s=1.0) for keeper in keepers]
        hubs[name] = ClusterHub(name, Seat(folder / name / "log.jsonl", links),
                                b"lab audit key that is 32 bytes..", lab.build)
        servers[name] = lab.serve(hubs[name], name, "hub")
        hubs[name].start()
    first, second = (servers[name].server_address[1] for name in NAMES)
    alice = HubClient("127.0.0.1", first, lab.context("alice", "operator"),
                      standby=[("127.0.0.1", second)])

    def ask(path: str, body: dict) -> dict:
        """Ask until a Hub is active."""
        while True:
            try:
                return alice.post(path, body)
            except OSError:
                time.sleep(0.05)

    ask("/v1/block", {"device_id": "phone-1"})
    before = active(hubs)
    print(f"{before} is active. Alice blocks phone-1.")

    failed = time.monotonic()
    servers[before].shutdown()
    servers[before].server_close()
    hubs[before]._stop.set()  # It renews nothing any more, as if its host had lost power
    print(f"{before} fails without a word.")
    while (after := active(hubs)) == before:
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
