#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Measure the lab Hub under load, its cut-off time, and a takeover (clearance extra).
"""

import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from security_hub.agents import GovernanceAgent, GrantAuthority  # noqa: E402
from security_hub.clearance.certificates import LabCertificateAuthority, new_key  # noqa: E402
from security_hub.hub import (  # noqa: E402
    AccessPolicy,
    AttestationPolicy,
    AttestationService,
    AuditLog,
    BootstrapAgent,
    PsDomainGateway,
    QuarantineController,
    agent_subject,
    verify_audit_log,
)
from security_hub.hub.service import (  # noqa: E402
    HubClient,
    HubGateway,
    HubServer,
    HubService,
    tls_context,
)
from security_hub.keys import SharedKey  # noqa: E402
from security_hub.simulation.ota.reporting import LocalJsonlSink  # noqa: E402
from security_hub.storage import ActiveLock, DeviceStore  # noqa: E402

DEVICES = 1_000
CLIENTS = 8
# The lab parts share fixed keys, so that two processes can act as one Hub
AUDIT_KEY, ATTESTATION_KEY, GRANT_KEY = b"a" * 32, SharedKey(b"b" * 32), SharedKey(b"c" * 32)


class Filter:
    """Stands in for the kernel filter and notes when it is changed."""

    def __init__(self) -> None:
        self.cleared, self.changed = False, threading.Condition()

    def set_cleared(self, cleared: bool) -> None:
        """Keep the newest state."""
        with self.changed:
            self.cleared = cleared
            self.changed.notify_all()

    def wait(self, cleared: bool) -> None:
        """Return when the filter has reached a state."""
        with self.changed:
            if not self.changed.wait_for(lambda: self.cleared is cleared, 30):
                raise RuntimeError("the filter did not change in time")


def hub(folder: Path, port: int = 0) -> HubServer:
    """Create a Hub on the state in one folder."""
    audit = AuditLog(folder / "audit.jsonl", AUDIT_KEY)
    devices = QuarantineController(
        AccessPolicy(), audit, store=DeviceStore(folder / "devices.db"),
        attestation=AttestationPolicy("v", ATTESTATION_KEY, {"good"}),
    )
    gateway = PsDomainGateway(
        devices, GrantAuthority("lab", GRANT_KEY),
        GovernanceAgent({"lab"}, {"ps_domain.connect"}), audit,
    )
    service = HubService(
        devices, gateway, {f"d{number}": ["ps"] for number in range(DEVICES)},
        LocalJsonlSink(folder / "events.jsonl"),
    )
    context = tls_context(
        folder / "hub.pem", folder / "hub.key", folder / "authority.pem", server=True
    )
    return HubServer(service, context, port=port)


class Lab:
    """Certificates and requests for many devices and one monitor."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.authority = LabCertificateAuthority()
        (folder / "authority.pem").write_bytes(self.authority.certificate_pem)
        self.write("hub", "hub", server=True)
        self.monitor = self.write("monitor", "monitor")
        self.verifier = AttestationService("v", ATTESTATION_KEY)
        self.issuer = GrantAuthority("lab", GRANT_KEY)
        self.times: dict[str, list[float]] = {}

    def write(self, name: str, role: str, *, server: bool = False):
        """Issue a certificate and return its TLS settings."""
        private, public = new_key()
        key, certificate = self.folder / f"{name}.key", self.folder / f"{name}.pem"
        key.write_bytes(private)
        certificate.write_bytes(self.authority.issue(name, role, public, server=server))
        return tls_context(certificate, key, self.folder / "authority.pem", server=server)

    def post(self, client: HubClient, path: str, body: dict) -> dict:
        """Send one request and note how long it took."""
        start = time.perf_counter()
        answer = client.post(path, body)
        self.times.setdefault(path, []).append(time.perf_counter() - start)
        return answer

    def assess(self, monitor: HubClient, name: str, trust: float) -> dict:
        """Report scores for one device."""
        body = {"device_id": name, "trust_score": trust, "risk_score": 0.1}
        return self.post(monitor, "/v1/assessment", body)

    def clear(self, monitor: HubClient, device: HubClient, name: str, path: str) -> None:
        """Take a device to production. ``path`` gives the nonce."""
        self.assess(monitor, name, 0.95)
        nonce = self.post(device, path, {})["nonce"]
        body = {"nonce": nonce, "slice": "ps"}
        body["attestation"] = self.verifier.attest(name, nonce, "good")
        if self.post(device, "/v1/evidence", body)["state"] != "production":
            raise RuntimeError(f"{name} was not cleared")

    def visit(self, port: int, name: str) -> None:
        """Clear a device, connect one agent, and block every tenth device."""
        device = HubClient("127.0.0.1", port, self.write(name, "device"))
        monitor = HubClient("127.0.0.1", port, self.monitor)
        self.clear(monitor, device, name, "/v1/admit")
        grant = self.issuer.issue(
            subject=agent_subject(name, "a"), audience="ps-domain-gateway",
            capabilities=["ps_domain.connect"], targets=["n"],
        )
        request = {"agent": "a", "grant": grant, "network": "n"}
        if self.post(device, "/v1/connect", request)["outcome"] != "allow":
            raise RuntimeError(f"{name} was refused")
        if name.endswith("0"):
            self.assess(monitor, name, 0.1)
            if self.post(device, "/v1/connect", request)["outcome"] != "deny":
                raise RuntimeError(f"{name} kept its access")


def load(lab: Lab, server: HubServer) -> None:
    """Take many devices through the Hub at the same time."""
    start = time.perf_counter()
    port = server.server_address[1]
    with ThreadPoolExecutor(CLIENTS) as pool:
        list(pool.map(lambda number: lab.visit(port, f"d{number}"), range(DEVICES)))
    duration = time.perf_counter() - start
    records, _ = verify_audit_log(lab.folder / "audit.jsonl", AUDIT_KEY)
    requests = sum(map(len, lab.times.values()))
    print(
        f"\n{DEVICES:,} devices, {CLIENTS} at a time: {requests:,} requests in "
        f"{duration:.0f} s, none failed. The audit log holds {records:,} valid records.\n"
    )
    print("| Request | Count | Median | 99 of 100 below |")
    print("| --- | --- | --- | --- |")
    for path, times in sorted(lab.times.items()):
        slow = statistics.quantiles(times, n=100)[98]
        print(
            f"| `{path}` | {len(times):,} | {statistics.median(times) * 1000:.0f} ms "
            f"| {slow * 1000:.0f} ms |"
        )


def cut_off(lab: Lab, server: HubServer) -> None:
    """Measure the time from a bad score to a locked filter."""
    port, name = server.server_address[1], "d1"
    device = HubClient("127.0.0.1", port, lab.write(name, "device"))
    monitor = HubClient("127.0.0.1", port, lab.monitor)
    operator = HubClient("127.0.0.1", port, lab.write("o", "operator"))
    print("\n| Device asks every | Median time to cut-off | Longest of 10 |")
    print("| --- | --- | --- |")
    for interval in (0.25, 1.0, 2.0):
        socket_filter, stop = Filter(), threading.Event()
        agent = BootstrapAgent(name, {}, HubGateway(device), socket_filter)
        worker = threading.Thread(target=agent.run, args=(stop, interval))
        worker.start()
        times = []
        try:
            for number in range(10):
                if operator_needed(device):
                    operator.post("/v1/release", {"device_id": name})
                    lab.clear(monitor, device, name, "/v1/nonce")
                else:
                    lab.assess(monitor, name, 0.95)
                socket_filter.wait(True)
                # Start at a different point of the interval each time
                time.sleep(interval * number / 10)
                start = time.perf_counter()
                lab.assess(monitor, name, 0.1)
                socket_filter.wait(False)
                times.append(time.perf_counter() - start)
        finally:
            stop.set()
            worker.join()
        print(f"| {interval} s | {statistics.median(times):.2f} s | {max(times):.2f} s |")


def operator_needed(device: HubClient) -> bool:
    """Return whether the device is blocked."""
    return device.post("/v1/state", {})["state"] == "blocked"


def takeover(lab: Lab) -> None:
    """Kill the active Hub and measure how long the waiting one needs."""
    command = [sys.executable, __file__, "--hub", str(lab.folder)]
    hubs = []
    try:
        for _ in range(2):
            hubs.append(subprocess.Popen(command, stdout=subprocess.PIPE, text=True))
            if len(hubs) == 1:
                port = int(hubs[0].stdout.readline())
        time.sleep(2)  # Let the second one start and wait
        first = HubClient("127.0.0.1", port, lab.write("d2", "device"))
        first.post("/v1/state", {})
        start = time.perf_counter()
        hubs[0].kill()
        port = int(hubs[1].stdout.readline())
        device = HubClient("127.0.0.1", port, lab.write("d10", "device"))
        state = device.post("/v1/state", {})["state"]
        print(
            f"\nTakeover after the active Hub was killed: {time.perf_counter() - start:.2f} s "
            f"with {DEVICES:,} known devices. A blocked device is still {state}."
        )
    finally:
        for process in hubs:
            process.kill()
            process.wait()
            process.stdout.close()


def main() -> None:
    """Run every measurement in a temporary folder, or act as one Hub."""
    if sys.argv[1:2] == ["--hub"]:
        folder = Path(sys.argv[2])
        ActiveLock(folder / "active.lock").acquire()
        server = hub(folder)
        print(server.server_address[1], flush=True)
        server.serve_forever()
    print(f"Python {platform.python_version()}, {platform.system()} {platform.machine()}")
    with tempfile.TemporaryDirectory() as name:
        lab = Lab(Path(name))
        server = hub(lab.folder)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        load(lab, server)
        cut_off(lab, server)
        server.shutdown()
        server.server_close()
        takeover(lab)


if __name__ == "__main__":
    main()
