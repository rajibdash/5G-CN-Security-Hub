#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Measure the lab Hub under load, its cut-off time, satellite delays, and a takeover (clearance extra).
"""

import platform
import queue
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Collection, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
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
    SliceControl,
    agent_subject,
    verify_audit_log,
)
from security_hub.hub.satellite.ntn import AccessPathMonitor  # noqa: E402
from security_hub.hub.service import (  # noqa: E402
    HubClient,
    HubGateway,
    HubServer,
    MAXIMUM_CONNECTIONS,
    HubService,
    tls_context,
)
from security_hub.hub.device.socket_filter import SocketFilter  # noqa: E402
from security_hub.keys import SharedKey  # noqa: E402
from security_hub.simulation.ota.reporting import LocalJsonlSink  # noqa: E402
from security_hub.storage import ActiveLock, DeviceStore  # noqa: E402

DEVICES = 1_000
CLIENTS = 8
OVERLOAD_CLIENTS = 64  # Twice the connections that the Hub accepts
# The lab parts share fixed keys, so that two processes can act as one Hub
AUDIT_KEY, ATTESTATION_KEY, GRANT_KEY = b"a" * 32, SharedKey(b"b" * 32), SharedKey(b"c" * 32)


class Filter(SocketFilter):
    """Stands in for the kernel filter and notes when it is changed."""

    def __init__(self) -> None:
        self.cleared, self.changed = False, threading.Condition()

    def follow(self, allowed: Mapping[str, Collection[str]]) -> set[str]:
        """Do nothing: no agent has a cgroup here."""
        return set()

    def set_cleared(self, cleared: bool, age_s: float = 0.0) -> None:
        """Keep the newest state."""
        with self.changed:
            self.cleared = cleared
            self.changed.notify_all()

    def wait(self, cleared: bool) -> None:
        """Return when the filter has reached a state."""
        with self.changed:
            if not self.changed.wait_for(lambda: self.cleared is cleared, 30):
                raise RuntimeError("the filter did not change in time")


def hub(
    folder: Path, port: int = 0, slices: SliceControl | None = None,
    access_paths: AccessPathMonitor | None = None,
) -> HubServer:
    """Create a Hub on the state in one folder."""
    audit = AuditLog(folder / "audit.jsonl", AUDIT_KEY)
    devices = QuarantineController(
        AccessPolicy(), audit, store=DeviceStore(folder / "devices.db"),
        slices=slices,
        attestation=AttestationPolicy("v", ATTESTATION_KEY, {"good"}),
    )
    gateway = PsDomainGateway(
        devices, GrantAuthority("lab", GRANT_KEY),
        GovernanceAgent({"lab"}, {"ps_domain.connect"}), audit, {"n": ["10.1.0.0/16"]},
    )
    service = HubService(
        devices, gateway, {f"{prefix}{number}": ["ps"] for prefix in "do" for number in range(DEVICES)},
        LocalJsonlSink(folder / "events.jsonl"), access_paths=access_paths,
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
        # As long as the authority itself, which is a day. A long run needs more than an hour
        certificate.write_bytes(self.authority.issue(
            name, role, public, server=server, lifetime=timedelta(days=1)))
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
                prepare(lab, monitor, device, operator, name)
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


def prepare(
    lab: Lab, monitor: HubClient, device: HubClient, operator: HubClient, name: str
) -> None:
    """Bring a device to production, whatever state it is in."""
    state = device.post("/v1/state", {})["state"]
    if state == "blocked":
        operator.post("/v1/release", {"device_id": name})
    if state != "production":
        lab.clear(monitor, device, name, "/v1/nonce")
    lab.assess(monitor, name, 0.95)


class DelayedLink:
    """Forward connections to the Hub, with the delay of a satellite in each direction."""

    def __init__(self, port: int, delay_s: float) -> None:
        self._target, self._delay_s = port, delay_s
        self._server = socket.create_server(("127.0.0.1", 0))
        self.port = self._server.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        """Serve every new connection in its own threads."""
        while True:
            try:
                near, _ = self._server.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(near,), daemon=True).start()

    def _serve(self, near: socket.socket) -> None:
        """Copy both directions, after the round trip that opens a TCP connection."""
        far = socket.create_connection(("127.0.0.1", self._target))
        time.sleep(2 * self._delay_s)
        for source, target in ((near, far), (far, near)):
            waiting: queue.Queue = queue.Queue()
            threading.Thread(target=self._read, args=(source, waiting), daemon=True).start()
            threading.Thread(target=self._write, args=(target, waiting), daemon=True).start()

    def _read(self, source: socket.socket, waiting: queue.Queue) -> None:
        """Note when each piece may arrive on the other side."""
        data = b"-"
        while data:
            try:
                data = source.recv(65536)
            except OSError:
                data = b""
            waiting.put((time.perf_counter() + self._delay_s, data))

    def _write(self, target: socket.socket, waiting: queue.Queue) -> None:
        """Deliver each piece at its time."""
        data = b"-"
        while data:
            due, data = waiting.get()
            time.sleep(max(0.0, due - time.perf_counter()))
            try:
                target.sendall(data) if data else target.shutdown(socket.SHUT_WR)
            except OSError:
                return

    def close(self) -> None:
        """Accept no more connections."""
        self._server.close()


def satellite(lab: Lab, server: HubServer) -> None:
    """Measure the Hub over the longest delays in TS 22.261, table 7.4.1-1."""
    name = "d3"
    context = lab.write(name, "device")
    monitor = HubClient("127.0.0.1", server.server_address[1], lab.monitor)
    operator = HubClient("127.0.0.1", server.server_address[1], lab.write("o", "operator"))
    print("\n| Path | Delay each way | One request | Longest cut-off, asking every second |")
    print("| --- | --- | --- | --- |")
    for label, delay in (("Ground", 0.0), ("LEO", 0.026), ("MEO", 0.198), ("GEO", 0.272)):
        link = DelayedLink(server.server_address[1], delay)
        device = HubClient("127.0.0.1", link.port, context)
        requests, cut_offs = [], []
        for number in range(5):
            start = time.perf_counter()
            device.post("/v1/state", {})
            requests.append(time.perf_counter() - start)
            socket_filter, stop = Filter(), threading.Event()
            near = HubClient("127.0.0.1", server.server_address[1], context)
            prepare(lab, monitor, near, operator, name)
            agent = BootstrapAgent(name, {}, HubGateway(device), socket_filter)
            worker = threading.Thread(target=agent.run, args=(stop, 1.0))
            worker.start()
            try:
                socket_filter.wait(True)
                time.sleep(number / 5)
                start = time.perf_counter()
                lab.assess(monitor, name, 0.1)
                socket_filter.wait(False)
                cut_offs.append(time.perf_counter() - start)
            finally:
                stop.set()
                worker.join()
        link.close()
        print(
            f"| {label} | {delay * 1000:.0f} ms | {statistics.median(requests):.2f} s "
            f"| {max(cut_offs):.2f} s |"
        )


def takeover(lab: Lab) -> None:
    """Kill the active Hub and measure how long the waiting one needs."""
    command = [sys.executable, __file__, "--hub", str(lab.folder)]
    hubs: list[subprocess.Popen[str]] = []

    def port_of(process: subprocess.Popen[str]) -> int:
        """Wait until a Hub is active, and return its port."""
        assert process.stdout
        return int(process.stdout.readline())

    try:
        hubs.append(subprocess.Popen(command, stdout=subprocess.PIPE, text=True))
        port = port_of(hubs[0])
        hubs.append(subprocess.Popen(command, stdout=subprocess.PIPE, text=True))
        time.sleep(2)  # Let the second one start and wait
        first = HubClient("127.0.0.1", port, lab.write("d2", "device"))
        first.post("/v1/state", {})
        start = time.perf_counter()
        hubs[0].kill()
        port = port_of(hubs[1])
        device = HubClient("127.0.0.1", port, lab.write("d10", "device"))
        state = device.post("/v1/state", {})["state"]
        print(
            f"\nTakeover after the active Hub was killed: {time.perf_counter() - start:.2f} s "
            f"with {DEVICES:,} known devices. A blocked device is still {state}."
        )
    finally:
        for process in hubs:
            process.kill()
            process.communicate()  # Also closes the pipe


def overload(lab: Lab, server: HubServer) -> None:
    """Send far more clients than the Hub accepts, and check that no check is skipped.

    Every fifth device is honest. The others carry changed software, too little trust,
    too much risk, or a grant that does not fit. Dropped connections are sent again.
    """
    port = server.server_address[1]
    kinds = ("good", "changed_software", "low_trust", "high_risk", "wrong_grant")
    monitor = HubClient("127.0.0.1", port, lab.monitor)
    names = [f"o{number}" for number in range(DEVICES)]
    contexts = {name: lab.write(name, "device") for name in names}
    dropped: list[int] = []
    outcomes: dict[tuple[str, str], int] = {}
    lock = threading.Lock()

    def call(client: HubClient, path: str, body: dict) -> dict:
        """Repeat a request that the busy Hub dropped. A refusal is returned as such."""
        while True:
            try:
                return client.post(path, body)
            except ValueError as error:
                return {"outcome": "refused", "reason": str(error)}
            except OSError:
                with lock:
                    dropped.append(1)
                time.sleep(0.01)

    def visit(number: int) -> None:
        """Take one device through the checks and ask for PS access twice."""
        name, kind = names[number], kinds[number % len(kinds)]
        device = HubClient("127.0.0.1", port, contexts[name])
        trust = 0.8 if kind == "low_trust" else 0.95
        risk = 0.5 if kind == "high_risk" else 0.1
        call(monitor, "/v1/assessment", {"device_id": name, "trust_score": trust, "risk_score": risk})
        nonce = call(device, "/v1/admit", {})["nonce"]
        measurement = "changed" if kind == "changed_software" else "good"
        call(device, "/v1/evidence", {
            "nonce": nonce, "slice": "ps",
            "attestation": lab.verifier.attest(name, nonce, measurement),
        })
        grant = lab.issuer.issue(
            subject=agent_subject(name, "b" if kind == "wrong_grant" else "a"),
            audience="ps-domain-gateway", capabilities=["ps_domain.connect"], targets=["n"],
        )
        for _ in range(2):
            answer = call(device, "/v1/connect", {"agent": "a", "grant": grant, "network": "n"})
            with lock:
                key = kind, answer["outcome"]
                outcomes[key] = outcomes.get(key, 0) + 1

    start = time.perf_counter()
    with ThreadPoolExecutor(OVERLOAD_CLIENTS) as pool:
        list(pool.map(visit, range(DEVICES)))
    duration = time.perf_counter() - start
    wrong = sum(count for (kind, outcome), count in outcomes.items()
                if (kind == "good") != (outcome == "allow"))
    print(
        f"\nOverload: {OVERLOAD_CLIENTS} clients for {MAXIMUM_CONNECTIONS} places, "
        f"{DEVICES:,} devices in {duration:.0f} s, {len(dropped):,} failed requests "
        f"sent again. Wrong decisions: {wrong}.\n"
    )
    print("| Device | Allowed | Denied | Refused before a decision |")
    print("| --- | --- | --- | --- |")
    for kind in kinds:
        cells = [outcomes.get((kind, outcome), 0) for outcome in ("allow", "deny", "refused")]
        print(f"| {kind.replace('_', ' ').capitalize()} | " + " | ".join(map(str, cells)) + " |")
    if wrong:
        raise RuntimeError("a check was skipped under load")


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
        overload(lab, server)
        cut_off(lab, server)
        satellite(lab, server)
        server.shutdown()
        server.server_close()
        takeover(lab)


if __name__ == "__main__":
    main()
