#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Measure how two Hubs and three keepers share the work, and how fast one takes over (clearance extra).

Every Hub and keeper is a process of its own, and all of them run on this computer. So the
network takes almost no time here, and all clocks are the same one. Between real hosts, each
decision takes at least one more round trip.
"""

import contextlib
import platform
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from measure_hub import ATTESTATION_KEY, AUDIT_KEY, GRANT_KEY, Lab

from security_hub.agents import GovernanceAgent, GrantAuthority
from security_hub.hub import (
    AccessPolicy,
    AttestationPolicy,
    AuditLog,
    PsDomainGateway,
    QuarantineController,
)
from security_hub.hub.cluster.hub import ClusterHub
from security_hub.hub.cluster.keeper import LEASE_S, LogKeeper
from security_hub.hub.cluster.log_file import LogFile
from security_hub.hub.cluster.seat import Seat
from security_hub.hub.cluster.state import LogDevices, LogRevocations, LogState
from security_hub.hub.service import HubClient, HubServer, HubService, tls_context
from security_hub.simulation.ota.reporting import LocalJsonlSink

HUBS = ("hub-1", "hub-2")
RUNS = 5
DECISIONS = 200


def context(folder: Path, name: str, server: bool = False):
    """Return the TLS settings of a program whose certificate is in the folder."""
    return tls_context(folder / f"{name}.pem", folder / f"{name}.key",
                       folder / "authority.pem", server=server)


def service(folder: Path, name: str, audit: AuditLog, state: LogState | None) -> HubService:
    """Build the service of a Hub, alone or in a group."""
    devices = QuarantineController(
        AccessPolicy(), audit, store=LogDevices(state) if state else None,
        attestation=AttestationPolicy("v", ATTESTATION_KEY, {"good"}))
    gateway = PsDomainGateway(
        devices, GrantAuthority("lab", GRANT_KEY),
        GovernanceAgent({"lab"}, {"ps_domain.connect"}), audit, {"n": ["10.1.0.0/16"]})
    return HubService(
        devices, gateway, {f"d{number}": ["ps"] for number in range(100_000)},
        LocalJsonlSink(folder / f"{name}-events.jsonl"),
        revocations=LogRevocations(state, audit) if state else None)


def run_program(kind: str, folder: Path, name: str, ports: list[int]) -> None:
    """Be a keeper, a Hub of the group, or a Hub without keepers, until a signal arrives."""
    done = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: done.set())
    hub = None
    if kind == "keeper":
        handler = LogKeeper(folder / name, HUBS, new_group=True)
    elif kind == "alone":
        handler = service(folder, name, AuditLog(folder / "alone.jsonl", AUDIT_KEY), None)
    else:
        clients = [HubClient("127.0.0.1", port, context(folder, f"{name}-client"),
                             server_role="keeper", timeout_s=1.0) for port in ports]
        handler = hub = ClusterHub(
            name, Seat(folder / name / "log.jsonl", clients), AUDIT_KEY,
            lambda start: service(folder, name, start.audit, start.state))
        hub.start()
    server = HubServer(handler, context(folder, name, server=True))
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    print(server.server_address[1], flush=True)
    done.wait()
    if hub:
        hub.stop()
    server.shutdown()


class Group:
    """Three keepers and two Hubs, and a client that knows both Hubs."""

    def __init__(self, folder: Path) -> None:
        folder.mkdir()
        self.folder, self.lab = folder, Lab(folder)
        self.programs: dict[str, subprocess.Popen[str]] = {}
        for index in range(3):
            self.lab.write(f"keeper-{index}", "keeper", server=True)
        ports = [self.start("keeper", f"keeper-{index}") for index in range(3)]
        for name in HUBS:
            self.lab.write(name, "hub", server=True)
            self.write_client(name)
        self.ports = [self.start("hub", name, ports) for name in HUBS]
        self.settings = self.lab.write("alice", "operator")
        self.operator = HubClient("127.0.0.1", self.ports[0], self.settings, timeout_s=1.0,
                                  standby=[("127.0.0.1", self.ports[1])])
        self.number = 0
        self.wait()

    def write_client(self, name: str) -> None:
        """Issue the client certificate of a Hub, which carries the same name."""
        from security_hub.clearance.certificates import new_key

        private, public = new_key()
        (self.folder / f"{name}-client.key").write_bytes(private)
        (self.folder / f"{name}-client.pem").write_bytes(
            self.lab.authority.issue(name, "hub", public))

    def start(self, kind: str, name: str, ports: list[int] | None = None) -> int:
        """Start a program and return its port."""
        self.programs[name] = subprocess.Popen(
            [sys.executable, __file__, f"--{kind}", str(self.folder), name,
             *map(str, ports or [])], stdout=subprocess.PIPE, text=True)
        output = self.programs[name].stdout
        assert output
        return int(output.readline())

    def decide(self) -> None:
        """Have one device blocked, which is a decision with one record."""
        self.number += 1
        self.operator.post("/v1/block", {"device_id": f"d{self.number}"})

    def wait(self) -> float:
        """Ask until a Hub decides. Return how long that took."""
        start = time.monotonic()
        while time.monotonic() < start + 30:
            try:
                self.decide()
                return time.monotonic() - start
            except OSError:
                time.sleep(0.02)
        raise RuntimeError("no Hub became active")

    def active(self) -> str:
        """Return the name of the active Hub."""
        for name, port in zip(HUBS, self.ports):
            client = HubClient("127.0.0.1", port, self.settings, timeout_s=1.0)
            with contextlib.suppress(OSError):  # Killed, or frozen
                if client.post("/v1/hubs", {})["active"]:
                    return name
        raise RuntimeError("no Hub is active")

    def times(self) -> str:
        """Return the median and the slowest of 100 of many decisions, in milliseconds."""
        found = []
        for _ in range(DECISIONS):
            start = time.perf_counter()
            self.decide()
            found.append((time.perf_counter() - start) * 1_000)
        found.sort()
        return f"median {statistics.median(found):5.1f} ms, 99% below {found[len(found) * 99 // 100]:6.1f} ms"

    def close(self) -> None:
        """Stop every program of this group."""
        for program in self.programs.values():
            program.kill()
            program.communicate()


def takeover(folder: Path, how: signal.Signals) -> float:
    """End the active Hub, and return how long nobody decided. Nothing may be lost."""
    group = Group(folder)
    try:
        confirmed = []
        for _ in range(5):
            group.decide()
            confirmed.append(f"d{group.number}")
        time.sleep(int(folder.name[-1]) / RUNS)  # Another point between two renewals
        first = group.active()
        group.programs[first].send_signal(how)
        waited = group.wait()
        if group.active() == first:
            raise RuntimeError("the same Hub is active")
        (second,) = set(HUBS) - {first}
        records = AuditLog(folder / second / "log.jsonl", AUDIT_KEY).records()
        known = {str(record["subject"]) for record in records}
        if missing := set(confirmed) - known:
            raise RuntimeError(f"decisions were lost: {missing}")
        return waited
    finally:
        group.close()


def cost(folder: Path) -> list[str]:
    """Compare a decision of a single Hub with one of a group, also with a keeper gone."""
    group = Group(folder)
    try:
        together = group.operator
        port = group.start("alone", "hub")
        group.operator = HubClient("127.0.0.1", port, group.settings)
        lines = [f"One Hub without keepers          {group.times()}"]
        group.operator = together
        lines.append(f"Two Hubs with three keepers      {group.times()}")
        group.programs["keeper-0"].send_signal(signal.SIGSTOP)
        lines.append(f"The same, one keeper frozen      {group.times()}")
        group.programs["keeper-0"].kill()
        lines.append(f"The same, one keeper killed      {group.times()}")
        return lines
    finally:
        group.close()


def reading(folder: Path) -> list[str]:
    """Return how long a Hub needs to read logs of different length when it takes over."""
    lines, folder_log = [], folder / "long.jsonl"
    log = AuditLog(folder_log, AUDIT_KEY)
    for target in (1_000, 10_000, 100_000):
        while log.count < target:
            log.append(event="admitted", subject=f"d{log.count}", target="quarantined",
                       outcome="quarantine", reason="new_device", policy_version="1")
        start = time.perf_counter()
        LogFile(folder_log)
        index = time.perf_counter() - start
        start = time.perf_counter()
        AuditLog(folder_log, AUDIT_KEY, reader=LogState().take)
        lines.append(f"{target:9,} records   index {index:5.2f} s, only at the start of the program"
                     f"   check and read {time.perf_counter() - start:5.2f} s, at each takeover")
    return lines


def main() -> None:
    """Run all measurements. The takeovers run side by side, the times of decisions alone."""
    print(f"Python {platform.python_version()}, {platform.system()} {platform.machine()}, "
          f"lease {LEASE_S:.0f} s\n")
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        print(f"Time of one decision over mutual TLS, {DECISIONS} each:")
        print("\n".join(cost(folder / "cost")))
        print("\nTime to read the log:")
        print("\n".join(reading(folder)))
        print(f"\nTime without a decision after the active Hub ends, {RUNS} runs each:")
        kinds = (("killed", signal.SIGKILL), ("frozen", signal.SIGSTOP), ("stopped", signal.SIGTERM))
        with ThreadPoolExecutor(3) as pool:
            for label, how in kinds:
                found = sorted(pool.map(
                    lambda run, label=label, how=how: takeover(folder / f"{label}-{run}", how),
                    range(RUNS)))
                print(f"{label:9} median {statistics.median(found):4.1f} s, "
                      f"from {found[0]:4.1f} to {found[-1]:4.1f} s, no decision was lost")


if __name__ == "__main__":
    if len(sys.argv) > 3:
        run_program(sys.argv[1][2:], Path(sys.argv[2]), sys.argv[3], [int(port) for port in sys.argv[4:]])
    else:
        main()
