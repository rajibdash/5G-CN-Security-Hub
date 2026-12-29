#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Measure what ends, and when, while the lab Hub is down, and how it comes back (clearance extra).
"""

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

from measure_hub import CLIENTS, DEVICES, Filter, Lab, hub

from security_hub.hub import BootstrapAgent, LabCore, RemoteSlices, SliceWatchdog
from security_hub.hub.service import HubClient, HubGateway, HubServer, tls_context
from security_hub.storage import ActiveLock

FILTER_LEASE_S = 5.0  # As in SocketFilter, whose kernel part does not run here
SLICE_LEASE_S = 15.0
RUNS = 5
CORE_DELAY_S = 0.02


class LeaseFilter(Filter):
    """A stand-in for the kernel filter that also ends its lease."""

    def __init__(self) -> None:
        super().__init__()
        self.locked_at = 0.0

    def set_cleared(self, cleared: bool, age_s: float = 0.0) -> None:
        """Note until when the filter lets data through."""
        now = time.monotonic()
        if cleared:
            self.locked_at = now + FILTER_LEASE_S - age_s
        else:
            self.locked_at = min(self.locked_at, now)
        super().set_cleared(cleared)


class Site:
    """A core with a watchdog in this process, and Hubs in processes of their own."""

    def __init__(
        self, folder: Path, slice_lease_s: float = SLICE_LEASE_S, core: LabCore | None = None
    ) -> None:
        folder.mkdir()
        self.lab, self.core = Lab(folder), core or LabCore()
        self.watchdog = SliceWatchdog(self.core, folder / "slices.json", slice_lease_s)
        self.lab.write("hub-client", "hub")
        self.server = HubServer(
            self.watchdog, self.lab.write("watchdog", "watchdog", server=True)
        )
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.hubs: list[subprocess.Popen[str]] = []

    def start(self) -> subprocess.Popen[str]:
        """Start a Hub. It waits while another one is active."""
        command = [
            sys.executable, __file__, "--hub", str(self.lab.folder),
            str(self.server.server_address[1]),
        ]
        self.hubs.append(subprocess.Popen(command, stdout=subprocess.PIPE, text=True))
        return self.hubs[-1]

    def client(self, port: int, name: str, role: str = "device") -> HubClient:
        """Return a client with a certificate of its own."""
        return HubClient("127.0.0.1", port, self.lab.write(name, role))

    def close(self) -> None:
        """Stop every process and the watchdog."""
        for process in self.hubs:
            process.kill()
            process.communicate()  # Also closes the pipe
        self.server.shutdown()
        self.server.server_close()
        self.watchdog.close()


def port_of(process: subprocess.Popen[str]) -> int:
    """Wait until a Hub is active, and return its port."""
    assert process.stdout
    return int(process.stdout.readline())


def outage(folder: Path, how: signal.Signals, delay_s: float, lease_s: float) -> tuple[float, float]:
    """Clear a device, stop the Hub, and return when the filter and the slice closed.

    The slice belongs to a device that ignores its own filter.
    """
    site = Site(folder, slice_lease_s=lease_s)
    stop, socket_filter = threading.Event(), LeaseFilter()
    try:
        site.core.register("d1")
        process = site.start()
        port = port_of(process)
        device, monitor = site.client(port, "d1"), site.client(port, "m", "monitor")
        site.lab.clear(monitor, device, "d1", "/v1/admit")
        agent = BootstrapAgent("d1", {}, HubGateway(device), socket_filter)
        threading.Thread(target=agent.run, args=(stop,), daemon=True).start()
        socket_filter.wait(True)
        time.sleep(delay_s)  # Another point between two renewals
        if "ps" not in site.core.allowed("d1"):
            raise RuntimeError("the slice was not open")
        process.send_signal(how)
        start = time.monotonic()
        while "ps" in site.core.allowed("d1") and time.monotonic() < start + 25:
            time.sleep(0.02)
        slice_s = time.monotonic() - start
        return socket_filter.locked_at - start, slice_s
    finally:
        stop.set()
        site.close()


class SlowCore(LabCore):
    """A lab core that needs some time to withdraw a slice, as a real one would."""

    def revoke(self, device_id: str) -> None:
        """Wait, then withdraw."""
        time.sleep(CORE_DELAY_S)
        super().revoke(device_id)


def recovery(folder: Path, standby: bool) -> tuple[float, float, float, float]:
    """Clear many devices through a Hub, kill it, and measure until they are back.

    Returns the times until every slice is withdrawn, until a Hub serves again, and until
    the first and the last device are cleared again. With a standby, all count from the
    kill. Otherwise the new Hub starts only when every slice is withdrawn, and its times
    count from its start.
    """
    site = Site(folder, core=SlowCore())
    names = [f"d{number}" for number in range(DEVICES)]
    try:
        for name in names:
            site.core.register(name)
        first = site.start()
        port = port_of(first)
        waiting = site.start() if standby else None
        monitor = site.client(port, "m", "monitor")
        contexts = {name: site.lab.write(name, "device") for name in names}
        with ThreadPoolExecutor(CLIENTS) as pool:
            list(pool.map(lambda name: site.lab.clear(
                monitor, HubClient("127.0.0.1", port, contexts[name]), name, "/v1/admit"
            ), names))
        if not all("ps" in site.core.allowed(name) for name in names):
            raise RuntimeError("not every device was cleared")
        start, withdrawn = time.monotonic(), 0.0
        first.kill()
        if waiting is None:
            while any("ps" in site.core.allowed(name) for name in names):
                time.sleep(0.05)
            withdrawn = time.monotonic() - start
            start = time.monotonic()
            waiting = site.start()
        port = port_of(waiting)
        ready = time.monotonic() - start
        if standby:
            while any("ps" in site.core.allowed(name) for name in names):
                time.sleep(0.05)
            withdrawn = time.monotonic() - start
        monitor = site.client(port, "m", "monitor")

        def back(name: str) -> float:
            """Clear one device again. It fails while its withdrawal is unconfirmed."""
            device = HubClient("127.0.0.1", port, contexts[name])
            while True:
                try:
                    state = device.post("/v1/state", {})["state"]
                    if state == "production":
                        return time.monotonic() - start
                    if state == "blocked":
                        raise RuntimeError(f"{name} was blocked")
                    site.lab.clear(monitor, device, name, "/v1/nonce")
                except (OSError, ValueError):
                    time.sleep(0.5)  # For example, the withdrawal is not confirmed yet

        with ThreadPoolExecutor(CLIENTS) as pool:
            times = list(pool.map(back, names))
        return withdrawn, ready, min(times), max(times)
    finally:
        site.close()


def frozen_with_standby(folder: Path) -> bool:
    """Freeze the active Hub and return whether the waiting one took over."""
    site = Site(folder)
    try:
        first = site.start()
        port_of(first)
        second = site.start()
        time.sleep(1)
        first.send_signal(signal.SIGSTOP)
        active = threading.Event()
        threading.Thread(target=lambda: port_of(second) and active.set(), daemon=True).start()
        took_over = active.wait(10)
        first.kill()  # What an operator or a process supervisor has to do
        if not active.wait(20):
            raise RuntimeError("the standby did not take over from a killed Hub")
        return took_over
    finally:
        site.close()


def act_as_hub(folder: Path, watchdog_port: int) -> None:
    """Wait for the lock, then serve until the end of the process."""
    ActiveLock(folder / "active.lock").acquire()
    context = tls_context(
        folder / "hub-client.pem", folder / "hub-client.key", folder / "authority.pem",
        server=False,
    )
    client = HubClient(
        "127.0.0.1", watchdog_port, context, server_role="watchdog", timeout_s=2.0
    )
    server = hub(folder, slices=RemoteSlices(client))
    print(server.server_address[1], flush=True)
    server.serve_forever()


def main() -> None:
    """Run the outages side by side, because each waits most of the time."""
    if sys.argv[1:2] == ["--hub"]:
        act_as_hub(Path(sys.argv[2]), int(sys.argv[3]))
    print(f"Python {platform.python_version()}, {platform.system()} {platform.machine()}")
    with tempfile.TemporaryDirectory() as name, ThreadPoolExecutor(2 * RUNS + 2) as pool:
        folder = Path(name)
        cases = {}
        for label, how in (("Killed", signal.SIGKILL), ("Frozen", signal.SIGSTOP)):
            cases[label] = [
                pool.submit(outage, folder / f"{label}{run}", how, 5 + run, SLICE_LEASE_S)
                for run in range(RUNS)
            ]
        never = pool.submit(outage, folder / "none", signal.SIGKILL, 1, 1e9)
        standby = pool.submit(frozen_with_standby, folder / "standby")
        print("\n| Hub | Filter locked, median and longest | Slice withdrawn, median and longest |")
        print("| --- | --- | --- |")
        for label, runs in cases.items():
            values = zip(*(run.result() for run in runs))
            cells = [f"{statistics.median(v):.1f} s, {max(v):.1f} s" for v in values]
            print(f"| {label} | {' | '.join(cells)} |")
        print(
            f"\nWithout a working lease the slice was still open after {never.result()[1]:.0f} s."
            f"\nStandby took over from a frozen Hub: {'yes' if standby.result() else 'no'}."
        )
        print(
            "\n| Return of the Hub | All slices withdrawn | Ready | First device back "
            "| All devices back |"
        )
        print("| --- | --- | --- | --- | --- |")
        for label, waiting in (("Restart", False), ("Standby on the same host", True)):
            times = recovery(folder / label, waiting)
            print(f"| {label} | {' | '.join(f'{value:.1f} s' for value in times)} |")
        print(
            f"\n{DEVICES:,} cleared devices, {CLIENTS} clients at a time, "
            f"{CORE_DELAY_S * 1000:.0f} ms for the core to withdraw one slice."
        )


if __name__ == "__main__":
    main()
