#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Measure many path reports at once, a silent slice watchdog, and a long run of the lab Hub (clearance extra).
"""

import argparse
import json
import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import FIRST_EXCEPTION, ThreadPoolExecutor, wait
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

import measure_hub
from measure_hub import AUDIT_KEY, CLIENTS, DEVICES, ROOT, Lab, hub

sys.path.insert(0, str(ROOT / "examples/demos"))

from run_ntn_demo import ground_path, leo_path  # noqa: E402

from security_hub.hub import LabCore, RemoteSlices, SliceWatchdog, verify_audit_log  # noqa: E402
from security_hub.hub.satellite.ntn import AccessPath, AccessPathMonitor  # noqa: E402
from security_hub.hub.service import HubClient, HubServer  # noqa: E402

TIMEOUT_S = 2.0  # As recommended for the client of a slice watchdog
SILENCE_S = 20.0  # Several renewals long


def as_json(path: AccessPath) -> dict[str, Any]:
    """Return a path report as the network sends it."""
    value = asdict(path) | {"protected_links": sorted(path.protected_links)}
    return json.loads(json.dumps(value))


def slowest(times: list[float]) -> str:
    """Return the median, the 99th percentile, and the longest time."""
    return (
        f"{statistics.median(times) * 1000:.0f} ms | "
        f"{statistics.quantiles(times, n=100)[98] * 1000:.0f} ms | {max(times) * 1000:.0f} ms"
    )


def watch(port: int, lab: Lab, name: str, stop: threading.Event) -> list[float]:
    """Ask for the state of one uninvolved device again and again. Return the times."""
    device = HubClient("127.0.0.1", port, lab.write(name, "device"))
    times: list[float] = []
    while not stop.is_set():
        start = time.perf_counter()
        device.post("/v1/state", {})
        times.append(time.perf_counter() - start)
        stop.wait(0.02)
    return times


def clear_all(lab: Lab, port: int, names: list[str]) -> None:
    """Take devices to production."""
    monitor = HubClient("127.0.0.1", port, lab.monitor)

    def one(name: str) -> None:
        """Take one device to production."""
        device = HubClient("127.0.0.1", port, lab.write(name, "device"))
        lab.clear(monitor, device, name, "/v1/admit")

    with ThreadPoolExecutor(CLIENTS) as pool:
        list(pool.map(one, names))


def handovers(folder: Path) -> None:
    """Move every device to a satellite at the same time. Every tenth path is not safe."""
    lab, names = Lab(folder), [f"d{number}" for number in range(DEVICES)]
    server = hub(folder, access_paths=AccessPathMonitor())
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    network = HubClient("127.0.0.1", port, lab.write("amf", "network"))

    def report(body: dict[str, Any]) -> tuple[bool, float]:
        """Send one report. Return whether the path was accepted, and the time."""
        start = time.perf_counter()
        accepted = network.post("/v1/path", body)["accepted"]
        return accepted, time.perf_counter() - start

    def bodies(path: AccessPath) -> list[dict[str, Any]]:
        """Return the same path for every device."""
        return [as_json(replace(path, device_id=name)) for name in names]

    with ThreadPoolExecutor(CLIENTS) as pool:
        list(pool.map(report, bodies(ground_path(time.time(), 1))))
        clear_all(lab, port, names)
        reports = bodies(leo_path(time.time(), 2))
        for body in reports[::10]:
            body["integrity"] = "NIA0"
        stop = threading.Event()
        with ThreadPoolExecutor(1) as other:
            watched = other.submit(watch, port, lab, "d1", stop)
            start = time.perf_counter()
            answers = list(pool.map(report, reports))
            duration = time.perf_counter() - start
            stop.set()
        asks = [HubClient("127.0.0.1", port, lab.write(name, "device")) for name in names]
        states = list(pool.map(lambda client: client.post("/v1/state", {})["state"], asks))
    expected = ["production" if number % 10 else "quarantined" for number in range(DEVICES)]
    wrong = sum(a != b for a, b in zip(states, expected))
    print(
        f"\n{DEVICES:,} devices change to a satellite at once, {CLIENTS} reports at a time: "
        f"{duration:.1f} s, {DEVICES / duration:.0f} reports per second. Wrong states: {wrong}.\n"
    )
    print("| Request | Median | 99 of 100 below | Longest |\n| --- | --- | --- | --- |")
    print(f"| Path report | {slowest([taken for _, taken in answers])} |")
    print(f"| State of an uninvolved device | {slowest(watched.result())} |")
    server.shutdown()
    server.server_close()
    if wrong:
        raise RuntimeError("a path was judged wrongly")


class Link:
    """The client of a slice watchdog that can fall silent, like a frozen host."""

    def __init__(self, watchdog: SliceWatchdog) -> None:
        self.watchdog, self.silent = watchdog, False

    def post(self, path: str, body: Mapping[str, object]) -> dict[str, Any]:
        """Pass a request on, or run into the time limit."""
        if self.silent:
            time.sleep(TIMEOUT_S)
            raise TimeoutError("no answer")
        status, answer = self.watchdog.handle("hub", "hub", path, body)
        if status != 200:
            raise OSError(answer)
        return answer


def silent_watchdog(folder: Path) -> None:
    """Measure an uninvolved device while others need a watchdog that does not answer."""
    lab, core = Lab(folder), LabCore()
    names = [f"d{number}" for number in range(201)]
    for name in names:
        core.register(name)
    link = Link(SliceWatchdog(core, folder / "slices.json"))
    server: HubServer = hub(folder, slices=RemoteSlices(link))
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    clear_all(lab, port, names[:121])
    monitor = HubClient("127.0.0.1", port, lab.monitor)
    stop = threading.Event()

    def repeat(action: Callable[[str], object], devices: list[str]) -> None:
        """Do something for one device after the other, until told to stop."""
        for name in devices:
            if stop.is_set():
                return
            try:
                action(name)
            except (OSError, RuntimeError, ValueError):
                pass  # No clearance without the watchdog
            stop.wait(0.5)

    def clear(name: str) -> None:
        """Try to clear a new device, which needs a slice."""
        device = HubClient("127.0.0.1", port, lab.write(name, "device"))
        lab.clear(monitor, device, name, "/v1/admit")

    print("\n| The watchdog | Median | 99 of 100 below | Longest | Times above 0.5 s |")
    print("| --- | --- | --- | --- | --- |")
    # What happens meanwhile: devices that lose trust, and new devices that need a slice
    cases = (
        ("answers", False, names[1:41], names[121:161]),
        ("is silent, devices lose trust", True, names[41:81], []),
        ("is silent, new devices ask too", True, names[81:121], names[161:]),
    )
    with ThreadPoolExecutor(3) as pool:
        for label, silent, losing, new in cases:
            link.silent = silent
            stop.clear()
            watched = pool.submit(watch, port, lab, "d0", stop)
            work = [
                pool.submit(repeat, lambda name: lab.assess(monitor, name, 0.8), losing),
                pool.submit(repeat, clear, new),
            ]
            time.sleep(SILENCE_S)
            stop.set()
            times = watched.result()
            for job in work:
                job.result()
            held = sum(taken > 0.5 for taken in times)
            print(f"| {label} | {slowest(times)} | {held} |", flush=True)
            link.silent = False
            time.sleep(6)  # Until the next renewal finds the watchdog again
    server.shutdown()
    server.server_close()


def long_run(folder: Path, minutes: float) -> None:
    """Send devices through a Hub in its own process, and watch what it uses."""
    lab = Lab(folder)
    process = subprocess.Popen(
        [sys.executable, measure_hub.__file__, "--hub", str(folder)],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        assert process.stdout
        port = int(process.stdout.readline())
        operator = HubClient("127.0.0.1", port, lab.write("o", "operator"))
        monitor = HubClient("127.0.0.1", port, lab.monitor)
        contexts = {f"d{number}": lab.write(f"d{number}", "device") for number in range(DEVICES)}
        end = time.monotonic() + minutes * 60

        def rounds(worker: int) -> int:
            """Clear, block, and release the devices of one worker until the time is over."""
            count, known = 0, set[str]()
            names = [f"d{number}" for number in range(worker, DEVICES, CLIENTS)]
            while True:
                for name in names:
                    if time.monotonic() >= end:
                        return count
                    device = HubClient("127.0.0.1", port, contexts[name])
                    path = "/v1/nonce" if name in known else "/v1/admit"
                    lab.clear(monitor, device, name, path)
                    if lab.assess(monitor, name, 0.1)["state"] != "blocked":
                        raise RuntimeError(f"{name} kept its access")
                    operator.post("/v1/release", {"device_id": name})
                    known.add(name)
                    count += 1

        def usage() -> tuple[float, int]:
            """Return the memory in MB and the number of open files of the Hub."""
            pid = str(process.pid)
            memory = subprocess.run(
                ["ps", "-o", "rss=", "-p", pid], check=True, capture_output=True, text=True
            ).stdout
            files = subprocess.run(
                ["lsof", "-p", pid], check=True, capture_output=True, text=True
            ).stdout
            return int(memory) / 1024, len(files.splitlines()) - 1

        print("\n| Part of the run | Memory | Open files | Median request | 99 of 100 below |")
        print("| --- | --- | --- | --- | --- |")
        parts = 5
        with ThreadPoolExecutor(CLIENTS) as pool:
            workers = [pool.submit(rounds, number) for number in range(CLIENTS)]
            for part in range(1, parts + 1):
                pause = max(0.0, end - time.monotonic() - minutes * 60 * (1 - part / parts))
                for worker in wait(workers, pause, FIRST_EXCEPTION).done:
                    worker.result()  # A failure ends the run now, not after hours
                times = [taken for values in list(lab.times.values()) for taken in values]
                lab.times.clear()
                memory, files = usage()
                cells = slowest(times).split(" | ")
                print(f"| {part} of {parts} | {memory:.0f} MB | {files} | {cells[0]} | {cells[1]} |",
                      flush=True)
            cycles = sum(worker.result() for worker in workers)
    finally:
        process.kill()
        process.communicate()  # Also closes the pipe
    log = folder / "audit.jsonl"
    records, _ = verify_audit_log(log, AUDIT_KEY)
    start = time.perf_counter()
    hub(folder).server_close()
    print(
        f"\n{cycles:,} times cleared, blocked, and released in {minutes:g} minutes. The audit "
        f"log holds {records:,} valid records ({log.stat().st_size / 1e6:.0f} MB). A new Hub "
        f"needs {time.perf_counter() - start:.1f} s to read it."
    )


def main() -> None:
    """Run the chosen measurements in temporary folders."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--minutes", type=float, default=0.5, help="length of the long run, below 24 hours")
    parser.add_argument("--only", choices=("handovers", "watchdog", "long"))
    options = parser.parse_args()
    if not 0 < options.minutes < 24 * 60:
        parser.error("--minutes must be below 1440: the lab certificates last a day")
    print(f"Python {platform.python_version()}, {platform.system()} {platform.machine()}")
    parts: dict[str, Callable[[Path], None]] = {
        "handovers": handovers, "watchdog": silent_watchdog,
        "long": lambda folder: long_run(folder, options.minutes),
    }
    for name, measure in parts.items():
        if options.only in (None, name):
            with tempfile.TemporaryDirectory() as folder:
                measure(Path(folder))


if __name__ == "__main__":
    main()
