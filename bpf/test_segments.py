#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Test the XDP filter between lab network functions in a Linux kernel. Needs root.
"""

import json
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from security_hub.hub import (  # noqa: E402
    AuditLog,
    LabNrf,
    NfIdentity,
    NfProfile,
    NfTrustController,
    NfTrustPolicy,
)
from security_hub.hub.network_functions.jws import HmacKey  # noqa: E402
from security_hub.hub.network_functions.segment_filter import SegmentFilter  # noqa: E402

SOURCE = Path(__file__).with_name("sba_segments.bpf.c")
PINS = Path("/sys/fs/bpf/security_hub_segments")
PROGRAM = PINS / "programs/sba_segments"
BRIDGE, HOME, PORT, OTHER_PORT = "shsba0", "001-01", 8443, 9000
FUNCTIONS = {
    name: (
        NfIdentity(f"{number:08x}-0000-4000-8000-000000000000", name[:3].upper(), HOME),
        f"10.77.0.{number}",
    )
    for number, name in enumerate(("amf-1", "amf-2", "smf-1", "udm-1"), 1)
}
ROUND_TRIPS, ROUNDS = 2_000, 5
# A process inside one function's network namespace that follows commands
PEER = """
import json, socket, sys, threading, time
def serve(port):
    server = socket.create_server(("0.0.0.0", port), reuse_port=True)
    def answer(link):
        link.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while data := link.recv(64):
                link.sendall(data)
        except OSError:
            pass  # The filter cut the connection off
    while True:
        threading.Thread(target=answer, args=server.accept()[:1], daemon=True).start()
for port in (8443, 9000):
    threading.Thread(target=serve, args=(port,), daemon=True).start()
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("0.0.0.0", 8443))
udp.settimeout(1)
link = None
print("ready", flush=True)
for line in sys.stdin:
    command, address, port, source = line.split()
    try:
        if command == "connect":
            link = socket.socket()
            link.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            link.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if int(source):
                link.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                link.bind(("0.0.0.0", int(source)))
            link.settimeout(1)
            link.connect((address, int(port)))
        elif command == "udp":
            udp.sendto(b"x", (address, int(port)))
        elif command == "received":
            udp.recv(16)
        elif command == "measure":
            times = []
            for _ in range(int(port)):
                start = time.perf_counter_ns()
                link.sendall(b"x")
                link.recv(1)
                times.append(time.perf_counter_ns() - start)
            print(json.dumps(times), flush=True)
            continue
        else:
            link.sendall(b"x")
            assert link.recv(1) == b"x"
        print("ok", flush=True)
    except OSError as error:
        print(type(error).__name__, flush=True)
"""


def run(*command: object) -> str:
    """Run a command, stop if it fails, and return its output."""
    return subprocess.run(
        [str(part) for part in command], check=True, stdout=subprocess.PIPE, text=True
    ).stdout


def inside(name: str, *command: object) -> str:
    """Run a command in the network of one function."""
    # Not "ip netns exec": that mounts a new /sys, which hides the pinned filter
    return run("nsenter", f"--net=/run/netns/sh-{name}", *command)


class Peer:
    """A process that acts as one network function."""

    def __init__(self, name: str) -> None:
        self.process = subprocess.Popen(
            ["nsenter", f"--net=/run/netns/sh-{name}", sys.executable, "-c", PEER],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        assert self.process.stdout and self.process.stdout.readline() == "ready\n"

    def ask(self, command: str, to: str = "-", port: int = PORT, source: int = 0) -> str:
        """Let the process use its network, and return what happened."""
        assert self.process.stdin and self.process.stdout
        address = FUNCTIONS[to][1] if to in FUNCTIONS else to
        self.process.stdin.write(f"{command} {address} {port} {source}\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().strip()


def expect(label: str, actual: object, wanted: object) -> None:
    """Print one result and stop at the first wrong one."""
    print(f"{'ok  ' if actual == wanted else 'FAIL'} {label}: {actual}", flush=True)
    if actual != wanted:
        raise SystemExit(1)


def build_network() -> None:
    """Give each function its own network namespace on one bridge."""
    run("ip", "link", "add", BRIDGE, "type", "bridge")
    run("ip", "link", "set", BRIDGE, "up")
    for number, (name, (_, address)) in enumerate(FUNCTIONS.items()):
        space, outer = f"sh-{name}", f"{BRIDGE}p{number}"
        run("ip", "netns", "add", space)
        run("ip", "link", "add", outer, "type", "veth", "peer", "name", "eth0", "netns", space)
        run("ip", "link", "set", outer, "master", BRIDGE, "up")
        inside(name, "ip", "addr", "add", f"{address}/24", "dev", "eth0")
        inside(name, "ip", "link", "set", "eth0", "up")
        inside(name, "ip", "link", "set", "lo", "up")


def attach(name: str, on: bool = True) -> None:
    """Attach the filter to one function's interface, or detach it."""
    if on:
        inside(name, "bpftool", "net", "attach", "xdp", "pinned", PROGRAM, "dev", "eth0",
               "overwrite")
    else:
        inside(name, "bpftool", "net", "detach", "xdp", "dev", "eth0")


def packet(
    source: str, target: str, ports: tuple[int, int], flags: int, *,
    fragment: int = 0, options: bytes = b"", protocol: int = 6, kind: int = 0x0800,
) -> bytes:
    """Return an Ethernet frame with IPv4 and TCP headers."""
    addresses = b"".join(bytes(map(int, FUNCTIONS[x][1].split("."))) for x in (source, target))
    head = struct.pack(
        "!BBHHHBBH", 0x45 + len(options) // 4, 0, 40 + len(options), 0, fragment, 64,
        protocol, 0,
    )
    tcp = struct.pack("!HHIIBBHHH", *ports, 0, 0, 0x50, flags, 0, 0, 0)
    return bytes(12) + kind.to_bytes(2, "big") + head + addresses + options + tcp


def verdict(folder: Path, frame: bytes, repeat: int = 1) -> tuple[str, int]:
    """Let the kernel run the filter on one frame. Return the verdict and the time in ns."""
    path = folder / "frame"
    path.write_bytes(frame)
    answer = json.loads(run(
        "bpftool", "-j", "prog", "run", "pinned", PROGRAM, "data_in", path, "repeat", repeat
    ))
    return {1: "drop", 2: "pass"}[answer["retval"]], answer["duration"]


def check_frames(folder: Path) -> None:
    """Test single frames, also ones that a normal network stack never sends."""
    syn, ack, syn_ack = 0x02, 0x10, 0x12
    amf, udm, ports, back = "amf-1", "udm-1", (40_000, PORT), (PORT, 40_000)
    good = packet(amf, udm, ports, syn)
    for label, frame, wanted in (
        ("frame of an allowed pair", good, "pass"),
        ("the same with IP options", packet(amf, udm, ports, syn, options=bytes(8)), "pass"),
        ("answer from the service port", packet(udm, amf, back, syn_ack), "pass"),
        ("data from the service port", packet(udm, amf, back, ack), "pass"),
        ("new connection from the service port", packet(udm, amf, back, syn), "drop"),
        ("pair that is not allowed", packet("smf-1", udm, ports, syn), "drop"),
        ("another port", packet(amf, udm, (40_000, OTHER_PORT), syn), "drop"),
        ("first fragment", packet(amf, udm, ports, syn, fragment=0x2000), "drop"),
        ("later fragment", packet(amf, udm, ports, syn, fragment=0x0010), "drop"),
        ("UDP", packet(amf, udm, ports, syn, protocol=17), "drop"),
        ("IPv6", packet(amf, udm, ports, syn, kind=0x86DD), "drop"),
        ("VLAN tag", packet(amf, udm, ports, syn, kind=0x8100), "drop"),
        ("ARP", packet(amf, udm, ports, syn, kind=0x0806), "pass"),
        ("options that end after the frame", good[:14] + b"\x4f" + good[15:], "drop"),
        ("wrong header length", good[:14] + b"\x44" + good[15:], "drop"),
        ("cut off in the IP header", good[:30], "drop"),
        ("cut off in the TCP header", good[:50], "drop"),
    ):
        expect(label, verdict(folder, frame)[0], wanted)
    for label, frame in (("allowed", good), ("refused", packet("smf-1", udm, ports, syn))):
        times = [verdict(folder, frame, 1_000_000)[1] for _ in range(5)]
        print(f"time  {label} frame: {statistics.median(times)} ns, runs {times}", flush=True)


def check(folder: Path) -> None:
    """Let the real decisions of the lab NRF and the Hub control the real filter."""
    peers = {name: Peer(name) for name in FUNCTIONS}
    amf, amf_2, smf, udm = (peers[name] for name in FUNCTIONS)
    try:
        expect("before the filter is attached", smf.ask("connect", "udm-1"), "ok")
        for name in FUNCTIONS:
            attach(name)
        expect("empty list", amf.ask("connect", "udm-1"), "TimeoutError")

        audit = AuditLog(folder / "audit.jsonl", b"k" * 32)
        slices = frozenset({"1"})
        nrf = LabNrf(
            NfIdentity("000000ff-0000-4000-8000-000000000000", "NRF", HOME),
            HmacKey(b"n" * 32, "nrf"), audit,
            [
                NfProfile(who, slices, {"nudm-sdm": frozenset({"AMF"})} if name == "udm-1" else {})
                for name, (who, _) in FUNCTIONS.items()
            ],
        )
        segments = SegmentFilter(
            PINS / "maps", nrf.segments,
            {who.instance_id: (address, PORT) for who, address in FUNCTIONS.values()},
        )
        nrf.subscribe(segments.isolation_changed)
        for who, _ in FUNCTIONS.values():
            nrf.register(who)
        expect("allowed pair", amf.ask("connect", "udm-1"), "ok")
        expect("data on the connection", amf.ask("send"), "ok")
        expect("second allowed pair", amf_2.ask("connect", "udm-1"), "ok")
        expect("pair that is not allowed", smf.ask("connect", "udm-1"), "TimeoutError")
        expect("another port", amf.ask("connect", "udm-1", OTHER_PORT), "TimeoutError")
        expect("two consumers", amf.ask("connect", "amf-2"), "TimeoutError")
        expect("the producer calls a consumer", udm.ask("connect", "amf-1"), "TimeoutError")
        expect(
            "the same from its service port",
            udm.ask("connect", "amf-1", PORT, source=PORT), "TimeoutError",
        )
        expect("UDP is sent", amf.ask("udp", "udm-1"), "ok")
        expect("but does not arrive", udm.ask("received"), "TimeoutError")
        check_frames(folder)

        expect("connection before the isolation", amf.ask("connect", "udm-1"), "ok")
        hub = NfTrustController(nrf, audit, NfTrustPolicy(automatic_types=frozenset({"AMF"})))
        who = FUNCTIONS["amf-1"][0]
        expect("first bad report", hub.report(who, 0.4, 0.6).value, "review")
        expect("still connected", amf.ask("send"), "ok")
        expect("second bad report", hub.report(who, 0.4, 0.6).value, "isolate")
        expect("open connection of the isolated function", amf.ask("send"), "TimeoutError")
        expect("new connection", amf.ask("connect", "udm-1"), "TimeoutError")
        expect("the other AMF goes on", amf_2.ask("send"), "ok")
        hub.release(who.instance_id, "operator")
        expect("released, not registered", amf.ask("connect", "udm-1"), "TimeoutError")
        nrf.register(who)
        expect("registered again", amf.ask("connect", "udm-1"), "ok")
        measure(amf)
    finally:
        for peer in peers.values():
            peer.process.kill()
            peer.process.wait()


def measure(amf: Peer) -> None:
    """Compare round trips on one TCP connection with and without the filter."""
    times: dict[bool, list[int]] = {True: [], False: []}
    for number in range(2 * ROUNDS):  # Alternate, so that a drift affects both alike
        on = number % 2 == 0
        for name in ("amf-1", "udm-1"):
            attach(name, on)
        expect("connection for measuring", amf.ask("connect", "udm-1"), "ok")
        times[on] += json.loads(amf.ask("measure", port=ROUND_TRIPS))
    for on, label in ((False, "without"), (True, "with")):
        cuts = statistics.quantiles(times[on], n=100)
        print(
            f"time  round trip {label} the filter: median {cuts[49] / 1000:.1f} us, "
            f"p99 {cuts[98] / 1000:.1f} us, {len(times[on])} round trips", flush=True,
        )


def main() -> None:
    """Build and load the filter, test it, and remove everything again."""
    machine = run("uname", "-m").strip()
    with tempfile.TemporaryDirectory() as directory:
        program = Path(directory) / "segments.o"
        run(
            "clang", "-O2", "-g", "-Wall", "-Werror", "-target", "bpf",
            f"-I/usr/include/{machine}-linux-gnu", "-c", SOURCE, "-o", program,
        )
        try:
            PINS.mkdir()
            run(
                "bpftool", "prog", "loadall", program, PINS / "programs",
                "pinmaps", PINS / "maps",
            )
            build_network()
            check(Path(directory))
        finally:
            for number, name in enumerate(FUNCTIONS):
                subprocess.run(["ip", "link", "del", f"{BRIDGE}p{number}"], check=False)
                subprocess.run(["ip", "netns", "del", f"sh-{name}"], check=False)
            subprocess.run(["ip", "link", "del", BRIDGE], check=False)
            shutil.rmtree(PINS, ignore_errors=True)


if __name__ == "__main__":
    main()
