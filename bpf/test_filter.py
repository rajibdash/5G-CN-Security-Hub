#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Load the socket filter into a Linux kernel and test it. Needs root.
"""

import hashlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from security_hub.agents import GovernanceAgent, GrantAuthority  # noqa: E402
from security_hub.hub import (  # noqa: E402
    AccessContext,
    AccessPolicy,
    AuditLog,
    BootstrapAgent,
    PsDomainGateway,
    QuarantineController,
    agent_subject,
)
from security_hub.hub.device.socket_filter import SocketFilter  # noqa: E402

SOURCE = Path(__file__).with_name("ps_domain_filter.bpf.c")
PINS = Path("/sys/fs/bpf/security_hub_test")
CGROUP = Path("/sys/fs/cgroup/security_hub_test")
HOOKS = {
    "agent_connect4": "connect4",
    "agent_connect6": "connect6",
    "agent_egress": "egress",
    "agent_ingress": "ingress",
}
# Two networks, both in this computer. The second one also has a range inside another one
NETWORKS = {
    "n": ["127.0.0.1/32", "::1/128"],
    "other": ["127.0.0.2/32", "127.0.0.2/31", "2001:db8::/32"],
}
OTHER = "127.0.0.2"
# An agent that waits until it is in its cgroup, then follows commands
AGENT = """
import socket, sys
links = {}
for line in sys.stdin:
    command, address, port = line.split()
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        if command == "connect":
            link = links[address] = socket.socket(family)
            link.settimeout(2)
            link.connect((address, int(port)))
        elif command == "udp":
            socket.socket(family, socket.SOCK_DGRAM).sendto(b"x", (address, int(port)))
        else:
            links[address].sendall(b"x")
            assert links[address].recv(1) == b"x"
        print("ok", flush=True)
    except OSError as error:
        print(type(error).__name__, flush=True)
"""


def run(*command: object) -> None:
    """Run a command and stop if it fails."""
    subprocess.run([str(part) for part in command], check=True)


class Agent:
    """A process in its own cgroup, like an agent on a device."""

    def __init__(self, cgroup: Path) -> None:
        cgroup.mkdir()
        self.cgroup = cgroup
        self.process = subprocess.Popen(
            [sys.executable, "-c", AGENT],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        (cgroup / "cgroup.procs").write_text(str(self.process.pid))

    def ask(self, command: str, port: int = 0, address: str = "127.0.0.1") -> str:
        """Tell the process to use the network, and return what happened."""
        assert self.process.stdin and self.process.stdout
        self.process.stdin.write(f"{command} {address} {port}\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().strip()


def echo_server(family: socket.AddressFamily, address: str) -> int:
    """Start a server that sends back what it receives, and return its port."""
    server = socket.create_server((address, 0), family=family)

    def answer(link: socket.socket) -> None:
        while data := link.recv(16):
            link.sendall(data)

    def accept() -> None:
        while True:
            threading.Thread(target=answer, args=server.accept()[:1], daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return server.getsockname()[1]


def expect(label: str, actual: str, wanted: str) -> None:
    """Print one result and stop at the first wrong one."""
    print(f"{'ok  ' if actual == wanted else 'FAIL'} {label}: {actual}", flush=True)
    if actual != wanted:
        raise SystemExit(1)


def check_networks(agent: Agent, allow: Callable[..., str], end: Callable[[str], None],
                   port: int, port2: int) -> None:
    """Test that a grant for one network opens and closes that network only.

    The agent has a grant and an open connection for the network ``n``.
    """
    refused = "PermissionError"
    expect("the other network", agent.ask("connect", port2, OTHER), refused)
    expect("the same over UDP", agent.ask("udp", port2, OTHER), refused)
    expect("the same, written as IPv6", agent.ask("connect", port2, "::ffff:" + OTHER), refused)
    expect("the same over UDP", agent.ask("udp", port2, "::ffff:" + OTHER), refused)
    expect("its address of IPv6", agent.ask("connect", 9, "2001:db8::1"), refused)
    expect("no network", agent.ask("connect", port, "127.0.0.9"), refused)
    expect("the allowed network, written as IPv6",
           agent.ask("connect", port, "::ffff:127.0.0.1"), "ok")
    grant = allow("other")
    expect("the other network with a grant", agent.ask("connect", port2, OTHER), "ok")
    expect("data in the other network", agent.ask("send", address=OTHER), "ok")
    expect("data in the first network", agent.ask("send"), "ok")
    expect("next to its ranges", agent.ask("connect", port, "127.0.0.4"), refused)
    end(grant)
    expect("data in the other network after its grant", agent.ask("send", address=OTHER),
           "TimeoutError")
    expect("new connection after that", agent.ask("connect", port2, OTHER), refused)
    expect("the first network goes on", agent.ask("send"), "ok")


def check(folder: Path) -> None:
    """Take a device through its states and test the filter in each of them."""
    port = echo_server(socket.AF_INET, "127.0.0.1")
    port6 = echo_server(socket.AF_INET6, "::1")
    port2 = echo_server(socket.AF_INET, OTHER)
    telemetry, unknown = Agent(CGROUP / "telemetry"), Agent(CGROUP / "miner")
    refused = "PermissionError"

    # The real Hub decisions control the real filter
    audit = AuditLog(folder / "audit.jsonl", b"k" * 32)
    hub = QuarantineController(AccessPolicy(), audit)
    grants = GrantAuthority("lab", b"g" * 32)
    gateway = PsDomainGateway(
        hub, grants, GovernanceAgent({"lab"}, {"ps_domain.connect"}), audit, NETWORKS
    )
    good = AccessContext("d", "ps", frozenset({"ps"}), True, True, 0.95, 0.1, 1.0)
    code = AGENT.encode()
    bootstrap = BootstrapAgent(
        "d", {"telemetry": hashlib.sha256(code).hexdigest()}, gateway,
        SocketFilter(PINS / "maps", lease_s=60),
    )

    def allow(network: str = "n") -> str:
        """Let the network decide about a connection with a new grant. Return the grant."""
        grant = grants.issue(
            subject=agent_subject("d", "telemetry"), audience="ps-domain-gateway",
            capabilities=["ps_domain.connect"], targets=[network],
        )
        decision = bootstrap.connect("telemetry", code, grant, network)
        expect("the Hub", decision.reason, "policy_allow")
        return grant

    def end(grant: str) -> None:
        """Revoke a grant, and let the device hear of it."""
        grants.revoke(grant)
        bootstrap.sync()

    expect("nothing is set up yet", telemetry.ask("connect", port), refused)
    nonce = hub.admit("d")
    bootstrap.start_agent("telemetry", code, telemetry.cgroup)
    bootstrap.start_agent("miner", code, unknown.cgroup)
    bootstrap.sync()
    expect("approved agent, device in quarantine", telemetry.ask("connect", port), refused)
    expect("the same over IPv6", telemetry.ask("connect", port6, "::1"), refused)
    expect("the same over UDP", telemetry.ask("udp", port), refused)
    hub.submit_evidence("d", nonce, good)
    bootstrap.sync()
    expect("device cleared, but no grant shown", telemetry.ask("connect", port), refused)
    grant = allow()
    expect("unknown agent, device cleared", unknown.ask("connect", port), refused)
    expect("unknown agent over UDP", unknown.ask("udp", port), refused)
    expect("approved agent over IPv6", telemetry.ask("connect", port6, "::1"), "ok")
    expect("approved agent over UDP", telemetry.ask("udp", port), "ok")
    expect("approved agent, device cleared", telemetry.ask("connect", port), "ok")
    expect("data on the open connection", telemetry.ask("send"), "ok")
    check_networks(telemetry, allow, end, port, port2)
    end(grant)
    expect("open connection after the grant is revoked", telemetry.ask("send"), "TimeoutError")
    expect("new connection after that", telemetry.ask("connect", port), refused)
    allow()
    expect("the agent has a new grant", telemetry.ask("connect", port), "ok")
    child = Agent(telemetry.cgroup / "child")
    expect("a new cgroup below an approved agent", child.ask("connect", port), refused)
    hub.recheck(replace(good, trust_score=0.1))
    bootstrap.sync()
    expect("open connection after trust is lost", telemetry.ask("send"), "TimeoutError")
    expect("new connection after that", telemetry.ask("connect", port), refused)
    hub.submit_evidence("d", hub.release("d", "operator"), good)
    bootstrap.sync()
    expect("cleared again, not connected again", telemetry.ask("connect", port), refused)
    allow()
    expect("the device is cleared again", telemetry.ask("connect", port), "ok")
    # The bootstrap agent stops: nobody locks the filter, and the lease runs out
    SocketFilter(PINS / "maps", lease_s=1).set_cleared(True)
    expect("within the lease", telemetry.ask("send"), "ok")
    time.sleep(1.2)
    expect("open connection after the lease", telemetry.ask("send"), "TimeoutError")
    expect("new connection after the lease", telemetry.ask("connect", port), refused)
    bootstrap.sync()
    expect("the lease is renewed", telemetry.ask("connect", port), "ok")
    # A new bootstrap agent does not trust what an earlier one left in the filter
    bootstrap = BootstrapAgent(
        "d", {"telemetry": hashlib.sha256(code).hexdigest()}, gateway,
        SocketFilter(PINS / "maps", lease_s=60),
    )
    bootstrap.sync()
    expect("the bootstrap agent restarted", telemetry.ask("connect", port), refused)
    bootstrap.start_agent("telemetry", code, telemetry.cgroup)
    allow()
    expect("the agent was started again", telemetry.ask("connect", port), "ok")
    # An agent that has ended does not disturb the others
    ended = Agent(CGROUP / "ended")
    bootstrap.start_agent("telemetry", code, ended.cgroup)
    ended.process.kill()
    ended.process.wait()
    ended.cgroup.rmdir()
    bootstrap.sync()
    expect("another agent ended", telemetry.ask("connect", port), "ok")
    bootstrap.start_agent("telemetry", b"changed", telemetry.cgroup)
    expect("the agent's code changed", telemetry.ask("connect", port), refused)
    for agent in (child, telemetry, unknown):
        agent.process.kill()
        agent.process.wait()
        agent.cgroup.rmdir()


def main() -> None:
    """Build, load, and attach the filter, test it, and remove everything again."""
    machine = subprocess.run(
        ["uname", "-m"], check=True, capture_output=True, text=True
    ).stdout.strip()
    with tempfile.TemporaryDirectory() as directory:
        program = Path(directory) / "filter.o"
        run(
            "clang", "-O2", "-g", "-Wall", "-Werror", "-target", "bpf",
            f"-I/usr/include/{machine}-linux-gnu", "-c", SOURCE, "-o", program,
        )
        CGROUP.mkdir()
        try:
            PINS.mkdir()
            run(
                "bpftool", "prog", "loadall", program, PINS / "programs",
                "pinmaps", PINS / "maps",
            )
            for name, hook in HOOKS.items():
                run(
                    "bpftool", "cgroup", "attach", CGROUP, hook,
                    "pinned", PINS / "programs" / name,
                )
            check(Path(directory))
        finally:
            # Removing the pins and the cgroup also unloads the programs
            shutil.rmtree(PINS, ignore_errors=True)
            for path in sorted(CGROUP.glob("**/"), reverse=True):
                for pid in (path / "cgroup.procs").read_text().split():
                    subprocess.run(["kill", "-9", pid], check=False)
            subprocess.run(["sleep", "0.5"], check=True)
            for path in sorted(CGROUP.glob("**/"), reverse=True):
                path.rmdir()


if __name__ == "__main__":
    main()
