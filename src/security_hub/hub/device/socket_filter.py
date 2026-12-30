#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Control the eBPF socket filter in bpf/ through bpftool. Linux only, needs root.

The eBPF program in ``bpf/ps_domain_filter.bpf.c`` reads two maps in the kernel, and this
module writes them: until when the device is cleared, and which cgroups may send. The time
limit is what makes it safe. If this program dies, nobody has to close anything: the time
runs out, and the kernel drops the traffic.

``PinnedMaps`` is also the base of ``network_functions/segment_filter.py``.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

from security_hub.checks import is_number


class PinnedMaps:
    """The maps of a loaded eBPF program. A failed command raises OSError."""

    def __init__(self, maps: str | Path, bpftool: str) -> None:
        self._maps = Path(maps)
        self._bpftool = bpftool

    def _run(self, action: str, name: str, *arguments: str) -> bytes:
        """Run bpftool on one map and return its JSON output."""
        command = [
            self._bpftool, "-j", "map", action, "pinned", str(self._maps / name), *arguments
        ]
        try:
            return subprocess.run(
                command, check=True, capture_output=True, timeout=10
            ).stdout
        except (OSError, subprocess.SubprocessError) as error:
            raise OSError(f"cannot use the filter: {error}") from error


class SocketFilter(PinnedMaps):
    """Write the two maps of a loaded filter. A failed command raises OSError.

    The network opens for ``lease_s`` seconds at a time. If the bootstrap agent stops
    or loses the Hub, nobody has to lock the filter: the kernel does it by itself.
    """

    def __init__(
        self, maps: str | Path, bpftool: str = "bpftool", lease_s: float = 5.0
    ) -> None:
        if not is_number(lease_s) or not 0 < lease_s <= 60:
            raise ValueError("lease_s must be above 0 and at most 60")
        super().__init__(maps, bpftool)
        self._lease_ns = int(lease_s * 1e9)

    def set_cleared(self, cleared: bool, age_s: float = 0.0) -> None:
        """Open the network for one more lease, or lock it, for every approved agent.

        ``age_s`` is how long ago the clearance was asked for. It shortens the lease, so
        a late answer cannot keep the network open longer than a quick one.
        """
        # On Linux this is the clock that the filter reads
        until = time.monotonic_ns() + self._lease_ns - int(age_s * 1e9)
        until = until if cleared is True else 0
        self._change("device_cleared", bytes(4), until.to_bytes(8, sys.byteorder))

    def approve(self, cgroup: str | Path) -> None:
        """Let the processes in one cgroup use the network while it is open.

        A cgroup that is gone raises FileNotFoundError, here and in ``withdraw``. No
        process can be in it, and the kernel does not use its id again.
        """
        self._change("approved_agents", _cgroup_id(cgroup), _flag(1))

    def withdraw(self, cgroup: str | Path) -> None:
        """Stop the processes in one cgroup from using the network."""
        # Written as 0 instead of deleted: this also works for an unknown cgroup
        self._change("approved_agents", _cgroup_id(cgroup), _flag(0))

    def withdraw_all(self) -> None:
        """Remove every cgroup, for example those that an earlier bootstrap agent left."""
        name = "approved_agents"
        try:
            for entry in json.loads(self._run("dump", name)):
                self._run("delete", name, "key", "hex", *_hex(
                    bytes(int(byte, 16) for byte in entry["key"])
                ))
        except (KeyError, TypeError, ValueError) as error:
            raise OSError(f"cannot read the socket filter: {error}") from error

    def _change(self, name: str, key: bytes, value: bytes) -> None:
        """Write one map entry."""
        self._run("update", name, "key", "hex", *_hex(key), "value", "hex", *_hex(value))


def _hex(value: bytes) -> list[str]:
    """Return bytes in the form that bpftool reads."""
    return [f"{byte:02x}" for byte in value]


def _flag(value: int) -> bytes:
    """Return a 32-bit number as the kernel stores it."""
    return value.to_bytes(4, sys.byteorder)


def _cgroup_id(cgroup: str | Path) -> bytes:
    """Return a cgroup's id as the kernel stores it: its inode number."""
    return Path(cgroup).stat().st_ino.to_bytes(8, sys.byteorder)
