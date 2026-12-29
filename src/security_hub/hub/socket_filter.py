#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Control the eBPF socket filter in bpf/ through bpftool. Linux only, needs root.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

from security_hub.checks import is_number


class SocketFilter:
    """Write the two maps of a loaded filter. A failed command raises OSError.

    The network opens for ``lease_s`` seconds at a time. If the bootstrap agent stops
    or loses the Hub, nobody has to lock the filter: the kernel does it by itself.
    """

    def __init__(
        self, maps: str | Path, bpftool: str = "bpftool", lease_s: float = 5.0
    ) -> None:
        if not is_number(lease_s) or not 0 < lease_s <= 60:
            raise ValueError("lease_s must be above 0 and at most 60")
        self._maps = Path(maps)
        self._bpftool = bpftool
        self._lease_ns = int(lease_s * 1e9)

    def set_cleared(self, cleared: bool) -> None:
        """Open the network for one more lease, or lock it, for every approved agent."""
        # On Linux this is the clock that the filter reads
        until = time.monotonic_ns() + self._lease_ns if cleared is True else 0
        self._change("device_cleared", bytes(4), until.to_bytes(8, sys.byteorder))

    def approve(self, cgroup: str | Path) -> None:
        """Let the processes in one cgroup use the network while it is open."""
        self._change("approved_agents", _cgroup_id(cgroup), _flag(1))

    def withdraw(self, cgroup: str | Path) -> None:
        """Stop the processes in one cgroup from using the network."""
        # Written as 0 instead of deleted: this also works for an unknown cgroup
        self._change("approved_agents", _cgroup_id(cgroup), _flag(0))

    def _change(self, name: str, key: bytes, value: bytes) -> None:
        """Write one map entry with bpftool."""
        command = [
            self._bpftool, "map", "update", "pinned", str(self._maps / name),
            "key", "hex", *(f"{byte:02x}" for byte in key),
            "value", "hex", *(f"{byte:02x}" for byte in value),
        ]
        try:
            subprocess.run(command, check=True, capture_output=True, timeout=10)
        except subprocess.SubprocessError as error:
            raise OSError(f"cannot change the socket filter: {error}") from error


def _flag(value: int) -> bytes:
    """Return a 32-bit number as the kernel stores it."""
    return value.to_bytes(4, sys.byteorder)


def _cgroup_id(cgroup: str | Path) -> bytes:
    """Return a cgroup's id as the kernel stores it: its inode number."""
    return Path(cgroup).stat().st_ino.to_bytes(8, sys.byteorder)
