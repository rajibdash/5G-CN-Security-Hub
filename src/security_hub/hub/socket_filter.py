#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Control the eBPF socket filter in bpf/ through bpftool. Linux only, needs root.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


class SocketFilter:
    """Write the two maps of a loaded filter. A failed command raises OSError."""

    def __init__(self, maps: str | Path, bpftool: str = "bpftool") -> None:
        self._maps = Path(maps)
        self._bpftool = bpftool

    def set_cleared(self, cleared: bool) -> None:
        """Open or lock the network for every approved agent on this device."""
        self._change("update", "device_cleared", bytes(4), int(cleared is True))

    def approve(self, cgroup: str | Path) -> None:
        """Let the processes in one cgroup use the network while it is open."""
        self._change("update", "approved_agents", _cgroup_id(cgroup), 1)

    def withdraw(self, cgroup: str | Path) -> None:
        """Stop the processes in one cgroup from using the network."""
        # Written as 0 instead of deleted: this also works for an unknown cgroup
        self._change("update", "approved_agents", _cgroup_id(cgroup), 0)

    def _change(self, action: str, name: str, key: bytes, value: int) -> None:
        """Write one map entry with bpftool."""
        command = [
            self._bpftool, "map", action, "pinned", str(self._maps / name),
            "key", "hex", *(f"{byte:02x}" for byte in key),
            "value", "hex", *(f"{b:02x}" for b in value.to_bytes(4, sys.byteorder)),
        ]
        try:
            subprocess.run(command, check=True, capture_output=True, timeout=10)
        except subprocess.SubprocessError as error:
            raise OSError(f"cannot change the socket filter: {error}") from error


def _cgroup_id(cgroup: str | Path) -> bytes:
    """Return a cgroup's id as the kernel stores it: its inode number."""
    return Path(cgroup).stat().st_ino.to_bytes(8, sys.byteorder)
