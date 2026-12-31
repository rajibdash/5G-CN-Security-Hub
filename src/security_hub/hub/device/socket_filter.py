#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Control the eBPF socket filter in bpf/ through bpftool. Linux only, needs root.

The eBPF program in ``bpf/ps_domain_filter.bpf.c`` reads two maps in the kernel, and this
module writes them: until when the device is cleared, and which address ranges each cgroup
may reach. The time limit is what makes it safe. If this program dies, nobody has to close anything: the time
runs out, and the kernel drops the traffic.

``PinnedMaps`` and ``pack_address`` are also the base of ``network_functions/segment_filter.py``.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
import time
from collections.abc import Collection, Mapping
from pathlib import Path

from security_hub.checks import is_number

MAPPED = bytes(10) + b"\xff\xff"  # Before an IPv4 address in the form of IPv6
_NETWORKS = "agent_networks"
_CGROUP_BITS = 64

Range = ipaddress.IPv4Network | ipaddress.IPv6Network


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

    def _entries(self, name: str) -> set[bytes]:
        """Return the keys that a map has now."""
        try:
            return {
                bytes(int(byte, 16) for byte in entry["key"])
                for entry in json.loads(self._run("dump", name))
            }
        except (KeyError, TypeError, ValueError) as error:
            raise OSError(f"cannot read the filter: {error}") from error

    def _replace(self, name: str, present: set[bytes], wanted: set[bytes]) -> None:
        """Remove every key that is no longer wanted, and only then add the new ones."""
        for key in sorted(present - wanted):
            self._run("delete", name, "key", "hex", *_hex(key))
        for key in sorted(wanted - present):
            self._change(name, key, b"\x01")

    def _change(self, name: str, key: bytes, value: bytes) -> None:
        """Write one map entry."""
        self._run("update", name, "key", "hex", *_hex(key), "value", "hex", *_hex(value))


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
        # What the kernel has for sure. None: unknown, at the start or after a failed change
        self._present: set[bytes] | None = None

    def set_cleared(self, cleared: bool, age_s: float = 0.0) -> None:
        """Open the network for one more lease, or lock it, for every agent.

        ``age_s`` is how long ago the clearance was asked for. It shortens the lease, so
        a late answer cannot keep the network open longer than a quick one.
        """
        # On Linux this is the clock that the filter reads
        until = time.monotonic_ns() + self._lease_ns - int(age_s * 1e9)
        until = until if cleared is True else 0
        self._change("device_cleared", bytes(4), until.to_bytes(8, sys.byteorder))

    def follow(self, allowed: Mapping[str, Collection[str]]) -> set[str]:
        """Let each cgroup reach its address ranges, and nothing else. Return those gone.

        Every other entry is removed, also what an earlier bootstrap agent left. A cgroup
        that is gone has no process, and the kernel does not use its id again.
        """
        wanted, gone = set[bytes](), set[str]()
        for cgroup, ranges in allowed.items():
            try:
                wanted |= {_place(_cgroup_id(cgroup), read_range(text)) for text in ranges}
            except FileNotFoundError:
                gone.add(cgroup)
        self._set(wanted)
        return gone

    def withdraw(self, cgroup: str | Path) -> None:
        """Stop the processes in one cgroup from using any network."""
        number = _cgroup_id(cgroup)
        self._set({key for key in self._known() if key[4:12] != number})

    def _known(self) -> set[bytes]:
        """Return what the kernel has, and ask it only if that is not known."""
        return self._entries(_NETWORKS) if self._present is None else self._present

    def _set(self, wanted: set[bytes]) -> None:
        """Make the kernel's list equal to this one."""
        present = self._known()
        self._present = None  # Until every change is confirmed
        self._replace(_NETWORKS, present, wanted)
        self._present = wanted


def read_range(text: object) -> Range:
    """Return an address range. Only the usual form counts, such as 10.1.0.0/16.

    A range of IPv6 must not contain ``::ffff:0:0/96``, because the filter keeps the IPv4
    addresses there. ``2000::/3`` stands for all public addresses of IPv6.
    """
    if not isinstance(text, str) or "%" in text or str(ipaddress.ip_network(text)) != text:
        raise ValueError(f"expected an address range such as 10.1.0.0/16, not {text!r}")
    result = ipaddress.ip_network(text)
    if result.version == 6 and result.overlaps(ipaddress.IPv6Network("::ffff:0:0/96")):
        raise ValueError(f"{text} contains the IPv4 addresses, which need their own range")
    return result


def pack_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bytes:
    """Return the 16 bytes that the filters compare. IPv4 becomes ::ffff:a.b.c.d."""
    return (MAPPED if address.version == 4 else b"") + address.packed


def _place(cgroup: bytes, network: Range) -> bytes:
    """Return the key for one cgroup and one range: the number of fixed bits, then both."""
    address = pack_address(network.network_address)
    bits = _CGROUP_BITS + 128 - network.max_prefixlen + network.prefixlen
    return bits.to_bytes(4, sys.byteorder) + cgroup + address


def _hex(value: bytes) -> list[str]:
    """Return bytes in the form that bpftool reads."""
    return [f"{byte:02x}" for byte in value]


def _cgroup_id(cgroup: str | Path) -> bytes:
    """Return a cgroup's id as the kernel stores it: its inode number."""
    return Path(cgroup).stat().st_ino.to_bytes(8, sys.byteorder)
