#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Control the XDP filter in bpf/ that separates network functions. Linux only, needs root.

The tokens in ``sba.py`` protect the services. This filter works one layer below: packets
between two functions that never need to communicate are dropped before any program sees
them. Both follow the same profiles of the operator, so they cannot contradict each other.
The eBPF program is ``bpf/sba_segments.bpf.c``.
"""

from __future__ import annotations

import ipaddress
import json
import threading
from collections.abc import Callable, Collection, Mapping
from pathlib import Path

from ..device.socket_filter import PinnedMaps

_MAP = "allowed_pairs"
_MAPPED = bytes(10) + b"\xff\xff"  # Before an IPv4 address in the form of IPv6


class SegmentFilter(PinnedMaps):
    """Keep the kernel's list of allowed pairs equal to the NRF's list.

    ``segments`` returns the pairs (consumer, producer), as ``LabNrf.segments`` does.
    ``addresses`` gives each function's address and service port. All of them are IPv4, or
    all are IPv6, because the two kinds cannot reach each other. If this program stops, the
    filter keeps its last list, so that the core goes on working.
    """

    def __init__(
        self,
        maps: str | Path,
        segments: Callable[[], Collection[tuple[str, str]]],
        addresses: Mapping[str, tuple[str, int]],
        bpftool: str = "bpftool",
    ) -> None:
        super().__init__(maps, bpftool)
        self._segments = segments
        self._addresses = {
            name: (_address(address), _port(port))
            for name, (address, port) in addresses.items()
        }
        if len({address.startswith(_MAPPED) for address, _ in self._addresses.values()}) > 1:
            raise ValueError("the addresses must all be IPv4, or all be IPv6")
        if len({address for address, _ in self._addresses.values()}) != len(addresses):
            raise ValueError("each function needs its own address")
        self._lock = threading.Lock()

    def isolation_changed(self, _instance_id: str, _isolated: bool) -> None:
        """Follow the NRF. Give this method to ``LabNrf.subscribe``."""
        self.sync()

    def sync(self) -> None:
        """Remove every pair that is no longer allowed, then add the new ones."""
        with self._lock:
            wanted = {self._key(*pair) for pair in self._segments()}
            present = self._present()
            for key in sorted(present - wanted):
                self._run("delete", _MAP, "key", "hex", *_hex(key))
            for key in sorted(wanted - present):
                self._run("update", _MAP, "key", "hex", *_hex(key), "value", "hex", "01")

    def _key(self, consumer: str, producer: str) -> bytes:
        """Return a pair as the filter stores it: both addresses, the port, and padding."""
        try:
            source, (target, port) = self._addresses[consumer][0], self._addresses[producer]
        except KeyError as error:
            raise OSError(f"no address for {error}") from None
        return source + target + port + bytes(2)

    def _present(self) -> set[bytes]:
        """Return the pairs that the kernel allows now."""
        try:
            return {
                bytes(int(byte, 16) for byte in entry["key"])
                for entry in json.loads(self._run("dump", _MAP))
            }
        except (KeyError, TypeError, ValueError) as error:
            raise OSError(f"cannot read the segment filter: {error}") from error


def _address(text: str) -> bytes:
    """Return the 16 bytes that the filter compares. An IPv4 address becomes ::ffff:a.b.c.d."""
    address = ipaddress.ip_address(text)
    if address.is_multicast or address.is_unspecified:
        raise ValueError(f"{text} is not the address of one function")
    if isinstance(address, ipaddress.IPv4Address):
        return _MAPPED + address.packed
    # The filter drops packets with a mapped address. A zone such as %eth0 is not in a packet
    if address.ipv4_mapped or address.scope_id:
        raise ValueError(f"{text} must be written without a zone, and IPv4 in its own form")
    return address.packed


def _port(port: int) -> bytes:
    """Return a port in network byte order."""
    if type(port) is not int or not 0 < port < 65_536:
        raise ValueError("a port must be between 1 and 65535")
    return port.to_bytes(2, "big")


def _hex(value: bytes) -> list[str]:
    """Return bytes in the form that bpftool reads."""
    return [f"{byte:02x}" for byte in value]
