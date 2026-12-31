#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The Hub that the tests of this folder share.
"""

import ipaddress
import json
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest import TestCase

try:
    import resource
except ModuleNotFoundError:  # Windows
    resource = None

import security_hub
from security_hub.hub import (
    AccessContext,
    AccessPolicy,
    AuditLog,
    QuarantineController,
)
from security_hub.hub.device.socket_filter import SocketFilter, pack_address

KEY = b"k" * 32
SOURCE = str(Path(security_hub.__file__).resolve().parents[1])
GOOD = AccessContext("d", "ps", frozenset({"ps"}), True, True, 0.95, 0.1, 1.0)
# The address ranges behind each network of the lab
NETWORKS = {
    "enterprise-ps": ["10.1.0.0/16", "2001:db8:1::/48"], "n2": ["10.2.0.0/16"],
    "internet": ["203.0.113.0/24"], "n": ["198.51.100.0/24"],
}
RECORD = {
    "event": "e", "subject": "s", "target": "t",
    "outcome": "o", "reason": "r", "policy_version": "v",
}


class LabKernel(SocketFilter):
    """The real control of the filter, on maps in memory instead of those of a kernel.

    ``failing`` names actions of bpftool whose answer gets lost. Those in ``useless`` do not
    even change the map.
    """

    def __init__(self) -> None:
        super().__init__("/maps")
        self.places: dict[bytes, bytes] = {}
        self.leases: list[bool] = []
        self.actions: list[str] = []
        self.failing: set[str] = set()
        self.useless: set[str] = set()

    def _run(self, action: str, name: str, *arguments: str) -> bytes:
        key, _, value = " ".join(arguments).removeprefix("key hex ").partition(" value hex ")
        if name == "device_cleared":
            self.leases.append(any(bytes.fromhex(value)))
            return b""
        self.actions.append(action)
        if action not in self.useless:
            if action == "update":
                self.places[bytes.fromhex(key)] = bytes.fromhex(value)
            elif action == "delete":
                del self.places[bytes.fromhex(key)]
        if action in self.failing | self.useless:
            raise OSError("no answer in time")
        return json.dumps([
            {"key": [f"0x{byte:02x}" for byte in place]} for place in self.places
        ]).encode()

    def reaches(self, cgroup: str | Path, address: str) -> bool:
        """Decide as the program in the kernel does, while the device is cleared."""
        wanted = Path(cgroup).stat().st_ino.to_bytes(8, sys.byteorder) + pack_address(
            ipaddress.ip_address(address))
        for place in self.places:
            free = 192 - int.from_bytes(place[:4], sys.byteorder)
            if int.from_bytes(place[4:], "big") >> free == int.from_bytes(wanted, "big") >> free:
                return True
        return False


class HubTestCase(TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "audit.jsonl"
        self.now = 0.0
        self.audit = AuditLog(self.path, KEY)
        self.hub = QuarantineController(
            AccessPolicy(), self.audit, clock=lambda: self.now
        )

    def clear(self, device_id: str = "d") -> None:
        nonce = self.hub.admit(device_id)
        self.hub.submit_evidence(device_id, nonce, replace(GOOD, device_id=device_id))
