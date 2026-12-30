#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The Hub that the tests of this folder share.
"""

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

KEY = b"k" * 32
SOURCE = str(Path(security_hub.__file__).resolve().parents[1])
GOOD = AccessContext("d", "ps", frozenset({"ps"}), True, True, 0.95, 0.1, 1.0)
RECORD = {
    "event": "e", "subject": "s", "target": "t",
    "outcome": "o", "reason": "r", "policy_version": "v",
}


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
