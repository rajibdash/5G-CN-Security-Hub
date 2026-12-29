#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: How the Hub's decisions change a device's allowed slices, with a lab core.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass, field
from typing import Protocol

from security_hub.checks import require_name


class SliceControl(Protocol):
    """What the Hub needs from a 5G core. A failure is an OSError.

    In a real core the Hub would act as the AAA server for slice authentication. Its
    messages would go to the NSSAAF, never straight to the AMF (TS 23.502 clause 4.2.9).
    """

    def authorize(self, device_id: str, s_nssai: str) -> None: ...

    def revoke(self, device_id: str) -> None: ...


@dataclass
class _Registration:
    """What the AMF would remember about one device."""

    allowed: set[str]
    rejected: set[str] = field(default_factory=set)
    sessions: set[str] = field(default_factory=set)
    registered: bool = True


class LabCore:
    """A model of the slice rules in TS 23.502 clause 4.2.9. It sends nothing.

    Every device may use the quarantine slices, which need no slice authentication. Any
    other slice is allowed only while the Hub authorizes it. ``log`` names the 3GPP
    messages that a real core would exchange. The EAP dialogue itself is not modeled.
    """

    def __init__(self, quarantine_slices: Collection[str] = ("quarantine",)) -> None:
        self._default = {require_name(item, "slice") for item in quarantine_slices}
        self._devices: dict[str, _Registration] = {}
        self.log: list[str] = []

    def register(self, device_id: str) -> frozenset[str]:
        """Register a device. It gets the quarantine slices only."""
        require_name(device_id, "device_id")
        self._devices[device_id] = _Registration(set(self._default))
        return self.allowed(device_id)

    def allowed(self, device_id: str) -> frozenset[str]:
        """Return the slices that a device may use now."""
        device = self._devices.get(device_id)
        return frozenset(device.allowed if device and device.registered else ())

    def open_session(self, device_id: str, s_nssai: str) -> bool:
        """Open a data session if the slice is allowed."""
        if s_nssai not in self.allowed(device_id):
            return False
        self._devices[device_id].sessions.add(s_nssai)
        return True

    def sessions(self, device_id: str) -> frozenset[str]:
        """Return the slices on which a device has an open session."""
        device = self._devices.get(device_id)
        return frozenset(device.sessions if device else ())

    def authorize(self, device_id: str, s_nssai: str) -> None:
        """Successful slice authentication: the slice joins the Allowed NSSAI."""
        require_name(s_nssai, "slice")
        device = self._devices.get(device_id)
        if device is None or not device.registered:
            raise OSError("the device is not registered in the core")
        device.allowed.add(s_nssai)
        device.rejected.discard(s_nssai)
        self.log += ["Nnssaaf_NSSAA_Authenticate (EAP-Success)", "UE Configuration Update"]

    def revoke(self, device_id: str) -> None:
        """Take back every slice that the Hub authorized, as in clause 4.2.9.4.

        The sessions on these slices are released. A device without any slice left is
        deregistered. Revoking twice changes nothing.
        """
        device = self._devices.get(device_id)
        if device is None or not (revoked := device.allowed - self._default):
            return
        device.allowed -= revoked
        device.rejected |= revoked
        self.log += ["AAA Revoke Auth Request", "Nnssaaf_NSSAA_RevocationNotification"]
        if device.allowed:
            self.log.append("UE Configuration Update")
        else:
            device.registered = False
            self.log.append("Network-initiated Deregistration")
        if device.sessions & revoked:
            device.sessions -= revoked
            self.log.append("PDU Session Release")
