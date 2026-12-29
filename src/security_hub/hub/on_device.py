#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab model of on-device agents reaching the PS domain.
"""

from __future__ import annotations

import hashlib
import hmac
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol

from security_hub.agents.governance import GovernanceAgent
from security_hub.agents.grants import GrantAuthority, GrantError
from security_hub.checks import require_name
from security_hub.models import DecisionOutcome

from .audit import AuditLog
from .policy import AccessDecision, AccessOutcome
from .quarantine import DeviceState, QuarantineController
from .socket_filter import SocketFilter

CAPABILITY = "ps_domain.connect"
AUDIENCE = "ps-domain-gateway"
_VERSION = "lab-ps-access-v1"


def agent_subject(device_id: str, agent_name: str) -> str:
    """The identity a grant must carry: one agent on one device."""
    for label, part in (("device_id", device_id), ("agent name", agent_name)):
        if "/" in require_name(part, label):
            raise ValueError(f"{label} must not contain '/'")
    return f"{device_id}/{agent_name}"


class PsDomainGateway:
    """Network-side check in front of the PS domain. This one is authoritative.

    A compromised device can skip its own checks, so every connection is decided
    again here from the device state, the grant, and the policy.
    """

    def __init__(
        self,
        devices: QuarantineController,
        grants: GrantAuthority,
        governance: GovernanceAgent,
        audit: AuditLog,
    ) -> None:
        self._devices = devices
        self._grants = grants
        self._governance = governance
        self._audit = audit

    def device_cleared(self, device_id: str) -> bool:
        """Return whether the device is in production. An unknown device is not."""
        try:
            return self._devices.state(device_id) is DeviceState.PRODUCTION
        except ValueError:
            return False

    def connect(
        self, device_id: str, agent_name: str, grant: str, network: str
    ) -> AccessDecision:
        """Decide whether one on-device agent may reach one data network."""
        subject = agent_subject(device_id, agent_name)
        require_name(network, "network")
        # Hold the device states: a device must not lose its clearance between
        # the check and the recorded decision.
        with self._devices.hold():
            return self._decide(device_id, subject, grant, network)

    def _decide(
        self, device_id: str, subject: str, grant: str, network: str
    ) -> AccessDecision:
        """Decide and record. The caller must hold the device states."""
        reason = self._reason(device_id, subject, grant, network)
        outcome = (
            AccessOutcome.ALLOW if reason == "policy_allow" else AccessOutcome.DENY
        )
        # Recorded before it is returned: no access without an audit record
        self._audit.append(
            event="ps_domain_connect",
            subject=subject,
            target=network,
            outcome=outcome.value,
            reason=reason,
            policy_version=_VERSION,
        )
        return AccessDecision(outcome, reason, _VERSION)

    def _reason(self, device_id: str, subject: str, grant: str, network: str) -> str:
        """Return ``policy_allow`` or the first reason to refuse."""
        if not self.device_cleared(device_id):
            return "device_not_cleared"
        try:
            principal = self._grants.verify(grant, AUDIENCE)
        except GrantError:
            return "grant_not_valid"
        if principal.identity != subject:
            return "grant_belongs_to_another_agent"
        decision = self._governance.authorize(principal, CAPABILITY, network)
        if decision.outcome is not DecisionOutcome.ALLOW:
            return decision.reason
        # Last, in case the checks above changed the state
        if not self.device_cleared(device_id):
            return "device_not_cleared"
        return "policy_allow"


class Gateway(Protocol):
    """What a device needs: a ``PsDomainGateway``, or a ``HubGateway`` over the network."""

    def device_cleared(self, device_id: str) -> bool: ...

    def connect(
        self, device_id: str, agent_name: str, grant: str, network: str
    ) -> AccessDecision: ...


# TODO: N6 - Run this with the filter on a target device, started by its boot chain (Q3).
class BootstrapAgent:
    """Device-side gate: every other on-device agent is locked out by default.

    An agent must be on the approved list with unchanged code, and the network must
    have cleared the device. With a ``socket_filter``, the kernel enforces both, also
    for connections that are already open. ``run`` keeps it up to date.
    """

    def __init__(
        self,
        device_id: str,
        approved_agents: Mapping[str, str],
        gateway: Gateway,
        socket_filter: SocketFilter | None = None,
    ) -> None:
        for name, digest in approved_agents.items():
            agent_subject(device_id, name)
            if not isinstance(digest, str) or len(digest) != 64 or set(digest) - set("0123456789abcdef"):
                raise ValueError(f"{name}: expected a lower-case SHA-256 digest")
        self.device_id = device_id
        self._approved = dict(approved_agents)
        self._gateway = gateway
        self._filter = socket_filter

    def sync(self) -> bool:
        """Set the filter to the device's present state. Any doubt locks it."""
        cleared = False
        try:
            cleared = self._gateway.device_cleared(self.device_id) is True
        finally:
            if self._filter:
                self._filter.set_cleared(cleared)
        return cleared

    def run(self, stop: threading.Event, interval_s: float = 1.0) -> None:
        """Call ``sync`` until told to stop, then lock the filter.

        After trust is lost, access ends within about ``interval_s``. Without an answer
        from the Hub it ends when the filter's lease does, so the lease must be longer.
        """
        try:
            while not stop.is_set():
                try:
                    self.sync()
                except OSError:
                    pass  # Locked by sync, or else by the end of the lease
                stop.wait(interval_s)
        finally:
            if self._filter:
                self._filter.set_cleared(False)

    def start_agent(self, agent_name: str, code: bytes, cgroup: str | Path) -> AccessDecision:
        """Give an agent's cgroup its place in the filter if its code is approved."""
        reason = self._code_problem(agent_name, code)
        if self._filter:
            (self._filter.withdraw if reason else self._filter.approve)(cgroup)
        if reason:
            return self._deny(reason)
        return AccessDecision(AccessOutcome.ALLOW, "agent_approved", _VERSION)

    def connect(
        self, agent_name: str, code: bytes, grant: str, network: str
    ) -> AccessDecision:
        """Check the calling agent locally, then ask the network."""
        reason = self._code_problem(agent_name, code)
        if reason:
            return self._deny(reason)
        # Read each time: access ends as soon as the device loses its clearance
        if not self._gateway.device_cleared(self.device_id):
            return self._deny("sockets_locked")
        return self._gateway.connect(self.device_id, agent_name, grant, network)

    def _code_problem(self, agent_name: str, code: bytes) -> str:
        """Return why an agent may not run, or an empty text if it may."""
        if not isinstance(code, bytes):
            raise ValueError("code must be bytes")
        approved = (
            self._approved.get(agent_name) if isinstance(agent_name, str) else None
        )
        if approved is None:
            return "agent_not_approved"
        if not hmac.compare_digest(approved, hashlib.sha256(code).hexdigest()):
            return "agent_code_changed"
        return ""

    @staticmethod
    def _deny(reason: str) -> AccessDecision:
        """Return a refusal with its reason."""
        return AccessDecision(AccessOutcome.DENY, reason, _VERSION)
