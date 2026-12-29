#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab model of on-device agents reaching the PS domain; no real sockets.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping

from security_hub.agents.governance import GovernanceAgent
from security_hub.agents.grants import GrantAuthority, GrantError
from security_hub.models import DecisionOutcome

from .audit import AuditLog
from .policy import AccessDecision, AccessOutcome
from .quarantine import DeviceState, QuarantineController

CAPABILITY = "ps_domain.connect"
AUDIENCE = "ps-domain-gateway"
_VERSION = "lab-ps-access-v1"


def agent_subject(device_id: str, agent_name: str) -> str:
    """The identity a grant must carry: one agent on one device."""
    if not all(
        isinstance(part, str) and part.strip() and "/" not in part
        for part in (device_id, agent_name)
    ):
        raise ValueError("device and agent names must be non-empty and contain no '/'")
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
        try:
            return self._devices.state(device_id) is DeviceState.PRODUCTION
        except ValueError:
            return False

    def connect(
        self, device_id: str, agent_name: str, grant: str, network: str
    ) -> AccessDecision:
        """Decide whether one on-device agent may reach one data network."""
        subject = agent_subject(device_id, agent_name)
        if not isinstance(network, str) or not network.strip():
            raise ValueError("network must be non-empty")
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
        return "policy_allow"


# TODO: N6 - Replace this model with an eBPF socket filter in C, which must also
# close connections that are open when the device loses its clearance.
class BootstrapAgent:
    """Device-side gate: every other on-device agent is locked out by default.

    It stands in for the eBPF socket filter of the design. An agent must be on the
    approved list with unchanged code, and the network must have cleared the device.
    """

    def __init__(
        self,
        device_id: str,
        approved_agents: Mapping[str, str],
        gateway: PsDomainGateway,
    ) -> None:
        for name, digest in approved_agents.items():
            agent_subject(device_id, name)
            if len(digest) != 64 or set(digest) - set("0123456789abcdef"):
                raise ValueError(f"{name}: expected a lower-case SHA-256 digest")
        self.device_id = device_id
        self._approved = dict(approved_agents)
        self._gateway = gateway

    def connect(
        self, agent_name: str, code: bytes, grant: str, network: str
    ) -> AccessDecision:
        """Check the calling agent locally, then ask the network."""
        approved = self._approved.get(agent_name)
        if approved is None:
            return self._deny("agent_not_approved")
        if not hmac.compare_digest(approved, hashlib.sha256(code).hexdigest()):
            return self._deny("agent_code_changed")
        # Read each time: access ends as soon as the device loses its clearance
        if not self._gateway.device_cleared(self.device_id):
            return self._deny("sockets_locked")
        return self._gateway.connect(self.device_id, agent_name, grant, network)

    @staticmethod
    def _deny(reason: str) -> AccessDecision:
        return AccessDecision(AccessOutcome.DENY, reason, _VERSION)
