#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab model of on-device agents reaching the PS domain.

Two checks stand one behind the other:

- ``BootstrapAgent`` runs on the device. It starts first, compares the code of each other
  agent with an approved hash, and opens the kernel filter only for agents that are cleared.
- ``PsDomainGateway`` runs in the network and decides again from its own knowledge.

If the device is honest, the first check stops a bad agent early. If the device itself is
compromised, the second one still holds.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import threading
import time
from collections.abc import Callable, Collection, Mapping
from pathlib import Path
from typing import Protocol

from security_hub.agents.identity.governance import GovernanceAgent
from security_hub.agents.identity.grants import GrantAuthority, GrantDeadlineError, GrantError
from security_hub.checks import is_name, require_name
from security_hub.models import DecisionOutcome

from ..audit.audit_log import AuditLog
from ..access.policy import AccessDecision, AccessOutcome
from ..access.quarantine import DeviceState, QuarantineController
from .socket_filter import SocketFilter

CAPABILITY = "ps_domain.connect"
AUDIENCE = "ps-domain-gateway"
DEADLINE_REASON = "grant_deadline_missing_or_passed"
_VERSION = "lab-ps-access-v2"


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

    ``agent_devices`` lists the devices that may run AI agents. They need a higher
    trust score to leave quarantine. Without the list, every device may run agents,
    so every device needs the higher score.

    An allowed connection lasts as long as its grant. When a grant ends or is revoked,
    ``cleared_agents`` no longer names the agent, and its device closes the filter.

    ``agent_stopped`` tells whether another check has stopped an agent, for example
    ``Guardrails.is_stopped``. An agent that misbehaves in the AI domain then loses its
    connections to the PS domain too.
    """

    def __init__(
        self,
        devices: QuarantineController,
        grants: GrantAuthority,
        governance: GovernanceAgent,
        audit: AuditLog,
        agent_devices: Collection[str] | None = None,
        agent_stopped: Callable[[str], bool] = lambda _subject: False,
    ) -> None:
        self._agent_devices = _device_names(agent_devices)
        self._agent_stopped = agent_stopped
        self._devices = devices
        self._grants = grants
        self._governance = governance
        self._audit = audit
        # Each device's clearance, and the grant for each agent and network allowed in it
        self._in_use: dict[str, tuple[str | None, dict[str, dict[str, str]]]] = {}

    def enroll_agent_devices(self, agent_devices: Collection[str] | None) -> None:
        """Replace the list. ``HubService.enroll`` also withdraws the changed devices."""
        self._agent_devices = _device_names(agent_devices)

    def allows_agents(self, device_id: str) -> bool:
        """Return whether a device may run AI agents, so that the higher limit applies."""
        return self._agent_devices is None or device_id in self._agent_devices

    def device_cleared(self, device_id: str) -> bool:
        """Return whether the agents of a device may use the network.

        Only a device that is in production and may run agents. An unknown device is
        not cleared, and the filter of a device without agents stays locked.
        """
        try:
            state = self._devices.state(device_id)
        except ValueError:
            return False
        return state is DeviceState.PRODUCTION and self.allows_agents(device_id)

    def cleared_agents(self, device_id: str) -> Collection[str] | None:
        """Return the agents that may use the network now, or None without clearance.

        One grant that no longer counts ends all access of its agent, because the filter
        cannot tell networks apart. The agent returns with its next allowed connection.
        After a loss of clearance, every agent has to connect again.
        """
        with self._devices.hold():
            if not self.device_cleared(device_id):
                self._in_use.pop(device_id, None)
                return None
            agents = self._agents_of(device_id)
            for name, grants in list(agents.items()):
                if self._agent_stopped(agent_subject(device_id, name)) or not all(
                    map(self._still_counts, grants.values())
                ):
                    del agents[name]
            return frozenset(agents)

    def _agents_of(self, device_id: str) -> dict[str, dict[str, str]]:
        """Return the grants in use since the present clearance, never older ones."""
        clearance = self._devices.clearance(device_id)
        known = self._in_use.get(device_id)
        if known is None or known[0] != clearance:
            known = self._in_use[device_id] = (clearance, {})
        return known[1]

    def _still_counts(self, grant: str) -> bool:
        """Return whether a grant that was accepted has neither ended nor been revoked."""
        try:
            self._grants.verify(grant, AUDIENCE)
        except GrantError:
            return False
        return True

    def connect(
        self, device_id: str, agent_name: str, grant: str, network: str
    ) -> AccessDecision:
        """Decide whether one on-device agent may reach one data network."""
        subject = agent_subject(device_id, agent_name)
        require_name(network, "network")
        # Hold the device states: a device must not lose its clearance between
        # the check and the recorded decision.
        with self._devices.hold():
            decision = self._decide(device_id, subject, grant, network)
            if decision.outcome is AccessOutcome.ALLOW:
                self._agents_of(device_id).setdefault(agent_name, {})[network] = grant
            return decision

    def _decide(
        self, device_id: str, subject: str, grant: str, network: str
    ) -> AccessDecision:
        """Decide and record. The caller must hold the device states."""
        reason = self._reason(device_id, subject, grant, network)
        if reason == DEADLINE_REASON:
            # Strict: access ends before the refusal is recorded
            self._devices.return_for_clearance(device_id, reason)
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
        # The device first, then the grant, then the rules of the operator
        if not self.allows_agents(device_id):
            return "device_not_enrolled_for_agents"
        if not self.device_cleared(device_id):
            return "device_not_cleared"
        if self._agent_stopped(subject):
            return "agent_stopped"
        try:
            principal = self._grants.verify(grant, AUDIENCE)
        except GrantDeadlineError:
            return DEADLINE_REASON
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


def _device_names(names: Collection[str] | None) -> frozenset[str] | None:
    """Check an operator's list of devices. None stands for every device."""
    if names is None:
        return None
    if isinstance(names, str) or not all(map(is_name, names)):
        raise ValueError("agent_devices must be a collection of device names")
    return frozenset(names)


class Gateway(Protocol):
    """What a device needs: a ``PsDomainGateway``, or a ``HubGateway`` over the network."""

    def device_cleared(self, device_id: str) -> bool:
        """Return whether the Hub allows this device now."""
        ...

    def cleared_agents(self, device_id: str) -> Collection[str] | None:
        """Return the agents with an allowed connection, or None if that is not known."""
        ...

    def connect(
        self, device_id: str, agent_name: str, grant: str, network: str
    ) -> AccessDecision:
        """Ask the Hub for a connection of one agent."""
        ...


# TODO: N6 - Run this with the filter on a target device, started by its boot chain (Q3).
class BootstrapAgent:
    """Device-side gate: every other on-device agent is locked out by default.

    An agent must be on the approved list with unchanged code, the network must have
    cleared the device, and it must have allowed a connection of this agent whose grant
    still counts. With a ``socket_filter``, the kernel enforces all of this, also for
    connections that are already open. ``run`` keeps it up to date.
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
        self._lock = threading.Lock()  # For the two below, and the filter's agents
        self._cgroups: dict[str, str] = {}  # Started agents: cgroup and name
        # Cgroups that the filter lets through. False: perhaps, because a change failed
        self._open: dict[str, bool] = {}
        self._emptied = False  # Whether entries of an earlier process are gone

    def sync(self) -> bool:
        """Set the filter to the device's present state. Any doubt locks it."""
        cleared, asked_at = False, time.monotonic()
        try:
            agents = self._gateway.cleared_agents(self.device_id)
            if agents is not None:
                with self._lock:
                    self._follow(agents)
                cleared = True
        finally:
            if self._filter:
                self._filter.set_cleared(cleared, time.monotonic() - asked_at)
        return cleared

    def _follow(self, agents: Collection[str]) -> None:
        """Open the filter for these agents, and close it for every other cgroup."""
        if self._filter and not self._emptied:
            self._filter.withdraw_all()
            self._open.clear()
            self._emptied = True
        for cgroup in {*self._cgroups, *self._open}:
            self._set(cgroup, self._cgroups.get(cgroup) in agents)

    def _set(self, cgroup: str, opened: bool) -> None:
        """Open or close the filter for one cgroup, if that is a change."""
        if self._filter is None or self._open.get(cgroup) is (True if opened else None):
            return
        self._open[cgroup] = False  # Unknown, until the filter confirms
        try:
            (self._filter.approve if opened else self._filter.withdraw)(cgroup)
        except FileNotFoundError:  # The agent has ended, and its cgroup is gone
            self._cgroups.pop(cgroup, None)
            opened = False
        if opened:
            self._open[cgroup] = True
        else:
            del self._open[cgroup]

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
                # Not all at the same moment, above all when the Hub comes back
                stop.wait(interval_s * random.uniform(0.8, 1.0))
        finally:
            if self._filter:
                self._filter.set_cleared(False)

    def start_agent(self, agent_name: str, code: bytes, cgroup: str | Path) -> AccessDecision:
        """Note an agent's cgroup if its code is approved.

        The filter stays closed for it until the network allows its first connection.
        """
        reason = self._code_problem(agent_name, code)
        with self._lock:
            key = str(cgroup)
            self._cgroups.pop(key, None)
            if self._filter:
                self._open[key] = False  # If this fails, sync tries again
                self._filter.withdraw(key)  # Also after a restart of this agent
                del self._open[key]
            if not reason:
                self._cgroups[key] = agent_name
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
        decision = self._gateway.connect(self.device_id, agent_name, grant, network)
        if decision.outcome is AccessOutcome.ALLOW:
            with self._lock:  # At once, not only at the next sync
                for cgroup, name in list(self._cgroups.items()):
                    if name == agent_name:
                        self._set(cgroup, True)
        return decision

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
