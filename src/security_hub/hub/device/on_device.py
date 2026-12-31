#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab model of on-device agents reaching the PS domain.

Two checks stand one behind the other:

- ``BootstrapAgent`` runs on the device. It starts first, compares the code of each other
  agent with an approved hash, and opens the kernel filter only for agents that are cleared,
  and only towards the networks that they were allowed.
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
from .socket_filter import SocketFilter, read_range

CAPABILITY = "ps_domain.connect"
AUDIENCE = "ps-domain-gateway"
DEADLINE_REASON = "grant_deadline_missing_or_passed"
_VERSION = "lab-ps-access-v3"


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

    ``networks`` names each network and the address ranges behind it, for example
    ``{"enterprise": ["10.1.0.0/16"]}``. The filter on the device lets an agent reach only
    the ranges of the networks that it was allowed. A name server needs a range too. A
    network that is not in the list is refused.

    An allowed connection lasts as long as its grant. When a grant ends or is revoked,
    ``cleared_agents`` no longer has the ranges of its network, and the device closes them.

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
        networks: Mapping[str, Collection[str]],
        agent_devices: Collection[str] | None = None,
        agent_stopped: Callable[[str], bool] = lambda _subject: False,
    ) -> None:
        self._networks = read_networks(networks)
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

    def cleared_agents(self, device_id: str) -> Mapping[str, Collection[str]] | None:
        """Return which address ranges each agent may reach now, or None without clearance.

        A grant that no longer counts ends the access to its network, and to no other one.
        A stopped agent loses all of them. After a loss of clearance, every agent has to
        connect again.
        """
        with self._devices.hold():
            if not self.device_cleared(device_id):
                self._in_use.pop(device_id, None)
                return None
            agents = self._agents_of(device_id)
            for name, grants in list(agents.items()):
                stopped = self._agent_stopped(agent_subject(device_id, name))
                for network, grant in list(grants.items()):
                    if stopped or not self._still_counts(grant):
                        del grants[network]
                if not grants:
                    del agents[name]
            return {
                name: frozenset().union(*(self._networks[network] for network in grants))
                for name, grants in agents.items()
            }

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
        if network not in self._networks:
            return "network_has_no_addresses"  # The filter could not open anything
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


def read_networks(networks: Mapping[str, Collection[str]]) -> dict[str, frozenset[str]]:
    """Check an operator's networks and their address ranges.

    Ranges of two networks must not overlap. Otherwise, an agent that lost the grant for one
    of them could still reach a part of it through the other.
    """
    result: dict[str, frozenset[str]] = {}
    seen = []
    for name, texts in networks.items():
        require_name(name, "network")
        if isinstance(texts, str) or not texts:
            raise ValueError(f"{name}: expected a collection of address ranges")
        ranges = [read_range(text) for text in texts]
        for other, known in seen:
            if any(item.version == known.version and item.overlaps(known) for item in ranges):
                raise ValueError(f"the address ranges of {name} and {other} overlap")
        seen += [(name, item) for item in ranges]
        result[name] = frozenset(texts)
    return result


class Gateway(Protocol):
    """What a device needs: a ``PsDomainGateway``, or a ``HubGateway`` over the network."""

    def device_cleared(self, device_id: str) -> bool:
        """Return whether the Hub allows this device now."""
        ...

    def cleared_agents(self, device_id: str) -> Mapping[str, Collection[str]] | None:
        """Return the address ranges of each agent, or None if that is not known."""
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
    still counts. With a ``socket_filter``, the kernel enforces all of this for each network,
    also for connections that are already open. ``run`` keeps it up to date.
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
        self._lock = threading.Lock()  # For the filter and everything below
        self._cgroups: dict[str, str] = {}  # Started agents: cgroup and name
        self._asked = self._followed = 0  # Numbers of the questions to the Hub

    def sync(self) -> bool:
        """Set the filter to the device's present state. Any doubt locks it."""
        with self._lock:
            self._asked += 1
            number = self._asked
        agents, asked_at = None, time.monotonic()
        try:
            agents = self._gateway.cleared_agents(self.device_id)
        finally:
            with self._lock:
                # Two threads may ask, and the answers may arrive in another order. An older
                # one must not open what a newer one has closed
                if number > self._followed:
                    self._followed = number
                    self._follow(agents, asked_at)
        return agents is not None

    def _follow(self, agents: Mapping[str, Collection[str]] | None, asked_at: float) -> None:
        """Set the ranges of every started agent, and then renew the lease or end it."""
        if self._filter is None:
            return
        cleared = False
        try:
            if agents is not None:
                for cgroup in self._filter.follow({
                    cgroup: agents[name] for cgroup, name in self._cgroups.items() if name in agents
                }):
                    del self._cgroups[cgroup]  # The agent has ended
                cleared = True
        finally:
            self._filter.set_cleared(cleared, time.monotonic() - asked_at)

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
                self._filter.withdraw(key)  # Also after a restart of this agent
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
        if decision.outcome is AccessOutcome.ALLOW and self._filter:
            self.sync()  # The filter opens at once, not only at the next turn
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
