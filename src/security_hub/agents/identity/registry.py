#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Find agents by what their grant allows them to do.

One agent can look for another that is able to do a task. The danger is an agent that claims
abilities it does not have. So the registry reads the abilities from the grant, not from
what the agent says.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

from security_hub.checks import require_name

from .grants import GrantAuthority, GrantError

REGISTRY_AUDIENCE = "agent-registry"
MAXIMUM_AGENTS = 1_000


@dataclass(frozen=True)
class AgentEntry:
    """What the registry knows about one agent, taken from its grant."""

    identity: str
    endpoint: str
    capabilities: frozenset[str]
    targets: frozenset[str]


class AgentRegistry:
    """List agents under the identity and capabilities that their own grant proves.

    An agent cannot claim more than it was granted. Its entry disappears when the
    grant expires or is revoked. Being listed gives no access to anything.
    """

    def __init__(self, grants: GrantAuthority) -> None:
        self._grants = grants
        self._entries: dict[str, tuple[str, AgentEntry]] = {}
        self._lock = threading.Lock()

    def register(self, grant: str, endpoint: str) -> AgentEntry:
        """Add an agent, or replace its earlier entry."""
        principal = self._grants.verify(grant, REGISTRY_AUDIENCE)
        entry = AgentEntry(
            principal.identity,
            require_name(endpoint, "endpoint"),
            principal.capabilities,
            principal.targets,
        )
        with self._lock:
            self._drop_ended()
            if entry.identity not in self._entries and len(self._entries) >= MAXIMUM_AGENTS:
                raise ValueError("the registry cannot hold more agents")
            self._entries[entry.identity] = grant, entry
        return entry

    def find(self, capability: str, target: str) -> list[AgentEntry]:
        """Return the agents that may use a capability on a target now."""
        with self._lock:
            self._drop_ended()
            return [
                entry
                for _, entry in self._entries.values()
                if capability in entry.capabilities and target in entry.targets
            ]

    def _drop_ended(self) -> None:
        """Remove agents whose grant has expired or was revoked."""
        for identity, (grant, _) in list(self._entries.items()):
            try:
                self._grants.verify(grant, REGISTRY_AUDIENCE)
            except GrantError:
                del self._entries[identity]
