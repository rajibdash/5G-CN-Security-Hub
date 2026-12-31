#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The Hub's side of the C++ gate, which runs close to the core.

``AiDomainGate`` and ``PsDomainGateway`` decide inside the Hub. The C++ gate makes the same
decisions in a program of its own (``native/src/gate.cpp``). It knows only what the Hub tells
it, so the Hub sends the whole state about once a second: which devices are cleared, which
agents are enrolled with which key, which device is at which edge site, and which grants are
revoked. This state counts for a few seconds. If the Hub falls silent, the gate allows
nothing more and takes back every change that is in force.

In the other direction, the answer names the devices that the gate has sent back to
quarantine, because an agent used a grant past its deadline.

The gate gets only public keys. With a shared secret it could sign as an agent itself.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Collection, Mapping
from typing import Any
from urllib.parse import quote

from security_hub.checks import is_number, require_name
from security_hub.files import parse_json
from security_hub.hub.access.quarantine import DeviceState, QuarantineController
from security_hub.hub.network_functions.http2 import Http2Client, Response
from security_hub.keys import HybridPublicKey, PublicKey

from .gate import EnrolledAgent

DEADLINE_REASON = "grant_deadline_missing_or_passed"


class RemoteGate:
    """Tell the C++ gate what the Hub knows, and carry the decisions of persons to it.

    Call ``maintain`` about once a second, and at once after a loss of clearance. ``present``
    returns the devices that the network sees at each edge site now. ``revoked`` returns the
    ids of revoked grants. ``term`` must be higher for each Hub that takes over; without it,
    the time of the start is used.
    """

    def __init__(
        self,
        client: Http2Client,
        devices: QuarantineController,
        *,
        present: Callable[[], Mapping[str, Collection[str]]],
        revoked: Callable[[], Collection[str]],
        agent_devices: Collection[str] | None = None,
        lease_s: float = 5.0,
        term: int | None = None,
    ) -> None:
        if not is_number(lease_s) or not 0 < lease_s <= 60:
            raise ValueError("the lease must be above 0 and at most 60 seconds")
        self._client, self._devices = client, devices
        self._present, self._revoked, self._lease_s = present, revoked, lease_s
        self._agent_devices = None if agent_devices is None else sorted(agent_devices)
        self._term = time.time_ns() // 1_000_000 if term is None else term
        self._count = 0
        self._agents: dict[str, dict[str, object]] = {}

    def enroll(self, agents: Mapping[str, EnrolledAgent]) -> None:
        """Replace the list of agents. It counts from the next ``maintain``."""
        self._agents = {
            require_name(name, "agent"): {"kind": agent.kind.value, "key": _public(agent.key)}
            for name, agent in agents.items()
        }

    def maintain(self) -> None:
        """Send the state, and act on what the gate has found out. Raises OSError if it fails."""
        self._count += 1
        cleared = {
            name: clearance for name in self._devices.in_production()
            if (clearance := self._devices.clearance(name))
        }
        answer = self._ask("PUT", "/lab-ai/v1/state", {
            "number": [self._term, self._count], "lease_s": self._lease_s, "cleared": cleared,
            "agent_devices": self._agent_devices, "agents": self._agents,
            "present": {site: sorted(found) for site, found in self._present().items()},
            "revoked": sorted(self._revoked()),
        })
        for name in answer["sent_back"]:
            # The Hub may have cleared the device again since the state was sent
            if (self._devices.state(name) is DeviceState.PRODUCTION
                    and self._devices.clearance(name) == cleared.get(name)):
                self._devices.return_for_clearance(name, DEADLINE_REASON)

    def reviews(self) -> dict[str, dict[str, Any]]:
        """Return the requests that wait for a person, with the exact values."""
        return self._ask("GET", "/lab-ai/v1/reviews")["reviews"]

    def approve(self, reference: str, operator: str) -> bool:
        """Let a person approve a request. Return whether the change was made."""
        path = f"/lab-ai/v1/reviews/{quote(reference, safe='')}/approve"
        answer = self._send("POST", path, {"operator": operator})
        if answer.status == 200:
            return True
        # A refusal by the rules has a body with the outcome. Another one is an error
        if answer.status == 403 and b'"outcome"' in answer.body:
            return False
        raise _failure(answer)

    def reject(self, reference: str, operator: str) -> None:
        """Let a person refuse a request."""
        path = f"/lab-ai/v1/reviews/{quote(reference, safe='')}/reject"
        self._ask("POST", path, {"operator": operator})

    def stop(self, agent: str, operator: str) -> None:
        """Stop one agent, or all with ``*``."""
        self._ask("POST", "/lab-ai/v1/agents/stop", {"agent": agent, "operator": operator})

    def resume(self, agent: str, operator: str) -> None:
        """Let an agent work again."""
        self._ask("POST", "/lab-ai/v1/agents/resume", {"agent": agent, "operator": operator})

    def _send(self, method: str, path: str, body: object = None) -> Response:
        """Send one message to the gate."""
        data = b"" if body is None else json.dumps(body).encode()
        return self._client.request(method, path, {"content-type": "application/json"}, data)

    def _ask(self, method: str, path: str, body: object = None) -> dict[str, Any]:
        """Send one message, and return the answer or raise."""
        answer = self._send(method, path, body)
        if answer.status not in (200, 204):
            raise _failure(answer)
        return parse_json(answer.body.decode()) if answer.body else {}


def _failure(answer: Response) -> OSError:
    """Return the error for an answer that is no success."""
    if answer.status == 403:
        return PermissionError("the gate refuses this")
    return OSError(f"the gate answers with status {answer.status}")


def _public(key: object) -> dict[str, str]:
    """Return a key as the gate reads it. It can check Ed25519 only."""
    if isinstance(key, HybridPublicKey) or not isinstance(key, PublicKey):
        raise ValueError("the C++ gate needs an Ed25519 key for each agent")
    return {"public": key.raw.hex()}
