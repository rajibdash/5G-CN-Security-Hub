#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The request of an AI agent, signed by the agent itself.

Between an agent and the PS domain stand other programs: a gateway, handlers, and a
translator. Any of them can be compromised, or be talked into something by another agent. So
the agent signs exactly what it wants, and the gate in front of the PS domain checks this
signature. A program in between can drop or delay a request, but not change or invent one.

The signature also covers the grant that belongs to the request. Otherwise a program in
between could exchange the grant, and the refusal would look like the agent's fault.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field

from security_hub.checks import is_name, is_number
from security_hub.files import parse_json
from security_hub.keys import Key

_PURPOSE = "security-hub-ai-request-v1"
_FIELDS = {"id", "agent", "action", "target", "parameters", "created_at", "grant"}
MAXIMUM_LENGTH = 16_384


class RequestError(ValueError):
    """The request is malformed, or its signature is not the agent's."""


@dataclass(frozen=True)
class AgentRequest:
    """One action that an agent wants, on one device, with exact values.

    ``request_id`` must be new for each request, for example ``secrets.token_hex(16)``.
    """

    request_id: str
    agent: str
    action: str
    target: str
    created_at: float
    parameters: Mapping[str, float | str] = field(default_factory=dict)


def sign_request(request: AgentRequest, grant: str, key: Key) -> str:
    """Return the signed form of a request. The grant travels next to it."""
    body = json.dumps({
        "id": request.request_id, "agent": request.agent, "action": request.action,
        "target": request.target, "parameters": dict(request.parameters),
        "created_at": request.created_at, "grant": _digest(grant),
    }, sort_keys=True, separators=(",", ":")).encode().hex()
    return f"{body}.{key.seal(_PURPOSE, body)}"


def read_request(signed: object, grant: object, keys: Mapping[str, Key]) -> AgentRequest:
    """Return an authentic request, or raise RequestError.

    The name of the agent has to be read before its key can be chosen. Nothing else is used
    before the signature has been checked.
    """
    if not isinstance(signed, str) or not isinstance(grant, str) or not signed.isascii():
        raise RequestError("the request is not text")
    if len(signed) > MAXIMUM_LENGTH or len(grant) > MAXIMUM_LENGTH:
        raise RequestError("the request is too long")
    body, _, seal = signed.partition(".")
    try:
        value = parse_json(bytes.fromhex(body).decode())
    except ValueError:
        value = None
    if not isinstance(value, dict) or set(value) != _FIELDS or not is_name(value["agent"]):
        raise RequestError("the request is malformed")
    key = keys.get(value["agent"])
    if key is None:
        raise RequestError("the agent is not enrolled")
    if not key.check(_PURPOSE, body, seal):
        raise RequestError("the signature is not the agent's")
    parameters = value["parameters"]
    if (
        not all(is_name(value[name]) for name in ("id", "action", "target"))
        or not is_number(value["created_at"])
        or not isinstance(parameters, dict)
        or not all(isinstance(item, str) or is_number(item) for item in parameters.values())
    ):
        raise RequestError("the request is malformed")
    if value["grant"] != _digest(grant):
        raise RequestError("the grant was exchanged")
    return AgentRequest(value["id"], value["agent"], value["action"], value["target"],
                        value["created_at"], parameters)


def _digest(grant: str) -> str:
    """Return a fingerprint, so that the request names its grant without repeating it."""
    return hashlib.sha256(grant.encode("utf-8", "surrogatepass")).hexdigest()
