#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Limits around the agents that hold even if an agent is manipulated.

``governance`` says what an agent may ask for. These guardrails cover what is left: an agent
that asks for allowed things far too often, tries one forbidden thing after the other, or has
been fed with a text that was written to mislead it.

- **Emergency stop:** an operator stops one agent or all of them at once.
- **Budget:** each agent has a number of requests for each minute.
- **Automatic stop:** an agent with too many refusals is stopped until an operator looks.
- **Input:** names may hold only letters, digits, and a few signs. A sentence such as "ignore
  your rules" does not fit into a name, so telemetry cannot carry it to a reader.
- **Output:** a result that could be executed, or that holds a subscriber's number or a secret,
  is not handed out.

All rules are fixed. No model takes part, because a model could be talked out of a rule. The
input rule does not make free text safe. The package accepts none. Whoever adds a language
model needs more than this.
"""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from collections.abc import Callable, Collection, Mapping
from dataclasses import fields, is_dataclass
from typing import Any

from security_hub.checks import is_number, require_name
from security_hub.models import Principal

EVERYONE = "*"
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", re.ASCII)
# Subscriber identities of TS 23.003, private keys, and signed web tokens
_SECRETS = re.compile(
    r"(?:imsi-|suci-|nai-)|(?<![0-9])[0-9]{14,16}(?![0-9])|PRIVATE KEY|eyJ[\w-]{8,}\.",
    re.ASCII | re.IGNORECASE,
)
_REFUSAL_WINDOW_S = 600.0


class GuardrailError(PermissionError):
    """A guardrail stopped a request or a result. The text names the rule."""


def require_identifier(value: object, label: str) -> str:
    """Return a name that cannot hold a sentence, or raise ValueError."""
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ValueError(f"{label} may hold only letters, digits, and . _ : / -")
    return value


class Guardrails:
    """Watch over every request of every agent.

    ``record`` writes the name of an agent, or of an operator, and what happened. If it fails,
    the request fails too, so that nothing passes without a trace.

    ``stopped`` names the agents that were stopped before a restart.
    """

    def __init__(
        self,
        record: Callable[[str, str], object],
        *,
        requests_per_minute: int = 30,
        refusals_until_stop: int = 5,
        stopped: Collection[str] = (),
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        for value in (requests_per_minute, refusals_until_stop):
            if type(value) is not int or value < 1:
                raise ValueError("the limits must be whole numbers from 1")
        self._record, self._clock = record, clock
        self._budget, self._allowed_refusals = requests_per_minute, refusals_until_stop
        self._requests: dict[str, deque[float]] = {}
        self._refusals: dict[str, deque[float]] = {}
        self._stopped: set[str] = {require_name(name, "agent") for name in stopped}
        self._lock = threading.Lock()

    def stop(self, agent: str, operator: str) -> None:
        """Stop one agent, or all of them with ``EVERYONE``. This works before it is recorded."""
        require_name(agent, "agent")
        require_name(operator, "operator")
        with self._lock:
            self._stopped.add(agent)
        self._record(operator, f"stopped:{agent}")

    def resume(self, agent: str, operator: str) -> None:
        """Let an agent work again. This is recorded first."""
        require_name(operator, "operator")
        self._record(operator, f"resumed:{agent}")
        with self._lock:
            self._stopped.discard(agent)
            self._refusals.pop(agent, None)

    def is_stopped(self, agent: str) -> bool:
        """Return whether an agent may do nothing now. Asking does not count as a request."""
        with self._lock:
            return EVERYONE in self._stopped or agent in self._stopped

    def before(self, principal: Principal, inputs: Mapping[str, str]) -> None:
        """Check a request before anything is read.

        Only a proven identity is counted. Otherwise a stranger could use the name of a good
        agent until that one is stopped.
        """
        if not principal.verified:
            raise GuardrailError("identity_not_verified")
        name = principal.identity
        reason = self._refusal(name)
        if not reason:
            for label, value in inputs.items():
                if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
                    reason = f"input_not_plain:{label}"
        if reason:
            self.refused(principal, reason)
            raise GuardrailError(reason)

    def _refusal(self, name: str) -> str:
        """Say why this agent may not ask now, or count the request and return nothing."""
        with self._lock:
            if EVERYONE in self._stopped or name in self._stopped:
                return "agent_stopped"
            recent = self._recent(self._requests, name, 60.0)
            if len(recent) >= self._budget:
                return "budget_used_up"
            recent.append(self._clock())
            return ""

    def refused(self, principal: Principal, reason: str) -> None:
        """Count and record a refusal, also one of another check. Too many stop the agent."""
        if not principal.verified:
            return
        name = principal.identity
        with self._lock:
            already = name in self._stopped
            recent = self._recent(self._refusals, name, _REFUSAL_WINDOW_S)
            if len(recent) < self._allowed_refusals:
                recent.append(self._clock())
            stop = not already and len(recent) >= self._allowed_refusals
            if stop:
                self._stopped.add(name)
        self._record(name, f"refused:{reason}")
        if stop:
            self._record(name, "stopped:too_many_refusals")

    def _recent(self, store: dict[str, deque[float]], name: str, window_s: float) -> deque[float]:
        """Return the times of an agent, without those that are too old."""
        times, now = store.setdefault(name, deque()), self._clock()
        if not is_number(now):
            raise GuardrailError("the clock does not give a valid time")
        while times and now - times[0] > window_s:
            times.popleft()
        return times

    def after(self, principal: Principal, result: Any) -> None:
        """Check a result before it is handed out."""
        reason = _problem(result)
        if reason:
            self.refused(principal, reason)
            raise GuardrailError(reason)


def _problem(value: Any) -> str:
    """Search a result and everything in it. Return the first problem, or nothing."""
    if isinstance(value, str):
        return "output_holds_a_secret" if _SECRETS.search(value) else ""
    if is_dataclass(value):
        if getattr(value, "executable", False) or not getattr(
            value, "human_approval_required", True
        ):
            return "output_can_be_executed"
        parts = [getattr(value, item.name) for item in fields(value)]
    elif isinstance(value, Mapping):
        parts = [*value.keys(), *value.values()]
    elif isinstance(value, (tuple, list, set, frozenset)):
        parts = list(value)
    else:
        return ""
    return next(filter(None, map(_problem, parts)), "")
