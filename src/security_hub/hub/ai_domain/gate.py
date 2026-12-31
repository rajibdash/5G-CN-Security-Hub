#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The gate between the AI domain and the PS domain.

The gate trusts nothing in the AI domain. For each request it asks:

1. **Who?** The program that hands it over is a known translator, and the agent itself signed
   the request. It is fresh and was never used before.
2. **From where?** The host of the agent, a device or an edge site, is cleared by the Hub.
3. **What?** The agent has a grant for this action on this target, the operator's rules know the
   action, and every value lies within its limits.
4. **On whom?** An agent on a device acts only on its own device. An agent at an edge site acts
   only on devices that the *network* sees at this site now.
5. **How much?** Each target has one change of a kind at a time. Limits for each host and in total hold for all agents together,
   so that many small requests or many agents reach no more than one.

An action with great impact waits for a person. Every change of the network is a loan: it ends
by itself, and earlier if the agent, its host, its grant, or the target loses its standing.

All rules are fixed. No model takes part. What the gate cannot see: an agent that stays within
its rights and limits, but with a bad intention.
"""

from __future__ import annotations

import contextlib
import math
import secrets
import threading
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol

from security_hub.agents.identity.governance import GovernanceAgent
from security_hub.agents.identity.grants import GrantAuthority, GrantDeadlineError, GrantError
from security_hub.agents.identity.guardrails import Guardrails, GuardrailError
from security_hub.checks import is_number, require_name
from security_hub.keys import Key
from security_hub.models import DecisionOutcome, Principal

from ..access.quarantine import DeviceState, QuarantineController
from ..audit.audit_log import AuditLog
from ..device.on_device import PsDomainGateway
from .requests import AgentRequest, RequestError, read_request

AUDIENCE = "ai-domain-gate"
_VERSION = "lab-ai-domain-v1"
_REMEMBERED = 256  # Requests of one agent within the time that a request may be used


class HostKind(str, Enum):
    """Where an agent runs."""

    DEVICE = "device"
    EDGE = "edge"


@dataclass(frozen=True)
class EnrolledAgent:
    """One agent that the operator knows. Its name is ``host/agent``, as in its grant."""

    kind: HostKind
    key: Key


@dataclass(frozen=True)
class ActionRule:
    """What the operator allows for one action.

    ``amount`` names the number that adds up, for example a bit rate. Without it, each
    action counts as 1. Actions of the same ``group`` contradict each other, so only one of
    them can be in force on a target.
    """

    kinds: frozenset[HostKind]
    numbers: Mapping[str, tuple[float, float]] = field(default_factory=dict)
    choices: Mapping[str, frozenset[str]] = field(default_factory=dict)
    amount: str | None = None
    per_host: float = math.inf
    total: float = math.inf
    group: str = ""
    lasts_s: float = 60.0
    pause_s: float = 30.0
    needs_approval: bool = False
    only_reads: bool = False

    def __post_init__(self) -> None:
        if not self.kinds or not all(isinstance(kind, HostKind) for kind in self.kinds):
            raise ValueError("a rule needs at least one kind of host")
        if set(self.numbers) & set(self.choices):
            raise ValueError("a parameter is either a number or a choice")
        for low, high in self.numbers.values():
            if not (is_number(low) and is_number(high) and low <= high):
                raise ValueError("the range of a number is not valid")
        if self.amount is not None:
            if self.amount not in self.numbers or self.numbers[self.amount][0] < 0:
                raise ValueError("the amount must be a number from 0")
        for limit in (self.per_host, self.total):
            if isinstance(limit, bool) or not limit > 0:
                raise ValueError("a limit must be above 0")
        if not is_number(self.lasts_s) or self.lasts_s <= 0:
            raise ValueError("a change must end after some time")
        if not is_number(self.pause_s) or self.pause_s < 0:
            raise ValueError("the pause must not be negative")
        if self.only_reads and self.needs_approval:
            raise ValueError("an action that only reads needs no approval")


@dataclass(frozen=True)
class Effect:
    """One change of the network that is in force, and when it ends."""

    effect_id: str
    request: AgentRequest
    ends_at: float


class PsCore(Protocol):
    """The network functions behind the gate, for example the PCF or the SMF.

    Each call needs its own time limit, because the gate waits for it.
    """

    def apply(self, effect: Effect) -> None:
        """Put a change into force."""
        ...

    def remove(self, effect_id: str) -> None:
        """End one change. An unknown one is no error."""
        ...

    def remove_all(self) -> None:
        """End every change that came through the gate."""
        ...

    def read(self, request: AgentRequest) -> object:
        """Return what the request asks for, without changing anything."""
        ...


class GateOutcome(str, Enum):
    """The three possible answers."""

    ALLOW = "allow"
    DENY = "deny"
    REVIEW = "review"


@dataclass(frozen=True)
class GateDecision:
    """The answer of the gate.

    ``reason`` is meant for the operator. An agent gets ``for_agent``, which does not tell
    whether another device exists or how much of a limit others have used.
    """

    outcome: GateOutcome
    reason: str
    reference: str = ""  # Of the change, or of the review
    result: Any = None  # What was read

    def for_agent(self) -> tuple[str, str]:
        """Return the outcome and the reference only."""
        return self.outcome.value, self.reference


@dataclass
class _InForce:
    """A change, what it rests on, and whether the core still has to remove it."""

    effect: Effect
    grant: str
    clearances: tuple[str | None, str | None]
    ending: bool = False


@dataclass(frozen=True)
class _Waiting:
    """A request that waits for a person."""

    request: AgentRequest
    grant: str
    clearances: tuple[str | None, str | None]
    until: float


class _Refused(Exception):
    """Carries the reason of a refusal, and whether it speaks against the agent.

    ``counted`` means that the guardrails know about it already.
    """

    def __init__(self, reason: str, *, blame: bool = True, counted: bool = False) -> None:
        super().__init__(reason)
        self.reason, self.blame, self.counted = reason, blame, counted


# TODO: N11 - Connect this to an AI gateway when its interface is final (Q8).
class AiDomainGate:
    """Decide about every request that reaches the PS domain through the AI domain.

    ``present`` tells whether the network sees a device at an edge site now. The answer must
    come from the network, never from the edge site. ``guardrails`` can be shared with the
    other agents and with ``PsDomainGateway``, so that an agent that is stopped here loses its
    other access too.
    """

    def __init__(
        self,
        *,
        translators: Collection[str],
        operators: Collection[str],
        rules: Mapping[str, ActionRule],
        devices: QuarantineController,
        gateway: PsDomainGateway,
        grants: GrantAuthority,
        governance: GovernanceAgent,
        guardrails: Guardrails,
        core: PsCore,
        audit: AuditLog,
        present: Callable[[str, str], bool],
        valid_s: float = 10.0,
        review_s: float = 300.0,
        reviews_per_host: int = 3,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if isinstance(translators, str) or isinstance(operators, str):
            raise ValueError("expected collections of names, not one string")
        self._translators = frozenset(require_name(item, "translator") for item in translators)
        self._operators = frozenset(require_name(item, "operator") for item in operators)
        if self._translators & self._operators:
            raise ValueError("a translator cannot approve its own requests")
        self._rules, self._devices, self._gateway = dict(rules), devices, gateway
        self._grants, self._governance, self._guardrails = grants, governance, guardrails
        self._core, self._audit, self._present = core, audit, present
        self._valid_s, self._review_s = valid_s, review_s
        self._reviews_per_host, self._clock = reviews_per_host, clock
        self._agents: dict[str, EnrolledAgent] = {}
        self._used: dict[str, dict[str, float]] = {}
        self._in_force: dict[str, _InForce] = {}
        self._waiting: dict[str, _Waiting] = {}
        self._pauses: dict[tuple[str, str, str], float] = {}  # Host, target, and group
        self._lock = threading.RLock()
        self._latest = 0.0
        # An earlier process knew which requests were used and which changes are in force.
        # This one does not, so it ends all changes and accepts no request made before now.
        self._started = self._now()
        core.remove_all()

    # --- Requests of agents ---------------------------------------------------------------

    def enroll(self, agents: Mapping[str, EnrolledAgent]) -> None:
        """Replace the list of agents. The changes of removed or changed agents end."""
        for name in agents:
            host, _, own = require_name(name, "agent").partition("/")
            if not host or not own or "/" in own:
                raise ValueError("the name of an agent must be host/agent")
        with self._lock:
            before, self._agents = self._agents, dict(agents)
            changed = {name for name, agent in before.items() if agents.get(name) != agent}
            for reference, waiting in list(self._waiting.items()):
                if waiting.request.agent in changed:
                    del self._waiting[reference]
            self._end([(item, "enrollment_changed") for item in self._in_force.values()
                       if item.effect.request.agent in changed])

    def submit(self, translator: str, signed: object, grant: object) -> GateDecision:
        """Decide about one request. ``translator`` is the proven name of the caller.

        The name must come from its certificate. No answer is given without an audit record.
        """
        with self._lock, self._devices.hold():
            name, target = "unknown", "unknown"
            try:
                if not isinstance(translator, str) or translator not in self._translators:
                    raise _Refused("translator_not_known", blame=False)
                try:
                    request = read_request(
                        signed, grant, {who: item.key for who, item in self._agents.items()}
                    )
                except RequestError:
                    # Anybody could have written this, so nobody is named for it
                    raise _Refused("request_not_authentic", blame=False) from None
                name, target = request.agent, request.target
                self._use_once(request)
                assert isinstance(grant, str)  # Checked by read_request
                return self._decide(request, grant)
            except _Refused as refusal:
                if refusal.blame and not refusal.counted:
                    self._guardrails.refused(_signer(name), refusal.reason)
                # The incident agent takes only the first kind as a sign of an attack
                self._record("ai_action_misuse" if refusal.blame else "ai_action",
                             name, target, "deny", refusal.reason)
                return GateDecision(GateOutcome.DENY, refusal.reason)

    def _use_once(self, request: AgentRequest) -> None:
        """Accept a request once, and only while it is new.

        A program in between can hold back a request or send it twice. So neither speaks
        against the agent. Otherwise that program could have any agent stopped.
        """
        now = self._now()
        if not now - self._valid_s <= request.created_at <= now + 1:
            raise _Refused("request_too_old_or_early", blame=False)
        if request.created_at <= self._started + 1:
            raise _Refused("request_from_before_the_start", blame=False)
        used = self._used.setdefault(request.agent, {})
        for key, until in list(used.items()):
            if until < now:
                del used[key]
        if request.request_id in used:
            raise _Refused("request_used_before", blame=False)
        if len(used) >= _REMEMBERED:
            raise _Refused("too_many_requests")
        used[request.request_id] = request.created_at + self._valid_s

    def _decide(self, request: AgentRequest, grant: str) -> GateDecision:
        """Check everything, then read, change, or ask a person."""
        words = {key: value for key, value in request.parameters.items()
                 if isinstance(value, str)}
        try:
            self._guardrails.before(
                _signer(request.agent),
                {"action": request.action, "target": request.target, **words},
            )
        except GuardrailError as error:
            reason = str(error)
            raise _Refused(reason, blame=reason != "agent_stopped", counted=True) from None
        rule = self._check(request, grant)
        if rule.only_reads:
            return self._read(request)
        self._check_room(request, rule)
        if rule.needs_approval:
            return self._ask_a_person(request, grant)
        return self._apply(request, grant, rule, "policy_allow")

    def _clearances(self, request: AgentRequest) -> tuple[str | None, str | None]:
        """Return values that are new for each clearance of the host and of the target.

        A device that lost its clearance and got it back must not find its old changes.
        """
        return self._devices.clearance(_host(request)), self._devices.clearance(request.target)

    def _check(self, request: AgentRequest, grant: str) -> ActionRule:
        """Check the agent, its host, its grant, the values, and the target.

        This is done again when a person approves. Refusals that depend on the state of the
        network do not speak against the agent, because it may not know that state yet.
        """
        agent = self._agents.get(request.agent)
        if agent is None:
            raise _Refused("agent_not_enrolled", blame=False)
        if self._guardrails.is_stopped(request.agent):
            raise _Refused("agent_stopped", blame=False)
        host = _host(request)
        if not self._gateway.device_cleared(host):
            raise _Refused("host_not_cleared", blame=False)
        try:
            principal = self._grants.verify(grant, AUDIENCE)
        except GrantDeadlineError:  # It may have ended while a program held the request back
            raise _Refused("grant_has_ended", blame=False) from None
        except GrantError:
            raise _Refused("grant_not_valid") from None
        if principal.identity != request.agent:
            raise _Refused("grant_belongs_to_another_agent")
        decision = self._governance.authorize(principal, request.action, request.target)
        if decision.outcome is not DecisionOutcome.ALLOW:
            raise _Refused(decision.reason)
        rule = self._rules.get(request.action)
        if rule is None:
            raise _Refused("action_not_known")
        if agent.kind not in rule.kinds:
            raise _Refused("action_not_for_this_kind_of_agent")
        if agent.kind is HostKind.DEVICE and request.target != host:
            raise _Refused("target_is_another_device")
        _check_values(request.parameters, rule)
        reason = self._target_problem(agent.kind, host, request.target)
        if reason:
            raise _Refused(reason, blame=False)
        return rule

    def _target_problem(self, kind: HostKind, host: str, target: str) -> str:
        """Say why a target may not be touched now, or return nothing."""
        try:
            if self._devices.state(target) is not DeviceState.PRODUCTION:
                return "target_not_cleared"
        except ValueError:
            return "target_not_cleared"  # The same for a device that does not exist
        if kind is HostKind.EDGE and self._present(host, target) is not True:
            return "target_not_at_this_site"
        return ""

    def _check_room(self, request: AgentRequest, rule: ActionRule) -> None:
        """Check the limits together with everything that is in force or not yet removed."""
        now, group = self._now(), rule.group or request.action
        for key, until in list(self._pauses.items()):
            if until <= now:
                del self._pauses[key]
        if (_host(request), request.target, group) in self._pauses:
            raise _Refused("pause_not_over", blame=False)
        host = total = _amount(request, rule)
        for item in self._in_force.values():
            other = item.effect.request
            other_rule = self._rules[other.action]
            if other.target == request.target and (other_rule.group or other.action) == group:
                raise _Refused("another_change_is_in_force", blame=False)
            if other.action == request.action:
                amount = _amount(other, other_rule)
                total += amount
                host += amount if _host(other) == _host(request) else 0
        for used, limit, reason in (
            (host, rule.per_host, "limit_of_the_host"),
            (total, rule.total, "limit_of_the_network"),
        ):
            if used > limit:
                raise _Refused(reason, blame=False)

    # --- Effects ----------------------------------------------------------------------------

    def _read(self, request: AgentRequest) -> GateDecision:
        """Return data, unless it holds something that no agent may see."""
        self._record("ai_action", request.agent, request.target, "allow", "policy_allow")
        try:
            result = self._core.read(request)
            self._guardrails.after(_signer(request.agent), result)
        except GuardrailError as error:
            raise _Refused(str(error), blame=False) from None
        except Exception:
            raise _Refused("core_did_not_answer", blame=False) from None
        return GateDecision(GateOutcome.ALLOW, "policy_allow", result=result)

    def _apply(
        self, request: AgentRequest, grant: str, rule: ActionRule, reason: str
    ) -> GateDecision:
        """Record a change, then make it. Without a confirmation it is taken back."""
        effect = Effect(secrets.token_hex(16), request, self._now() + rule.lasts_s)
        decision = self._answer(
            GateOutcome.ALLOW, reason, request.agent, request.target, effect.effect_id
        )
        item = self._in_force[effect.effect_id] = _InForce(
            effect, grant, self._clearances(request)
        )
        try:
            self._core.apply(effect)
        except Exception:  # Whatever went wrong, the change may have been made
            self._end([(item, "core_did_not_confirm")])
            return GateDecision(GateOutcome.DENY, "core_did_not_confirm")
        return decision

    def maintain(self) -> list[str]:
        """End every change whose reason no longer holds. Call this about once a second.

        Returns the changes that the core has not confirmed as removed. They are tried again
        each time, and they count for the limits until then.
        """
        with self._lock, self._devices.hold():
            now = self._now()
            for reference, waiting in list(self._waiting.items()):
                if waiting.until <= now:
                    del self._waiting[reference]
            found = [(item, "tried_again" if item.ending else self._why_end(item, now))
                     for item in self._in_force.values()]
            self._end([(item, reason) for item, reason in found if reason])
            return [key for key, item in self._in_force.items() if item.ending]

    def stand_down(self) -> None:
        """Take back what this gate has changed, because another Hub decides from now on.

        Nothing is recorded: this Hub may no longer write to the common log. The new Hub
        also removes all changes at its start, so a failure here is not repeated.
        """
        with self._lock:
            self._waiting.clear()
            self._agents = {}
            for reference in list(self._in_force):
                with contextlib.suppress(Exception):
                    self._core.remove(reference)
                del self._in_force[reference]

    def _why_end(self, item: _InForce, now: float) -> str:
        """Say why a change must end now, or return nothing."""
        request = item.effect.request
        if now >= item.effect.ends_at:
            return "time_is_over"
        try:
            self._check(request, item.grant)
        except _Refused as refusal:
            return refusal.reason
        return "" if self._clearances(request) == item.clearances else "clearance_was_lost"

    def _end(self, items: Collection[tuple[_InForce, str]]) -> None:
        """Remove changes from the core first, and record it afterwards."""
        failure: OSError | None = None
        for item, reason in items:
            first, item.ending = not item.ending, True
            effect = item.effect
            request, rule = effect.request, self._rules[effect.request.action]
            try:
                self._core.remove(effect.effect_id)
            except Exception:  # The next attempt may work
                outcome = "not_confirmed"
            else:
                outcome = "removed"
                del self._in_force[effect.effect_id]
                self._pauses[_host(request), request.target, rule.group or request.action] = (
                    self._now() + rule.pause_s
                )
            if first or outcome == "removed":
                try:
                    self._record("ai_action_end", request.agent, request.target, outcome, reason)
                except OSError as error:  # The other changes must end all the same
                    failure = error
        if failure:
            raise failure

    # --- Persons ----------------------------------------------------------------------------

    def _ask_a_person(self, request: AgentRequest, grant: str) -> GateDecision:
        """Keep the exact request for a person. One host cannot bury a person in requests."""
        now = self._now()
        waiting = [item for item in self._waiting.values() if item.until > now]
        if sum(_host(item.request) == _host(request) for item in waiting) >= self._reviews_per_host:
            raise _Refused("too_many_reviews")
        reference = secrets.token_hex(16)
        decision = self._answer(GateOutcome.REVIEW, "a_person_decides", request.agent,
                                request.target, reference)
        self._waiting[reference] = _Waiting(
            request, grant, self._clearances(request), now + self._review_s
        )
        return decision

    def reviews(self) -> dict[str, AgentRequest]:
        """Return what waits for a person, with the exact values."""
        with self._lock:
            now = self._now()
            return {key: item.request for key, item in self._waiting.items() if item.until > now}

    def approve(self, reference: str, operator: str) -> GateDecision:
        """Let a person approve one request, once. Everything is checked again.

        ``operator`` is the proven name of the person. Between the request and the approval,
        the device may have lost its clearance, or another change may have used the room.
        """
        with self._lock, self._devices.hold():
            waiting = self._take(reference, operator)
            request = waiting.request
            self._record("ai_action_review", operator, reference, "allow", "approved")
            try:
                rule = self._check(request, waiting.grant)
                if self._clearances(request) != waiting.clearances:
                    raise _Refused("clearance_was_lost", blame=False)
                self._check_room(request, rule)
            except _Refused as refusal:
                return self._answer(GateOutcome.DENY, refusal.reason, request.agent, request.target)
            return self._apply(request, waiting.grant, rule, "approved_by_a_person")

    def reject(self, reference: str, operator: str) -> None:
        """Let a person refuse one request."""
        with self._lock:
            self._take(reference, operator)
            self._record("ai_action_review", operator, reference, "deny", "rejected")

    def _take(self, reference: str, operator: str) -> _Waiting:
        """Return a waiting request and remove it, or raise PermissionError."""
        if operator not in self._operators:
            raise PermissionError("only an operator can decide")
        waiting = self._waiting.pop(reference, None)
        if waiting is None or waiting.until <= self._now():
            raise PermissionError("nothing waits under this reference")
        return waiting

    # --- Helpers ----------------------------------------------------------------------------

    def _now(self) -> float:
        """Return the time, which never runs backwards. Otherwise old requests would count."""
        now = self._clock()
        if not is_number(now):
            raise OSError("the clock does not give a valid time")
        self._latest = max(self._latest, now)
        return self._latest

    def _answer(
        self, outcome: GateOutcome, reason: str, agent: str, target: str, reference: str = ""
    ) -> GateDecision:
        """Record a decision, and return it only then."""
        self._record("ai_action", agent, target, outcome.value, reason)
        return GateDecision(outcome, reason, reference)

    def _record(self, event: str, subject: str, target: str, outcome: str, reason: str) -> None:
        """Write one audit record."""
        self._audit.append(event=event, subject=subject, target=target, outcome=outcome,
                           reason=reason, policy_version=_VERSION)


def _signer(agent: str) -> Principal:
    """Return the identity that a checked signature proves. It carries no rights."""
    return Principal.from_credential(agent, "agent-signature", frozenset(), frozenset())


def _host(request: AgentRequest) -> str:
    """Return the device or the edge site on which the agent runs."""
    return request.agent.partition("/")[0]


def _amount(request: AgentRequest, rule: ActionRule) -> float:
    """Return how much a request uses of the limits."""
    value = 1 if rule.amount is None else request.parameters[rule.amount]
    assert not isinstance(value, str)  # Checked by _check_values
    return value


def _check_values(parameters: Mapping[str, float | str], rule: ActionRule) -> None:
    """Accept exactly the known parameters, each within its limits."""
    if set(parameters) != set(rule.numbers) | set(rule.choices):
        raise _Refused("parameters_not_known")
    for name, (low, high) in rule.numbers.items():
        value = parameters[name]
        if not is_number(value) or not low <= value <= high:
            raise _Refused("value_outside_its_limits")
    for name, allowed in rule.choices.items():
        if parameters[name] not in allowed:
            raise _Refused("value_outside_its_limits")
