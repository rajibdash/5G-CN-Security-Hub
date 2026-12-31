#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Join the voice guard, the AI domain, network functions, and incidents to the Hub.

``HubService`` decides about devices. Each part below decides about something else, but
depends on those decisions: a call and a change by an AI agent both need a cleared device.
This module closes three gaps between them:

1. **Requests.** Each part gets its own paths, and each path belongs to one role. The name of
   the caller comes from its certificate, never from the request.
2. **Consequences.** When a device loses its clearance, its calls and the changes of its
   agents end in the same request. ``maintain`` checks it again each second, in case the
   first attempt failed.
3. **Names.** The IMS knows subscribers, and the rest of the Hub knows devices. The operator's
   list ``Subscribers`` connects them. Without it, a person who blocks the subscriber of a
   bad call would block a name that no device has.

An emergency call is the exception to all of this, see ``voice/guard.py``.

The parts lock themselves and then ask for device states. So nothing here may be called while
the device states are locked, or two requests could wait for each other.
"""

from __future__ import annotations

import contextlib
import json
from collections.abc import Callable, Collection, Iterable, Mapping
from typing import Any

from security_hub.agents.analysis.incidents import Action
from security_hub.checks import is_number, require_name

from .access.quarantine import DeviceState, QuarantineController
from .ai_domain.gate import AiDomainGate, GateDecision
from .network_functions.sba import NfIdentity, NfTrustController
from .network_functions.sba_proxy import SignalingReport
from .response.desk import IncidentDesk
from .voice.guard import Media, VoiceAccess, VoiceGuard
from .voice.traffic import FlowCounters

Route = tuple[str, Callable[[str, dict], dict[str, object]]]


class Subscribers:
    """The operator's list of which device belongs to which subscriber.

    Give ``cleared`` to the ``VoiceGuard``, and this object to the ``IncidentDesk`` as its
    ``devices`` together with ``device_of``.
    """

    def __init__(self, devices: QuarantineController, device_of: Mapping[str, str]) -> None:
        for supi, device in device_of.items():
            require_name(supi, "supi")
            require_name(device, "device_id")
        if len(set(device_of.values())) != len(device_of):
            raise ValueError("a device can belong to one subscriber only")
        self._devices, self._device_of = devices, dict(device_of)
        self._supi_of = {device: supi for supi, device in device_of.items()}

    def cleared(self, supi: str) -> bool:
        """Return whether the device of a subscriber is in production now."""
        device = self._device_of.get(supi)
        try:
            return device is not None and self._devices.state(device) is DeviceState.PRODUCTION
        except ValueError:
            return False  # Enrolled, but it was never here

    def device_of(self, name: str) -> str:
        """Return the device of a subscriber. Any other name stays as it is."""
        return self._device_of.get(name, name)

    def supi_of(self, device_id: str) -> str | None:
        """Return the subscriber of a device, if it has one."""
        return self._supi_of.get(device_id)

    def block(self, device_id: str, operator: str) -> None:
        """Block a device, also when a person names its subscriber."""
        self._devices.block(self.device_of(device_id), operator)


class HubParts:
    """The parts of the Hub beside the device access. Each one is optional.

    ``functions`` needs ``enrolled_functions``: the operator's list of network functions, so
    that a monitor cannot choose the type of a function and with it the rule that applies.
    ``signaling`` returns the finished windows of the signaling proxy since the last call.
    """

    def __init__(
        self,
        *,
        voice: VoiceGuard | None = None,
        subscribers: Subscribers | None = None,
        ai_domain: AiDomainGate | None = None,
        functions: NfTrustController | None = None,
        enrolled_functions: Collection[NfIdentity] = (),
        incidents: IncidentDesk | None = None,
        signaling: Callable[[], Iterable[SignalingReport]] | None = None,
    ) -> None:
        if (voice is None) != (subscribers is None):
            raise ValueError("the voice guard and the list of subscribers belong together")
        if signaling and not incidents:
            raise ValueError("reports about signaling need the incident desk")
        self._voice, self._subscribers = voice, subscribers
        self._gate, self._functions = ai_domain, functions
        self._enrolled = {item.instance_id: item for item in enrolled_functions}
        self._desk, self._signaling = incidents, signaling
        self.routes: dict[str, Route] = {}
        if voice:
            self.routes |= {
                "/v1/voice/register": ("proxy", self._register),
                "/v1/voice/deregister": ("proxy", self._deregister),
                "/v1/voice/call": ("proxy", self._call),
                "/v1/voice/answered": ("proxy", self._answered),
                "/v1/voice/flow": ("proxy", self._flow),
                "/v1/voice/end": ("proxy", self._end),
                "/v1/voice/late": ("proxy", self._late),
                "/v1/voice/counters": ("network", self._counters),
                "/v1/voice/moved": ("network", self._moved),
            }
        if ai_domain:
            self.routes |= {
                "/v1/agent/request": ("translator", self._agent_request),
                "/v1/agent/reviews": ("operator", self._agent_reviews),
                "/v1/agent/approve": ("operator", self._agent_approve),
                "/v1/agent/reject": ("operator", self._agent_reject),
            }
        if functions:
            self.routes |= {
                "/v1/function/assessment": ("monitor", self._function_assessment),
                "/v1/function/isolate": ("operator", self._function_isolate),
                "/v1/function/release": ("operator", self._function_release),
            }
        if incidents:
            self.routes |= {
                "/v1/incidents": ("operator", self._incidents),
                "/v1/incident/decide": ("operator", self._decide),
            }

    # --- Consequences ---------------------------------------------------------------------

    def lost(self, device_ids: Iterable[str]) -> None:
        """Act at once on devices that are no longer cleared.

        A failure is not raised, because the request that caused the loss was carried out.
        ``maintain`` tries again within a second and raises what still fails.
        """
        if self._voice and self._subscribers:
            for device_id in device_ids:
                if supi := self._subscribers.supi_of(device_id):
                    with contextlib.suppress(Exception):
                        self._voice.withdraw(supi)
        if self._gate:
            with contextlib.suppress(Exception):
                self._gate.maintain()

    def maintain(self) -> None:
        """Do what is due in every part. A failure in one does not stop the others."""
        steps: list[Callable[[], object]] = []
        if self._voice:
            steps.append(self._voice.tick)
        if self._gate:
            steps.append(self._gate.maintain)
        if self._desk:
            if self._signaling:
                steps.append(self._take_signaling)
            steps.append(self._desk.take_audit_records)
        failure: Exception | None = None
        for step in steps:
            try:
                step()
            except Exception as error:
                failure = failure or error
        if failure:
            raise failure

    def stand_down(self) -> None:
        """Take back the changes of AI agents, because another Hub decides from now on."""
        if self._gate:
            self._gate.stand_down()

    def _take_signaling(self) -> None:
        """Hand the finished windows of the signaling proxy to the incident desk."""
        if self._signaling and self._desk:
            self._desk.take_reports(self._signaling())

    # --- Voice ----------------------------------------------------------------------------

    @property
    def _calls(self) -> VoiceGuard:
        """Return the voice guard. Its routes exist only if there is one."""
        assert self._voice
        return self._voice

    def _register(self, name: str, body: dict) -> dict[str, object]:
        """Accept a registration in the IMS."""
        supi, address, numbers, lasts_s, protected = _fields(
            body, "supi", "address", "numbers", "lasts_s", "protected")
        if not isinstance(numbers, list):
            raise ValueError("expected a list of numbers")
        self._calls.register(name, supi, address, numbers, lasts_s, protected=protected)
        return {"registered": True}

    def _deregister(self, name: str, body: dict) -> dict[str, object]:
        """End a registration."""
        (supi,) = text_fields(body, "supi")
        self._calls.deregister(name, require_name(supi, "supi"))
        return {"registered": False}

    def _call(self, name: str, body: dict) -> dict[str, object]:
        """Accept a call."""
        call_id, address, shown, called, emergency = _fields(
            body, "call_id", "address", "shown", "called", "emergency")
        texts = call_id, address, shown, called
        if type(emergency) is not bool or not all(isinstance(text, str) for text in texts):
            raise ValueError("expected texts, and true or false for emergency")
        self._calls.start_call(name, call_id, address, shown, called, emergency=emergency)
        return {"call_id": call_id}

    def _answered(self, name: str, body: dict) -> dict[str, object]:
        """Note that somebody has answered."""
        (call_id,) = text_fields(body, "call_id")
        self._calls.answered(name, call_id)
        return {"call_id": call_id}

    def _flow(self, name: str, body: dict) -> dict[str, object]:
        """Open a flow for a call."""
        call_id, media, remote, bps = _fields(body, "call_id", "media", "remote", "bps")
        if not isinstance(remote, list):  # The guard checks what is in it
            raise ValueError("remote must be a list of an address and a port")
        flow = self._calls.open_flow(name, call_id, _choice(Media, media), tuple(remote), bps)
        return {"flow_id": flow.flow_id, "qos": flow.qos}

    def _end(self, name: str, body: dict) -> dict[str, object]:
        """End a call."""
        (call_id,) = text_fields(body, "call_id")
        self._calls.end_call(name, call_id)
        return {"call_id": call_id}

    def _late(self, name: str, body: dict) -> dict[str, object]:
        """Note an emergency call that a P-CSCF had to serve without the Hub."""
        (call_id,) = text_fields(body, "call_id")
        self._calls.served_without_hub(name, call_id)
        return {"call_id": call_id}

    def _counters(self, name: str, body: dict) -> dict[str, object]:
        """Judge the counters of a flow."""
        counts = "seconds", "packets_up", "bytes_up", "packets_down", "bytes_down"
        flow_id, *values = _fields(body, "flow_id", *counts)
        counters = FlowCounters(*values)
        return {"ended": self._calls.counters(require_name(flow_id, "flow_id"), counters)}

    def _moved(self, name: str, body: dict) -> dict[str, object]:
        """Follow a device to another radio access."""
        supi, access, address = text_fields(body, "supi", "access", "address")
        self._calls.moved(require_name(supi, "supi"), _choice(VoiceAccess, access), address)
        return {"supi": supi}

    # --- AI domain ------------------------------------------------------------------------

    @property
    def _agents(self) -> AiDomainGate:
        """Return the gate of the AI domain. Its routes exist only if there is one."""
        assert self._gate
        return self._gate

    def _agent_request(self, name: str, body: dict) -> dict[str, object]:
        """Decide about a signed request of an AI agent."""
        signed, grant = _fields(body, "request", "grant")
        return _decision(self._agents.submit(name, signed, grant))

    def _agent_reviews(self, name: str, body: dict) -> dict[str, object]:
        """Show a person which requests wait, with the exact values."""
        text_fields(body)
        return {"reviews": {
            reference: {"agent": item.agent, "action": item.action, "target": item.target,
                        "parameters": dict(item.parameters)}
            for reference, item in self._agents.reviews().items()
        }}

    def _agent_approve(self, name: str, body: dict) -> dict[str, object]:
        """Let a person approve one request."""
        (reference,) = text_fields(body, "reference")
        with _refusal():
            decision = self._agents.approve(reference, name)
        return {**_decision(decision), "reason": decision.reason}

    def _agent_reject(self, name: str, body: dict) -> dict[str, object]:
        """Let a person refuse one request."""
        (reference,) = text_fields(body, "reference")
        with _refusal():
            self._agents.reject(reference, name)
        return {"outcome": "rejected"}

    # --- Network functions ----------------------------------------------------------------

    def _function(self, value: object) -> NfIdentity:
        """Return an enrolled network function."""
        if not isinstance(value, str) or value not in self._enrolled:
            raise ValueError("the function is not enrolled")
        return self._enrolled[value]

    def _function_assessment(self, name: str, body: dict) -> dict[str, object]:
        """Judge a monitor's scores for a network function."""
        instance_id, trust, risk = _fields(body, "instance_id", "trust_score", "risk_score")
        if not all(is_number(score) and 0 <= score <= 1 for score in (trust, risk)):
            raise ValueError("scores must be between 0 and 1")
        assert self._functions
        return {"action": self._functions.report(self._function(instance_id), trust, risk).value}

    def _function_isolate(self, name: str, body: dict) -> dict[str, object]:
        """Isolate a function on the word of an operator."""
        (instance_id,) = text_fields(body, "instance_id")
        assert self._functions
        self._functions.isolate(self._function(instance_id).instance_id, name)
        return {"instance_id": instance_id, "isolated": True}

    def _function_release(self, name: str, body: dict) -> dict[str, object]:
        """End an isolation on the word of an operator."""
        (instance_id,) = text_fields(body, "instance_id")
        assert self._functions
        self._functions.release(self._function(instance_id).instance_id, name)
        return {"instance_id": instance_id, "isolated": False}

    # --- Incidents ------------------------------------------------------------------------

    def _incidents(self, name: str, body: dict) -> dict[str, object]:
        """Show the open incidents to a person."""
        text_fields(body)
        assert self._desk
        return {"incidents": [
            {
                "incident_id": item.incident_id, "subject": item.subject,
                "subject_type": item.subject_type.value, "priority": item.priority.value,
                "signs": sorted({signal.kind.value for signal in item.signals}),
                "proposal": item.proposal.action.value, "reason": item.proposal.reason,
            }
            for item in self._desk.incidents.incidents()
        ]}

    def _decide(self, name: str, body: dict) -> dict[str, object]:
        """Carry out what a person decided about an incident."""
        incident_id, action, grant = text_fields(body, "incident_id", "action", "grant")
        assert self._desk
        with _refusal():
            try:
                incident = self._desk.decide(incident_id, _choice(Action, action), grant, name)
            except KeyError:
                raise ValueError("no open incident with this name") from None
        return {"subject": incident.subject, "action": action}


@contextlib.contextmanager
def _refusal():
    """Turn a refusal into a ValueError. An error of a file has a number and stays as it is."""
    try:
        yield
    except PermissionError as error:
        if error.errno is not None:
            raise
        raise ValueError(str(error)) from None


def _decision(decision: GateDecision) -> dict[str, object]:
    """Return what the translator may learn: never the exact reason of a refusal."""
    outcome, reference = decision.for_agent()
    try:
        json.dumps(decision.result, allow_nan=False)
    except (TypeError, ValueError) as error:
        raise OSError("the core gave an answer that cannot be sent") from error
    return {"outcome": outcome, "reference": reference, "result": decision.result}


def _choice(kind: Any, value: object) -> Any:
    """Return a member of an enumeration by its value."""
    try:
        return kind(value)
    except ValueError:
        raise ValueError(f"expected one of: {', '.join(item.value for item in kind)}") from None


def _fields(body: dict, *names: str) -> list[Any]:
    """Return the named values. Missing and extra fields are refused."""
    if set(body) != set(names):
        raise ValueError(f"expected: {', '.join(names)}")
    return [body[name] for name in names]


def text_fields(body: dict, *names: str) -> list[str]:
    """Return the named text values. Missing and extra fields are refused."""
    if set(body) != set(names) or not all(isinstance(body[n], str) for n in names):
        raise ValueError(f"expected text for: {', '.join(names) or 'nothing'}")
    return [body[name] for name in names]
