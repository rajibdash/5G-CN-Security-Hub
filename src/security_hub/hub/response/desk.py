#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Let a person decide about an incident, and carry the decision out.

This is the only way from a warning of an agent to a change. Three things keep an agent from
using it: the operator's list of people, a short-lived grant for exactly this action and this
subject, and the audit log. The person may also decide against the proposal.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Collection, Iterable
from typing import Protocol

from security_hub.agents.governance import GovernanceAgent
from security_hub.agents.grants import GrantAuthority
from security_hub.agents.incidents import Action, Incident, IncidentAgent, SubjectType
from security_hub.checks import is_name
from security_hub.hub.audit.audit_log import AuditLog
from security_hub.hub.network_functions.sba_proxy import SignalingReport
from security_hub.hub.response.signals import SignalingSigns, from_audit_record
from security_hub.models import DecisionOutcome

AUDIENCE = "incident-desk"
_VERSION = "lab-incident-desk-v1"


class Devices(Protocol):
    """What the desk needs from ``QuarantineController``."""

    def block(self, device_id: str, operator: str) -> None: ...


class Functions(Protocol):
    """What the desk needs from ``NfTrustController``."""

    def isolate(self, instance_id: str, operator: str) -> None: ...


class IncidentDesk:
    """Feed the incident agent from the Hub, and take the decisions of people.

    ``operators`` lists the identities that may decide. The name in a grant must be on it,
    so a grant that was issued to an agent by mistake is not enough.
    """

    def __init__(
        self,
        incidents: IncidentAgent,
        grants: GrantAuthority,
        governance: GovernanceAgent,
        audit: AuditLog,
        operators: Collection[str],
        *,
        devices: Devices | None = None,
        functions: Functions | None = None,
        signs: SignalingSigns | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if isinstance(operators, str) or not operators or not all(map(is_name, operators)):
            raise ValueError("operators must be a list of names")
        self.incidents = incidents
        self._grants, self._governance, self._audit = grants, governance, audit
        self._operators = frozenset(operators)
        self._devices, self._functions = devices, functions
        self._signs, self._clock = signs or SignalingSigns(), clock
        self._last_record = 0
        self._lock, self._reading = threading.Lock(), threading.Lock()

    def take_reports(self, reports: Iterable[SignalingReport]) -> None:
        """Take the reports of one finished window of the proxy."""
        now = self._clock()
        for report in reports:
            for signal in self._signs.read(report, now):
                self.incidents.add(signal)

    def take_audit_records(self) -> int:
        """Read the records that are new since the last call; return their number.

        This verifies the log on the way, so a changed log is noticed here too.
        """
        with self._reading:
            new = 0
            for record in self._audit.records():
                if record["sequence"] <= self._last_record:
                    continue
                signal = from_audit_record(record)
                if signal:
                    self.incidents.add(signal)
                self._last_record = record["sequence"]
                new += 1
            return new

    def decide(self, incident_id: str, action: Action, grant: str) -> Incident:
        """Carry out what a person decided, and close the incident.

        The grant must allow ``incident.<action>`` for the subject of the incident. If the
        action or its record fails, the incident stays open and can be decided again.
        """
        principal = self._grants.verify(grant, AUDIENCE)
        with self._lock:  # Two people cannot decide the same incident
            incident = self.incidents.get(incident_id)
            answer = self._governance.authorize(
                principal, f"incident.{Action(action).value}", incident.subject
            )
            reason = answer.reason
            if principal.identity not in self._operators:
                reason = "not_an_operator"
            if answer.outcome is DecisionOutcome.DENY or reason == "not_an_operator":
                self._record(principal.identity, incident, "deny", f"{action.value}:{reason}")
                raise PermissionError(reason)
            self._act(incident, action, principal.identity)
            self._record(principal.identity, incident, action.value, incident.incident_id)
            self.incidents.close(incident_id)
            return incident

    def _act(self, incident: Incident, action: Action, operator: str) -> None:
        """Call the control that the action needs. The control writes its own record too."""
        device = incident.subject_type is SubjectType.DEVICE
        if action is Action.BLOCK_DEVICE and device and self._devices:
            self._devices.block(incident.subject, operator)
        elif action is Action.ISOLATE_FUNCTION and not device and self._functions:
            self._functions.isolate(incident.subject, operator)
        elif action is not Action.DISMISS:
            raise ValueError(f"{action.value} is not possible for {incident.subject}")

    def _record(self, operator: str, incident: Incident, outcome: str, reason: str) -> None:
        """Write who decided what about whom."""
        self._audit.append(
            event="incident_decision", subject=operator, target=incident.subject,
            outcome=outcome, reason=reason, policy_version=_VERSION,
        )
