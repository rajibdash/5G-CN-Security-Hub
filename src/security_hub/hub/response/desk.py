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
from dataclasses import replace
from datetime import datetime
from typing import Protocol

from security_hub.agents.identity.governance import GovernanceAgent
from security_hub.agents.identity.grants import GrantAuthority
from security_hub.agents.analysis.incidents import Action, Incident, IncidentAgent, SubjectType
from security_hub.checks import is_name
from security_hub.hub.audit.audit_log import AuditLog, LogPlace
from security_hub.hub.network_functions.sba_proxy import SignalingReport
from security_hub.hub.response.signals import SignalingSigns, from_audit_record
from security_hub.models import DecisionOutcome

AUDIENCE = "incident-desk"
_VERSION = "lab-incident-desk-v1"
_DECISION = "incident_decision"


class Devices(Protocol):
    """What the desk needs from ``QuarantineController``."""

    def block(self, device_id: str, operator: str) -> None:
        """Block a device in the name of this person."""
        ...


class Functions(Protocol):
    """What the desk needs from ``NfTrustController``."""

    def isolate(self, instance_id: str, operator: str) -> None:
        """Isolate a function in the name of this person."""
        ...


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
        device_of: Callable[[str], str] = str,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if isinstance(operators, str) or not operators or not all(map(is_name, operators)):
            raise ValueError("operators must be a list of names")
        self.incidents = incidents
        self._grants, self._governance, self._audit = grants, governance, audit
        self._operators = frozenset(operators)
        self._devices, self._functions = devices, functions
        self._signs, self._clock = signs or SignalingSigns(), clock
        self._device_of, self._place = device_of, LogPlace()
        self._lock, self._reading = threading.Lock(), threading.Lock()

    def take_reports(self, reports: Iterable[SignalingReport]) -> None:
        """Take the reports of one finished window of the proxy."""
        now = self._clock()
        for report in reports:
            for signal in self._signs.read(report, now):
                self.incidents.add(signal)

    def take_audit_records(self) -> int:
        """Read the records that are new since the last call; return their number.

        This verifies the new records on the way, so a change in them is noticed here too.
        One call reads a limited number, so after a restart it takes several.
        """
        with self._reading:
            records, place = self._audit.read_on(self._place)
            for record in records:
                signal = from_audit_record(record)
                if signal:
                    # A call names the subscriber, everything else names the device
                    name = self._device_of(signal.subject)
                    self.incidents.add(replace(signal, subject=name))
                elif record["event"] == _DECISION and record["outcome"] != "deny":
                    self._close_decided(record)
            self._place = place
            return len(records)

    def _close_decided(self, record: dict[str, object]) -> None:
        """Close an incident that a person decided before a restart, or on another Hub.

        Signs that came after the decision keep it open.
        """
        decided_at = datetime.fromisoformat(str(record["recorded_at"])).timestamp()
        for incident in self.incidents.incidents():
            if incident.subject == record["target"] and all(
                signal.at <= decided_at for signal in incident.signals
            ):
                self.incidents.close(incident.incident_id)

    def decide(
        self, incident_id: str, action: Action, grant: str, caller: str | None = None
    ) -> Incident:
        """Carry out what a person decided, and close the incident.

        The grant must allow ``incident.<action>`` for the subject of the incident. If the
        action or its record fails, the incident stays open and can be decided again.
        ``caller`` is the proven name of who sent the grant, if it came over a network. It
        must be the person in the grant, so that nobody can use the grant of another one.
        """
        principal = self._grants.verify(grant, AUDIENCE)
        with self._lock:  # Two people cannot decide the same incident
            incident = self.incidents.get(incident_id)
            answer = self._governance.authorize(
                principal, f"incident.{Action(action).value}", incident.subject
            )
            reason = answer.reason
            wrong = ""
            if principal.identity not in self._operators:
                wrong = "not_an_operator"
            elif caller is not None and caller != principal.identity:
                wrong = "grant_of_another_person"
            reason = wrong or reason
            if answer.outcome is DecisionOutcome.DENY or wrong:
                self._record(principal.identity, incident, "deny", f"{action.value}:{reason}")
                raise PermissionError(reason)
            self._act(incident, action, principal.identity)
            self._record(principal.identity, incident, action.value, incident.incident_id)
            self.incidents.close(incident_id)
            return incident

    def _act(self, incident: Incident, action: Action, operator: str) -> None:
        """Call the control that the action needs. The control writes its own record too."""
        kind = incident.subject_type
        if action is Action.BLOCK_DEVICE and kind is SubjectType.DEVICE and self._devices:
            self._devices.block(incident.subject, operator)
        elif (
            action is Action.ISOLATE_FUNCTION and kind is SubjectType.NETWORK_FUNCTION
            and self._functions
        ):
            self._functions.isolate(incident.subject, operator)
        elif action is not Action.DISMISS:
            raise ValueError(f"{action.value} is not possible for {incident.subject}")

    def _record(self, operator: str, incident: Incident, outcome: str, reason: str) -> None:
        """Write who decided what about whom."""
        self._audit.append(
            event=_DECISION, subject=operator, target=incident.subject,
            outcome=outcome, reason=reason, policy_version=_VERSION,
        )
