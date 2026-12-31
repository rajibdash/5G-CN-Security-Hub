#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Turn reports of the proxy and records of the audit log into signs.

A sign needs an honest source. The Hub loses trust in a device because the monitor of the
telemetry said so. That sign therefore counts as telemetry, not as a second opinion.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from security_hub.agents.analysis.incidents import Signal, SignalKind, Source, SubjectType
from security_hub.hub.network_functions.sba_proxy import SignalingReport
from security_hub.ml.slow_attempts import SlowAttemptDetector

_REASONS = {
    "refusals": SignalKind.FORBIDDEN_REQUESTS,
    "request_rate": SignalKind.REQUEST_RATE,
    "unknown_operation": SignalKind.NEW_OPERATION,
    "no_baseline": SignalKind.NEW_OPERATION,
}


class SignalingSigns:
    """Read the windows of the proxy, also over a long time.

    Give one detector for each NF type, because each type makes a different number of
    mistakes. A type without a detector is only judged window by window.
    """

    def __init__(self, slow: Mapping[str, SlowAttemptDetector] | None = None) -> None:
        self._slow = dict(slow or {})

    def read(self, report: SignalingReport, at: float) -> list[Signal]:
        """Return the signs in the window of one function that ended at this time."""
        name = report.nf.instance_id
        kinds = {_REASONS[reason]: reason for reason in report.reasons}
        detector = self._slow.get(report.nf.nf_type)
        # Every window counts for the slow detector, also one with a sign of its own
        if detector and detector.observe(name, report.refusals):
            kinds[SignalKind.SLOW_ATTEMPTS] = "refusals over many windows"
        return [
            Signal(
                f"signaling:{name}:{at}:{kind.value}", at, Source.SIGNALING, kind,
                SubjectType.NETWORK_FUNCTION, name,
                f"{detail}, {report.refusals} refused in this window",
            )
            for kind, detail in kinds.items()
        ]


def from_audit_record(record: Mapping[str, Any]) -> Signal | None:
    """Return the sign in one record about a device, if there is one.

    Normal steps give none: a new device, a restart of the Hub, or a word of an operator.
    """
    event, reason = record["event"], record["reason"]
    if record["outcome"] == "allow" or reason.startswith("operator:"):
        return None
    if event == "ps_domain_connect":
        source, kind = Source.HUB, SignalKind.REFUSED_CONNECTION
    elif event == "ai_action_misuse":
        source, kind = Source.HUB, SignalKind.AI_MISUSE
    elif event == "voice_misuse" or (
        event == "voice_call" and reason == "number_of_another_subscriber"
    ):
        if record["subject"] == "unknown":
            return None  # Nobody can be named for it
        source, kind = Source.HUB, SignalKind.VOICE_MISUSE
    elif event in ("evidence_evaluated", "request_refused"):
        if reason in ("blocked_in_the_audit_log", "slice_change_failed"):
            return None  # The Hub or the core failed here, not the device
        source, kind = Source.HUB, SignalKind.REFUSED_EVIDENCE
    elif event == "returned" and reason.startswith(("trust_", "risk_")) or (
        event == "production_recheck" and record["outcome"] == "deny"
    ):
        source, kind = Source.TELEMETRY, SignalKind.LOST_TRUST
    else:
        return None
    return Signal(
        f"audit:{record['sequence']}", datetime.fromisoformat(record["recorded_at"]).timestamp(),
        source, kind, SubjectType.DEVICE,
        record["subject"].split("/")[0],  # An agent is named "device/agent" or "site/agent"
        reason,
    )
