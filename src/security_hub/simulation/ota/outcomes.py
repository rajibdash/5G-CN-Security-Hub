"""
Author: Rajib Dash
Description: Packet dispositions, outcome ledger, and report metrics.

Counting is where an experiment most easily goes wrong. The ledger forces every packet to have
exactly one result, and a packet without a clear result is never counted as blocked. The
report contains hashes of the settings and of the code that produced it.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

from .adapters import ReceiveResult
from .packets import PacketFixture


DISPOSITIONS = (
    "accepted_unchanged",
    "accepted_modified",
    "pdcp_integrity_reject",
    "pdcp_state_reject",
    "transport_reject",
    "application_auth_reject",
    "application_schema_reject",
    "delivery_timeout",
    "unresolved",
)


@lru_cache(maxsize=1)
def build_hash() -> str:
    """Identify the installed code, so a report can be traced to what produced it."""
    package = Path(__file__).resolve().parents[2]
    digest = hashlib.sha256()
    for path in sorted(package.rglob("*.py")):
        digest.update(path.relative_to(package).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def validate_run_id(run_id: str) -> str:
    """Run identifiers become file names, so they must not contain path parts."""
    if not isinstance(run_id, str) or not re.fullmatch(
        r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9_-])?", run_id
    ):
        raise ValueError(
            "run_id must be 1-128 letters, digits, dots, underscores, or hyphens, "
            "start with a letter or digit, and not end with a dot"
        )
    if re.fullmatch(r"(?i)(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?", run_id):
        raise ValueError("run_id must be a name that Windows does not reserve")
    return run_id


@dataclass(frozen=True)
class OutcomeRecord:
    """The final result of one packet."""

    schema_version: int
    run_id: str
    scenario_id: str
    packet_id: int
    group: str
    injection_applied: bool
    requested_flips: int
    actual_flips: int
    mode: str
    protection: str
    final_disposition: str
    target_field_changed: bool
    latency_ms: float
    attempt_count: int
    evidence_ref: str
    mutation_positions: tuple[int, ...]

    def to_mapping(self, *, include_positions: bool = True) -> dict[str, Any]:
        """Return plain data. Leave out the flipped positions for anything exported."""
        value = {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "scenario_id": self.scenario_id,
            "packet_id": self.packet_id,
            "group": self.group,
            "injection_applied": self.injection_applied,
            "requested_flips": self.requested_flips,
            "actual_flips": self.actual_flips,
            "mode": self.mode,
            "protection": self.protection,
            "final_disposition": self.final_disposition,
            "target_field_changed": self.target_field_changed,
            "latency_ms": self.latency_ms,
            "attempt_count": self.attempt_count,
            "evidence_ref": self.evidence_ref,
        }
        if include_positions:
            value["mutation_positions"] = list(self.mutation_positions)
        return value


@dataclass(frozen=True)
class _Pending:
    """A packet that was sent and has no result yet."""

    fixture: PacketFixture
    positions: tuple[int, ...]
    target_fields: tuple[str, ...]
    actual_flips: int


class OutcomeLedger:
    """Give every packet exactly one final result, so that none is lost or counted
    twice.
    """

    def __init__(self, run_id: str, scenario_id: str) -> None:
        if not run_id.strip() or not scenario_id.strip():
            raise ValueError("run and scenario identifiers must be non-empty")
        self.run_id = run_id
        self.scenario_id = scenario_id
        self._pending: dict[int, _Pending] = {}
        self._records: dict[int, OutcomeRecord] = {}

    def begin(
        self,
        fixture: PacketFixture,
        positions: tuple[int, ...],
        target_fields: tuple[str, ...],
        actual_flips: int,
    ) -> None:
        """Note a packet before it is sent."""
        if fixture.packet_id in self._pending or fixture.packet_id in self._records:
            raise ValueError("packet identifier already exists in the ledger")
        self._pending[fixture.packet_id] = _Pending(
            fixture, tuple(positions), tuple(target_fields), actual_flips
        )

    def finalize(
        self,
        packet_id: int,
        received: ReceiveResult,
        *,
        mode: str,
        protection: str,
    ) -> OutcomeRecord:
        """Record what the receiver did with a packet that was sent."""
        pending = self._pending.pop(packet_id, None)
        if pending is None:
            raise ValueError("packet is not pending in the ledger")
        disposition, target_changed = self._classify(pending, received)
        record = OutcomeRecord(
            schema_version=1,
            run_id=self.run_id,
            scenario_id=self.scenario_id,
            packet_id=packet_id,
            group="attacked" if pending.positions else "control",
            injection_applied=bool(pending.positions),
            requested_flips=len(pending.positions),
            actual_flips=pending.actual_flips,
            mode=mode,
            protection=protection,
            final_disposition=disposition,
            target_field_changed=target_changed,
            latency_ms=received.latency_ms,
            attempt_count=received.attempt_count,
            evidence_ref=received.evidence_ref,
            mutation_positions=pending.positions,
        )
        self._records[packet_id] = record
        return record

    def mark_unresolved(
        self,
        packet_id: int,
        evidence_ref: str,
        *,
        mode: str,
        protection: str,
    ) -> OutcomeRecord:
        """Record a packet whose result is unknown. It is never counted as blocked."""
        return self.finalize(
            packet_id,
            ReceiveResult(None, "unresolved", evidence_ref),
            mode=mode,
            protection=protection,
        )

    @property
    def pending_count(self) -> int:
        """The number of packets that still have no result."""
        return len(self._pending)

    @property
    def records(self) -> tuple[OutcomeRecord, ...]:
        """All results in the order of their packet numbers."""
        return tuple(self._records[index] for index in sorted(self._records))

    def _classify(
        self, pending: _Pending, received: ReceiveResult
    ) -> tuple[str, bool]:
        """Compare the delivered packet with the original.

        "Accepted and modified" means that the attack worked.
        """
        if received.final_stage == "application_accepted":
            if received.delivered_payload is None:
                return "unresolved", False
            unchanged = received.delivered_payload == pending.fixture.sdu
            disposition = "accepted_unchanged" if unchanged else "accepted_modified"
            target_changed = (
                disposition == "accepted_modified"
                and _target_changed(
                    pending.fixture.sdu,
                    received.delivered_payload,
                    pending.fixture.layout.fields,
                    pending.target_fields,
                )
            )
            return disposition, target_changed
        if received.final_stage in {
            "pdcp_integrity_reject",
            "pdcp_state_reject",
            "transport_reject",
            "application_auth_reject",
            "application_schema_reject",
            "delivery_timeout",
        }:
            return received.final_stage, False
        return "unresolved", False


@dataclass(frozen=True)
class ExperimentReport:
    """The complete result of one run, with hashes of its settings and code."""

    schema_version: int
    run_id: str
    scenario_id: str
    state: str
    tier: str
    completed_at: str
    config_hash: str
    build_hash: str
    source_workload_identity: str
    baseline: dict[str, Any]
    records: tuple[OutcomeRecord, ...]
    metrics: dict[str, Any]

    @classmethod
    def completed(
        cls,
        *,
        run_id: str,
        scenario_id: str,
        tier: str,
        config_hash: str,
        baseline: dict[str, Any],
        records: tuple[OutcomeRecord, ...],
    ) -> ExperimentReport:
        """Calculate the metrics and build the report of a finished run."""
        metrics = calculate_metrics(records)
        return cls(
            schema_version=1,
            run_id=run_id,
            scenario_id=scenario_id,
            state="COMPLETED",
            tier=tier,
            completed_at=datetime.now(timezone.utc).isoformat(),
            config_hash=config_hash,
            build_hash=build_hash(),
            source_workload_identity="security-hub.packet-model",
            baseline=baseline,
            records=records,
            metrics=metrics,
        )

    def to_mapping(self, *, include_positions: bool = True) -> dict[str, Any]:
        """Return the report as plain data."""
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "scenario_id": self.scenario_id,
            "state": self.state,
            "tier": self.tier,
            "completed_at": self.completed_at,
            "config_hash": self.config_hash,
            "build_hash": self.build_hash,
            "source_workload_identity": self.source_workload_identity,
            "baseline": dict(self.baseline),
            "records": [
                record.to_mapping(include_positions=include_positions)
                for record in self.records
            ],
            "metrics": self.metrics,
        }


def calculate_metrics(records: tuple[OutcomeRecord, ...]) -> dict[str, Any]:
    """Summarize all results.

    Attack rates count only packets in which bits were really flipped. A rate without
    any cases is ``None``, not zero.
    """
    submitted = len(records)
    counts = {
        disposition: sum(record.final_disposition == disposition for record in records)
        for disposition in DISPOSITIONS
    }
    injected = [record for record in records if record.injection_applied]
    controls = [record for record in records if not record.injection_applied]
    accepted = [
        record
        for record in records
        if record.final_disposition in {"accepted_unchanged", "accepted_modified"}
    ]
    accepted_injected = [
        record
        for record in injected
        if record.final_disposition in {"accepted_unchanged", "accepted_modified"}
    ]
    accepted_modified = [
        record
        for record in injected
        if record.final_disposition == "accepted_modified"
    ]
    targeted = [
        record for record in accepted_injected if record.target_field_changed
    ]
    # The denominator of every attack rate
    mutated = [record for record in injected if record.actual_flips > 0]

    accepted_rate = _rate(counts["accepted_modified"], len(mutated))
    target_rate = _rate(len(targeted), len(mutated))
    delivery_rate = _rate(len(accepted), submitted)
    conditional_rate = _rate(len(accepted_modified), len(accepted_injected))
    interval = (
        wilson_interval(len(accepted_modified), len(mutated))
        if mutated
        else None
    )
    latencies = [
        record.latency_ms
        for record in accepted
        if math.isfinite(record.latency_ms) and record.latency_ms >= 0
    ]

    return {
        "submitted_packets": submitted,
        "actually_injected_packets": len(mutated),
        "application_accepted_packets": len(accepted),
        "accepted_injected_packets": len(accepted_injected),
        "accepted_modified_packets": len(accepted_modified),
        "target_changed_packets": len(targeted),
        "attempts": sum(record.attempt_count for record in records),
        "disposition_counts": counts,
        "rates": {
            "accepted_mutation_rate": accepted_rate,
            "conditional_mutation_rate": conditional_rate,
            "delivery_rate": delivery_rate,
            "targeted_mutation_rate": target_rate,
            **{
                f"{name}_rate": _rate(count, submitted)
                for name, count in counts.items()
            },
        },
        "groups": {
            "attacked": _group_metrics(injected),
            "control": _group_metrics(controls),
        },
        "uncertainty": {
            "accepted_mutation_rate_95_wilson": list(interval) if interval else None,
            "zero_success_accepted_mutation_upper_95": (
                3.0 / len(mutated)  # Rule of three: upper limit when none succeeded
                if mutated and not accepted_modified
                else None
            ),
        },
        "latency_ms": {
            "p50": _percentile(latencies, 0.50),
            "p95": _percentile(latencies, 0.95),
            "p99": _percentile(latencies, 0.99),
            "censored_timeout_count": counts["delivery_timeout"],
        },
        "instrumentation": {
            "packet_disposition_coverage": (
                None if submitted == 0 else 1.0 - counts["unresolved"] / submitted
            ),
            "first_attempt_bler": None,
            "ber": None,
        },
        "publication_gates": {
            "minimum_packet_count": submitted >= 5_000,
            "no_unresolved_packets": counts["unresolved"] == 0,
        },
    }


def wilson_interval(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Return the 95% confidence interval of a rate.

    The Wilson method also works when the rate is close to 0 or 1.
    """
    if successes < 0 or total <= 0 or successes > total:
        raise ValueError("invalid Wilson interval counts")
    proportion = successes / total
    denominator = 1 + z * z / total
    center = (proportion + z * z / (2 * total)) / denominator
    margin = (
        z
        * math.sqrt(
            proportion * (1 - proportion) / total
            + z * z / (4 * total * total)
        )
        / denominator
    )
    return max(0.0, center - margin), min(1.0, center + margin)


def _group_metrics(records: list[OutcomeRecord]) -> dict[str, Any]:
    """Summarize delivery for attacked or untouched packets."""
    submitted = len(records)
    accepted = sum(
        record.final_disposition in {"accepted_unchanged", "accepted_modified"}
        for record in records
    )
    return {
        "submitted_packets": submitted,
        "application_accepted_packets": accepted,
        "delivery_rate": _rate(accepted, submitted),
    }


def _target_changed(
    expected: bytes,
    received: bytes,
    fields: Mapping[str, tuple[int, int]],
    target_fields: tuple[str, ...],
) -> bool:
    """Return whether a value that the attack aimed at differs from the original."""
    if not target_fields:
        return False
    return any(
        expected[offset : offset + length] != received[offset : offset + length]
        for field in target_fields
        for offset, length in (fields[field],)
    )


def _rate(numerator: int, denominator: int) -> float | None:
    """Divide, or return ``None`` when there is nothing to divide by."""
    return None if denominator == 0 else numerator / denominator


def _percentile(values: list[float], probability: float) -> float | None:
    """Return a percentile, with linear interpolation between two values."""
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction
