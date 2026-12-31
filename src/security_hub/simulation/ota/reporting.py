"""
Author: Rajib Dash
Description: Local report persistence and sanitized event export.

A complete report stays on this computer. What leaves it, through ``HubEventSink``, contains
totals only: no keys, no packets, and no flipped positions.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Protocol

from .outcomes import ExperimentReport, validate_run_id


class HubEventSink(Protocol):
    """A place that simulation events can be sent to."""

    def publish(self, event: dict[str, object], *, event_id: str) -> None:
        """Store an event once, also if it is sent again with the same id."""
        ...


class LocalJsonlSink:
    """A lab-only deduplicating file sink, for use without a Hub. See ``HubEventSink``."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def publish(self, event: dict[str, object], *, event_id: str) -> None:
        """Append an event unless the file already contains its id."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line and json.loads(line).get("event_id") == event_id:
                    return
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, sort_keys=True) + "\n")


def sanitized_hub_event(report: ExperimentReport) -> dict[str, object]:
    """Build the event for export: totals and rates only, without keys, packet contents,
    or flipped positions. Its id depends on the content, so a repeat is recognized.
    """
    digest = hashlib.sha256(
        json.dumps(
            report.to_mapping(include_positions=False),
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    metrics = report.metrics
    return {
        "event_type": "lab.ota_simulation.completed.v1",
        "event_id": f"ota-{digest[:32]}",
        "run_id": report.run_id,
        "scenario_id": report.scenario_id,
        "environment": "simulation",
        "tier": report.tier,
        "source_workload_identity": report.source_workload_identity,
        "completed_at": report.completed_at,
        "protection_profile": (
            report.records[0].protection if report.records else "not_exercised"
        ),
        "config_hash": report.config_hash,
        "build_hash": report.build_hash,
        "counts": {
            "submitted_packets": metrics["submitted_packets"],
            "actually_injected_packets": metrics["actually_injected_packets"],
            "application_accepted_packets": metrics["application_accepted_packets"],
            "accepted_modified_packets": metrics["accepted_modified_packets"],
            "dispositions": metrics["disposition_counts"],
        },
        "denominators": {
            "accepted_mutation_rate": metrics["actually_injected_packets"],
            "delivery_rate": metrics["submitted_packets"],
            "conditional_mutation_rate": metrics["accepted_injected_packets"],
        },
        "rates": metrics["rates"],
        "uncertainty": metrics["uncertainty"],
        "instrumentation_coverage": metrics["instrumentation"],
        "restricted_report_ref": report.run_id,
    }


def persist_report(report: ExperimentReport, output_dir: str | Path) -> Path:
    """Save a finished run as ``<run_id>.json``."""
    return _write_record(report.run_id, report.to_mapping(), output_dir)


def persist_failure(
    failure_record: dict[str, object], output_dir: str | Path
) -> Path:
    """Keep the record of a failed or cancelled run next to the completed ones."""
    if failure_record.get("state") not in {"FAILED", "CANCELLED"}:
        raise ValueError("only failed or cancelled runs have a failure record")
    return _write_record(str(failure_record["run_id"]), failure_record, output_dir)


def _write_record(
    run_id: str, record: dict[str, object], output_dir: str | Path
) -> Path:
    """Write to a temporary file first, so that no half-written report is left behind.

    An existing report with other content is never replaced.
    """
    validate_run_id(run_id)
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / f"{run_id}.json"
    content = json.dumps(record, sort_keys=True, indent=2) + "\n"
    temporary = directory / f"{run_id}.json.tmp"
    # Exclusive creation: of two processes with one run id, only one continues
    with temporary.open("x", encoding="utf-8") as stream:
        try:
            if (
                destination.exists()
                and destination.read_text(encoding="utf-8") != content
            ):
                raise FileExistsError(f"{destination} already holds another run")
            stream.write(content)
        except BaseException:
            stream.close()
            temporary.unlink()
            raise
    temporary.replace(destination)
    return destination


def persist_and_export(
    report: ExperimentReport,
    output_dir: str | Path,
    sink: HubEventSink,
    *,
    attempts: int = 3,
) -> dict[str, object]:
    """Save the report, then send its event and retry if that fails.

    A failed export is noted in the report and does not lose the run.
    """
    if attempts <= 0 or attempts > 10:
        raise ValueError("export attempts must be in 1..10")
    report_path = persist_report(report, output_dir)
    event = sanitized_hub_event(report)
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            sink.publish(event, event_id=str(event["event_id"]))
            return {
                "state": "published",
                "report_path": str(report_path),
                "event_id": event["event_id"],
                "attempts": attempt,
            }
        except Exception as error:
            last_error = error
    failure = {
        "state": "export_failed",
        "report_path": str(report_path),
        "event_id": event["event_id"],
        "error_type": type(last_error).__name__ if last_error else "unknown",
        "message": str(last_error) if last_error else "export failed",
        "attempts": attempts,
    }
    envelope = report.to_mapping()
    envelope["export"] = failure
    report_path.write_text(
        json.dumps(envelope, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return failure
