#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Score telemetry JSONL with a trained baseline; advisory output only.

The command ``security-hub-score-telemetry``. It reads events, prints a score for each, and
changes nothing. It needs a model from ``train.py``.
"""

from __future__ import annotations

import argparse
import json
import sys

from security_hub.checks import is_name
from security_hub.files import command
from security_hub.ml.detector import RobustBaselineDetector
from security_hub.ml.train import is_outdated, read_records


@command
def main() -> None:
    """Score each telemetry event and print one JSON line for it."""
    parser = argparse.ArgumentParser(
        description="Score telemetry JSONL with a trained baseline. Advisory only."
    )
    parser.add_argument("model", help="JSON model from security-hub-train-baseline")
    parser.add_argument("input", help="JSONL records with a metrics object")
    args = parser.parse_args()
    model = RobustBaselineDetector.load(args.model)
    records = read_records(args.input)
    if not records:
        raise ValueError(f"{args.input}: contains no events")
    for line_number, record, sample in records:
        result = model.score(sample.metrics, sample.when)
        print(
            json.dumps(
                {
                    "event_id": (
                        record["event_id"]
                        if is_name(record.get("event_id"))
                        else f"line-{line_number}"
                    ),
                    "anomaly": result.anomaly,
                    "score": round(result.score, 3),
                    "threshold": result.threshold,
                    "top_metric": model.top_metric(sample.metrics, sample.when),
                    "model_version": result.model_version,
                    "executable": False,
                },
                sort_keys=True,
            )
        )
    # A handful of events proves nothing
    if len(records) >= 100 and model.validation and is_outdated(model, [sample for _, _, sample in records]):
        print(
            "warning: far more alarms than in the test of this model; look for an attack or a "
            "change in the network",
            file=sys.stderr,
        )


if __name__ == "__main__":
    main()
