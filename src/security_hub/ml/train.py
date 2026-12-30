#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Train the telemetry baseline from JSONL input.

The command ``security-hub-train-baseline``. The telemetry must come from normal operation:
an attack in the training data would become part of what is normal.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from security_hub.files import command, parse_json
from security_hub.ml.detector import RobustBaselineDetector
from security_hub.ml.features import extract_features


def read_records(path: str | Path) -> list[tuple[int, dict, dict[str, float]]]:
    """Return the line number, full record, and validated metrics of each event."""
    records: list[tuple[int, dict, dict[str, float]]] = []
    with Path(path).open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            try:
                record = parse_json(line)
                metrics = extract_features(record["metrics"])
            except (KeyError, TypeError, ValueError) as error:
                raise ValueError(f"{path}:{line_number}: {error}") from error
            records.append((line_number, record, metrics))
    return records


def load_jsonl(path: str | Path) -> list[dict[str, float]]:
    """Return the metrics of every row in a telemetry file."""
    return [metrics for _, _, metrics in read_records(path)]


@command
def main() -> None:
    """Train a baseline from normal telemetry and save it."""
    parser = argparse.ArgumentParser(
        description="Train a robust anomaly baseline from authorized, benign telemetry JSONL."
    )
    parser.add_argument("input", help="JSONL records with a metrics object")
    parser.add_argument("output", help="destination JSON model artifact")
    parser.add_argument("--threshold", type=float, default=3.5)
    parser.add_argument("--model-version", default="robust-baseline-v1")
    args = parser.parse_args()
    model = RobustBaselineDetector.fit(
        load_jsonl(args.input),
        threshold=args.threshold,
        model_version=args.model_version,
    )
    model.save(args.output)
    print(
        f"trained {model.model_version} from {model.training_rows} rows "
        f"and saved {args.output}"
    )


if __name__ == "__main__":
    main()
