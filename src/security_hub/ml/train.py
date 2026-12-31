#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Train the telemetry baseline from JSONL input, and test it before it is used.

The command ``security-hub-train-baseline``. The steps:

1. Sort the telemetry by time and learn what is normal from the older half.
2. Take every second row of the newer half to set the alarm limit, so that normal events rarely
   exceed it. A fixed limit would fit some networks and not others.
3. Count the false alarms on the other rows, which no step has used. A model with too many is
   not saved.
4. Compare the result with the previous model, if there is one. Somebody who changes the traffic
   slowly could teach the model that an attack is normal. So a person has to accept a large
   change.

The telemetry must come from normal operation. The median tolerates some bad rows, and step 2
refuses a limit that normal traffic would not need. Neither finds a frequent attack that was
there all along. Only step 4 does, if the previous model was good.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from statistics import median

from security_hub.checks import is_number
from security_hub.files import command, parse_json
from security_hub.ml.detector import (
    LOAD,
    SLOTS,
    RobustBaselineDetector,
    Shape,
    slot,
    spread_of,
)
from security_hub.ml.features import FEATURE_NAMES, MINIMUM_SCALES, extract_features

FALSE_ALARMS = 0.01  # Share of normal events that may raise an alarm
ROWS_PER_SLOT = 4  # For a daily profile. Two weeks with a row every 20 minutes are enough
CURVE_POINTS = 12  # Each stands for an equal share of the rows
# Normal events need a limit of about 4 spreads. A few bad rows raise it, and then the model
# misses the attack that they came from. So no training may raise it further than this
HIGHEST_LIMIT = 5.5
LARGE_CHANGE = 3.0  # Spreads of the previous model
LESS_SENSITIVE = 1.5  # Times the smallest change that the previous model noticed


@dataclass(frozen=True)
class Sample:
    """The metrics of one event, and when it was measured if that is known."""

    metrics: dict[str, float]
    when: datetime | None = None


def read_records(path: str | Path) -> list[tuple[int, dict, Sample]]:
    """Return the line number, full record, and validated sample of each event."""
    records: list[tuple[int, dict, Sample]] = []
    with Path(path).open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            try:
                record = parse_json(line)
                metrics = extract_features(record["metrics"])
                when = None
                if "occurred_at" in record:
                    when = datetime.fromisoformat(record["occurred_at"].replace("Z", "+00:00"))
                    slot(when)  # Refuses a time without a time zone
            except (AttributeError, KeyError, TypeError, ValueError) as error:
                raise ValueError(f"{path}:{line_number}: {error}") from error
            records.append((line_number, record, Sample(metrics, when)))
    return records


def load_jsonl(path: str | Path) -> list[Sample]:
    """Return the sample of every row in a telemetry file."""
    return [sample for _, _, sample in read_records(path)]


def train_validated(
    samples: Sequence[Sample],
    *,
    false_alarms: float = FALSE_ALARMS,
    model_version: str = "robust-baseline-v2",
) -> RobustBaselineDetector:
    """Learn, set the limit, and test. Raise ValueError if the model is not good enough."""
    if not is_number(false_alarms) or not 0 < false_alarms <= 0.1:
        raise ValueError("false_alarms must be above 0 and at most 0.1")
    timed = [sample.when is not None for sample in samples]
    if any(timed) and not all(timed):
        raise ValueError("either all rows or none need a time")
    ordered = sorted(samples, key=lambda item: item.when.timestamp() if item.when else 0.0)
    half = len(ordered) // 2
    learning, calibration, test = ordered[:half], ordered[half::2], ordered[half + 1 :: 2]

    # With n normal scores, a new one exceeds the k-th smallest with probability
    # 1 - k / (n + 1), if all are of the same kind. This is the split conformal method
    rank = math.ceil((len(calibration) + 1) * (1 - false_alarms))
    if rank > len(calibration):
        needed = 4 * math.ceil(1 / false_alarms)
        raise ValueError(f"about {needed} rows are needed for this false alarm rate")

    model = _learn(learning, model_version)
    limit = sorted(max(model.distances(s.metrics, s.when).values()) for s in calibration)[rank - 1]
    if limit > HIGHEST_LIMIT:
        raise ValueError(
            "too many rows of the newer half are unusual; look for an attack or a change in "
            "the network before training again"
        )
    model.threshold = max(math.nextafter(limit, math.inf), 1.0)  # The limit itself is normal

    alarms = sum(model.score(s.metrics, s.when).anomaly for s in test)
    allowed = _most_likely_below(len(test), 2 * false_alarms)
    model.validation = {
        "rows_learning": len(learning),
        "rows_calibration": len(calibration),
        "rows_test": len(test),
        "false_alarms_wanted": false_alarms,
        "false_alarms_test": alarms / len(test),
        "daily_profile": model.shape is not None,
        # The smallest change that raises an alarm, if all else is normal
        "noticed_from": {
            name: round(model.threshold * model.scales[name], 4) for name in FEATURE_NAMES
        },
        "data_sha256": _fingerprint(ordered),
    }
    if alarms > allowed:
        raise ValueError(
            f"{alarms} false alarms in {len(test)} new normal rows, at most {allowed} allowed"
        )
    return model


def _learn(samples: Sequence[Sample], model_version: str) -> RobustBaselineDetector:
    """Learn the normal values, with a daily profile if every slot has enough rows."""
    rows = [sample.metrics for sample in samples]
    simple = RobustBaselineDetector.fit(rows, model_version=model_version)
    slots: list[list[float]] = [[] for _ in range(SLOTS)]
    for sample in samples:
        if sample.when is not None:
            slots[slot(sample.when)].append(sample.metrics[LOAD])
    if min(map(len, slots)) < ROWS_PER_SLOT:
        return simple

    hourly = tuple(median(values) for values in slots)
    middle = simple.centers[LOAD]
    loads = [row[LOAD] for row in rows]
    points, curves = _curves(rows)
    if len(points) < 2:
        return simple  # The load is always the same
    shape = Shape(hourly, points, curves, min(loads), max(loads))
    scales = {}
    # What the hour and the load explain is no spread any more
    rest = {LOAD: [s.metrics[LOAD] - hourly[slot(s.when)] for s in samples if s.when]}
    expected = [shape.at(load) for load in loads]
    for name in curves:
        rest[name] = [row[name] - normal[name] for row, normal in zip(rows, expected, strict=True)]
    for name, values in rest.items():
        scales[name] = max(spread_of(values)[1], MINIMUM_SCALES[name])
    centers = {LOAD: middle, **shape.at(middle)}
    return RobustBaselineDetector(
        centers, scales, simple.threshold, model_version, len(rows), shape
    )


def _curves(
    rows: Sequence[dict[str, float]]
) -> tuple[tuple[float, ...], dict[str, tuple[float, ...]]]:
    """Return some loads and the normal value of each metric there.

    The rows are sorted by load and cut into equal parts. The median of each part does not
    follow a few bad rows, and no formula for the shape of the curve is needed.
    """
    ordered = sorted(rows, key=lambda row: row[LOAD])
    size = len(ordered) / CURVE_POINTS
    parts = [
        ordered[round(n * size) : round((n + 1) * size)] for n in range(CURVE_POINTS)
    ]
    points: dict[float, list[dict[str, float]]] = {}
    for part in parts:  # Two parts with the same load become one point
        points.setdefault(median(row[LOAD] for row in part), []).extend(part)
    return tuple(points), {
        name: tuple(median(row[name] for row in part) for part in points.values())
        for name in FEATURE_NAMES
        if name != LOAD
    }


def _most_likely_below(count: int, share: float) -> int:
    """Return a number of alarms that chance exceeds in fewer than 1 of 1,000 tests."""
    # Binomial distribution, summed from zero. Logarithms avoid numbers that are too small
    total, successes = 0.0, -1
    while total < 0.999 and successes < count:
        successes += 1
        total += math.exp(
            math.lgamma(count + 1) - math.lgamma(successes + 1)
            - math.lgamma(count - successes + 1)
            + successes * math.log(share) + (count - successes) * math.log1p(-share)
        )
    return successes


def _fingerprint(samples: Sequence[Sample]) -> str:
    """Identify the training data, so that a model can be traced back to it."""
    digest = hashlib.sha256()
    for item in samples:
        when = item.when.timestamp() if item.when else None
        digest.update(json.dumps([when, item.metrics], sort_keys=True).encode())
    return digest.hexdigest()


def large_changes(
    previous: RobustBaselineDetector, new: RobustBaselineDetector
) -> tuple[str, ...]:
    """Name the metrics whose normal value has moved far, or that are judged less strictly."""
    if (previous.shape is None) != (new.shape is None):
        return ("daily_profile",)
    moved = {
        name: abs(new.centers[name] - previous.centers[name]) for name in FEATURE_NAMES
    }
    if previous.shape and new.shape:
        moved[LOAD] = max(
            abs(a - b) for a, b in zip(previous.shape.hourly, new.shape.hourly, strict=True)
        )
    return tuple(
        name
        for name in FEATURE_NAMES
        if moved[name] > LARGE_CHANGE * previous.scales[name]
        or new.threshold * new.scales[name]
        > LESS_SENSITIVE * previous.threshold * previous.scales[name]
    )


def is_outdated(model: RobustBaselineDetector, samples: Sequence[Sample]) -> bool:
    """Say whether recent events raise far more alarms than the model promised.

    An attack looks the same as a change in the network. So this asks for a person, and must
    not start a new training by itself.
    """
    wanted = model.validation.get("false_alarms_wanted")
    if not is_number(wanted) or not 0 < wanted <= 0.1:
        raise ValueError("the model has no validation result to compare with")
    alarms = sum(model.score(s.metrics, s.when).anomaly for s in samples)
    return alarms > _most_likely_below(len(samples), 2 * wanted)


@command
def main() -> None:
    """Train a baseline from normal telemetry, test it, and save it."""
    parser = argparse.ArgumentParser(
        description="Train a robust anomaly baseline from authorized, benign telemetry JSONL."
    )
    parser.add_argument("input", help="JSONL records with a metrics object")
    parser.add_argument("output", help="destination JSON model artifact")
    parser.add_argument(
        "--false-alarms", type=float, default=FALSE_ALARMS,
        help="share of normal events that may raise an alarm (default: %(default)s)",
    )
    parser.add_argument("--previous", help="model in use now; a large change is refused")
    parser.add_argument(
        "--accept-change", action="store_true", help="a person has checked the large change"
    )
    parser.add_argument("--model-version", default="robust-baseline-v2")
    args = parser.parse_args()
    model = train_validated(
        load_jsonl(args.input), false_alarms=args.false_alarms, model_version=args.model_version
    )
    if args.previous and not args.accept_change:
        changed = large_changes(RobustBaselineDetector.load(args.previous), model)
        if changed:
            raise ValueError(
                f"normal has changed a lot: {', '.join(changed)}; "
                "check why, then use --accept-change"
            )
    model.save(args.output)
    result = model.validation
    print(
        f"trained {model.model_version} from {model.training_rows} rows, "
        f"daily profile: {'yes' if result['daily_profile'] else 'no'}, "
        f"false alarms on {result['rows_test']} new rows: {result['false_alarms_test']:.1%}, "
        f"saved {args.output}"
    )


if __name__ == "__main__":
    main()
