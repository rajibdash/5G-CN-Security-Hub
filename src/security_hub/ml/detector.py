#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Dependency-free robust baseline anomaly detector.

Each metric has a normal value and a normal spread, learned from good telemetry. The score of
an event is its most unusual metric, measured in spreads. No library is needed, and a person
can check every number in the model file. ``train.py`` creates models, ``score.py`` and
``monitor.py`` use them.

Two things move the normal value, if the training data shows them:

- **The hour.** Traffic at night is lower than at noon, and Sunday is not Monday. The model
  keeps one normal request rate for each hour of a working day and of a weekend day, in UTC.
- **The load.** Latency and use of resources rise with the requests. Each metric has a curve
  over the load, so that a busy hour is not mistaken for an attack.

``fit`` alone does neither: it is the simple baseline. ``train.train_validated`` does both and
tests the result.
"""

from __future__ import annotations

import json
from bisect import bisect
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from math import isfinite
from pathlib import Path
from statistics import median
from typing import Any

from security_hub.checks import is_number
from security_hub.files import read_json_object
from security_hub.ml.features import (
    FEATURE_NAMES,
    MINIMUM_SCALES,
    MINIMUM_TRAINING_ROWS,
    extract_features,
)

LOAD = "request_rate_per_s"
SLOTS = 48  # 24 hours of a working day, then 24 of a weekend day


def slot(when: datetime) -> int:
    """Return the place of a time in the daily profile."""
    if when.tzinfo is None:
        raise ValueError("a time needs its time zone")
    moment = when.astimezone(timezone.utc)
    return moment.hour + (24 if moment.weekday() >= 5 else 0)


@dataclass(frozen=True)
class Shape:
    """How the normal values move with the hour and the load."""

    hourly: tuple[float, ...]  # Normal request rate of each slot
    loads: tuple[float, ...]  # Request rates in rising order
    curves: Mapping[str, tuple[float, ...]]  # Normal value of each other metric at these rates
    lowest: float  # Range of the load in training. Outside, nothing is known
    highest: float

    def __post_init__(self) -> None:
        lines = (self.hourly, self.loads, *self.curves.values(), (self.lowest, self.highest))
        if (
            not all(is_number(value) for line in lines for value in line)
            or len(self.hourly) != SLOTS
            or set(self.curves) != set(FEATURE_NAMES) - {LOAD}
            or any(len(curve) != len(self.loads) for curve in self.curves.values())
            or len(self.loads) < 2
            or any(low >= high for low, high in zip(self.loads, self.loads[1:]))
            or min(self.hourly) < 0
            or not 0 <= self.lowest <= self.highest
        ):
            raise ValueError("invalid daily profile or curves")

    def at(self, load: float) -> dict[str, float]:
        """Return the normal value of each other metric at a load.

        Beyond the known range, a guess would be needed, and an attack could use it. So the
        value at the edge of the range stays.
        """
        load = min(max(load, self.lowest), self.highest)
        right = min(max(bisect(self.loads, load), 1), len(self.loads) - 1)
        part = (load - self.loads[right - 1]) / (self.loads[right] - self.loads[right - 1])
        return {
            name: curve[right - 1] + part * (curve[right] - curve[right - 1])
            for name, curve in self.curves.items()
        }


@dataclass(frozen=True)
class Score:
    """How far one event is from normal, and whether that is too far."""

    anomaly: bool
    score: float
    threshold: float
    model_version: str


def check_model(
    features: Sequence[str], centers: Mapping[str, float], scales: Mapping[str, float],
    threshold: float, model_version: str, training_rows: int,
) -> None:
    """Refuse the numbers of a model that could not have come from a training."""
    if set(centers) != set(features) or set(scales) != set(features):
        raise ValueError("model must contain the complete, fixed feature set")
    if (
        isinstance(threshold, bool)
        or not isfinite(threshold)
        or threshold <= 0
        or isinstance(training_rows, bool)
        or training_rows < 2
        or not model_version.strip()
    ):
        raise ValueError("invalid model metadata")
    if any(
        isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(value)
        for value in (*centers.values(), *scales.values())
    ):
        raise ValueError("model centers and scales must be finite numbers")
    if any(scale <= 0 for scale in scales.values()):
        raise ValueError("feature scales must be positive")


class RobustBaselineDetector:
    """Unsupervised robust-z-score baseline with JSON-only model persistence."""

    def __init__(
        self,
        centers: Mapping[str, float],
        scales: Mapping[str, float],
        threshold: float,
        model_version: str,
        training_rows: int,
        shape: Shape | None = None,
        validation: Mapping[str, Any] | None = None,
    ) -> None:
        check_model(FEATURE_NAMES, centers, scales, threshold, model_version, training_rows)
        self.centers = dict(centers)
        self.scales = dict(scales)
        self.threshold = float(threshold)
        self.model_version = model_version
        self.training_rows = training_rows
        self.shape = shape
        self.validation = dict(validation or {})

    @classmethod
    def fit(
        cls,
        rows: Sequence[Mapping[str, float]],
        threshold: float = 3.5,
        model_version: str = "robust-baseline-v1",
    ) -> RobustBaselineDetector:
        """Learn the center and spread of each metric.

        The median and the median absolute deviation (MAD) are used because a few bad
        rows hardly move them. 1.4826 and 1.349 make the MAD and the quartile range
        comparable to a standard deviation.
        """
        if len(rows) < MINIMUM_TRAINING_ROWS:
            raise ValueError(
                f"at least {MINIMUM_TRAINING_ROWS} baseline rows are required"
            )
        features = [extract_features(row) for row in rows]
        centers, scales = {}, {}
        for name in FEATURE_NAMES:
            centers[name], spread = spread_of([row[name] for row in features])
            scales[name] = max(spread, MINIMUM_SCALES[name])
        return cls(centers, scales, threshold, model_version, len(features))

    def score(self, metrics: Mapping[str, float], when: datetime | None = None) -> Score:
        """Score one event by its most unusual metric. A daily profile needs the time."""
        anomaly_score = max(self.distances(metrics, when).values())
        return Score(
            anomaly=anomaly_score >= self.threshold,
            score=anomaly_score,
            threshold=self.threshold,
            model_version=self.model_version,
        )

    def top_metric(self, metrics: Mapping[str, float], when: datetime | None = None) -> str:
        """Name the metric that is furthest from its baseline."""
        distances = self.distances(metrics, when)
        return max(distances, key=distances.__getitem__)

    def distances(
        self, metrics: Mapping[str, float], when: datetime | None = None
    ) -> dict[str, float]:
        """Return the distance of each metric from its normal value, in units of scale."""
        features = extract_features(metrics)
        shape = self.shape
        if shape is None:
            return {
                name: abs(features[name] - self.centers[name]) / self.scales[name]
                for name in FEATURE_NAMES
            }
        if when is None:
            raise ValueError("this model has a daily profile, so it needs the time of an event")
        found = {
            name: abs(features[name] - expected) / self.scales[name]
            for name, expected in shape.at(features[LOAD]).items()
        }
        found[LOAD] = abs(features[LOAD] - shape.hourly[slot(when)]) / self.scales[LOAD]
        return found

    def save(self, path: str | Path) -> None:
        """Write the model as JSON, which cannot run code when it is loaded."""
        payload: dict[str, Any] = {
            "format_version": 1,
            "model_version": self.model_version,
            "threshold": self.threshold,
            "training_rows": self.training_rows,
            "features": {
                name: {"center": self.centers[name], "scale": self.scales[name]}
                for name in FEATURE_NAMES
            },
        }
        if self.shape:  # An older reader must refuse this, not ignore the shape
            payload["format_version"] = 2
            payload["shape"] = {
                "hourly": self.shape.hourly, "loads": self.shape.loads, "curves": self.shape.curves,
                "lowest": self.shape.lowest, "highest": self.shape.highest,
            }
        if self.validation:
            payload["validation"] = self.validation
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> RobustBaselineDetector:
        """Read a model file and check its fields and values."""
        payload = read_json_object(path)
        features = payload.get("features")
        if (
            payload.get("format_version") not in (1, 2)
            or ("shape" in payload) != (payload["format_version"] == 2)
            or not isinstance(payload.get("validation", {}), dict)
            or not isinstance(features, dict)
            or set(features) != set(FEATURE_NAMES)
        ):
            raise ValueError("unsupported or incomplete model artifact")
        try:
            return cls._from_payload(payload, features)
        except (AttributeError, KeyError, OverflowError, TypeError) as error:
            raise ValueError(f"{path}: invalid model value: {error}") from error

    @classmethod
    def _from_payload(cls, payload: dict, features: dict) -> RobustBaselineDetector:
        """Convert the checked file content to a model."""
        shape = payload.get("shape", {})
        return cls(
            centers={name: float(features[name]["center"]) for name in FEATURE_NAMES},
            scales={name: float(features[name]["scale"]) for name in FEATURE_NAMES},
            threshold=float(payload["threshold"]),
            model_version=str(payload["model_version"]),
            training_rows=int(payload["training_rows"]),
            shape=Shape(
                tuple(shape["hourly"]), tuple(shape["loads"]),
                {name: tuple(curve) for name, curve in shape["curves"].items()},
                shape["lowest"], shape["highest"],
            ) if payload["format_version"] == 2 else None,
            validation=payload.get("validation"),
        )


def spread_of(values: Sequence[float]) -> tuple[float, float]:
    """Return the center of some values and their spread. A few bad values hardly matter."""
    center = median(values)
    mad = median(abs(value - center) for value in values)
    if mad > 0:
        return center, 1.4826 * mad
    ordered = sorted(values)
    return center, (_quantile(ordered, 0.75) - _quantile(ordered, 0.25)) / 1.349


def _quantile(values: list[float], probability: float) -> float:
    """Return a quantile of sorted values, with linear interpolation."""
    position = (len(values) - 1) * probability
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    fraction = position - lower
    return values[lower] + (values[upper] - values[lower]) * fraction
