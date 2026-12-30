#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Dependency-free robust baseline anomaly detector.

Each metric has a normal value and a normal spread, learned from good telemetry. The score of
an event is its most unusual metric, measured in spreads. No library is needed, and a person
can check every number in the model file. ``train.py`` creates models, ``score.py`` and
``monitor.py`` use them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from math import isfinite
from pathlib import Path
from statistics import median
from typing import Mapping, Sequence

from security_hub.files import read_json_object
from security_hub.ml.features import (
    FEATURE_NAMES,
    MINIMUM_SCALES,
    MINIMUM_TRAINING_ROWS,
    extract_features,
)


@dataclass(frozen=True)
class Score:
    """How far one event is from normal, and whether that is too far."""

    anomaly: bool
    score: float
    threshold: float
    model_version: str


class RobustBaselineDetector:
    """Unsupervised robust-z-score baseline with JSON-only model persistence."""

    def __init__(
        self,
        centers: Mapping[str, float],
        scales: Mapping[str, float],
        threshold: float,
        model_version: str,
        training_rows: int,
    ) -> None:
        if set(centers) != set(FEATURE_NAMES) or set(scales) != set(FEATURE_NAMES):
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
            isinstance(value, bool) or not isfinite(value)
            for value in (*centers.values(), *scales.values())
        ):
            raise ValueError("model centers and scales must be finite numbers")
        if any(scale <= 0 for scale in scales.values()):
            raise ValueError("feature scales must be positive")
        self.centers = dict(centers)
        self.scales = dict(scales)
        self.threshold = float(threshold)
        self.model_version = model_version
        self.training_rows = training_rows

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
        centers = {
            name: median(row[name] for row in features) for name in FEATURE_NAMES
        }
        scales: dict[str, float] = {}
        for name in FEATURE_NAMES:
            deviations = [abs(row[name] - centers[name]) for row in features]
            mad = median(deviations)
            if mad > 0:
                scale = 1.4826 * mad
            else:
                values = sorted(row[name] for row in features)
                q1 = _quantile(values, 0.25)
                q3 = _quantile(values, 0.75)
                scale = (q3 - q1) / 1.349
            scales[name] = max(scale, MINIMUM_SCALES[name])
        return cls(centers, scales, threshold, model_version, len(features))

    def score(self, metrics: Mapping[str, float]) -> Score:
        """Score one event by its most unusual metric."""
        anomaly_score = max(self._distances(metrics).values())
        return Score(
            anomaly=anomaly_score >= self.threshold,
            score=anomaly_score,
            threshold=self.threshold,
            model_version=self.model_version,
        )

    def top_metric(self, metrics: Mapping[str, float]) -> str:
        """Name the metric that is furthest from its baseline."""
        distances = self._distances(metrics)
        return max(distances, key=distances.__getitem__)

    def _distances(self, metrics: Mapping[str, float]) -> dict[str, float]:
        """Return the distance of each metric from its center, in units of scale."""
        features = extract_features(metrics)
        return {
            name: abs(features[name] - self.centers[name]) / self.scales[name]
            for name in FEATURE_NAMES
        }

    def save(self, path: str | Path) -> None:
        """Write the model as JSON, which cannot run code when it is loaded."""
        payload = {
            "format_version": 1,
            "model_version": self.model_version,
            "threshold": self.threshold,
            "training_rows": self.training_rows,
            "features": {
                name: {"center": self.centers[name], "scale": self.scales[name]}
                for name in FEATURE_NAMES
            },
        }
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> RobustBaselineDetector:
        """Read a model file and check its fields and values."""
        payload = read_json_object(path)
        features = payload.get("features")
        if (
            payload.get("format_version") != 1
            or not isinstance(features, dict)
            or set(features) != set(FEATURE_NAMES)
        ):
            raise ValueError("unsupported or incomplete model artifact")
        try:
            return cls._from_payload(payload, features)
        except (KeyError, OverflowError, TypeError) as error:
            raise ValueError(f"{path}: invalid model value: {error}") from error

    @classmethod
    def _from_payload(cls, payload: dict, features: dict) -> RobustBaselineDetector:
        """Convert the checked file content to a model."""
        return cls(
            centers={name: float(features[name]["center"]) for name in FEATURE_NAMES},
            scales={name: float(features[name]["scale"]) for name in FEATURE_NAMES},
            threshold=float(payload["threshold"]),
            model_version=str(payload["model_version"]),
            training_rows=int(payload["training_rows"]),
        )


def _quantile(values: list[float], probability: float) -> float:
    """Return a quantile of sorted values, with linear interpolation."""
    position = (len(values) - 1) * probability
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    fraction = position - lower
    return values[lower] + (values[upper] - values[lower]) * fraction
