#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Fixed telemetry feature names and validation.

Training and scoring must use exactly the same metrics. So both take the list from here.
"""

from collections.abc import Mapping

from security_hub.checks import is_number

FEATURE_NAMES = (
    "request_rate_per_s",
    "error_rate",
    "latency_ms",
    "auth_failures_per_min",
    "resource_utilization",
    "unique_peers_per_min",
)

# The smallest spread worth measuring. A metric that hardly varies in training
# would otherwise turn any later change, such as one failed login, into an alert.
MINIMUM_SCALES = {
    "request_rate_per_s": 1.0,
    "error_rate": 0.001,
    "latency_ms": 1.0,
    "auth_failures_per_min": 1.0,
    "resource_utilization": 0.01,
    "unique_peers_per_min": 1.0,
}
MINIMUM_TRAINING_ROWS = 20


def extract_features(metrics: Mapping[str, float]) -> dict[str, float]:
    """Return the metrics that the model uses, after checking each value.

    A missing metric is an error, because a default could make an attack look normal.
    """
    missing = set(FEATURE_NAMES) - set(metrics)
    if missing:
        raise ValueError(f"missing required metrics: {', '.join(sorted(missing))}")
    values: dict[str, float] = {}
    for name in FEATURE_NAMES:
        value = metrics[name]
        if not is_number(value) or value < 0:
            raise ValueError(f"metric {name!r} must be a finite, non-negative number")
        values[name] = float(value)
    if values["error_rate"] > 1:
        raise ValueError("error_rate must be between 0 and 1")
    if values["resource_utilization"] > 1:
        raise ValueError("resource_utilization must be between 0 and 1")
    return values
