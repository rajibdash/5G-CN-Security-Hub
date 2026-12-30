#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Network-side trust and risk scores, measured from telemetry.

It connects the detector with the Hub: ``detector.py`` finds how unusual a device is, and this
module turns that into the trust and risk scores that ``hub/service.py`` accepts from a
monitor. A device cannot send its own scores.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from security_hub.checks import require_name

from .detector import RobustBaselineDetector


class TrustMonitor:
    """Turn telemetry that the network measured into scores for the Hub.

    A device below the detector's threshold has full trust. Above it, trust falls
    in proportion. This scale is a lab choice and not calibrated for a real network.
    """

    def __init__(self, detector: RobustBaselineDetector) -> None:
        self._detector = detector

    def assess(
        self, device_id: str, metrics: Mapping[str, float], when: datetime | None = None
    ) -> dict[str, Any]:
        """Return the body of an assessment. Missing or invalid metrics raise ValueError.

        A model with a daily profile also needs the time of the measurement.
        """
        result = self._detector.score(metrics, when)
        trust = min(1.0, result.threshold / result.score) if result.score else 1.0
        return {
            "device_id": require_name(device_id, "device_id"),
            "trust_score": round(trust, 4),
            "risk_score": round(1.0 - trust, 4),
        }
