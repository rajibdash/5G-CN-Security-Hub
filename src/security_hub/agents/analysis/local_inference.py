#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: NF-local anomaly inference agent.

The first of two steps: this agent looks at one network function only. Its findings go to
``network_analysis.py``, which compares several functions.
"""

from security_hub.ml.detector import RobustBaselineDetector
from security_hub.models import AnomalyAssessment, NetworkEvent


class LocalInferenceAgent:
    """Run bounded anomaly inference near an NF; return evidence, never an action."""

    def __init__(self, detector: RobustBaselineDetector) -> None:
        self._detector = detector

    def assess(self, event: NetworkEvent) -> AnomalyAssessment:
        """Score one event. The result is advice and changes nothing."""
        result = self._detector.score(event.metrics, event.occurred_at)
        if result.anomaly:
            reason = "telemetry_deviates_from_baseline; operator_review_required"
        else:
            reason = "no_threshold_exceedance; continue_existing_monitoring"
        return AnomalyAssessment(
            event_id=event.event_id,
            nf_id=event.nf_id,
            occurred_at=event.occurred_at.timestamp(),
            metric=self._detector.top_metric(event.metrics, event.occurred_at),
            anomaly=result.anomaly,
            score=result.score,
            threshold=result.threshold,
            model_version=result.model_version,
            reason=reason,
        )
