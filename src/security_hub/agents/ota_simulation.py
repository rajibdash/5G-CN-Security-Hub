#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Advisory analysis of OTA packet-model simulation reports.

Two independent judgements are combined. The trained model compares the rates of a run with
those of protected runs. A fixed rule asks whether any check ever rejected an altered packet.
The rule finds unprotected runs in which the attack failed by chance, which the model misses.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from security_hub.ml.ota_detector import OtaSimulationDetector


@dataclass(frozen=True)
class OtaSimulationAssessment:
    """Advice about one simulation run. It can never be executed.

    ``anomaly`` is the model's result. ``unauthenticated`` is a plain rule: packets were
    altered, but no integrity or authentication check ever rejected one. It also finds
    a run without protection in which no altered packet happened to get through.
    """

    run_id: str
    scenario_id: str
    anomaly: bool
    unauthenticated: bool
    score: float
    threshold: float
    model_version: str
    recommendation: str
    human_approval_required: bool = True
    executable: bool = False


class OtaSimulationAnalysisAgent:
    """Advisory analysis of completed lab reports; it cannot enforce policy."""

    def __init__(self, detector: OtaSimulationDetector) -> None:
        if not detector.validation_passed:
            raise ValueError("OTA model artifact has not passed validation gates")
        self._detector = detector

    @property
    def threshold(self) -> float:
        """The score from which a run needs review."""
        return self._detector.threshold

    def analyze(self, report: Mapping[str, Any]) -> OtaSimulationAssessment:
        """Assess a completed packet-model run.

        Other runs are refused, because the model was never tested on them.
        """
        if report.get("tier") != "packet_model":
            raise ValueError("the committed model is validated only for packet_model runs")
        if report.get("state") != "COMPLETED":
            raise ValueError("only completed simulation reports may be analyzed")
        result = self._detector.score_report(report)
        rates = report["metrics"]["rates"]
        unauthenticated = not any(
            rates.get(name, 0) > 0
            for name in ("pdcp_integrity_reject_rate", "application_auth_reject_rate")
        )
        if unauthenticated and not result.anomaly:
            recommendation = (
                "No altered packet was accepted, but no integrity check rejected one "
                "either; require operator review of the configured protection."
            )
        elif result.anomaly:
            recommendation = (
                "Lab run exceeds the validated synthetic baseline; require operator "
                "review and do not apply any production policy or network action."
            )
        else:
            recommendation = (
                "No model threshold exceedance; retain the report for operator review "
                "and do not treat this as a production security decision."
            )
        return OtaSimulationAssessment(
            run_id=str(report["run_id"]),
            scenario_id=str(report["scenario_id"]),
            anomaly=result.anomaly,
            unauthenticated=unauthenticated,
            score=result.score,
            threshold=result.threshold,
            model_version=result.model_version,
            recommendation=recommendation,
        )
