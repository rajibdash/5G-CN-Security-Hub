#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Cross-NF advisory analysis agent.

The second of two steps: one unusual function may be a local fault, but several at the same
time point to something in the network. It gets its input from ``local_inference.py``.
Alerts that lie further apart than the window are not "at the same time".
"""

from collections.abc import Iterable

from security_hub.checks import is_number
from security_hub.models import AnomalyAssessment, NetworkSignal


class NetworkAnalysisAgent:
    """Combine local findings into an advisory cross-NF signal."""

    def __init__(self, window_s: float = 300.0) -> None:
        if not is_number(window_s) or window_s <= 0:
            raise ValueError("window_s must be positive")
        self._window_s = window_s

    def analyze(
        self, assessments: Iterable[AnomalyAssessment]
    ) -> NetworkSignal:
        """Find the time window with anomalies in the most network functions.

        Repeated alerts from one function count once.
        """
        alerts = sorted(
            (item for item in assessments if item.anomaly), key=lambda item: item.occurred_at
        )
        largest: set[str] = set()
        inside: dict[str, int] = {}  # Alerts of each function in the moving window
        start = 0
        for item in alerts:
            inside[item.nf_id] = inside.get(item.nf_id, 0) + 1
            while item.occurred_at - alerts[start].occurred_at > self._window_s:
                oldest = alerts[start].nf_id
                inside[oldest] -= 1
                if not inside[oldest]:
                    del inside[oldest]
                start += 1
            if len(inside) > len(largest):
                largest = set(inside)
        anomalous_nfs = tuple(sorted(largest))
        if len(anomalous_nfs) >= 2:
            recommendation = (
                "Review correlated alerts across network functions; "
                "do not auto-apply policy changes."
            )
        elif anomalous_nfs:
            recommendation = (
                "Review the local anomaly with the owning NF; "
                "do not auto-apply policy changes."
            )
        else:
            recommendation = "No cross-NF anomaly signal; continue monitoring."
        return NetworkSignal(anomalous_nfs, recommendation)
