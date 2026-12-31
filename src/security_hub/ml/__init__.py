#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Dependency-free robust-baseline anomaly detection and training utilities.

There are two models. ``detector`` judges the telemetry of a device or network function,
``ota_detector`` a whole simulation run. Both are plain statistics in a JSON file. All training
data so far is synthetic.
"""

from .detector import RobustBaselineDetector
from .ota_detector import OtaSimulationDetector

__all__ = ["OtaSimulationDetector", "RobustBaselineDetector"]
