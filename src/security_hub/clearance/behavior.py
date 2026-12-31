#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Streaming behavioral baseline that resists corrupt and drifting data.

An attacker with patience can change a device's behavior in tiny steps, so that a model that
keeps learning accepts each step as normal. This baseline keeps a frozen copy of its first
samples and measures every new sample against that copy too.

Used by ``device_agent.py``.
"""

import copy
import math
from typing import Any, Dict

from river import preprocessing

from security_hub.checks import is_number

# River accepts any kind of name for a metric
Features = Dict[Any, float]


class BehavioralBaseline:
    """Learns normal telemetry and scores how far a sample is from it.

    The first ``MIN_TRAINING_SAMPLES`` form a fixed reference. Later samples are
    learned only if they stay close to that reference, so a slow drift cannot
    teach the baseline to trust an attack. The reference itself is only as good
    as the first samples: collect them under controlled conditions, and build a
    new baseline when normal behavior really changes.
    """

    MIN_TRAINING_SAMPLES = 20
    MAX_NORMAL_DEVIATION = 3.0

    def __init__(self) -> None:
        # Keeps a running mean and variance for each metric
        self._model = preprocessing.StandardScaler()
        # A frozen copy of the first samples; slow drift is measured against it
        self._reference = None
        self._metrics = frozenset()  # Set by the first learned sample
        self.samples_trained = 0

    def learn(self, features: Features) -> bool:
        """Learn one sample; return False if it was refused."""
        if not self._usable(features):
            return False
        if (
            self._reference is not None
            and self._deviation(self._reference, features) > self.MAX_NORMAL_DEVIATION
        ):
            return False
        self._metrics = self._metrics or frozenset(features)
        self._model.learn_one(features)
        self.samples_trained += 1
        if self.samples_trained == self.MIN_TRAINING_SAMPLES:
            self._reference = copy.deepcopy(self._model)
        return True

    def trust_score(self, features: Features) -> float:
        """Return trust between 0.0 (anomalous) and 1.0 (normal)."""
        if self._reference is None:
            return 0.0  # Fail closed: no trust before a baseline exists
        if not self._usable(features):
            return 0.0  # A missing or extra metric must not look normal
        deviation = self._deviation(self._model, features)
        if deviation <= self.MAX_NORMAL_DEVIATION:
            return 1.0
        return round(self.MAX_NORMAL_DEVIATION / deviation, 4)

    def _usable(self, features: Features) -> bool:
        """Every sample needs the same metrics, each with a finite number."""
        return (
            bool(features)
            and (not self._metrics or self._metrics == features.keys())
            and all(is_number(value) for value in features.values())
        )

    @staticmethod
    def _deviation(
        model: preprocessing.StandardScaler, features: Features
    ) -> float:
        """Largest deviation of any metric, in standard deviations."""
        largest = 0.0
        for name, z_score in model.transform_one(features).items():
            if model.vars[name] == 0:
                # A constant metric has no spread, so any change is unexplained
                if features[name] != model.means[name]:
                    return math.inf
                continue
            largest = max(largest, abs(z_score))
        return largest
