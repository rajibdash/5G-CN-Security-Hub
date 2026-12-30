"""
Author: Rajib Dash
Description: Synthetic packet-model implementation of the OTA bit-flip design.

The question: can an attacker change encrypted packets on the radio link without knowing the
key? ``runner`` shows the order of the steps and is the best place to start reading.
"""

from .adapters import PacketModelAdapter, PrivateContext
from .config import ScenarioConfig, load_scenario_json
from .runner import ExperimentRunner

__all__ = [
    "ExperimentRunner",
    "PacketModelAdapter",
    "PrivateContext",
    "ScenarioConfig",
    "load_scenario_json",
]
