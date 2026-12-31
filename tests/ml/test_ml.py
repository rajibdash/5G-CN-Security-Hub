#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the telemetry baseline detector.
"""

import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from security_hub.ml.detector import RobustBaselineDetector
from security_hub.ml.monitor import TrustMonitor
from security_hub.ml.train import load_jsonl, train_validated


def row(offset: float) -> dict[str, float]:
    return {
        "request_rate_per_s": 100 + offset,
        "error_rate": 0.01,
        "latency_ms": 30 + offset,
        "auth_failures_per_min": 0,
        "resource_utilization": 0.4,
        "unique_peers_per_min": 8,
    }


class MlTests(unittest.TestCase):
    def test_model_round_trip_and_spike_detection(self) -> None:
        model = RobustBaselineDetector.fit([row(index % 5) for index in range(20)])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.json"
            model.save(path)
            loaded = RobustBaselineDetector.load(path)

        self.assertFalse(loaded.score(row(2)).anomaly)
        self.assertTrue(
            loaded.score({**row(2), "auth_failures_per_min": 100}).anomaly
        )
        self.assertEqual(loaded.training_rows, 20)

    def test_loader_reports_invalid_line_number(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.jsonl"
            path.write_text(
                json.dumps({"metrics": {"latency_ms": 20}}) + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                ValueError, r"bad.jsonl:1: missing required metrics"
            ):
                load_jsonl(path)

    def test_the_monitor_separates_normal_from_attacks(self) -> None:
        examples = Path(__file__).resolve().parents[2] / "examples/data"
        monitor = TrustMonitor(
            train_validated(load_jsonl(examples / "normal_telemetry.jsonl"))
        )
        events = [
            json.loads(line)
            for line in (examples / "mixed_telemetry.jsonl").read_text().splitlines()
        ]
        for event in events:
            result = monitor.assess("d", event["metrics"], datetime.fromisoformat(event["occurred_at"]))
            with self.subTest(event=event["event_id"]):
                if "normal" in event["event_id"]:
                    self.assertGreaterEqual(result["trust_score"], 0.9)
                else:
                    self.assertLess(result["trust_score"], 0.72)
        for metrics in ({}, {**events[0]["metrics"], "latency_ms": None}):
            with self.assertRaises(ValueError):
                monitor.assess("d", metrics)
