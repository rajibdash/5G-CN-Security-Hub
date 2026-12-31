#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the OTA anomaly model, its training data, and its agent.
"""

import json
import math
import signal
import tempfile
import threading
from pathlib import Path
from unittest import TestCase, skipUnless

from security_hub.agents.analysis.ota_simulation import OtaSimulationAnalysisAgent
from security_hub.ml import ota_train
from security_hub.ml.ota_detector import (
    OTA_FEATURE_NAMES,
    PRETRAINED_MODEL,
    OtaSimulationDetector,
)
from security_hub.ml.ota_train import (
    NOMINAL_CASES,
    REVIEW_CASES,
    generate_dataset,
    simulate,
)

PAIR = {"family": "checksum_payload", "target": "acceleration_sign", "flips": 2}


class OtaMlTests(TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.model = OtaSimulationDetector.load(PRETRAINED_MODEL)
        cls.agent = OtaSimulationAnalysisAgent(cls.model)

    @skipUnless(hasattr(signal, "pthread_sigmask"), "needs signal masks")
    def test_an_interrupt_waits_until_the_workers_have_started(self) -> None:
        # A job started in the background by a shell ignores interrupts
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, previous)
        reached = False
        with self.assertRaises(KeyboardInterrupt):
            with ota_train._interrupts_delayed():
                # To this thread: another one could take a signal for the process
                signal.pthread_kill(threading.get_ident(), signal.SIGINT)
                reached = True
        self.assertTrue(reached)

    def test_packaged_model_records_what_was_validated(self) -> None:
        validation = self.model.validation
        self.assertTrue(self.model.validation_passed)
        self.assertEqual(validation["dataset"], "packet-model-runs-v1")
        self.assertGreaterEqual(validation["packets_per_validation_run"], 5_000)
        for mode in ("cipher_only", "cipher_shuffle"):
            counts = validation["review_modes"][mode]
            # A run is missed only when it holds no evidence at all
            self.assertEqual(
                counts["flagged"], counts["runs_with_an_accepted_altered_packet"]
            )

    def test_blocked_attacks_are_told_apart_from_successful_ones(self) -> None:
        for mode, anomaly in (
            ("cipher_only", True), ("cipher_nia", False), ("cipher_app_auth", False)
        ):
            for seed in range(5):
                with self.subTest(mode=mode, seed=seed):
                    report = simulate(mode=mode, packets=100, seed=seed, **PAIR)
                    result = self.agent.analyze(report)
                    self.assertIs(result.anomaly, anomaly)
                    self.assertTrue(result.human_approval_required)
                    self.assertFalse(result.executable)

    def test_a_run_without_protection_is_found_even_if_nothing_got_through(self) -> None:
        for mode, expected in (
            ("cipher_only", True), ("cipher_shuffle", True),
            ("cipher_nia", False), ("cipher_app_auth", False),
        ):
            for seed in range(3):
                with self.subTest(mode=mode, seed=seed):
                    report = simulate(mode=mode, packets=100, seed=seed, **PAIR)
                    result = self.agent.analyze(report)
                    self.assertIs(result.unauthenticated, expected)
                    if expected:
                        self.assertIn("operator", result.recommendation)

    def test_one_accepted_packet_in_a_full_run_is_enough(self) -> None:
        rates: dict[str, float] = dict.fromkeys(OTA_FEATURE_NAMES, 0.0)
        self.assertFalse(self.model.score(rates).anomaly)
        rates["accepted_mutation_rate"] = 1 / 5_000
        self.assertTrue(self.model.score(rates).anomaly)

    def test_dataset_is_repeatable_and_does_not_depend_on_workers(self) -> None:
        size = {
            "training_rows": 20, "nominal_validation_rows": 20,
            "review_validation_rows": 20, "validation_packets": 20,
        }
        first = generate_dataset(seed=3, **size)
        self.assertEqual(first, generate_dataset(seed=3, workers=2, **size))
        self.assertEqual(first[2], [False] * 20 + [True] * 20)
        self.assertFalse(set(NOMINAL_CASES) & set(REVIEW_CASES))

    def test_training_refuses_too_few_runs_and_a_bad_resolution(self) -> None:
        with self.assertRaisesRegex(ValueError, "at least 20"):
            generate_dataset(training_rows=19)
        rows: list[dict[str, float]] = [dict.fromkeys(OTA_FEATURE_NAMES, 0.0)] * 20
        for resolution in (0, 1, -1, math.nan):
            with self.subTest(resolution=resolution), self.assertRaises(ValueError):
                OtaSimulationDetector.fit(rows, resolution=resolution)

    def test_agent_rejects_unvalidated_model_and_unusable_reports(self) -> None:
        with self.assertRaisesRegex(ValueError, "has not passed validation"):
            OtaSimulationAnalysisAgent(self.model.with_validation({}))
        report = simulate(mode="cipher_only", packets=5, seed=1, **PAIR)
        metrics = report["metrics"]
        for change, message in (
            ({"state": "CANCELLED"}, "only completed"),
            ({"tier": "nr_loopback"}, "only for packet_model"),
            ({"metrics": {**metrics, "actually_injected_packets": 0}}, "at least one"),
            ({"metrics": {**metrics, "rates": None}}, "missing rates"),
            ({"metrics": None}, "missing metrics"),
        ):
            with self.subTest(change=message):
                with self.assertRaisesRegex(ValueError, message):
                    self.agent.analyze({**report, **change})

    def test_damaged_model_files_are_refused(self) -> None:
        good = json.loads(PRETRAINED_MODEL.read_text(encoding="utf-8"))
        name = OTA_FEATURE_NAMES[0]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.json"
            for text in (
                "", "[]", "[" * 100_000,
                json.dumps({**good, "threshold": None}),
                json.dumps({**good, "threshold": math.nan}),
                json.dumps({**good, "features": []}),
                json.dumps({**good, "features": {**good["features"], name: "x"}}),
                json.dumps(
                    {**good, "features": {
                        **good["features"], name: {"center": 0, "scale": 0}}}
                ),
            ):
                path.write_text(text, encoding="utf-8")
                with self.subTest(text=text[:40]), self.assertRaises(ValueError):
                    OtaSimulationDetector.load(path)
