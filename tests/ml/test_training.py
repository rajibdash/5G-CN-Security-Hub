#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests that the telemetry training follows the day and refuses bad data.
"""

import contextlib
import io
import json
import random
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from security_hub.ml import train
from security_hub.ml.detector import SLOTS, RobustBaselineDetector, slot
from security_hub.ml.train import Sample, is_outdated, large_changes, train_validated

MONDAY = datetime(2026, 11, 2, tzinfo=timezone.utc)


def day_and_night(seed: int, days: int = 14, first: int = 0, growth: float = 1.0) -> list[Sample]:
    """Return a row every 20 minutes: 20 requests per second at night and 120 by day."""
    rng, samples = random.Random(seed), []
    for index in range(days * 72):
        when = MONDAY + timedelta(days=first, minutes=20 * index)
        rate = (120 if 8 <= when.hour < 20 else 20) * growth + rng.gauss(0, 2)
        samples.append(Sample({
            "request_rate_per_s": rate, "error_rate": 0.01, "latency_ms": 20 + rate / 4,
            "auth_failures_per_min": rng.choice((0, 0, 0, 1)),
            "resource_utilization": rate / 400, "unique_peers_per_min": 8,
        }, when))
    return samples


class TrainingTests(TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.samples = day_and_night(1)
        cls.model = train_validated(cls.samples)

    def test_daytime_traffic_at_night_is_unusual(self) -> None:
        noon = next(s for s in self.samples if s.when and s.when.hour == 12)
        self.assertFalse(self.model.score(noon.metrics, noon.when).anomaly)
        night = MONDAY + timedelta(hours=2)
        self.assertTrue(self.model.score(noon.metrics, night).anomaly)
        self.assertEqual(self.model.top_metric(noon.metrics, night), "request_rate_per_s")
        # One normal value for the whole day cannot see that
        simple = RobustBaselineDetector.fit([s.metrics for s in self.samples])
        self.assertFalse(simple.score(noon.metrics).anomaly)

    def test_latency_is_judged_by_the_load(self) -> None:
        assert self.model.shape
        for load in (20, 21, 120):
            self.assertAlmostEqual(self.model.shape.at(load)["latency_ms"], 20 + load / 4, 1)
        noon = next(s for s in self.samples if s.when and s.when.hour == 12)
        slow_night = next(s for s in self.samples if s.when and s.when.hour == 2)
        metrics = {**slow_night.metrics, "latency_ms": noon.metrics["latency_ms"]}
        self.assertTrue(self.model.score(metrics, slow_night.when).anomaly)

    def test_a_flood_cannot_excuse_a_high_latency(self) -> None:
        when = MONDAY + timedelta(hours=12)
        flood = {**self.samples[36].metrics, "request_rate_per_s": 4_000, "latency_ms": 1_020}
        self.assertGreater(self.model.distances(flood, when)["latency_ms"], 100)

    def test_new_normal_rows_rarely_raise_an_alarm(self) -> None:
        later = day_and_night(2, 28, 28)
        alarms = sum(self.model.score(s.metrics, s.when).anomaly for s in later)
        self.assertLess(alarms / len(later), 0.03)
        self.assertFalse(is_outdated(self.model, later))
        self.assertTrue(is_outdated(self.model, day_and_night(3, 1, 28, growth=1.5)))

    def test_the_order_of_the_rows_does_not_matter(self) -> None:
        mixed = random.Random(1).sample(self.samples, len(self.samples))
        self.assertEqual(train_validated(mixed).validation, self.model.validation)

    def test_a_change_during_the_training_is_refused(self) -> None:
        changed = self.samples[:504] + day_and_night(1, 7, 7, growth=1.5)
        with self.assertRaisesRegex(ValueError, "too many rows"):
            train_validated(changed)

    def test_a_few_bad_rows_are_tolerated_and_many_are_refused(self) -> None:
        def attacked(step: int) -> list[Sample]:
            return [
                Sample({**s.metrics, "auth_failures_per_min": 60}, s.when) if n % step == 0 else s
                for n, s in enumerate(self.samples)
            ]

        model = train_validated(attacked(1_000))
        self.assertTrue(model.score(attacked(1)[0].metrics, MONDAY).anomaly)
        # A limit that a weaker attack has raised is still low enough to notice a stronger one
        self.assertLess(model.threshold, 5.6)
        for step in (30, 3):
            with self.subTest(step=step), self.assertRaises(ValueError):
                train_validated(attacked(step))

    def test_too_few_rows_or_mixed_times_are_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "about 400 rows"):
            train_validated(self.samples[:100])
        with self.assertRaisesRegex(ValueError, "about 4000 rows"):
            train_validated(self.samples, false_alarms=0.001)
        with self.assertRaisesRegex(ValueError, "either all rows or none"):
            train_validated([*self.samples, Sample(self.samples[0].metrics)])
        for wrong in (0, 0.2, float("nan"), True):
            with self.subTest(false_alarms=wrong), self.assertRaises(ValueError):
                train_validated(self.samples, false_alarms=wrong)

    def test_without_times_there_is_no_daily_profile(self) -> None:
        model = train_validated([Sample(s.metrics) for s in self.samples])
        self.assertIsNone(model.shape)
        self.assertFalse(model.validation["daily_profile"])
        model.score(self.samples[0].metrics)

    def test_a_profile_needs_a_time_with_a_zone(self) -> None:
        for when in (None, datetime(2026, 11, 2)):
            with self.subTest(when=when), self.assertRaises(ValueError):
                self.model.score(self.samples[0].metrics, when)
        self.assertEqual(slot(MONDAY), 0)
        self.assertEqual(slot(MONDAY + timedelta(days=6, hours=23)), SLOTS - 1)
        # Midnight on Monday in Kolkata is still Sunday evening in UTC
        self.assertEqual(slot(MONDAY.replace(tzinfo=timezone(timedelta(hours=5.5)))), 24 + 18)

    def test_a_large_change_needs_a_person(self) -> None:
        self.assertEqual(large_changes(self.model, train_validated(day_and_night(5))), ())
        grown = train_validated(day_and_night(6, growth=1.5))
        self.assertIn("request_rate_per_s", large_changes(self.model, grown))
        flat = train_validated([Sample(s.metrics) for s in self.samples])
        self.assertEqual(large_changes(self.model, flat), ("daily_profile",))

    def test_model_files_keep_everything_and_damage_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.json"
            self.model.save(path)
            loaded = RobustBaselineDetector.load(path)
            self.assertEqual(loaded.shape, self.model.shape)
            self.assertEqual(loaded.validation, self.model.validation)
            good = json.loads(path.read_text())
            shape = good["shape"]
            for damage in (
                {"format_version": 1}, {"shape": None}, {"shape": {}}, {"validation": 1},
                {"shape": {**shape, "hourly": shape["hourly"][1:]}},
                {"shape": {**shape, "hourly": ["1"] * SLOTS}},
                {"shape": {**shape, "curves": {}}}, {"shape": {**shape, "curves": 1}},
                {"shape": {**shape, "loads": shape["loads"][::-1]}}, {"shape": {**shape, "lowest": 1e9}},
            ):
                path.write_text(json.dumps(good | damage))
                with self.subTest(damage=str(damage)[:60]), self.assertRaises(ValueError):
                    RobustBaselineDetector.load(path)

    def test_the_command_refuses_a_large_change(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            rows, old, new = (Path(directory) / name for name in ("rows", "old", "new"))
            self.model.save(old)
            rows.write_text("".join(
                json.dumps({"occurred_at": s.when.isoformat(), "metrics": s.metrics}) + "\n"
                for s in day_and_night(6, growth=1.5) if s.when
            ))
            command = ["train", str(rows), str(new), "--previous", str(old)]
            errors = io.StringIO()
            with patch.object(sys, "argv", command), contextlib.redirect_stderr(errors):
                with self.assertRaises(SystemExit):
                    train.main()
            self.assertIn("--accept-change", errors.getvalue())
            self.assertFalse(new.exists())
            accepted = patch.object(sys, "argv", [*command, "--accept-change"])
            with accepted, contextlib.redirect_stdout(io.StringIO()):
                train.main()
            self.assertTrue(new.exists())
