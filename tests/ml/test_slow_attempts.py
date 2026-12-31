#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests of the detector for rare refused requests.
"""

import math
from unittest import TestCase

from security_hub.ml.slow_attempts import SlowAttemptDetector


class SlowAttemptTests(TestCase):
    def test_the_sum_follows_the_formula(self) -> None:
        detector = SlowAttemptDetector(0.2, 1.0, 100_000)
        # Each window with one refusal adds ln(5) - 0.8; the limit is ln(100,000)
        needed = math.ceil(math.log(100_000) / (math.log(5) - 0.8))
        found = [detector.observe("a", 1) for _ in range(2 * needed)]
        self.assertEqual([n + 1 for n, hit in enumerate(found) if hit], [needed, 2 * needed])

    def test_quiet_time_gives_no_credit(self) -> None:
        rested, fresh = (SlowAttemptDetector(0.2, 1.0) for _ in range(2))
        for _ in range(1_000):
            self.assertFalse(rested.observe("a", 0))
        for _ in range(20):
            self.assertEqual(rested.observe("a", 1), fresh.observe("a", 1))

    def test_functions_are_counted_apart(self) -> None:
        detector = SlowAttemptDetector(0.2, 1.0)
        self.assertFalse(any(detector.observe(f"nf-{n}", 1) for n in range(1_000)))

    def test_a_few_usual_mistakes_are_normal(self) -> None:
        detector = SlowAttemptDetector.learn([1, 0, 0, 0] * 10)
        self.assertFalse(any(detector.observe("a", int(n % 4 == 0)) for n in range(5_000)))

    def test_training_without_any_refusal(self) -> None:
        detector = SlowAttemptDetector.learn([0] * 20)
        self.assertFalse(detector.observe("a", 1))
        self.assertTrue(any(detector.observe("a", 1) for _ in range(10)))

    def test_wrong_values_are_refused(self) -> None:
        for normal, suspicious, every in (
            (0, 1, 1e5), (1, 1.5, 1e5), (0.2, float("nan"), 1e5), (0.2, 1, 10), (True, 9, 1e5)
        ):
            with self.subTest(normal=normal), self.assertRaises(ValueError):
                SlowAttemptDetector(normal, suspicious, every)
        for windows in ([0] * 19, [0] * 19 + [-1], [0.5] * 20):
            with self.assertRaises(ValueError):
                SlowAttemptDetector.learn(windows)  # pyright: ignore[reportArgumentType]
        for count in (-1, True, 1.0):
            with self.assertRaises(ValueError):
                SlowAttemptDetector(0.2, 1).observe("a", count)  # pyright: ignore[reportArgumentType]
