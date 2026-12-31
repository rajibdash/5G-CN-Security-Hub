#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Keep the plots, the stored measurements, and the claims in step.
"""

import re
import subprocess
import sys
from pathlib import Path
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[2]


class PlotTests(TestCase):
    def setUp(self) -> None:
        if not (ROOT / "docs/evidence/raw").is_dir():
            self.skipTest("requires a repository checkout")
        self.page = (ROOT / "docs/evidence/measurements.md").read_text(encoding="utf-8")

    def test_the_plots_match_the_measurements(self) -> None:
        command = [sys.executable, str(ROOT / "scripts/measure/draw_plots.py"), "--check"]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stderr), (0, ""))

    def test_the_page_shows_every_plot(self) -> None:
        shown = set(re.findall(r"\]\(plots/([\w-]+\.svg)\)", self.page))
        self.assertEqual(shown, {path.name for path in (ROOT / "docs/evidence/plots").glob("*.svg")})

    def test_the_percentages_on_the_page_were_measured(self) -> None:
        results = (ROOT / "docs/evidence/results.md").read_text(encoding="utf-8")
        for path in (ROOT / "docs/evidence/raw").glob("*.txt"):
            results += path.read_text(encoding="utf-8")
        measured = {float(value) for value in re.findall(r"(\d+(?:\.\d+)?)%", results)}
        stated = {float(value) for value in re.findall(r"(\d+(?:\.\d+)?)%", self.page)}
        # 95 names the kind of interval, 1 and 0.1 are shares of bad events in the training
        self.assertEqual(stated - measured - {95.0}, set())
