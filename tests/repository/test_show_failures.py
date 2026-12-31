#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The page of a CI run must name each failed test and its reason.
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if not (ROOT / "scripts/show_failures.py").is_file():
    raise unittest.SkipTest("the source archive has no scripts")
sys.path.insert(0, str(ROOT / "scripts"))

import show_failures  # noqa: E402

TESTS = """
import unittest
class T(unittest.TestCase):
    def test_good(self): pass
    def test_wrong(self): self.assertEqual("100%\\n::error::x", "b")
    def test_broken(self): raise OSError("no answer")
"""


class ShowFailuresTests(unittest.TestCase):
    def test_each_failure_of_a_real_run_is_shown_with_its_reason(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "test_example.py").write_text(TESTS)
            run = subprocess.run((sys.executable, "-m", "unittest", "-v", "test_example"),
                                 cwd=folder, capture_output=True, text=True, timeout=60)
            log = Path(folder) / "tests.log"
            log.write_text(run.stderr)
            shown = subprocess.run(
                (sys.executable, str(ROOT / "scripts/show_failures.py"), str(log)),
                capture_output=True, text=True, timeout=60)
        self.assertEqual(shown.returncode, 0, shown.stderr)
        broken, wrong = shown.stdout.splitlines()  # Text from a test starts no line of its own
        self.assertTrue(broken.startswith("::error title=ERROR%3A test_broken "), broken)
        self.assertTrue(broken.endswith("OSError: no answer"), broken)
        self.assertTrue(wrong.startswith("::error title=FAIL%3A test_wrong "), wrong)
        self.assertIn("100%25", wrong)

    def test_a_run_that_stopped_shows_its_end(self) -> None:
        self.assertEqual(show_failures.failures("test_x ... \nKilled\n"),
                         ["::error title=The tests stopped::test_x ... %0AKilled"])
        self.assertIn("The log is empty", show_failures.failures("")[0])

    def test_no_more_than_github_shows(self) -> None:
        line = "=" * 70
        for number in (10, 25):
            log = "".join(f"{line}\nFAIL: test_{i} (a.b)\n{'-' * 70}\n{'x' * 9000}end\n\n"
                          for i in range(number))
            shown = show_failures.failures(log)
            self.assertEqual(len(shown), 10)
            self.assertTrue(shown[0].endswith("xend"))
            self.assertLess(max(map(len, shown)), 3200)
        self.assertIn("16 more", shown[-1])

    def test_the_log_must_be_named(self) -> None:
        with patch.object(sys, "argv", ["show_failures.py"]):
            self.assertEqual(show_failures.main(), 2)


if __name__ == "__main__":
    unittest.main()
