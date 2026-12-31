"""
Author: Rajib Dash
Description: The check harness must notice failures, missing tests, and skipped tests.
"""

import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if not (ROOT / "scripts/check.py").is_file():
    raise unittest.SkipTest("the source archive has no scripts")
sys.path.insert(0, str(ROOT / "scripts"))

import check  # noqa: E402


def python(code: str, tests: int = 0) -> check.Outcome:
    """Run a line of Python as a job."""
    return check.run(check.Job("example", (sys.executable, "-c", code), tests))


class HarnessTests(unittest.TestCase):
    def result(self, *outcomes: check.Outcome) -> tuple[int, str]:
        """Return the exit status and the text of a report."""
        with contextlib.redirect_stdout(io.StringIO()) as text:
            status = check.report(list(outcomes))
        return status, text.getvalue()

    def test_a_clean_run_is_complete(self) -> None:
        status, text = self.result(python("print('Ran 3 tests in 1s')", 3))
        self.assertEqual(status, 0)
        self.assertIn("Passed, complete", text)

    def test_a_failure_is_reported_with_its_output(self) -> None:
        status, text = self.result(python("pass"), python("raise SystemExit('the reason')"))
        self.assertEqual(status, 1)
        self.assertIn("the reason", text)
        self.assertIn("FAILED", text)

    def test_tests_that_did_not_run_are_a_failure(self) -> None:
        for output in ("Ran 2 tests in 1s", "Ran 0 tests in 0s", "nothing"):
            with self.subTest(output=output):
                self.assertIn("of 3 tests ran", python(f"print({output!r})", 3).problem)

    def test_skipped_tests_are_named(self) -> None:
        line = "test_x (a.b) ... skipped 'no C++ program'"
        status, text = self.result(python(f'print("""{line}""")'))
        self.assertEqual(status, 0)
        self.assertIn("Skipped 1: no C++ program", text)
        self.assertIn("not complete", text)

    def test_a_job_that_hangs_or_does_not_exist_is_a_failure(self) -> None:
        with patch.object(check, "LIMIT_S", 0.5):
            self.assertEqual(python("import time; time.sleep(20)").problem, "no end in time")
        self.assertTrue(check.run(check.Job("missing", ("/no/such/program",))).problem)

    def test_every_test_belongs_to_a_job(self) -> None:
        # In a process of its own, because this one may have loaded the tests by other names
        with tempfile.TemporaryDirectory() as folder:
            # Another version of the package is installed. It must not be the one that counts
            (Path(folder) / "security_hub.py").write_text("raise ImportError('the wrong one')")
            found = subprocess.run(
                (sys.executable, "-c", (
                    "import sys; sys.path.insert(0, 'scripts'); import check\n"
                    "for job in check.find_tests(): print(job.name, job.tests)")),
                cwd=check.ROOT, env={**os.environ, "PYTHONPATH": folder}, capture_output=True,
                text=True, timeout=100)
        self.assertEqual(found.returncode, 0, found.stderr)
        self.assertNotIn("the wrong one", found.stdout + found.stderr)
        jobs = dict(re.findall(r"^(tests\.\S+) (\d+)$", found.stdout, re.MULTILINE))
        own = sum(name.startswith("test_") for name in dir(HarnessTests))
        self.assertEqual(jobs.get("tests.repository.test_check.HarnessTests"), str(own))
        self.assertGreater(sum(map(int, jobs.values())), 500)


if __name__ == "__main__":
    unittest.main()
