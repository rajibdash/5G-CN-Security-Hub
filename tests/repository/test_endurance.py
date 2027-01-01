#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: A long run of the lab Hub must not end early because of its certificates.
"""

import contextlib
import io
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
if not (ROOT / "scripts/measure/measure_endurance.py").is_file():
    raise unittest.SkipTest("the source archive has no scripts")
try:
    from cryptography import x509
except ModuleNotFoundError:
    raise unittest.SkipTest("requires the optional clearance extra") from None
sys.path.insert(0, str(ROOT / "scripts/measure"))

import measure_endurance  # noqa: E402
from measure_hub import Lab  # noqa: E402


class EnduranceTests(unittest.TestCase):
    def test_the_certificates_last_as_long_as_the_longest_run(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            Lab(Path(folder))
            for name in ("authority", "hub", "monitor"):
                data = (Path(folder) / f"{name}.pem").read_bytes()
                end = x509.load_pem_x509_certificate(data).not_valid_after_utc
                with self.subTest(name=name):
                    self.assertGreater(end - datetime.now(timezone.utc), timedelta(hours=23.9))

    def test_a_run_that_outlives_the_certificates_is_refused(self) -> None:
        for minutes in ("1440", "0", "-1", "nan", "inf"):
            arguments = ["measure_endurance.py", "--only", "long", f"--minutes={minutes}"]
            with self.subTest(minutes=minutes), patch.object(sys, "argv", arguments), \
                    patch.object(measure_endurance, "long_run") as run, \
                    contextlib.redirect_stderr(io.StringIO()) as text:
                with self.assertRaises(SystemExit):
                    measure_endurance.main()
                run.assert_not_called()
                self.assertIn("below 1440", text.getvalue())


if __name__ == "__main__":
    unittest.main()
