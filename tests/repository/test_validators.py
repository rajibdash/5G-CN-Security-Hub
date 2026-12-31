#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Compare validators.toml with the claims page, and try to fool the checker.
"""

import contextlib
import io
import re
import sys
import tempfile
from importlib.util import find_spec
from pathlib import Path
from unittest import SkipTest, TestCase

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "data"))
if not (ROOT / "validators.toml").is_file() or not find_spec("tomllib"):
    raise SkipTest("requires a repository checkout and Python 3.11")

import validate_claims as checker  # noqa: E402

GOOD = 'version = 1\n[[claim]]\nid = "A"\ntext = "a"\nholds = "yes"\n'
STORED = "[[claim.measured]]\nfile = \"m.txt\"\nfind = 'speed (\\S+) ms'\nshown = \"1.3\"\n"


def numbers(text: str) -> set[float]:
    return {float(item.replace(",", "")) for item in re.findall(r"\d+(?:,\d{3})*(?:\.\d+)?", text)}


class PageTests(TestCase):
    """The page and the file name the same claims, with the same result."""

    def setUp(self) -> None:
        self.claims = {item.text: item for item in checker.load(ROOT / "validators.toml")}
        page = (ROOT / "docs/evidence/measurements.md").read_text("utf-8")

        def rows(title: str) -> dict[str, list[str]]:
            table = page.split(f"## {title}\n", 1)[1].split("\n## ", 1)[0]
            cells = [[cell.strip() for cell in line.strip("|").split("|")]
                     for line in table.splitlines() if line.startswith("| ")]
            return {first: rest for first, *rest in cells[2:]}

        self.page, self.measured, self.tested = page, rows("Summary"), rows("Claims that tests prove")

    def test_no_claim_is_missing_on_either_side(self) -> None:
        self.assertEqual({*self.measured, *self.tested}, set(self.claims))
        self.assertGreater(len(self.measured), 10)

    def test_the_result_is_the_same(self) -> None:
        for text, (_, holds) in self.measured.items():
            word = holds.strip("*").split(",")[0].rstrip(".").lower()
            # "Yes" with a remark stays a yes. Everything between yes and no is "partly"
            word = word if word in ("yes", "no") else "no" if holds.startswith("**No") else "partly"
            with self.subTest(text):
                self.assertEqual(self.claims[text].holds, word)

    def test_every_number_in_the_summary_is_checked(self) -> None:
        """A number that nobody compares goes out of date unnoticed."""
        for text, (measured, _) in self.measured.items():
            known = set[float]()
            for item in self.claims[text].measured:
                known |= numbers(item.shown) | numbers(item.find.pattern.replace("\\", ""))
                known |= {float(limit) for limit in (item.at_least, item.at_most) if limit is not None}
            with self.subTest(text):
                self.assertEqual(numbers(measured) - known, set())

    def test_the_named_tests_are_the_ones_that_run(self) -> None:
        for text, (names,) in self.tested.items():
            with self.subTest(text):
                self.assertEqual(re.findall(r"`(\w+)`", names),
                                 [name.rpartition(".")[2] for name in self.claims[text].tests])

    def test_the_training_times_are_the_stored_ones(self) -> None:
        stored = (ROOT / "docs/evidence/raw/training.txt").read_text("utf-8")
        for events in ("20,160", "40,320", "120,960"):
            row = re.compile(rf"^\| {events} \|.*$", re.M)
            self.assertEqual(row.findall(self.page), row.findall(stored))


class CheckerTests(TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder / "tests").mkdir()
        (self.folder / "tests/__init__.py").touch()

    def check(self, text: str, stored: str = "speed 1.25 ms") -> checker.Result:
        (self.folder / "m.txt").write_text(stored, "utf-8")
        (self.folder / "v.toml").write_text(text, "utf-8")
        (result,) = checker.validate(checker.load(self.folder / "v.toml"), self.folder)
        return result

    def problem(self, body: str) -> str:
        """Run one test method with this body, and return the problem."""
        lines = "".join(f"        {line}\n" for line in body.splitlines())
        (self.folder / "tests/test_x.py").write_text(
            "import socket, unittest\nclass T(unittest.TestCase):\n    def test_a(self):\n" + lines, "utf-8")
        result = self.check(GOOD + 'tests = ["tests.test_x.T.test_a"]')
        self.assertEqual(result.status, "failed" if result.problems else "confirmed")
        return " ".join(result.problems)

    def test_stored_numbers(self) -> None:
        for stored, more, status in (
            ("speed 1.25 ms", "", "confirmed"), ("speed 1.34 ms", "", "confirmed"),
            ("speed 1.36 ms", "", "failed"), ("speed 1.25 ms", "at_most = 1.2", "failed"),
            ("speed 1.25 ms", "at_least = 1.3", "failed"), ("nothing", "", "failed"),
            ("speed 1.3 ms speed 1.3 ms", "", "failed"), ("speed 1,300 ms", "scale = 0.001", "confirmed"),
        ):
            with self.subTest(stored=stored, more=more):
                self.assertEqual(self.check(GOOD + STORED + more, stored).status, status)

    def test_a_missing_file_fails(self) -> None:
        self.assertEqual(self.check(GOOD + STORED.replace("m.txt", "gone.txt")).status, "failed")

    def test_only_a_test_that_ran_and_passed_counts(self) -> None:
        self.assertEqual(self.problem("pass"), "")
        for body, reason in (
            ("self.fail('wrong')", "wrong"), ("raise ValueError('broken')", "broken"),
            ("self.skipTest('no')", "did not run"), ("import os; os._exit(0)", "gave no result"),
            ("raise SystemExit", "SystemExit"), ("print('{}')", ""),
        ):
            with self.subTest(body):
                found = self.problem(body)
                self.assertIn(reason, found)
                self.assertEqual(bool(found), bool(reason))

    def test_a_test_that_does_not_exist_fails(self) -> None:
        self.assertEqual(self.check(GOOD + 'tests = ["tests.test_x.T.test_gone"]').status, "failed")

    def test_no_other_computer_is_reached(self) -> None:
        """Also a test that hides the refused connection does not pass."""
        for body in ("socket.create_connection(('192.0.2.1', 80), 1)",
                     "try: socket.getaddrinfo('hub.example', 80)\nexcept OSError: pass",
                     "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
                     "try: s.sendto(b'x', ('192.0.2.1', 9))\nexcept OSError: pass\nfinally: s.close()"):
            with self.subTest(body):
                self.assertIn("tried to reach", self.problem(body))
        self.assertEqual(self.problem(
            "with socket.create_server(('127.0.0.1', 0)) as s:\n"
            "    socket.create_connection(s.getsockname()).close()"), "")

    def test_a_mistake_in_the_file_is_an_error(self) -> None:
        for text in (
            "", "version = 2\nclaim = []", "version = 1", "not toml", GOOD,
            GOOD.replace('"yes"', '"maybe"') + STORED, GOOD + 'need = "sba"\n' + STORED,
            GOOD + 'needs = "gpu"\n' + STORED, GOOD + "tests = []", GOOD + 'tests = ["os.system"]',
            GOOD + "tests = [1]", GOOD + STORED + "at_last = 1", GOOD + STORED + "at_most = true",
            GOOD + STORED.replace("(\\S+)", "\\S+"), GOOD + STORED.replace("(\\S+)", "("),
            GOOD + STORED.replace("m.txt", "../m.txt"), GOOD + STORED.replace("m.txt", "/etc/hosts"),
            GOOD + STORED.replace('"1.3"', '"fast"'), GOOD + STORED + GOOD.partition("\n")[2] + STORED,
        ):
            with self.subTest(text), self.assertRaises(checker.ClaimError):
                self.check(text)

    def test_a_missing_extra_is_told_and_strict_refuses_it(self) -> None:
        real, checker.available = checker.available, lambda need: not need
        self.addCleanup(setattr, checker, "available", real)
        text = GOOD + 'needs = "sba"\ntests = ["tests.test_x.T.test_gone"]'
        self.assertEqual(self.check(text).status, "not checked")
        path = str(self.folder / "v.toml")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(checker.main(["--file", path]), 0)
            self.assertEqual(checker.main(["--file", path, "--strict"]), 1)
            self.assertEqual(checker.main(["--file", path, "unknown"]), 2)
