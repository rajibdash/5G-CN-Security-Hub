#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Run every check of the repository side by side, and say what was not checked.

    python scripts/check.py                 # Everything
    python scripts/check.py --only tests    # One group: tests, claims, demos, or code

Each class of tests runs in a process of its own, so the whole set needs minutes instead of a
quarter of an hour. Two things keep the result honest. The tests that ran are counted and
compared with the tests that exist, and every skipped test is listed with its reason. The
result is only "complete" if nothing was skipped.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import subprocess
import sys
import time
import unittest
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GROUPS = ("tests", "claims", "demos", "code")
LIMIT_S = 900  # No job may hang for ever


@dataclass(frozen=True)
class Job:
    """One program to run. ``tests`` is how many tests it has to run."""

    name: str
    command: tuple[str, ...]
    tests: int = 0


@dataclass(frozen=True)
class Outcome:
    """What a job did. ``problem`` is empty if all went well."""

    job: Job
    problem: str
    output: str
    skipped: tuple[str, ...]
    seconds: float


def flatten(suite: unittest.TestSuite) -> Iterator[unittest.TestCase]:
    """Yield each single test of a suite."""
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


def find_tests() -> list[Job]:
    """Return one job for each class of tests. A file that cannot be loaded is a job that fails."""
    # The code of this folder, as in run, and not an older version that is installed
    sys.path[:0] = [str(ROOT), str(ROOT / "src")]
    found = unittest.TestLoader().discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
    classes: Counter[str] = Counter()
    files: list[str] = []
    for test in flatten(found):
        kind = type(test)
        if kind.__module__.startswith("tests."):
            classes[f"{kind.__module__}.{kind.__qualname__}"] += 1
        else:  # A stand-in of the loader for a file that is broken or skips itself as a whole
            files.append(test.id().split(".", 3)[-1])
    python = (sys.executable, "-m", "unittest")
    jobs = [Job(name, (*python, "-v", name), count) for name, count in classes.items()]
    for name in files:
        folder, _, file = name.rpartition(".")
        jobs.append(Job(name, (*python, "discover", "-v", "-s", folder.replace(".", "/"),
                               "-t", ".", "-p", f"{file}.py"), 1))
    return jobs


def find_jobs(group: str) -> list[Job]:
    """Return the jobs of one group."""
    if group == "tests":
        return find_tests()
    if group == "demos":
        return [Job(f"demo {path.stem}", (sys.executable, str(path)))
                for path in sorted((ROOT / "examples/demos").glob("run_*.py"))]
    if group == "claims":
        return [Job("claims", (sys.executable, "scripts/data/validate_claims.py", "--strict"))]
    verify = "from security_hub.agents.repository import main; raise SystemExit(main())"
    return [Job("style", (sys.executable, "-m", "ruff", "check", ".")),
            Job("types", (sys.executable, "-m", "pyright", "--pythonpath", sys.executable)),
            Job("repository", (sys.executable, "-c", verify))]


def judge(job: Job, status: int, output: str) -> str:
    """Return what is wrong with the result of a job, or nothing."""
    if status:
        return f"exit status {status}"
    if job.tests:
        ran = re.search(r"^Ran (\d+) tests?", output, re.MULTILINE)
        if not ran or int(ran[1]) != job.tests:
            return f"{ran[1] if ran else 0} of {job.tests} tests ran"
    return ""


def run(job: Job) -> Outcome:
    """Run one job, and read what it says."""
    paths = [str(ROOT / "src"), os.environ.get("PYTHONPATH", "")]
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, paths))}
    start = time.monotonic()
    try:
        done = subprocess.run(
            job.command, cwd=ROOT, env=environment, stdin=subprocess.DEVNULL, check=False,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=LIMIT_S,
        )
        output = done.stdout.decode(errors="replace")
        problem = judge(job, done.returncode, output)
    except subprocess.TimeoutExpired as error:
        output, problem = (error.stdout or b"").decode(errors="replace"), "no end in time"
    except OSError as error:
        output, problem = "", str(error)
    skipped = tuple(re.findall(r"skipped ['\"](.+)['\"]$", output, re.MULTILINE))
    return Outcome(job, problem, output, skipped, time.monotonic() - start)


def report(outcomes: list[Outcome]) -> int:
    """Print the failures, the skipped tests, and the sum. Return the exit status."""
    failed = [item for item in outcomes if item.problem]
    for item in failed:
        print(f"\n=== {item.job.name}: {item.problem}\n{item.output[-4000:]}")
    skipped = Counter(reason for item in outcomes for reason in item.skipped)
    for reason, count in skipped.most_common():
        print(f"Skipped {count}: {reason}")
    tests = sum(item.job.tests for item in outcomes)
    slowest = max(outcomes, key=lambda item: item.seconds)
    print(f"\n{len(outcomes)} jobs, {tests} tests, {sum(skipped.values())} skipped, "
          f"{len(failed)} jobs failed. Slowest: {slowest.job.name}, {slowest.seconds:.0f} s")
    print("FAILED" if failed else "Passed, but not complete" if skipped else "Passed, complete")
    return 1 if failed else 0


def main() -> int:
    """Run the chosen groups."""
    parser = argparse.ArgumentParser(description="Run every check of the repository.")
    parser.add_argument("--only", choices=GROUPS, action="append", help="one group; can be repeated")
    parser.add_argument("--jobs", type=int, default=max(1, min(6, (os.cpu_count() or 2) - 1)),
                        help="how many programs run at once")
    chosen = parser.parse_args()
    if chosen.jobs < 1:
        parser.error("--jobs must be at least 1")
    groups = chosen.only or GROUPS
    if "code" in groups and not all(importlib.util.find_spec(name) for name in ("ruff", "pyright")):
        parser.error("the group code needs ruff and pyright: python -m pip install ruff pyright")
    jobs = [job for group in groups for job in find_jobs(group)]
    with ThreadPoolExecutor(chosen.jobs) as pool:
        return report(list(pool.map(run, jobs)))


if __name__ == "__main__":
    raise SystemExit(main())
