#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Check every claim in validators.toml offline, and say what was confirmed.

A claim is proven by numbers in stored measurements, by tests that run now, or by both. The
numbers are not measured again: that takes minutes, and depends on the computer. The tests run
in a few processes side by side. In each one, a connection to any other computer is refused
and counts as a failure, so the result does not depend on a network.

The exit status is 0 if nothing failed, 1 if a claim failed, and 2 if the file is wrong. A
claim whose optional extra is missing is "not checked", which ``--strict`` treats as a failure.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from decimal import ROUND_HALF_EVEN, ROUND_HALF_UP, Decimal, InvalidOperation
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
_HOLDS = ("yes", "partly", "no")
_NEEDS = {"clearance": ("cryptography", "river"), "sba": ("cryptography", "h2"), "native": ()}
_CLAIM = {"id": str, "text": str, "holds": str, "needs": str, "tests": list, "measured": list}
_MEASURED = {"file": str, "find": str, "shown": str, "scale": float, "at_least": float, "at_most": float}
_TEST = re.compile(r"tests(\.\w+)+\.test_\w+")
_LONGEST_S = 120


class ClaimError(ValueError):
    """The file with the claims cannot be used."""


@dataclass(frozen=True)
class Measured:
    """A number in a stored measurement."""

    file: str
    find: re.Pattern[str]
    shown: str
    scale: Decimal
    at_least: Decimal | None
    at_most: Decimal | None

    def problem(self, root: Path) -> str:
        """Return what is wrong, or an empty text."""
        try:
            text = (root / self.file).read_text(encoding="utf-8")
        except OSError:
            return f"{self.file} cannot be read"
        found = list(self.find.finditer(text))
        if len(found) != 1:
            return f"{self.file}: expected one match, found {len(found)} for {self.find.pattern}"
        value = number(found[0][1])
        shown = number(self.shown)
        unit = Decimal(1).scaleb(-len(self.shown.partition(".")[2]))
        # The middle between two numbers may be rounded either way
        rounded = {(value * self.scale).quantize(unit, way) for way in (ROUND_HALF_UP, ROUND_HALF_EVEN)}
        if shown not in rounded:
            return f"{self.file}: the page says {self.shown}, but {value * self.scale} was measured"
        if self.at_least is not None and value < self.at_least:
            return f"{self.file}: {value} is below {self.at_least}"
        if self.at_most is not None and value > self.at_most:
            return f"{self.file}: {value} is above {self.at_most}"
        return ""


@dataclass(frozen=True)
class Claim:
    """One promise, and what proves it."""

    id: str
    text: str
    holds: str
    needs: str = ""
    tests: tuple[str, ...] = ()
    measured: tuple[Measured, ...] = ()


@dataclass
class Result:
    """What was found out about one claim."""

    claim: Claim
    status: str = "confirmed"
    problems: list[str] = field(default_factory=list)


def number(text: str) -> Decimal:
    """Read a number such as 1,039."""
    try:
        return Decimal(text.replace(",", ""))
    except InvalidOperation as error:
        raise ClaimError(f"not a number: {text!r}") from error


def _fields(item: object, known: dict[str, type], needed: set[str], where: str) -> dict[str, Any]:
    """Check the names and types in one table, so that a typing mistake switches nothing off."""
    if not isinstance(item, dict):
        raise ClaimError(f"{where}: expected a table")
    if unknown := set(item) - set(known):
        raise ClaimError(f"{where}: unknown field {', '.join(sorted(unknown))}")
    if missing := needed - set(item):
        raise ClaimError(f"{where}: {', '.join(sorted(missing))} is missing")
    for name, value in item.items():
        expected = (int, float) if known[name] is float else known[name]
        if isinstance(value, bool) or not isinstance(value, expected) or value in ("", []):
            raise ClaimError(f"{where}: {name} has a wrong value")
    return item


def _measured(item: object, where: str) -> Measured:
    """Read one [[claim.measured]] table."""
    table = _fields(item, _MEASURED, {"file", "find", "shown"}, where)
    path = Path(table["file"])
    if path.is_absolute() or ".." in path.parts:
        raise ClaimError(f"{where}: the file must be inside the repository")
    try:
        find = re.compile(table["find"])
    except re.error as error:
        raise ClaimError(f"{where}: {error}") from error
    if find.groups != 1:
        raise ClaimError(f"{where}: find needs exactly one group")
    number(table["shown"])
    limits = [None if table.get(name) is None else Decimal(str(table[name]))
              for name in ("at_least", "at_most")]
    return Measured(table["file"], find, table["shown"], Decimal(str(table.get("scale", 1))), *limits)


def load(path: Path) -> list[Claim]:
    """Read and check the file with the claims."""
    try:
        import tomllib
    except ImportError:
        raise ClaimError("reading TOML needs Python 3.11 or later") from None
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ClaimError(f"{path.name}: {error}") from error
    _fields(data, {"version": int, "claim": list}, {"version", "claim"}, path.name)
    if data["version"] != 1:
        raise ClaimError("only version 1 is known")
    claims: list[Claim] = []
    for position, item in enumerate(data["claim"], start=1):
        where = f"claim {item.get('id', position) if isinstance(item, dict) else position}"
        table = _fields(item, _CLAIM, {"id", "text", "holds"}, where)
        tests, measured = table.get("tests", []), table.get("measured", [])
        if table["holds"] not in _HOLDS:
            raise ClaimError(f"{where}: holds must be yes, partly, or no")
        if table.get("needs", "sba") not in _NEEDS:
            raise ClaimError(f"{where}: needs must be one of {', '.join(_NEEDS)}")
        if not tests and not measured:
            raise ClaimError(f"{where}: nothing proves it")
        if not all(isinstance(name, str) and _TEST.fullmatch(name) for name in tests):
            raise ClaimError(f"{where}: a test needs its full name")
        claims.append(Claim(
            table["id"], table["text"], table["holds"], table.get("needs", ""), tuple(tests),
            tuple(_measured(entry, where) for entry in measured)))
    for name in ("id", "text"):
        values = [getattr(claim, name) for claim in claims]
        if len(set(values)) != len(values):
            raise ClaimError(f"two claims have the same {name}")
    return claims


def available(need: str) -> bool:
    """Return whether an optional extra, or the C++ program, is there."""
    if need == "native":
        program = Path(os.environ.get("SBA_NATIVE", ROOT / "native/build/sba-native"))
        return program.is_file() and available("sba")
    return all(importlib.util.find_spec(name) for name in _NEEDS.get(need, ()))


# --- Tests in processes of their own ----------------------------------------------------------


def _only_this_computer(event: str, arguments: tuple[Any, ...]) -> None:
    """Refuse every connection to another computer, and remember that it was tried."""
    if event in ("socket.connect", "socket.sendto"):
        address = arguments[1]
        host = address[0] if isinstance(address, tuple) else ""  # A path is a local socket
    elif event in ("socket.getaddrinfo", "socket.gethostbyname"):
        host = arguments[0]
    else:
        return
    host = host.decode() if isinstance(host, bytes) else host
    if host not in (None, "", "localhost", "::1") and not str(host).startswith("127."):
        _tried.append(str(host))
        raise OSError(f"offline: no connection to {host}")


_tried: list[str] = []


def _child(names: list[str]) -> None:
    """Run tests, and print the problem of each one as the last line."""
    sys.addaudithook(_only_this_computer)
    problems: dict[str, str] = {}
    for name in names:
        _tried.clear()
        result = unittest.TestResult()
        unittest.defaultTestLoader.loadTestsFromName(name).run(result)
        if result.errors or result.failures:
            report = (result.errors + result.failures)[0][1].strip().splitlines()
            problems[name] = report[-1] if report else "failed"
        elif result.testsRun != 1 or result.skipped or result.expectedFailures:
            problems[name] = "did not run"
        elif result.unexpectedSuccesses:
            problems[name] = "passed, but a failure was expected"
        else:
            problems[name] = ""
        if _tried:
            problems[name] = f"tried to reach {_tried[0]}"
    print(json.dumps(problems))


def run_tests(names: list[str], root: Path) -> dict[str, str]:
    """Run tests in one process for each class, and return the problem of each test."""
    groups: dict[str, list[str]] = {}
    for name in dict.fromkeys(names):
        groups.setdefault(name.rpartition(".")[0], []).append(name)
    paths = [str(root), str(root / "src"), *filter(None, [os.environ.get("PYTHONPATH")])]
    environment = {**os.environ, "PYTHONPATH": os.pathsep.join(paths)}

    def run(group: list[str]) -> dict[str, str]:
        try:
            done = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "--child", *group], cwd=root,
                env=environment, capture_output=True, text=True, timeout=_LONGEST_S)
            found = json.loads(done.stdout.splitlines()[-1])
        except (subprocess.TimeoutExpired, IndexError, ValueError):
            found = {}
        return {name: found.get(name, "gave no result") for name in group}

    problems: dict[str, str] = {}
    with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        for part in pool.map(run, groups.values()):
            problems |= part
    return problems


def validate(claims: list[Claim], root: Path = ROOT) -> list[Result]:
    """Check every claim. One failed check is enough to fail a claim."""
    ready = {claim.id: available(claim.needs) for claim in claims}
    tests = run_tests([name for claim in claims if ready[claim.id] for name in claim.tests], root)
    results = []
    for claim in claims:
        result = Result(claim)
        result.problems += [problem for item in claim.measured if (problem := item.problem(root))]
        if ready[claim.id]:
            result.problems += [f"{name}: {tests[name]}" for name in claim.tests if tests[name]]
        if result.problems:
            result.status = "failed"
        elif not ready[claim.id]:
            result.status, result.problems = "not checked", [f"needs {claim.needs}"]
        results.append(result)
    return results


def main(arguments: list[str] | None = None) -> int:
    """Check the claims and print one line for each."""
    parser = argparse.ArgumentParser(description="Check every claim in validators.toml offline.")
    parser.add_argument("ids", nargs="*", help="only these claims, such as M4 or S11")
    parser.add_argument("--file", type=Path, default=ROOT / "validators.toml")
    parser.add_argument("--strict", action="store_true", help="fail if a claim was not checked")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    options = parser.parse_args(arguments)
    start = time.monotonic()
    try:
        claims = load(options.file)
        if unknown := set(options.ids) - {claim.id for claim in claims}:
            raise ClaimError(f"unknown claim: {', '.join(sorted(unknown))}")
        results = validate([c for c in claims if not options.ids or c.id in options.ids])
    except ClaimError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    counts = {status: sum(item.status == status for item in results)
              for status in ("confirmed", "failed", "not checked")}
    if options.json:
        print(json.dumps({"counts": counts, "claims": [
            {"id": item.claim.id, "text": item.claim.text, "holds": item.claim.holds,
             "status": item.status, "problems": item.problems} for item in results]}, indent=2))
    else:
        for item in results:
            proof = " and ".join(filter(None, (
                "stored numbers" if item.claim.measured else "", "tests" if item.claim.tests else "")))
            print(f"{item.claim.id:4} {item.status:12} holds: {item.claim.holds:7} {item.claim.text} ({proof})")
            for problem in item.problems:
                print(f"     {problem}")
        print(", ".join(f"{count} {status}" for status, count in counts.items())
              + f", in {time.monotonic() - start:.1f} s")
    return int(counts["failed"] > 0 or (options.strict and counts["not checked"] > 0))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        _child(sys.argv[2:])
    else:
        sys.exit(main())
