#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests that every command reports bad input as one clear line.
"""

import contextlib
import io
import json
import os
import tempfile
from pathlib import Path
from typing import Any
from unittest import TestCase
from unittest.mock import patch

from security_hub.ml import ota_train, score, train
from security_hub.simulation.ota import cli
from security_hub.simulation.ota.runner import ExperimentRunner

EXAMPLES = Path(__file__).resolve().parents[2] / "examples/data"
NORMAL = str(EXAMPLES / "normal_telemetry.jsonl")
MIXED = str(EXAMPLES / "mixed_telemetry.jsonl")
SCENARIO = str(EXAMPLES / "ota_packet_scenario.json")
BAD_FILES = {
    "empty": b"", "list": b"[1, 2]", "number": b"5", "cut": b'{"a":',
    "binary": b"\xff\xfe\x00", "deep": b"[" * 100_000, "metrics": b'{"metrics": [1]}',
}


class CommandTests(TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(directory.name)
        for name, content in BAD_FILES.items():
            Path(name).write_bytes(content)

    def run_command(self, module, *arguments: str) -> tuple[Any, str, str]:
        output, errors, status = io.StringIO(), io.StringIO(), 0
        with (
            patch("sys.argv", ["command", *arguments]),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
        ):
            try:
                module.main()
            except SystemExit as stop:
                status = stop.code or 0
        return status, output.getvalue(), errors.getvalue()

    def assert_refused(self, module, *arguments: str) -> None:
        status, output, errors = self.run_command(module, *arguments)
        self.assertEqual((status, output), (2, ""), arguments)
        self.assertRegex(errors, r"error: \S")

    def simulate(self, *arguments: str) -> tuple[Any, str, str]:
        return self.run_command(
            cli, SCENARIO, "--demo-context", "--no-pacing", "--output-dir", "out",
            *arguments,
        )

    def test_unreadable_files_are_refused(self) -> None:
        self.run_command(train, NORMAL, "model.json")
        for name in (*BAD_FILES, "missing", "."):
            with self.subTest(name=name):
                self.assert_refused(train, name, "new.json")
                self.assert_refused(score, "model.json", name)
                self.assert_refused(score, name, MIXED)
                self.assert_refused(cli, name, "--demo-context")
                self.assert_refused(cli, SCENARIO, "--context-file", name)
                self.assert_refused(cli, SCENARIO, "--demo-context", "--model", name)
        self.assertFalse(Path("new.json").exists())
        self.assertFalse(Path("artifacts").exists())

    def test_telemetry_commands_find_the_simulated_attacks(self) -> None:
        self.assertEqual(self.run_command(train, NORMAL, "new/model.json")[0], 0)
        status, output, _ = self.run_command(score, "new/model.json", MIXED)
        self.assertEqual(status, 0)
        for line in map(json.loads, output.splitlines()):
            with self.subTest(event=line["event_id"]):
                self.assertIs(
                    line["anomaly"], not line["event_id"].startswith("new-normal")
                )
                self.assertFalse(line["executable"])

    def test_bad_arguments_are_refused(self) -> None:
        for threshold in ("nan", "inf", "0", "-1"):
            self.assert_refused(train, NORMAL, "x.json", "--threshold", threshold)
        self.assert_refused(ota_train, "x.json", "--workers", "0")
        self.assert_refused(cli, SCENARIO)
        self.assert_refused(cli, SCENARIO, "--demo-context", "--run-id", "../x")

    def test_unusual_events_are_scored_or_refused_clearly(self) -> None:
        self.run_command(train, NORMAL, "model.json")
        event = json.loads(Path(NORMAL).read_text().splitlines()[0])
        for change, expected in (({"event_id": ["x"]}, "line-1"), ({"event_id": None}, "line-1")):
            Path("event.jsonl").write_text(json.dumps({**event, **change}) + "\n\n")
            _, output, _ = self.run_command(score, "model.json", "event.jsonl")
            self.assertEqual(json.loads(output)["event_id"], expected)
        for value in (10**400, -1, True, None, "5"):
            metrics = {**event["metrics"], "latency_ms": value}
            Path("event.jsonl").write_text(json.dumps({"metrics": metrics}))
            self.assert_refused(score, "model.json", "event.jsonl")

    def test_an_interrupt_ends_with_one_line(self) -> None:
        with patch.object(train, "load_jsonl", side_effect=KeyboardInterrupt):
            status, _, errors = self.run_command(train, NORMAL, "model.json")
        self.assertEqual((status, errors), (130, "error: interrupted\n"))

    def test_an_existing_report_is_never_replaced(self) -> None:
        self.assertEqual(self.simulate("--run-id", "same")[0], 0)
        before = Path("out/same.json").read_bytes()
        status, _, errors = self.simulate("--run-id", "same")
        self.assertEqual(status, 2)
        self.assertIn("already exists", errors)
        self.assertEqual(Path("out/same.json").read_bytes(), before)

    def test_failed_and_cancelled_runs_leave_a_record(self) -> None:
        original = ExperimentRunner().__class__._verify_baseline
        for error, state, expected in (
            (RuntimeError("broken"), "FAILED", 1), (KeyboardInterrupt(), "CANCELLED", 130)
        ):
            with self.subTest(state=state):
                with patch.object(ExperimentRunner, "_verify_baseline", side_effect=error):
                    status, output, _ = self.simulate("--run-id", state)
                record = json.loads(Path(f"out/{state}.json").read_text())
                self.assertEqual((status, record["state"]), (expected, state))
                self.assertEqual(json.loads(output)["state"], state)
                self.assertEqual(
                    record["completed_packets"] + record["incomplete_packets"], 100
                )
                self.assertRegex(record["build_hash"], r"^[0-9a-f]{64}$")
        self.assertIs(ExperimentRunner._verify_baseline, original)

    def test_a_failed_export_is_visible(self) -> None:
        Path("out").mkdir()
        Path("out/hub-events.jsonl").write_text("garbage\n")
        status, output, _ = self.simulate()
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(output)["export"]["state"], "export_failed")

    def test_application_authentication_needs_its_own_key(self) -> None:
        scenario = json.loads(Path(SCENARIO).read_text())
        scenario["protection"]["mode"] = "cipher_app_auth"
        Path("scenario.json").write_text(json.dumps(scenario))
        keys = {
            "cipher_key_hex": "00" * 32, "integrity_key_hex": "11" * 32,
            "shuffle_key_hex": "22" * 32, "context_ref": "lab-context-01",
        }
        for extra, expected in (({}, 1), ({"application_key_hex": "33" * 32}, 0)):
            Path("keys.json").write_text(json.dumps({**keys, **extra}))
            status, output, _ = self.run_command(
                cli, "scenario.json", "--context-file", "keys.json", "--no-pacing"
            )
            self.assertEqual(status, expected, output)
