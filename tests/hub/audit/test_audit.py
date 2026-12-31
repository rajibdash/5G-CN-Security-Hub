#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the audit log and its witness on another host.
"""

import json
import re
import threading
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

try:
    import resource
except ModuleNotFoundError:  # Windows
    resource = None

from security_hub.hub.audit.audit_log import LogPlace
from security_hub.hub import (
    AccessPolicy,
    AuditLog,
    AuditWitness,
    DeviceState,
    QuarantineController,
    RemoteWitness,
    delete_archives,
    export_siem,
    verify_archives,
    verify_audit_log,
)

from tests.hub.lab import GOOD, KEY, RECORD, HubTestCase


class WitnessTests(HubTestCase):
    """An audit witness, reached directly instead of over a network."""

    def setUp(self) -> None:
        super().setUp()
        self.kept = self.path.with_name("witness.jsonl")
        self.witness = AuditWitness(self.kept)
        self.remote = RemoteWitness(self)

    def post(self, path: str, body: Mapping[str, object]) -> dict[str, Any]:
        status, answer = self.witness.handle("hub-1", "hub", path, body)
        if status != 200:
            raise {400: ValueError}.get(status, OSError)(answer["error"])
        return answer

    def test_a_shortened_or_rewritten_log_is_noticed(self) -> None:
        audit = AuditLog(self.path, KEY, witness=self.remote)
        for _ in range(3):
            audit.append(**RECORD)
        self.assertEqual(self.remote.last(), (3, audit.head))
        text = self.path.read_text()
        self.path.write_text("".join(text.splitlines(keepends=True)[:2]))
        with self.assertRaisesRegex(ValueError, "missing"):
            AuditLog(self.path, KEY, witness=self.remote)
        # Someone with the audit key writes a new, valid log of the same length
        self.path.unlink()
        forged = AuditLog(self.path, KEY)
        for _ in range(3):
            forged.append(**{**RECORD, "outcome": "allow"})
        with self.assertRaisesRegex(ValueError, "does not match"):
            AuditLog(self.path, KEY, witness=self.remote)
        self.path.write_text(text)
        self.witness = AuditWitness(self.kept)  # The witness restarts too
        self.assertEqual(AuditLog(self.path, KEY, witness=self.remote).count, 3)

    def test_the_witness_never_goes_back(self) -> None:
        self.remote.save(5, "a" * 64)
        self.remote.save(5, "a" * 64)  # Sent again after a lost answer
        for count, head in ((5, "b" * 64), (4, "a" * 64)):
            with self.assertRaisesRegex(OSError, "went back"):
                self.remote.save(count, head)
        wrong: list[Any] = [(0, "a" * 64), (True, "a" * 64), (6, "A" * 64), (6, None)]
        for count, head in wrong:
            with self.subTest(count=count, head=head), self.assertRaises(OSError):
                self.remote.save(count, head)
        self.assertEqual(len(self.kept.read_text().splitlines()), 1)
        for arguments, status in (
            (("hub-1", "device", "/v1/last", {}), 403), (("", "hub", "/v1/last", {}), 403),
            (("hub-1", "hub", "/v1/admit", {}), 404), (("hub-1", "hub", "/v1/last", []), 400),
        ):
            self.assertEqual(self.witness.handle(*arguments)[0], status)
        self.assertEqual(
            self.witness.handle("hub-2", "hub", "/v1/last", {})[1]["count"], 0
        )

    def test_no_decision_without_the_witness(self) -> None:
        hub = QuarantineController(
            AccessPolicy(), AuditLog(self.path, KEY, witness=self.remote)
        )
        nonce = hub.admit("d")
        with patch.object(self.witness, "_store", side_effect=OSError("full")):
            with self.assertRaises(OSError):
                hub.submit_evidence("d", nonce, GOOD)
        self.assertIs(hub.state("d"), DeviceState.QUARANTINED)
        self.assertEqual(
            hub.submit_evidence("d", hub.next_nonce("d"), GOOD).outcome.value, "allow"
        )

    def test_a_crash_while_archiving_is_not_reported_as_missing_records(self) -> None:
        copy = self.path.with_name("head")
        audit = AuditLog(self.path, KEY, head_copy=copy, witness=self.remote)
        audit.append(**RECORD)
        with patch.object(Path, "rename", side_effect=OSError("stopped")):
            with self.assertRaises(OSError):
                audit.archive(self.path.with_name("archive"))
        restarted = AuditLog(self.path, KEY, head_copy=copy, witness=self.remote)
        self.assertEqual(restarted.count, 1)
        restarted.archive(self.path.with_name("archive"))
        self.assertEqual(self.remote.last(), (2, restarted.head))


# TODO: N3 - Test the retention time and fields that an operator chooses.
class ReadOnTests(HubTestCase):
    """A reader that comes back for the new records only."""

    def add(self, *reasons: str) -> None:
        for reason in reasons:
            self.audit.append(**{**RECORD, "reason": reason})

    def read(self, place: LogPlace, most: int = 2_000) -> tuple[list[str], LogPlace]:
        records, place = self.audit.read_on(place, most)
        return [record["reason"] for record in records if record["event"] == "e"], place

    def test_each_record_comes_once_and_in_order(self) -> None:
        found, place = self.read(LogPlace())
        self.assertEqual(found, [])
        self.add("1", "2", "3")
        found, place = self.read(place, most=2)
        self.assertEqual(found, ["1", "2"])
        self.add("4")
        found, place = self.read(place)
        self.assertEqual(found, ["3", "4"])
        self.assertEqual(self.read(place)[0], [])

    def test_archived_records_are_not_missed(self) -> None:
        self.add("1", "2")
        found, place = self.read(LogPlace(), most=1)
        self.audit.archive(self.path.parent / "old")
        self.add("3")
        self.audit.archive(self.path.parent / "old")
        self.add("4")
        found += self.read(place)[0]
        self.assertEqual(found, ["1", "2", "3", "4"])
        # Without the archives, the reader goes on with what is left
        delete_archives(self.path.parent / "old", self.path, KEY, datetime.now(timezone.utc) + timedelta(1))
        self.assertEqual(self.read(place)[0], ["4"])

    def test_it_starts_in_a_log_that_was_archived_before(self) -> None:
        self.add("1")
        self.audit.archive(self.path.parent / "old")
        self.add("2")
        self.audit = AuditLog(self.path, KEY)
        self.assertEqual(self.read(LogPlace())[0], ["2"])

    def test_a_record_that_is_only_half_written_is_left_for_later(self) -> None:
        self.add("1")
        with self.path.open("a") as stream:
            stream.write('{"sequence": 2, "ev')
        self.assertEqual(self.read(LogPlace())[0], ["1"])

    def test_a_change_in_the_new_part_is_noticed(self) -> None:
        self.add("1")
        _, place = self.read(LogPlace())
        self.add("good")
        text = self.path.read_text()
        for changed in (text.replace("good", "evil"), text.splitlines(keepends=True)[0] * 2):
            self.path.write_text(changed)
            with self.assertRaisesRegex(ValueError, "fails verification"):
                self.read(place)

    def test_reading_while_others_write(self) -> None:
        def write() -> None:
            self.add(*map(str, range(300)))

        thread = threading.Thread(target=write)
        thread.start()
        found, place = [], LogPlace()
        while len(found) < 300:
            new, place = self.read(place, most=7)
            found += new
        thread.join()
        self.assertEqual(found, list(map(str, range(300))))


class AuditTests(HubTestCase):
    def test_changes_are_detected(self) -> None:
        for number in range(3):
            self.audit.append(**{**RECORD, "subject": f"line\n{number}\u2028"})
        text = self.path.read_text(encoding="utf-8")
        lines = text.splitlines(keepends=True)
        for damaged in (
            text.replace('"o"', '"x"', 1), "".join(lines[1:]), lines[0] + lines[2],
            "".join(reversed(lines)), text[:-20], text + "{}\n", "[" * 100_000,
        ):
            self.path.write_text(damaged, encoding="utf-8")
            with self.subTest(damaged=damaged[:30]):
                with self.assertRaisesRegex(ValueError, "fails verification"):
                    AuditLog(self.path, KEY)
        self.path.write_text(text, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "line 1"):
            verify_audit_log(self.path, b"z" * 32)

    def test_it_continues_after_a_restart_with_one_writer_only(self) -> None:
        self.audit.append(**RECORD)
        restarted = AuditLog(self.path, KEY)
        restarted.append(**RECORD)
        self.assertEqual(verify_audit_log(self.path, KEY), (2, restarted.head))
        with self.assertRaisesRegex(OSError, "changed by something else"):
            self.audit.append(**RECORD)

    def test_parallel_threads_keep_the_chain_valid(self) -> None:
        threads = [
            threading.Thread(
                target=lambda: [self.audit.append(**RECORD) for _ in range(50)]
            )
            for _ in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(verify_audit_log(self.path, KEY)[0], 400)

    def test_archives_form_one_chain(self) -> None:
        moments = iter(range(1, 100))
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        audit = AuditLog(
            self.path, KEY, clock=lambda: start + timedelta(days=next(moments))
        )
        folder = self.path.with_name("archive")
        for _ in range(3):
            audit.append(**RECORD)
            audit.append(**RECORD)
            audit.archive(folder)
        audit.append(**RECORD)
        self.assertEqual(verify_archives(folder, self.path, KEY), 10)
        self.assertEqual(AuditLog(self.path, KEY).count, 10)
        with self.assertRaisesRegex(ValueError, "reserved"):
            audit.append(**{**RECORD, "event": "log_continued"})
        first, second, third = sorted(folder.iterdir())
        with self.assertRaises(OSError):
            AuditLog(self.path.with_name("empty.jsonl"), KEY).archive(folder)
        # An archive that is missing from the middle is noticed, and stops deletion
        second.rename(self.path.with_name("taken"))
        with self.assertRaisesRegex(ValueError, "missing"):
            delete_archives(folder, self.path, KEY, start + timedelta(days=99))
        self.path.with_name("taken").rename(second)
        self.assertEqual(
            delete_archives(folder, self.path, KEY, start + timedelta(days=4)), [first.name]
        )
        self.assertEqual(verify_archives(folder, self.path, KEY), 8)
        self.assertEqual(sorted(folder.iterdir()), [second, third])

    def test_archiving_survives_a_crash_between_its_steps(self) -> None:
        folder = self.path.with_name("archive")
        self.audit.append(**RECORD)
        with patch.object(Path, "rename", side_effect=OSError("stopped")):
            with self.assertRaises(OSError):
                self.audit.archive(folder)
        restarted = AuditLog(self.path, KEY)
        self.assertEqual(restarted.count, 1)
        target = restarted.archive(folder)
        # Stopped after the first of the two renames
        self.path.rename(self.path.with_name(self.path.name + ".next"))
        self.assertEqual(AuditLog(self.path, KEY).count, 2)
        self.assertEqual(verify_archives(folder, self.path, KEY), 2)
        self.assertEqual(target.name, "audit-000000000001.jsonl")

    def test_a_copy_of_the_head_shows_missing_records(self) -> None:
        copy = self.path.with_name("head")
        audit = AuditLog(self.path, KEY, head_copy=copy)
        for _ in range(3):
            audit.append(**RECORD)
        text, saved = self.path.read_text(), copy.read_text()
        lines = text.splitlines(keepends=True)
        for content in ("".join(lines[:2]), ""):
            self.path.write_text(content)
            with self.assertRaisesRegex(ValueError, "missing"):
                AuditLog(self.path, KEY, head_copy=copy)
        self.path.write_text(text)
        copy.write_text(saved[:-1] + ("0" if saved[-1] != "0" else "1"))
        with self.assertRaisesRegex(ValueError, "does not match"):
            AuditLog(self.path, KEY, head_copy=copy)
        # The Hub stopped after writing a record and before updating the copy
        copy.write_text(f"2 {json.loads(lines[1])['mac']}")
        self.assertEqual(AuditLog(self.path, KEY, head_copy=copy).count, 3)

    def test_siem_export(self) -> None:
        hostile = 'a"] \\ [x="1"]\n<13>1 forged\u2028'
        self.audit.append(**{**RECORD, "subject": hostile, "outcome": "deny"})
        self.audit.append(**RECORD)
        target = self.path.with_name("siem.log")
        self.assertEqual(export_siem(self.path, KEY, target), 2)
        lines = target.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        self.assertRegex(lines[0], r"^<108>1 \S+ - security-hub - - \[audit@32473 .*\]$")
        self.assertTrue(lines[1].startswith("<109>1 "))
        # Every quote or bracket inside a value is escaped, so none can end it early
        value = re.findall(r' subject="((?:[^"\\\]]|\\.)*)" ', lines[0])[0]
        self.assertIn("forged", value)
        with self.assertRaises(FileExistsError):
            export_siem(self.path, KEY, target)
        self.path.write_text("changed")
        with self.assertRaisesRegex(ValueError, "fails verification"):
            export_siem(self.path, KEY, self.path.with_name("other.log"))
        self.assertFalse(self.path.with_name("other.log").exists())

    def test_only_the_listed_fields_are_stored(self) -> None:
        for fields in ({**RECORD, "imsi": "1"}, {"event": "e"}, {**RECORD, "event": 1}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.audit.append(**fields)
        with self.assertRaisesRegex(ValueError, "16 bytes"):
            AuditLog(self.path, b"short")
