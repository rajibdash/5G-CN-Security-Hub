#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tamper-evident audit log: JSON lines chained with a keyed hash.

An attacker who gets into the Hub wants to remove the traces. Each record contains a keyed
hash over itself and the hash of the record before it. Changing, moving, or removing a record
breaks the chain from there on. Records cut off at the end leave a valid chain, so the
newest hash is also kept elsewhere: as ``head_copy``, or at a witness (``witness.py``).

``_append`` and ``_write`` create the chain, ``_read`` checks it. Everything else uses
those three.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from security_hub.files import parse_json

from .witness import Witness

FIELDS = ("event", "subject", "target", "outcome", "reason", "policy_version")
_START = "0" * 64
_CONTINUED = "log_continued"


@dataclass(frozen=True)
class LogPlace:
    """How far a reader has come: the file, the bytes in it, and the last record."""

    file: int = 0
    offset: int = 0
    count: int = 0
    head: str = _START


# TODO: N3 - Agree on the fields, the retention time, and who runs the witness (Q6).
class AuditLog:
    """Append-only log with one writer. Changed or reordered records fail verification.

    A second writer would break the chain, so ``append`` refuses to continue when
    the file has changed since the last record.

    Records removed from the end can only be noticed by comparing with a copy of
    the last hash. Give ``head_copy`` a path on other storage to keep that copy and
    to check it at every start. A ``witness`` on another host does the same, and the
    Hub's own host cannot change what it has already reported there.

    ``reader`` receives each record while the file is verified at the start, so that a
    caller who needs the records does not have to verify a long log twice.
    """

    def __init__(
        self,
        path: str | Path,
        key: bytes,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        head_copy: str | Path | None = None,
        witness: Witness | None = None,
        reader: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        _check_key(key)
        self._path = Path(path)
        self._key = key
        self._clock = clock
        self._lock = threading.Lock()
        self._next = self._path.with_name(self._path.name + ".next")
        if self._next.exists():  # Stopped while archiving
            if self._path.exists():
                self._next.unlink()
            else:
                self._next.rename(self._path)
        self.count, self.head = (
            verify_audit_log(self._path, key, reader) if self._path.exists() else (0, _START)
        )
        self._size = self._path.stat().st_size if self._path.exists() else 0
        self._archived: list[Path] = []  # By this object, oldest first
        self._closed = False
        self._collecting: int | None = None  # The thread that writes a batch
        self._head_copy = Path(head_copy) if head_copy else None
        self._witness = witness
        if self._head_copy and self._head_copy.exists():
            saved_count, _, saved_head = self._head_copy.read_text().partition(" ")
            self._compare_head(saved_count, saved_head)
        if witness:
            count, head = witness.last()
            self._compare_head(str(count), head)

    def _compare_head(self, saved_count: str, saved_head: str) -> None:
        """Compare the log with a saved copy of its last hash."""
        if not saved_count.isdecimal() or int(saved_count) > self.count:
            raise ValueError("records are missing from the end of the audit log")
        if not self.count:
            return  # A new log
        # The log may be ahead if the Hub stopped before it updated the copy
        for record in _verified(self._path, self._key):
            if record["sequence"] == int(saved_count) and record["mac"] != saved_head:
                raise ValueError("the audit log does not match the saved hash")

    def records(self) -> Iterator[dict[str, Any]]:
        """Yield the verified records of the current file, oldest first."""
        return _verified(self._path, self._key) if self._path.exists() else iter(())

    def read_on(self, place: LogPlace, most: int = 2_000) -> tuple[list[dict[str, Any]], LogPlace]:
        """Return the records after ``place``, verified, and the new place.

        A reader that calls this often does not verify the whole log each time. At most
        ``most`` records are returned at once, so that a long log does not hold up the
        caller. Records that were archived meanwhile are read from the archive.
        """
        with self._lock:  # Only for this: later records come after these sizes
            files = [*self._archived, self._path]
            end = self._size
        found: list[dict[str, Any]] = []
        while len(found) < most:
            path, last = files[place.file], place.file == len(files) - 1
            if path.exists():
                for record, offset in _read(path, self._key, place, end if last else None):
                    found.append(record)
                    place = LogPlace(place.file, offset, record["sequence"], record["mac"])
                    if len(found) >= most:
                        return found, place
                following = LogPlace(place.file + 1, 0, place.count, place.head)
            else:  # The archive was deleted, so the chain is taken up in the next file
                following = LogPlace(place.file + 1)
            if last:
                break
            place = following
        return found, place

    def append(self, **fields: str) -> dict[str, object]:
        """Record one decision. Only the listed text fields are accepted."""
        if set(fields) != set(FIELDS) or not all(
            isinstance(value, str) for value in fields.values()
        ):
            raise ValueError(f"an audit record needs text for: {', '.join(FIELDS)}")
        if fields["event"] == _CONTINUED:
            raise ValueError(f"the event name {_CONTINUED!r} is reserved")
        with self._lock:
            return self._append(fields)

    @contextlib.contextmanager
    def batch(self) -> Iterator[None]:
        """Let this thread write many records, and have them confirmed together at the end.

        Nothing that was recorded inside may take effect before the end, unless it only
        withdraws access. Records of other threads are confirmed one by one as always.
        """
        with self._lock:
            if self._collecting is not None:
                raise ValueError("another batch is being written")
            self._collecting = threading.get_ident()
        before = self.count
        try:
            yield
        finally:
            with self._lock:
                self._collecting = None
                if self.count > before:
                    self._report_head()

    def close(self) -> None:
        """Accept no further record. Waits for the one that is being written."""
        with self._lock:
            self._closed = True

    def _append(self, fields: dict[str, str]) -> dict[str, object]:
        """Add a record if nobody else has changed the file."""
        if self._closed:
            raise OSError("this audit log is closed")
        size = self._path.stat().st_size if self._path.exists() else 0
        if size != self._size:
            raise OSError("the audit log was changed by something else")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        record = self._write(self._path, "a", fields)
        if self._collecting != threading.get_ident():
            self._report_head()
        return record

    def _report_head(self) -> None:
        """Keep the newest hash outside the log. A failure means no decision."""
        if self._head_copy:
            temporary = self._head_copy.with_name(self._head_copy.name + ".tmp")
            temporary.write_text(f"{self.count} {self.head}")
            temporary.replace(self._head_copy)
        if self._witness:
            self._witness.save(self.count, self.head)

    def _write(self, path: Path, mode: str, fields: dict[str, str]) -> dict[str, object]:
        """Write one record. Its hash covers the previous one, which forms the chain."""
        record: dict[str, object] = {
            "sequence": self.count + 1,
            "recorded_at": self._clock().isoformat(),
            **fields,
        }
        record["mac"] = _mac(self._key, self.head, record)
        start = self._size if mode == "a" else 0
        try:
            with path.open(mode, encoding="utf-8") as stream:
                stream.write(json.dumps(record, sort_keys=True) + "\n")
        except OSError:
            # A full disk can leave half a record, which would make the log unusable
            if path.exists():
                os.truncate(path, start)
            raise
        self._size = path.stat().st_size
        self.count, self.head = self.count + 1, str(record["mac"])
        return record

    def archive(self, folder: str | Path) -> Path:
        """Move the records so far to a read-only file, and continue the same chain."""
        with self._lock:
            if self._closed or (self._witness and self._witness.needs_whole_log):
                raise OSError("this audit log cannot be archived")
            size = self._path.stat().st_size if self._path.exists() else 0
            if not size or size != self._size:
                raise OSError("the audit log is empty or was changed by something else")
            target = Path(folder) / f"audit-{self.count:012d}.jsonl"
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                raise FileExistsError(f"{target} already exists")
            # The next file is complete before the current one moves, so a crash
            # in between loses nothing
            self._write(
                self._next,
                "w",
                {
                    "event": _CONTINUED,
                    "subject": "audit-log",
                    "target": target.name,
                    "outcome": "recorded",
                    "reason": self.head,
                    "policy_version": "audit-v1",
                },
            )
            self._path.rename(target)
            self._archived.append(target)
            self._next.rename(self._path)
            target.chmod(0o400)
            # Only now: a crash before the renames discards the new record
            self._report_head()
            return target


def verify_audit_log(
    path: str | Path, key: bytes, reader: Callable[[dict[str, Any]], None] | None = None
) -> tuple[int, str]:
    """Return the record count and last hash, or raise ValueError at the first fault."""
    count, head = 0, _START
    for record in _verified(path, key):
        # After archiving, a log does not start at record 1
        count, head = int(record["sequence"]), str(record["mac"])
        if reader:
            reader(record)
    return count, head


def verify_archives(folder: str | Path, current: str | Path, key: bytes) -> int:
    """Check every archive and the current log as one chain; return the record count."""
    total, head = 0, None
    for path in [*_archives(folder), Path(current)]:
        first = next(_verified(path, key), None)
        if first is None:
            raise ValueError(f"{path}: holds no records")
        start = first["reason"] if first["event"] == _CONTINUED else _START
        if head is not None and start != head:
            raise ValueError(f"{path}: records before this file are missing")
        count, head = verify_audit_log(path, key)
        total += count - int(first["sequence"]) + 1
    return total


def delete_archives(
    folder: str | Path, current: str | Path, key: bytes, before: datetime
) -> list[str]:
    """Delete archives whose last record is older than ``before``, oldest first.

    Nothing is deleted unless the whole chain is intact. The operator has to choose
    the retention time, so there is no default (Q6).
    """
    verify_archives(folder, current, key)
    deleted = []
    for path in _archives(folder):
        *_, last = _verified(path, key)
        if datetime.fromisoformat(str(last["recorded_at"])) >= before:
            break
        path.unlink()
        deleted.append(path.name)
    return deleted


def _archives(folder: str | Path) -> list[Path]:
    """Return the archive files, oldest first."""
    return sorted(Path(folder).glob("audit-*.jsonl"))


def export_siem(path: str | Path, key: bytes, destination: str | Path) -> int:
    """Write a verified log as RFC 5424 syslog lines and return their number.

    Nothing is written if the log fails verification. The operator still has to
    choose the fields and the format that its own SIEM expects (Q6).
    """
    lines = [_syslog(record) for record in _verified(path, key)]
    # Exclusive: never replace an earlier export, or the log itself
    with Path(destination).open("x", encoding="utf-8", newline="\n") as stream:
        stream.writelines(line + "\n" for line in lines)
    return len(lines)


def _syslog(record: dict[str, object]) -> str:
    """Format one record as a line for a log server."""
    # Facility 13 (log audit); refusals are warnings, everything else is a notice
    priority = 13 * 8 + (4 if record["outcome"] == "deny" else 5)
    # RFC 5424 allows six decimals at most and Z or a numeric offset
    values = "".join(
        f' {name}="{_escape(str(record[name]))}"' for name in ("sequence", *FIELDS, "mac")
    )
    return (
        f"<{priority}>1 {record['recorded_at']} - security-hub - - "
        f"[audit@32473{values}]"
    )


def _escape(value: str) -> str:
    """Escape a value so that it cannot end its field or start a new line."""
    # One record must stay one line, whatever a name contains
    value = json.dumps(value, ensure_ascii=False)[1:-1].replace('\\"', '"')
    value = value.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return re.sub(r'([\\"\]])', r"\\\1", value)


def _verified(path: str | Path, key: bytes) -> Iterator[dict[str, Any]]:
    """Yield each record, or raise ValueError at the first fault."""
    _check_key(key)
    for record, _ in _read(path, key, LogPlace(), None):
        yield record


def _read(
    path: str | Path, key: bytes, place: LogPlace, end: int | None
) -> Iterator[tuple[dict[str, Any], int]]:
    """Yield each record from ``place`` to the byte ``end``, and where the next one starts."""
    count, head, offset = place.count, place.head, place.offset
    with Path(path).open("rb") as stream:
        stream.seek(offset)
        for number, line in enumerate(stream, start=1):
            if end is not None and offset >= end:
                return
            offset += len(line)
            problem = f"audit log fails verification at line {number}"
            if place.offset:
                problem += f" after record {place.count}"
            try:
                record = parse_json(line.decode())
                mac = record.pop("mac")
                if not count and offset == len(line) and record["event"] == _CONTINUED:
                    count, head = record["sequence"] - 1, record["reason"]
                valid = record["sequence"] == count + 1 and hmac.compare_digest(
                    mac, _mac(key, head, record)
                )
            except (AttributeError, KeyError, TypeError, ValueError):
                raise ValueError(problem) from None
            if not valid:
                raise ValueError(problem)
            count, head = count + 1, mac
            yield {**record, "mac": mac}, offset


def _mac(key: bytes, previous: str, record: dict[str, object]) -> str:
    """Return the keyed hash of a record and the hash before it."""
    body = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return hmac.new(key, f"{previous}{body}".encode(), hashlib.sha256).hexdigest()


def _check_key(key: bytes) -> None:
    """Refuse a key that is too short to protect the log."""
    if not isinstance(key, bytes) or len(key) < 16:
        raise ValueError("the audit key must contain at least 16 bytes")
