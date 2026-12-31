#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: One copy of the audit log on one host, which can be compared and continued.

Each record holds the keyed hash of itself and of everything before it. So two copies with the
same hash at one place are the same up to there, and the last common record can be found by
asking for a few hashes. No key is needed for this: a keeper stores records that it could
not have written.

A record with the event ``hub_active`` starts the time of one Hub, its *epoch*. Two copies are
compared by their last epoch first and by their length second, see ``seat.py``.
"""

from __future__ import annotations

import os
import re
from array import array
from collections.abc import Sequence
from pathlib import Path

from security_hub.files import parse_json

from ..audit.witness import START

ACTIVE = "hub_active"
_MAC = re.compile(r"[0-9a-f]{64}")
_EPOCH = re.compile(r"epoch-([1-9][0-9]{0,15})")


def read_line(line: str) -> tuple[int, str, int | None]:
    """Return the number, the hash, and the epoch that a record starts, or raise ValueError."""
    record = parse_json(line)
    count, mac = record.get("sequence"), record.get("mac")
    if type(count) is not int or count < 1 or not isinstance(mac, str) or not _MAC.fullmatch(mac):
        raise ValueError("this is no audit record")
    if record.get("event") != ACTIVE:
        return count, mac, None
    epoch = _EPOCH.fullmatch(str(record.get("reason")))
    if not epoch:
        raise ValueError("a new epoch needs its number")
    return count, mac, int(epoch[1])


class LogFile:
    """The records of a file, from number 1 on. The file belongs to one user at a time.

    A half-written record at the end is removed at the start, because it was never confirmed.
    Any other fault raises ValueError. With ``sync``, new records are on the disk, not only in
    the memory of the operating system, when ``extend`` returns.
    """

    def __init__(self, path: str | Path, *, sync: bool = False) -> None:
        self._path, self._sync = Path(path), sync
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.touch()
        self._ends = array("Q", [0])  # The byte after each record
        self._heads = bytearray(32)  # The hash of each record; that of record 0 is all zero
        self._epochs: list[tuple[int, int]] = []  # Where each epoch starts
        self.refresh()
        if self._path.stat().st_size != self._ends[-1]:
            os.truncate(self._path, self._ends[-1])

    @property
    def count(self) -> int:
        """Return the number of records."""
        return len(self._ends) - 1

    @property
    def head(self) -> str:
        """Return the hash of the last record."""
        return self.head_at(self.count)

    @property
    def epoch(self) -> int:
        """Return the epoch of the last record, or 0."""
        return self._epochs[-1][1] if self._epochs else 0

    @property
    def epoch_start(self) -> int:
        """Return the number of the record that started the last epoch, or 0."""
        return self._epochs[-1][0] if self._epochs else 0

    def head_at(self, count: int) -> str:
        """Return the hash of one record. Record 0 stands for the empty log."""
        if type(count) is not int or not 0 <= count <= self.count:
            raise ValueError("no such record")
        return self._heads[32 * count:32 * count + 32].hex()

    def refresh(self) -> None:
        """Take in what was added to the file since the last call."""
        with self._path.open("rb") as stream:
            stream.seek(self._ends[-1])
            for line in stream:
                if not line.endswith(b"\n"):
                    break
                self._note(line, *read_line(line.decode()))

    def _note(self, line: bytes, count: int, mac: str, epoch: int | None) -> None:
        """Add one record to the index."""
        if count != self.count + 1:
            raise ValueError(f"record {self.count + 1} is missing")
        if epoch is not None:
            if epoch <= self.epoch:
                raise ValueError("an epoch must be later than the one before")
            self._epochs.append((count, epoch))
        self._ends.append(self._ends[-1] + len(line))
        self._heads += bytes.fromhex(mac)

    def lines(self, after: int, most_bytes: int) -> list[str]:
        """Return the records after a number. At least one, if there is one."""
        if type(after) is not int or not 0 <= after <= self.count:
            raise ValueError("no such record")
        last, start = after, self._ends[after]
        while last < self.count and (last == after or self._ends[last + 1] - start <= most_bytes):
            last += 1
        with self._path.open("rb") as stream:
            stream.seek(start)
            data = stream.read(self._ends[last] - start)
        return data.decode().splitlines()

    def extend(self, after: int, lines: Sequence[str]) -> None:
        """Store records after a number. Records there that differ are replaced.

        Records that are there already stay untouched, so a late copy of an old request
        cannot remove what came after it.
        """
        items = [(line, read_line(line)) for line in lines]
        if [found[0] for _, found in items] != list(range(after + 1, after + 1 + len(items))):
            raise ValueError("the records do not follow each other")
        same = 0
        while same < len(items) and after + same < self.count and (
            self.head_at(after + same + 1) == items[same][1][1]
        ):
            same += 1
        items = items[same:]
        if not items:
            return
        self.cut(after + same)
        data = b"".join(line.encode() + b"\n" for line, _ in items)
        if data.count(b"\n") != len(items):
            raise ValueError("a record must be one line")
        start = self._ends[-1]
        try:
            with self._path.open("ab") as stream:
                stream.write(data)
                stream.flush()
                if self._sync:
                    os.fsync(stream.fileno())
            for line, found in items:
                self._note(line.encode() + b"\n", *found)
        except (OSError, ValueError):  # For example a full disk after half of the records
            self.cut(after + same)
            os.truncate(self._path, start)
            raise

    def cut(self, count: int) -> None:
        """Remove every record after a number."""
        if count >= self.count:
            return
        os.truncate(self._path, self._ends[count])
        del self._ends[count + 1:]
        del self._heads[32 * (count + 1):]
        while self._epochs and self._epochs[-1][0] > count:
            self._epochs.pop()


assert bytes(32).hex() == START
