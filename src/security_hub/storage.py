#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: State that survives a restart, in SQLite files on one host.

Without these files, a restart would help an attacker: a blocked device would be unknown
again, a used token could be used twice, and an isolated function would be back. Each class
stores one such fact. A file that cannot be read or written raises OSError, and the callers
then refuse access instead of guessing.

Used by ``hub/access/quarantine.py``, ``hub/network_functions/sba.py``,
``clearance/core_gateway.py``, and ``agents/identity/revocations.py``.
"""

from __future__ import annotations

import sqlite3
import time
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path
from typing import ClassVar

# A process whose clock is ahead must not drop entries that others still need
MARGIN_S = 86_400


class Session:
    """One transaction on its own connection, so that any thread may use it.

    Every fault is raised as OSError, which callers treat as "no access".
    """

    def __init__(self, path: Path, create: bool = False) -> None:
        self._uri = f"{path.absolute().as_uri()}?mode={'rwc' if create else 'rw'}"

    def __enter__(self) -> sqlite3.Connection:
        try:
            self._database = sqlite3.connect(self._uri, uri=True, timeout=5)
        except sqlite3.Error as error:
            raise OSError(f"cannot open the state file: {error}") from error
        return self._database

    def __exit__(self, kind, error, trace) -> None:
        with closing(self._database):
            if error is None:
                try:
                    self._database.commit()
                except sqlite3.Error as failure:
                    raise OSError(f"cannot save the state: {failure}") from failure
        if isinstance(error, sqlite3.Error):
            raise OSError(f"cannot use the state file: {error}") from error


class DeviceStore:
    """The state and failure count of each device in quarantine or production."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        with Session(self._path, create=True) as database:
            database.execute(
                "CREATE TABLE IF NOT EXISTS devices"
                " (id TEXT PRIMARY KEY, state TEXT NOT NULL, failures INTEGER NOT NULL)"
            )

    def save(self, devices: Iterable[tuple[str, str, int]]) -> None:
        """Store the current state of the given devices."""
        with Session(self._path) as database:
            database.executemany("INSERT OR REPLACE INTO devices VALUES (?, ?, ?)", devices)

    def load(self) -> list[tuple[str, str, int]]:
        """Return every stored device."""
        with Session(self._path) as database:
            return database.execute(
                "SELECT id, state, failures FROM devices ORDER BY id"
            ).fetchall()

    def from_log(self) -> tuple[set[str], str] | None:
        """Return the blocked devices and the last time in the audit log, if known here.

        None makes the controller read the audit log itself, because this file could have
        been replaced by an older one.
        """
        return None


class IsolationStore:
    """The network functions that an NRF must keep isolated after a restart."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        with Session(self._path, create=True) as database:
            database.execute("CREATE TABLE IF NOT EXISTS isolated (id TEXT PRIMARY KEY)")

    def add(self, instance_id: str) -> None:
        """Remember an isolation."""
        with Session(self._path) as database:
            database.execute("INSERT OR IGNORE INTO isolated VALUES (?)", (instance_id,))

    def remove(self, instance_id: str) -> None:
        """Forget an isolation that an operator has ended."""
        with Session(self._path) as database:
            database.execute("DELETE FROM isolated WHERE id = ?", (instance_id,))

    def load(self) -> frozenset[str]:
        """Return every isolated function."""
        with Session(self._path) as database:
            return frozenset(row[0] for row in database.execute("SELECT id FROM isolated"))


class ActiveLock:
    """Held by the one Hub that may decide, while others on the same host wait.

    Take it before opening the audit log and the device states. The operating system
    releases it when the process ends, even after a crash, so no clock is involved.
    The file must be on a local disk: locks on network storage are not reliable.

    A frozen process keeps the lock. Whoever supervises the Hub has to kill it before
    another one can take over.
    """

    # Without this, a lock that the caller does not store would be released at once
    _all_held: ClassVar[set[ActiveLock]] = set()

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._held: sqlite3.Connection | None = None

    def acquire(self, timeout_s: float | None = None) -> bool:
        """Wait for the lock. Return False if the time runs out first."""
        if self._held:
            return True
        end = None if timeout_s is None else time.monotonic() + timeout_s
        while not self._try():
            if end is not None and time.monotonic() >= end:
                return False
            time.sleep(0.05)
        return True

    def _try(self) -> bool:
        """Take the lock if it is free. Any fault but "in use" is an OSError."""
        connection = None
        try:
            connection = sqlite3.connect(
                self._path, timeout=0, isolation_level=None, check_same_thread=False
            )
            connection.execute("BEGIN EXCLUSIVE")
        except sqlite3.Error as error:
            if connection:
                connection.close()
            if "locked" in str(error):
                return False
            raise OSError(f"cannot use the lock file: {error}") from error
        self._held = connection
        self._all_held.add(self)
        return True

    def release(self) -> None:
        """Let a waiting Hub take over."""
        if self._held:
            self._held.close()
            self._held = None
            self._all_held.discard(self)


class UsedTokens:
    """Clearance tokens that were accepted, shared by every gateway on this host."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        with Session(self._path, create=True) as database:
            database.execute(
                "CREATE TABLE IF NOT EXISTS used"
                " (device TEXT, nonce TEXT, issued_at REAL, PRIMARY KEY (device, nonce))"
            )

    def claim(self, device_id: str, nonce: str, issued_at: float, now: float) -> bool:
        """Return True for exactly one caller per token."""
        with Session(self._path) as database:
            database.execute("DELETE FROM used WHERE issued_at < ?", (now - MARGIN_S,))
            return database.execute(
                "INSERT OR IGNORE INTO used VALUES (?, ?, ?)", (device_id, nonce, issued_at)
            ).rowcount == 1
