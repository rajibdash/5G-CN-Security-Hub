#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: State that survives a restart, in SQLite files on one host.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path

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
