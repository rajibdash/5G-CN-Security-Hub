#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Revoked grant ids, kept in memory or in a file that several processes share.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterable
from contextlib import closing
from pathlib import Path

# A process whose clock is ahead must not drop entries that others still need
_MARGIN_S = 86_400


class MemoryRevocations:
    """Known to this process only, and forgotten when it ends."""

    def __init__(self) -> None:
        self._entries: dict[str, float] = {}
        self._lock = threading.Lock()

    def add(self, grant_id: str, expires_at: float, now: float) -> None:
        with self._lock:
            # An expired grant is refused anyway, so its entry is no longer needed
            current = {k: end for k, end in self._entries.items() if end > now}
            self._entries = {**current, grant_id: expires_at}

    def contains_any(self, grant_ids: Iterable[str]) -> bool:
        return not self._entries.keys().isdisjoint(grant_ids)


class SharedRevocations:
    """An SQLite file on one host. A revocation applies at every process's next check.

    When the file cannot be read, checking fails with OSError and nothing is allowed.
    """

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        with self._open(create=True) as database:
            database.execute(
                "CREATE TABLE IF NOT EXISTS revoked (id TEXT PRIMARY KEY, expires_at REAL)"
            )

    def add(self, grant_id: str, expires_at: float, now: float) -> None:
        with self._open() as database:
            database.execute(
                "DELETE FROM revoked WHERE expires_at < ?", (now - _MARGIN_S,)
            )
            database.execute(
                "INSERT OR REPLACE INTO revoked VALUES (?, ?)", (grant_id, expires_at)
            )

    def contains_any(self, grant_ids: Iterable[str]) -> bool:
        with self._open() as database:
            return any(
                database.execute(
                    "SELECT 1 FROM revoked WHERE id = ?", (grant_id,)
                ).fetchone()
                for grant_id in grant_ids
            )

    def _open(self, create: bool = False) -> _Session:
        return _Session(self._path, create)


class _Session:
    """One transaction on its own connection, so that any thread may use it."""

    def __init__(self, path: Path, create: bool) -> None:
        self._uri = f"{path.absolute().as_uri()}?mode={'rwc' if create else 'rw'}"

    def __enter__(self) -> sqlite3.Connection:
        try:
            self._database = sqlite3.connect(self._uri, uri=True, timeout=5)
        except sqlite3.Error as error:
            raise OSError(f"cannot open the revocation file: {error}") from error
        return self._database

    def __exit__(self, kind, error, trace) -> None:
        with closing(self._database):
            if error is None:
                try:
                    self._database.commit()
                except sqlite3.Error as failure:
                    raise OSError(f"cannot save the revocation: {failure}") from failure
        if isinstance(error, sqlite3.Error):
            raise OSError(f"cannot use the revocation file: {error}") from error
