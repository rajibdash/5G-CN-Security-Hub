#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Revoked grant ids, kept in memory or in a file that several processes share.

A grant is valid by itself until it ends, so a service has to ask whether it was revoked.
``MemoryRevocations`` is enough for one process, ``SharedRevocations`` for several on one
host. ``HubRevocations`` in ``hub/service.py`` does the same over the network.
"""

from __future__ import annotations

import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Protocol

from security_hub.storage import MARGIN_S, Session


class Revocations(Protocol):
    """A list of revoked grants.

    ``contains_any`` must fail, not answer "no", when the list cannot be read.
    """

    def add(self, grant_id: str, expires_at: float, now: float) -> None:
        """Revoke a grant until it would have ended anyway."""
        ...

    def contains_any(self, grant_ids: Iterable[str]) -> bool:
        """Return whether one of the grants is revoked. Raise OSError if that is not known."""
        ...


class MemoryRevocations:
    """Known to this process only, and forgotten when it ends."""

    def __init__(self) -> None:
        self._entries: dict[str, float] = {}
        self._lock = threading.Lock()

    def add(self, grant_id: str, expires_at: float, now: float) -> None:
        """Remember a revoked grant until it would have expired."""
        with self._lock:
            # An expired grant is refused anyway, so its entry is no longer needed
            current = {k: end for k, end in self._entries.items() if end > now}
            self._entries = {**current, grant_id: expires_at}

    def contains_any(self, grant_ids: Iterable[str]) -> bool:
        """Return whether at least one of these grants is revoked."""
        return not self._entries.keys().isdisjoint(grant_ids)

    def ids(self) -> frozenset[str]:
        """Return all of them, for a service that keeps its own copy."""
        with self._lock:
            return frozenset(self._entries)


class SharedRevocations:
    """An SQLite file on one host. A revocation applies at every process's next check.

    When the file cannot be read, checking fails with OSError and nothing is allowed.
    """

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        with Session(self._path, create=True) as database:
            database.execute(
                "CREATE TABLE IF NOT EXISTS revoked (id TEXT PRIMARY KEY, expires_at REAL)"
            )

    def add(self, grant_id: str, expires_at: float, now: float) -> None:
        """Store a revoked grant and remove entries that ended long ago."""
        with Session(self._path) as database:
            database.execute(
                "DELETE FROM revoked WHERE expires_at < ?", (now - MARGIN_S,)
            )
            database.execute(
                "INSERT OR REPLACE INTO revoked VALUES (?, ?)", (grant_id, expires_at)
            )

    def contains_any(self, grant_ids: Iterable[str]) -> bool:
        """Return whether at least one of these grants is revoked."""
        with Session(self._path) as database:
            return any(
                database.execute(
                    "SELECT 1 FROM revoked WHERE id = ?", (grant_id,)
                ).fetchone()
                for grant_id in grant_ids
            )

    def ids(self) -> frozenset[str]:
        """Return all of them, for a service that keeps its own copy."""
        with Session(self._path) as database:
            return frozenset(row[0] for row in database.execute("SELECT id FROM revoked"))
