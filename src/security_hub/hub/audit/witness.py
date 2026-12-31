#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Keeps the last hash of a Hub's audit log on another host.

``AuditWitness`` runs on a host that the Hub's administrators do not control. ``RemoteWitness``
is the Hub's side of it. The Hub reports each hash before a decision takes effect. If the
witness does not confirm, there is no decision.

``Client`` and ``Refused`` are here because ``slices.py`` talks to another host in the same
way.
"""

from __future__ import annotations

import json
import re
import threading
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from security_hub.checks import is_name
from security_hub.files import parse_json

START = "0" * 64
HUB_ROLE = "hub"


class AuditWitness:
    """Remember every hash that a Hub reports, and refuse to go back.

    Run it on a host that the Hub's administrators do not control, behind a
    ``HubServer``. A Hub that is taken over can then no longer shorten or rewrite the
    part of its audit log that was already reported. The witness sees hashes only,
    never the records.
    """

    def __init__(
        self,
        path: str | Path,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._path = Path(path)
        self._clock = clock
        self._lock = threading.Lock()
        self._heads: dict[str, tuple[int, str]] = {}
        if self._path.exists():
            for line in self._path.read_text(encoding="utf-8").splitlines():
                record = parse_json(line)
                count, head = _checked(record.get("count"), record.get("head"))
                self._heads[str(record.get("hub"))] = count, head

    def handle(
        self, name: str, role: str, path: str, body: object
    ) -> tuple[int, dict[str, object]]:
        """Answer a request from a Hub whose name and role a certificate proved."""
        if path not in ("/v1/head", "/v1/last"):
            return 404, {"error": "unknown path"}
        if role != HUB_ROLE or not is_name(name):
            return 403, {"error": f"only a {HUB_ROLE} may use this path"}
        if not isinstance(body, dict):
            return 400, {"error": "expected a JSON object"}
        try:
            with self._lock:
                if path == "/v1/head":
                    self._store(name, *_checked(body.get("count"), body.get("head")))
                count, head = self._heads.get(name, (0, START))
                return 200, {"count": count, "head": head}
        except ValueError as error:
            return 400, {"error": str(error)}
        except OSError:
            return 503, {"error": "the witness cannot store the hash"}

    def maintain(self) -> None:
        """Nothing to do between requests."""

    def _store(self, name: str, count: int, head: str) -> None:
        """Append a newer hash. A second hash for the same record is refused."""
        saved_count, saved_head = self._heads.get(name, (0, START))
        if (count, head) == (saved_count, saved_head):
            return  # Sent again after a lost answer
        if count <= saved_count:
            raise ValueError("the audit log went back or was rewritten")
        record = {
            "count": count, "head": head, "hub": name,
            "received_at": self._clock().isoformat(),
        }
        with self._path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
        self._heads[name] = count, head


class Refused(OSError):
    """The other host answered, but could not do what was asked."""


class Client(Protocol):
    """Sends one request to another host, such as a ``HubClient``."""

    def post(self, path: str, body: Mapping[str, object]) -> dict[str, Any]:
        """Send the body to the path, and return the answer. Raise OSError without one."""
        ...


class Witness(Protocol):
    """Confirms each new record before the Hub acts on it: a ``RemoteWitness`` or a ``Seat``."""

    needs_whole_log: bool  # Whether it follows the file, so that nothing may be archived

    def save(self, count: int, head: str) -> None:
        """Confirm how many records exist, and the seal of the last one."""
        ...

    def last(self) -> tuple[int, str]:
        """Return what was confirmed last."""
        ...


class RemoteWitness:
    """The Hub's side: report each new hash, and ask for the last one at the start.

    Every problem is an OSError. The Hub then makes no decision, exactly as when it
    cannot write its own audit log.
    """

    needs_whole_log = False

    def __init__(self, client: Client) -> None:
        self._client = client

    def save(self, count: int, head: str) -> None:
        """Report the hash of the newest record and check the confirmation."""
        if self._ask("/v1/head", {"count": count, "head": head}) != (count, head):
            raise OSError("the audit witness did not confirm the hash")

    def last(self) -> tuple[int, str]:
        """Return the number and hash of the newest record that the witness knows."""
        return self._ask("/v1/last", {})

    def _ask(self, path: str, body: dict[str, object]) -> tuple[int, str]:
        """Send a request and check the form of the answer."""
        try:
            answer = self._client.post(path, body)
            if answer.get("count") == 0 and answer.get("head") == START:
                return 0, START
            return _checked(answer.get("count"), answer.get("head"))
        except ValueError as error:
            raise OSError(f"the audit witness refused: {error}") from error


def _checked(count: object, head: object) -> tuple[int, str]:
    """Return a record number and its hash, or raise ValueError."""
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise ValueError("expected a positive record count")
    if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{64}", head):
        raise ValueError("expected a SHA-256 hash")
    return count, head
