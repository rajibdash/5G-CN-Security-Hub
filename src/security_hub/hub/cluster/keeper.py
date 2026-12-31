#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Stores a copy of the audit log on a host of its own, and grants the active place.

Run three of these on three hosts (or five on five). Together they answer two questions:

1. **Which Hub is active?** A Hub asks each keeper for the place, with a number that is higher
   than every number before, its *epoch*. A keeper grants it for a short time, and to nobody
   else in that time. A Hub is active if most keepers have granted it. Two majorities always
   share a keeper, so two Hubs cannot be active at once.
2. **What was decided?** The active Hub sends each record here before the decision counts. A
   keeper refuses records of an older epoch. So a Hub that was frozen or cut off, and does not
   know that another one took over, can no longer decide anything.

A keeper stores its epoch on the disk before it answers. It does not store the time of a grant.
After a start it therefore waits for one full lease before it grants the place to anyone.

**A new disk.** A keeper that lost its copy must not vote as if nothing had been decided. It
starts as a *newcomer*: it copies the log, but it grants nothing, and it does not count. It
becomes a full member when the active Hub returns a random number that the keeper has just
made, which proves that this Hub is active now and not an old one that woke up. Only the very
first start of a group uses ``new_group``.

A keeper sees all records. It cannot forge one without the audit key, but one that lies about
what it has can hide records. Protect its host like that of the Hub.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from collections.abc import Callable, Collection
from pathlib import Path

from security_hub.checks import is_name, is_number
from security_hub.files import parse_json

from ..audit.witness import HUB_ROLE
from .log_file import LogFile, read_line

LEASE_S = 3.0
PAGE = 24_000  # Bytes of records in one message, below the limit of a request


def steady_clock() -> float:
    """Return seconds that never go back, and that also pass while the host sleeps.

    Only Linux offers this. Elsewhere, a host that wakes up can hold its place for up to one
    lease too long, until its next message to a keeper.
    """
    boot = getattr(time, "CLOCK_BOOTTIME", None)
    return time.monotonic() if boot is None else time.clock_gettime(boot)


# TODO: N1 - Run the keepers on real hosts, and change their list without a stop.
class LogKeeper:
    """One keeper. Put it behind a ``HubServer`` with a certificate of the role ``keeper``.

    ``hubs`` are the names of the Hubs that may use it. Every answer tells what the keeper has,
    so a Hub that is behind learns it at once. Set ``new_group`` only when all keepers of a
    group start for the first time. A second start with it is refused, so that nobody leaves
    it in a configuration: with a new disk, the keeper would then vote without the log.
    """

    def __init__(
        self,
        folder: str | Path,
        hubs: Collection[str],
        *,
        new_group: bool = False,
        lease_s: float = LEASE_S,
        clock: Callable[[], float] = steady_clock,
    ) -> None:
        if isinstance(hubs, str) or not hubs or not all(map(is_name, hubs)):
            raise ValueError("hubs must be a list of names")
        if not is_number(lease_s) or lease_s <= 0:
            raise ValueError("lease_s must be positive")
        self._hubs, self._lease_s, self._clock = frozenset(hubs), lease_s, clock
        self._log = LogFile(Path(folder) / "log.jsonl", sync=True)
        self._state = Path(folder) / "state.json"
        self._epoch, self._holder, self._committed = 0, "", 0
        self._before: tuple[int, str] | None = None  # The promise that the last claim replaced
        if new_group and (self._state.exists() or self._log.count):
            raise ValueError("this keeper is not new: start it without new_group")
        if new_group:
            self._save(0, "")
        elif self._state.exists():
            saved = parse_json(self._state.read_text("utf-8"))
            self._epoch, self._holder = int(saved["epoch"]), str(saved["holder"])
            self._committed = min(int(saved["committed"]), self._log.count)
        elif self._log.count:
            # Either a newcomer that was stopped, or somebody removed the file. Both start over
            self._log.cut(0)
        self._challenge = "" if self._state.exists() else secrets.token_hex(16)
        self._until = clock() + lease_s  # Somebody may hold a grant from before the start
        self._lock = threading.Lock()

    def handle(
        self, name: str, role: str, path: str, body: object
    ) -> tuple[int, dict[str, object]]:
        """Answer a Hub whose name and role a certificate proved."""
        actions: dict[str, Callable[[str, dict], dict[str, object]]] = {
            "/v1/keeper/claim": self._claim, "/v1/keeper/append": self._append,
            "/v1/keeper/release": self._release, "/v1/keeper/read": self._read,
            "/v1/keeper/head": self._head,
        }
        if path not in actions:
            return 404, {"error": "unknown path"}
        if role != HUB_ROLE or name not in self._hubs:
            return 403, {"error": "only a Hub of this group may use this path"}
        if not isinstance(body, dict):
            return 400, {"error": "expected a JSON object"}
        try:
            with self._lock:
                answer = actions[path](name, body)
                return 200, {
                    **answer, "epoch": self._epoch, "count": self._log.count,
                    "head": self._log.head, "log_epoch": self._log.epoch,
                    "committed": self._committed, "learning": self._challenge,
                    "wait_s": self._wait_s(),
                }
        except ValueError as error:
            return 400, {"error": str(error)}
        except OSError:
            return 503, {"error": "the keeper cannot store this"}

    def maintain(self) -> None:
        """Nothing to do between requests."""

    def _wait_s(self) -> float:
        """Return how long this keeper will not grant the place to anyone."""
        return self._lease_s if self._challenge else max(0.0, self._until - self._clock())

    def _claim(self, name: str, body: dict) -> dict[str, object]:
        """Grant the place for one lease, if it is free and the epoch is new."""
        epoch = _whole(body, "epoch", 1)
        if epoch <= self._epoch or self._wait_s() > 0:
            return {"granted": False}
        before = self._epoch, self._holder
        self._save(epoch, name)  # On the disk first: a promise must survive a crash
        self._before = before
        self._until = self._clock() + self._lease_s
        return {"granted": True}

    def _append(self, name: str, body: dict) -> dict[str, object]:
        """Store records of the present holder, and renew its lease. None only renews."""
        epoch = _whole(body, "epoch", 1)
        if not self._challenge:
            if epoch != self._epoch or name != self._holder:
                return {"stored": False, "holds": False}
            self._until = self._clock() + self._lease_s
        after, head, lines = _whole(body, "after", 0), body.get("after_head"), body.get("records")
        if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
            raise ValueError("expected a list of records")
        if any((read_line(line)[2] or 0) > epoch for line in lines):
            raise ValueError("a record comes from a later epoch")
        if after > self._log.count or self._log.head_at(after) != head:
            return {"stored": False, "holds": True}
        if after < self._committed:
            # Only the same records again are possible here. Anything else would rewrite
            # what was already confirmed, for example by a Hub that was taken over
            known = self._log.lines(after, len("".join(lines).encode()) + len(lines))
            same = min(len(lines), self._committed - after)
            if known[:same] != lines[:same]:
                raise ValueError("a confirmed record cannot be replaced")
        self._log.extend(after, lines)
        confirmed = _whole(body, "committed", 0)
        committed = min(confirmed, after + len(lines))
        if self._challenge:
            if (
                body.get("challenge") != self._challenge or self._log.epoch != epoch
                or not self._log.epoch_start <= confirmed <= after + len(lines)
            ):
                return {"stored": True, "holds": False}
            self._committed = confirmed
            self._save(epoch, name)
            self._challenge, self._until = "", self._clock() + self._lease_s
        if committed > self._committed:
            self._committed = committed
            if not lines:  # With a renewal, so that not every record costs a second write
                self._save(self._epoch, self._holder)
        return {"stored": True, "holds": True}

    def _release(self, name: str, body: dict) -> dict[str, object]:
        """End the lease of a Hub that stops, so that another one need not wait for it.

        With ``unused``, the Hub did not win. It has written nothing under this epoch and never
        will, so the claim is undone. Otherwise this keeper would refuse the Hub that did win.
        """
        if _whole(body, "epoch", 1) == self._epoch and name == self._holder:
            if body.get("unused") is True and self._before:
                self._save(*self._before)
                self._before = None
            self._until = self._clock()
        return {}

    def _read(self, _: str, body: dict) -> dict[str, object]:
        """Return the records after a number, as many as fit into one answer."""
        return {"records": self._log.lines(_whole(body, "after", 0), PAGE)}

    def _head(self, _: str, body: dict) -> dict[str, object]:
        """Return the hash of one record, to find the last one that two copies share."""
        return {"head_at": self._log.head_at(_whole(body, "at", 0))}

    def _save(self, epoch: int, holder: str) -> None:
        """Replace the state in one step, and wait until it is on the disk."""
        temporary = self._state.with_name("state.tmp")
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump({"epoch": epoch, "holder": holder, "committed": self._committed}, stream)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(self._state)
        if os.name == "posix":
            folder = os.open(self._state.parent, os.O_RDONLY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
        self._epoch, self._holder = epoch, holder


def _whole(body: dict, name: str, least: int) -> int:
    """Return a whole number from a request, or raise ValueError."""
    value = body.get(name)
    if type(value) is not int or not least <= value < 10**15:
        raise ValueError(f"{name} must be a whole number from {least}")
    return value
