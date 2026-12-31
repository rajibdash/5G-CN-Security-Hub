#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: The Hub's side of the keepers: win the active place, keep it, and store records.

The rules follow Viewstamped Replication and Raft, made smaller for this one use:

- **Win.** Ask all keepers for the place with a new epoch. With the grants of a majority, take
  the best log among them: the one with the latest epoch at its end, and the longest of these.
  Every confirmed record is in it, because each one was stored by a majority too.
- **Start.** Write the record ``hub_active`` with the new epoch, and store the whole log on a
  majority. Only then may the Hub decide, and only then do the older records in it count as
  confirmed. This order matters: a log that ends with the new epoch wins every later
  comparison, so nothing that was confirmed can be replaced.
- **Decide.** Each record is stored on a majority before the decision counts.
- **Keep.** Renew the lease. The Hub counts it from the moment it *sent* the request, and
  shortens it by a margin for clocks that run at different speeds. So the Hub stops before
  the keepers let another one in.
- **Lose.** Once lost, a place is lost for good. The Hub needs a new epoch.
"""

from __future__ import annotations

import random
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from security_hub.checks import is_number

from ..audit.witness import Client
from .keeper import LEASE_S, PAGE, steady_clock
from .log_file import LogFile

CLOCK_MARGIN = 0.1  # Part of a lease: how much faster a keeper's clock may run
_MAJORITY_WAIT_S = 2.0
_LATE = 0.05  # Part of a lease: how long to wait for the others after a majority has answered

Run = Callable[[Callable[[], None]], object]


class PlaceLost(OSError):
    """This Hub is not active, or no longer. It must not decide."""


class _Keeper:
    """What a Hub knows about one keeper during one epoch."""

    def __init__(self, client: Client) -> None:
        self.client = client
        self.stored = 0  # Records that it has confirmed in this epoch
        self.matched = 0  # Records that are known to be the same there
        self.renewed = float("-inf")  # When the last confirmed message was sent
        self.refused = False  # Whether it has promised the place to a later epoch
        self.missed = False  # Whether it can still be asked for the present epoch
        self.challenge = ""  # The number that a newcomer asks for
        self.busy = threading.Lock()
        self.waiting = False  # Whether a further message is planned


class Seat:
    """The place of one Hub, for one epoch at a time.

    ``path`` is the Hub's own copy of the log. ``AuditLog`` writes to it, and calls ``save``
    through its ``witness`` parameter. ``run`` starts a function beside the caller. The tests
    replace it, and the clock, to choose every order of events themselves.
    """

    needs_whole_log = True

    def __init__(
        self,
        path: str | Path,
        keepers: Sequence[Client],
        *,
        lease_s: float = LEASE_S,
        wait_s: float = _MAJORITY_WAIT_S,
        clock: Callable[[], float] = steady_clock,
        run: Run | None = None,
    ) -> None:
        if len(keepers) < 3 or len(keepers) % 2 == 0:
            raise ValueError("an odd number of keepers is needed, at least three")
        if not is_number(lease_s) or lease_s <= 0:
            raise ValueError("lease_s must be positive")
        self.path, self._clients = Path(path), tuple(keepers)
        self._lease_s, self._wait_s = lease_s, wait_s
        self._clock = clock
        self._pool = None if run else ThreadPoolExecutor(
            4 * len(keepers), thread_name_prefix="keeper")
        self._run: Run = run or getattr(self._pool, "submit")
        self._majority = len(keepers) // 2 + 1
        self._keepers = [_Keeper(client) for client in keepers]
        self._news = threading.Condition()
        self._log = LogFile(self.path)
        self._seen = self._log.epoch  # The highest epoch that anybody has mentioned
        self.epoch = 0  # Of the place that is held, or 0
        self.committed = 0

    def close(self) -> None:
        """Give the place back and stop the threads."""
        self.release()
        if self._pool:
            self._pool.shutdown(wait=False, cancel_futures=True)

    # --- The place ------------------------------------------------------------------------

    def valid(self) -> bool:
        """Return whether this Hub may decide now."""
        with self._news:
            return self.epoch > 0 and self._clock() < self._valid_until()

    def _valid_until(self) -> float:
        """Return until when a majority of the keepers lets nobody else in."""
        times = sorted((keeper.renewed for keeper in self._keepers), reverse=True)
        return times[self._majority - 1] + self._lease_s * (1 - CLOCK_MARGIN)

    def require(self) -> None:
        """Raise ``PlaceLost`` unless this Hub may decide now."""
        if not self.valid():
            raise PlaceLost("this Hub is not active")

    def claim(self) -> bool:
        """Try to win the place, and copy the best log. Return whether that worked.

        First it asks whether a majority would grant it. Otherwise a Hub that is cut off from
        the others could make a keeper leave the active Hub. A failed attempt gives back what
        it was granted, so that it does not keep others out.
        """
        with self._news:
            self.epoch = 0
            self._log.refresh()
        free = 0
        for item in self._ask_all("/v1/keeper/head", {"at": 0}).values():
            self._seen = max(self._seen, _number(item, "epoch"))
            free += item.get("wait_s") == 0
        if free < self._majority:
            return False
        epoch = self._seen + 1
        sent = self._clock()
        answers = self._ask_all("/v1/keeper/claim", {"epoch": epoch})
        granted = {index: item for index, item in answers.items() if item.get("granted") is True}
        self._seen = max([epoch, *(_number(item, "epoch") for item in answers.values())])
        if len(granted) < self._majority:
            self._cancel(epoch)
            return False
        best = max(granted, key=lambda index: (
            _number(granted[index], "log_epoch"), _number(granted[index], "count")))
        try:
            self._copy(self._clients[best], granted[best])
        except (OSError, ValueError):
            self._cancel(epoch)
            return False
        with self._news:
            self._keepers = [_Keeper(client) for client in self._clients]
            for index in granted:
                self._keepers[index].renewed = sent
            self.committed = max(_number(item, "committed") for item in granted.values())
            self.epoch = epoch
        if self.valid():
            return True
        self.lose()  # The copy took too long
        self._cancel(epoch)
        return False

    def _cancel(self, epoch: int) -> None:
        """Undo a claim that did not lead to a place, also where the answer was lost.

        Only for an epoch under which no record was written. The epoch is not used again here.
        """
        self._ask_all("/v1/keeper/release", {"epoch": epoch, "unused": True})

    def renew(self) -> bool:
        """Renew the lease, and send keepers what they lack. Return whether the place is held.

        Also gives the place up for good when it has run out.
        """
        with self._news:  # In one step, so that a place that was just won is not lost
            if not self.valid():
                self.lose()
                return False
        self._send_all()
        return self.valid()

    def release(self) -> None:
        """Give the place back, for a planned stop."""
        epoch = self.epoch
        self.lose()
        if epoch:
            self._ask_all("/v1/keeper/release", {"epoch": epoch})

    def behind(self) -> int:
        """Return how many keepers do not have all confirmed records. An operator watches it."""
        with self._news:
            return sum(
                keeper.stored < self.committed or self._clock() - keeper.renewed > self._lease_s
                for keeper in self._keepers
            )

    def lose(self) -> None:
        """Stop deciding, for good in this epoch."""
        with self._news:
            self.epoch = 0
            self._news.notify_all()

    # --- Records --------------------------------------------------------------------------

    def last(self) -> tuple[int, str]:
        """Return the end of the log, for ``AuditLog`` at its start."""
        return self._log.count, self._log.head

    def save(self, count: int, head: str) -> None:
        """Store the log up to here on a majority, or raise OSError.

        After a failure, the record may still survive: some keepers may have it. The caller
        must not act on it, and the next Hub may find it. Every record is written so that
        this is safe, see ``docs/design/several-hubs.md``.
        """
        self.require()
        with self._news:
            self._log.refresh()
            if (self._log.count, self._log.head) != (count, head):
                raise PlaceLost("the log was changed by something else")
            if self._log.epoch != self.epoch:
                raise PlaceLost("the first record must start the new epoch")
        self._send_all()
        with self._news:
            self._news.wait_for(
                lambda: self.committed >= count or not self.epoch, timeout=self._wait_s)
            if self.committed < count:
                raise PlaceLost("too few keepers have stored the record")
        self.require()

    def _send_all(self) -> None:
        """Plan a message to each keeper. One that is slow gets one message, not many."""
        for keeper in self._keepers:
            with self._news:
                if keeper.waiting:
                    continue  # It will send the newest state anyway
                keeper.waiting = True
            try:
                self._run(lambda keeper=keeper, epoch=self.epoch: self._send(keeper, epoch))
            except RuntimeError:  # The pool is closed
                keeper.waiting = False

    def _send(self, keeper: _Keeper, epoch: int) -> None:
        """Bring one keeper up to date. A failure is left to the next message."""
        with keeper.busy:
            with self._news:
                keeper.waiting = False
            try:
                if keeper.missed:  # It did not get the claim, or was busy with another one
                    keeper.missed = False
                    sent = self._clock()
                    answer = keeper.client.post("/v1/keeper/claim", {"epoch": epoch})
                    if answer.get("granted") is True:
                        with self._news:
                            keeper.renewed = max(keeper.renewed, sent)
                while self._send_page(keeper, epoch):
                    pass
            except (OSError, ValueError):
                pass

    def _send_page(self, keeper: _Keeper, epoch: int) -> bool:
        """Send one message with records. Return whether another one is needed."""
        with self._news:
            if not epoch or epoch != self.epoch:
                return False
            after = keeper.matched
            lines = self._log.lines(after, PAGE)
            body: dict[str, object] = {
                "epoch": epoch, "after": after, "after_head": self._log.head_at(after),
                "records": lines, "committed": self.committed,
            }
            if keeper.challenge and self.valid():  # Asked after the number arrived
                body["challenge"] = keeper.challenge
        sent = self._clock()
        answer = keeper.client.post("/v1/keeper/append", body)
        learning = str(answer.get("learning", ""))
        with self._news:
            if epoch != self.epoch:
                return False
            if learning:
                asked, keeper.challenge = keeper.challenge, learning
            elif answer.get("holds") is True:
                asked, keeper.challenge = "", ""
                keeper.renewed = max(keeper.renewed, sent)
            else:
                self._seen = max(self._seen, _number(answer, "epoch"))
                keeper.missed = _number(answer, "epoch") < epoch
                keeper.refused = not keeper.missed
                if sum(item.refused for item in self._keepers) >= self._majority:
                    self.lose()  # Another Hub has taken over
                return False
        if answer.get("stored") is not True:
            matched = self._last_common(keeper.client, _number(answer, "count"))
            with self._news:
                keeper.matched = matched
            return True
        with self._news:
            keeper.matched = after + len(lines)
            if not learning:  # A newcomer does not count yet
                keeper.stored = keeper.matched
            stored = sorted((item.stored for item in self._keepers), reverse=True)
            common = stored[self._majority - 1]
            if self._log.epoch == epoch and common >= self._log.epoch_start:
                self.committed = max(self.committed, common)
            self._news.notify_all()
            if keeper.matched < self._log.count:
                return True
            # A newcomer that has everything gets its number back at once, but only once
            return bool(learning) and asked != learning and self.committed > 0

    # --- Copies ---------------------------------------------------------------------------

    def follow(self) -> int:
        """Copy confirmed records while another Hub is active. Return how many are missing.

        A Hub that follows has little left to copy when it takes over.
        """
        with self._news:
            if self.epoch:
                raise ValueError("an active Hub does not follow")
            self._log.refresh()
        best: tuple[int, Client] | None = None
        for index, answer in self._ask_all("/v1/keeper/head", {"at": 0}).items():
            self._seen = max(self._seen, _number(answer, "epoch"))
            if best is None or _number(answer, "committed") > best[0]:
                best = _number(answer, "committed"), self._clients[index]
        if best is None:
            raise OSError("no keeper answers")
        committed, client = best
        common = self._last_common(client, committed)
        if common < committed:
            answer = client.post("/v1/keeper/read", {"after": common})
            self._log.extend(common, _lines(answer)[:committed - common])
        return max(0, committed - self._log.count)

    def _copy(self, client: Client, answer: Mapping[str, Any]) -> None:
        """Make the own log the same as that of a keeper, also if it was longer."""
        end = _number(answer, "count")
        common = self._last_common(client, end)
        self._log.cut(common)
        while self._log.count < end:
            lines = _lines(client.post("/v1/keeper/read", {"after": self._log.count}))
            if not lines:
                raise OSError("the keeper has fewer records than it said")
            self._log.extend(self._log.count, lines[:end - self._log.count])
        if self._log.head != answer.get("head"):
            raise OSError("the copy of the log is not complete")

    def _last_common(self, client: Client, count: int) -> int:
        """Return up to which record this log and that of a keeper are the same."""
        low, high = 0, min(count, self._log.count)
        first = True
        while low < high:
            # Mostly everything is the same, so the last one is tried first
            middle = high if first else (low + high + 1) // 2
            first = False
            answer = client.post("/v1/keeper/head", {"at": middle})
            if answer.get("head_at") == self._log.head_at(middle):
                low = middle
            else:
                high = middle - 1
        return low

    def _ask_all(
        self, path: str, body: dict[str, object]
    ) -> dict[int, dict[str, Any]]:
        """Ask the keepers at the same time. Return the answers that came in time."""
        answers: dict[int, dict[str, Any]] = {}
        done = threading.Semaphore(0)

        def ask(index: int) -> None:
            """Ask one keeper."""
            try:
                answer = self._clients[index].post(path, body)
                for name in ("epoch", "count", "committed", "log_epoch"):
                    _number(answer, name)  # One broken keeper must not stop the others
                answers[index] = answer
            except (OSError, ValueError):
                pass
            finally:
                done.release()

        for index in range(len(self._clients)):
            self._run(lambda index=index: ask(index))
        # A host that is down answers nothing at all. It must not use up the lease
        end = time.monotonic() + self._wait_s
        for number in range(len(self._clients)):
            if number >= self._majority:
                end = min(end, time.monotonic() + self._lease_s * _LATE)
            if not done.acquire(timeout=max(0.0, end - time.monotonic())):
                break
        return dict(answers)

    def pause_s(self) -> float:
        """Return a random time between two attempts, so that two Hubs do not collide again."""
        return random.uniform(0.05, 0.3) * self._lease_s

    @property
    def renewal_s(self) -> float:
        """Return how often to renew the lease, so that two lost messages do no harm."""
        return self._lease_s / 5


def _number(answer: Mapping[str, Any], name: str) -> int:
    """Return a number from a keeper's answer, or raise OSError."""
    value = answer.get(name)
    if type(value) is not int or value < 0:
        raise OSError(f"the keeper did not answer properly: {name}")
    return value


def _lines(answer: Mapping[str, Any]) -> list[str]:
    """Return the records from a keeper's answer, or raise OSError."""
    lines = answer.get("records")
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
        raise OSError("the keeper did not answer properly: records")
    return lines
