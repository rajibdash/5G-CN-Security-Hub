#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: How the Hub's decisions change a device's allowed slices, with a lab core.

The Hub's decision is worth nothing until the core stops the traffic. Three parts do that:

- ``LabCore``: a model of the core's slice rules, for tests and demos.
- ``SliceWatchdog``: runs on another host, between the Hub and the core. The Hub has to renew
  each device all the time. When the Hub is attacked or fails, the renewals stop, and the
  watchdog withdraws the slices by itself.
- ``RemoteSlices`` and ``SeveralWatchdogs``: the Hub's side of one or more watchdogs.

All of them offer the methods of ``SliceControl``, so ``quarantine.py`` works with any.
"""

from __future__ import annotations

import functools
import json
import os
import threading
import time
from collections.abc import Callable, Collection
from concurrent.futures import Future, ThreadPoolExecutor, wait
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, TypeVar

from security_hub.checks import is_name, is_number, require_name
from security_hub.files import parse_json

from ..audit.witness import HUB_ROLE, Client, Refused

_MAXIMUM_BATCH = 50_000  # Bytes of names in one request
_PAUSE_S = 5.0  # No changes for this long after the watchdog did not answer
_ANSWER_S = 1.0  # The watchdog answers within about this, even when the core is slow
_WORKERS = 16

_Result = TypeVar("_Result")


class SliceControl(Protocol):
    """What the Hub needs from a 5G core. A failure is an OSError.

    In a real core the Hub would act as the AAA server for slice authentication. Its
    messages would go to the NSSAAF, never straight to the AMF (TS 23.502 clause 4.2.9).
    """

    def authorize(self, device_id: str, s_nssai: str) -> None:
        """Let the device use the slice."""
        ...

    def revoke(self, device_id: str) -> None:
        """Take every slice of this Hub from the device."""
        ...

    def renew(self, device_ids: Collection[str]) -> Collection[str]:
        """Say that these devices are still cleared. Return those without a slice."""
        ...

    def revoke_all(self, device_ids: Collection[str]) -> Collection[str]:
        """Withdraw several devices. Return those whose withdrawal was confirmed."""
        ...


def _one_at_a_time(method):
    """Let one thread at a time change the lab core."""

    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)

    return wrapper


@dataclass
class _Registration:
    """What the AMF would remember about one device."""

    allowed: set[str]
    rejected: set[str] = field(default_factory=set)
    sessions: set[str] = field(default_factory=set)
    registered: bool = True
    emergency: bool = False  # Whether a session for emergency calls is open


class LabCore:
    """A model of the slice rules in TS 23.502 clause 4.2.9. It sends nothing.

    Every device may use the quarantine slices, which need no slice authentication. Any
    other slice is allowed only while the Hub authorizes it. ``log`` names the 3GPP
    messages that a real core would exchange. The EAP dialogue itself is not modeled.

    A session for emergency calls does not depend on the Hub. The AMF takes its slice from
    its own settings, not from the device, and does not deregister a device that has such a
    session (TS 23.502 clauses 4.3.2.2.1 and 4.2.2.3.3).
    """

    def __init__(self, quarantine_slices: Collection[str] = ("quarantine",)) -> None:
        self._default = {require_name(item, "slice") for item in quarantine_slices}
        self._devices: dict[str, _Registration] = {}
        self.log: list[str] = []
        self._lock = threading.RLock()  # A watchdog calls from several threads

    @_one_at_a_time
    def register(self, device_id: str) -> frozenset[str]:
        """Register a device. It gets the quarantine slices only."""
        require_name(device_id, "device_id")
        self._devices[device_id] = _Registration(
            set(self._default), emergency=self.has_emergency_session(device_id))
        return self.allowed(device_id)

    def allowed(self, device_id: str) -> frozenset[str]:
        """Return the slices that a device may use now."""
        device = self._devices.get(device_id)
        return frozenset(device.allowed if device and device.registered else ())

    @_one_at_a_time
    def open_session(self, device_id: str, s_nssai: str) -> bool:
        """Open a data session if the slice is allowed."""
        if s_nssai not in self.allowed(device_id):
            return False
        self._devices[device_id].sessions.add(s_nssai)
        return True

    @_one_at_a_time
    def open_emergency_session(self, device_id: str) -> None:
        """Open the session for emergency calls. It needs no slice and no clearance.

        A device that is not registered gets an emergency registration, which allows nothing
        else.
        """
        require_name(device_id, "device_id")
        device = self._devices.setdefault(device_id, _Registration(set(), registered=False))
        device.emergency = True
        self.log.append("PDU Session Establishment (Emergency Request)")

    @_one_at_a_time
    def close_emergency_session(self, device_id: str) -> None:
        """End the session. A device that has no slice left is deregistered only now."""
        device = self._devices.get(device_id)
        if device is None or not device.emergency:
            return
        device.emergency = False
        self.log.append("PDU Session Release (emergency)")
        if device.registered and not device.allowed:
            device.registered = False
            self.log.append("Network-initiated Deregistration")

    def has_emergency_session(self, device_id: str) -> bool:
        """Return whether a device has a session for emergency calls."""
        device = self._devices.get(device_id)
        return device is not None and device.emergency

    def sessions(self, device_id: str) -> frozenset[str]:
        """Return the slices on which a device has an open session."""
        device = self._devices.get(device_id)
        return frozenset(device.sessions if device else ())

    @_one_at_a_time
    def authorize(self, device_id: str, s_nssai: str) -> None:
        """Successful slice authentication: the slice joins the Allowed NSSAI."""
        require_name(s_nssai, "slice")
        device = self._devices.get(device_id)
        if device is None or not device.registered:
            raise OSError("the device is not registered in the core")
        device.allowed.add(s_nssai)
        device.rejected.discard(s_nssai)
        self.log += ["Nnssaaf_NSSAA_Authenticate (EAP-Success)", "UE Configuration Update"]

    @_one_at_a_time
    def revoke(self, device_id: str) -> None:
        """Take back every slice that the Hub authorized, as in clause 4.2.9.4.

        The sessions on these slices are released. A device without any slice left is
        deregistered, unless it has a session for emergency calls. Revoking twice changes
        nothing.
        """
        device = self._devices.get(device_id)
        if device:
            self._take_back(device, device.allowed - self._default)

    @_one_at_a_time
    def revoke_slice(self, device_id: str, s_nssai: str) -> None:
        """Take back one slice, as an AMF does after a notification of the NSSAAF."""
        device = self._devices.get(device_id)
        if device:
            self._take_back(device, (device.allowed - self._default) & {s_nssai})

    def _take_back(self, device: _Registration, revoked: set[str]) -> None:
        """Change what the AMF remembers, and name the messages of a real core."""
        if not revoked:
            return
        device.allowed -= revoked
        device.rejected |= revoked
        self.log += ["AAA Revoke Auth Request", "Nnssaaf_NSSAA_RevocationNotification"]
        if device.allowed:
            self.log.append("UE Configuration Update")
        elif not device.emergency:
            device.registered = False
            self.log.append("Network-initiated Deregistration")
        if device.sessions & revoked:
            device.sessions -= revoked
            self.log.append("PDU Session Release")

    def revoke_all(self, device_ids: Collection[str]) -> set[str]:
        """Withdraw one device after another. Return those that worked."""
        confirmed = set()
        for name in device_ids:
            try:
                self.revoke(name)
            except OSError:
                continue
            confirmed.add(name)
        return confirmed

    def renew(self, device_ids: Collection[str]) -> set[str]:
        """Return the devices that have no authorized slice. The core keeps no time limit."""
        return {name for name in device_ids if not self.allowed(name) - self._default}


def _submit(
    pool: ThreadPoolExecutor, work: Callable[..., _Result], *arguments: object
) -> Future[_Result]:
    """Start work in a pool, or raise OSError after ``SliceWatchdog.close``."""
    try:
        return pool.submit(work, *arguments)
    except RuntimeError as error:
        raise OSError("the watchdog is stopping") from error


class SliceWatchdog:
    """Withdraws every slice by itself when the Hub falls silent.

    TS 23.502 has no rule for an AAA server that stops answering: a slice stays allowed.
    A compromised device that ignores its own filter would keep its access for the whole
    outage. This watchdog runs on another host, between the Hub and the core, where the
    standard allows an AAA proxy. The Hub has to renew each device within ``lease_s``,
    counted from the moment its request arrived.

    The core is called from several threads at once, one call at a time per device.
    Every answer comes within a second. A withdrawal that takes longer finishes in the
    background; an authorization that could not start in time is dropped. One that
    had already started can still complete, and the Hub then withdraws it again. Lease expiry has its own
    threads, so the Hub's changes never wait behind it. Each call to ``core`` must end
    by itself, with its own time limit: a call that never returns keeps one thread.

    The names of the authorized devices are kept in a file, so a restart of the watchdog
    during the outage does not forget them.
    """

    def __init__(
        self,
        core: SliceControl,
        path: str | Path,
        lease_s: float = 15.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not is_number(lease_s) or lease_s <= 0:
            raise ValueError("lease_s must be positive")
        self._core, self._path = core, Path(path)
        self._lease_s, self._clock = lease_s, clock
        self._lock = threading.Lock()  # For the leases and the file, never held long
        # One core call per device. An entry is removed when nobody uses it.
        self._busy: dict[str, tuple[threading.Lock, int]] = {}
        self._pool = ThreadPoolExecutor(_WORKERS, thread_name_prefix="slice-watchdog")
        self._expiry_pool = ThreadPoolExecutor(_WORKERS, thread_name_prefix="slice-expiry")
        self._expiring: dict[str, Future[bool]] = {}  # Withdrawals under way
        self._expiry_failures: dict[str, int] = {}  # Tried again after new ones
        saved = parse_json(self._path.read_text("utf-8")) if self._path.exists() else []
        epoch, names = (
            (saved.get("epoch"), saved.get("devices")) if isinstance(saved, dict) else (0, saved)
        )
        if not isinstance(names, list) or not all(map(is_name, names)):
            raise ValueError(f"{path}: expected a list of device names")
        if type(epoch) is not int or epoch < 0:
            raise ValueError(f"{path}: expected the epoch of the last Hub")
        self._epoch = epoch  # Of the latest Hub, if there are several
        self._until = dict.fromkeys(names, clock() + lease_s)

    def close(self) -> None:
        """Stop the threads. Call it after the last request, when the server is closed.

        Slices stay as they are, and their names stay in the file for the next start.
        Core calls that were already requested still take place. A later request gets an
        error.
        """
        for pool in (self._pool, self._expiry_pool):
            pool.shutdown(wait=False)

    def handle(
        self, name: str, role: str, path: str, body: object
    ) -> tuple[int, dict[str, object]]:
        """Answer a request from a Hub whose name and role a certificate proved."""
        arrived = self._clock()
        actions = {
            "/v1/authorize": self._authorize, "/v1/withdraw": self._withdraw,
            "/v1/withdraw_all": self._withdraw_all, "/v1/renew": self._renew,
        }
        if path not in actions:
            return 404, {"error": "unknown path"}
        if role != HUB_ROLE or not is_name(name):
            return 403, {"error": f"only a {HUB_ROLE} may use this path"}
        if not isinstance(body, dict):
            return 400, {"error": "expected a JSON object"}
        try:
            if not self._is_latest(body.get("epoch", 0)):
                return 403, {"error": "another Hub has taken over"}
            return 200, actions[path](body, arrived)
        except ValueError as error:
            return 400, {"error": str(error)}
        except OSError as error:
            return 503, {"error": f"the core did not confirm the change: {error}"}

    def maintain(self) -> None:
        """Withdraw the slices whose lease has ended, several at a time.

        Returns within about a second, however slowly the core answers. A device whose
        withdrawal fails, or whose change is under way, is tried again at the next
        call, after the devices whose lease has just ended. It cannot be renewed
        meanwhile.
        """
        with self._lock:
            ended = sorted(
                (name for name in self._until
                 if name not in self._expiring and self._has_ended(name)),
                key=lambda name: (self._expiry_failures.get(name, 0), name),
            )
            for name in ended:
                self._expiring[name] = _submit(self._expiry_pool, self._expire, name)
            started = list(self._expiring.values())
        wait(started, timeout=_ANSWER_S)
        with self._lock:
            done = [name for name, future in self._expiring.items() if future.done()]
            # A new authorization may have arrived after the withdrawal
            gone = []
            for name in done:
                withdrawn = self._expiring.pop(name).result()
                if name not in self._until:  # The Hub withdrew it meanwhile
                    self._expiry_failures.pop(name, None)
                elif withdrawn and self._has_ended(name):
                    gone.append(name)
                    del self._until[name]
                    self._expiry_failures.pop(name, None)
                elif self._has_ended(name):
                    self._expiry_failures[name] = self._expiry_failures.get(name, 0) + 1
            if gone:
                self._save()

    def _is_latest(self, epoch: object) -> bool:
        """Return whether no later Hub was here. A new epoch is on the disk before it counts.

        A Hub that was frozen can wake up after another one has taken over. Whatever it
        still sends is refused here. A change of it that had already started is withdrawn by
        the new Hub, whose request for the same device waits for the end of it.
        """
        if type(epoch) is not int or epoch < 0:
            raise ValueError("expected a whole number as epoch")
        with self._lock:
            if epoch > self._epoch:
                before, self._epoch = self._epoch, epoch
                try:
                    self._save()
                except OSError:
                    self._epoch = before
                    raise
            return epoch == self._epoch

    def _expire(self, name: str) -> bool:
        """Withdraw one slice if its lease is still over. Return whether that worked."""
        busy = self._take(name)
        if not busy.acquire(blocking=False):
            self._drop(name)
            return False
        try:
            with self._lock:
                if not self._has_ended(name):
                    return False
            self._core.revoke(name)
            return True
        except Exception:  # Whatever the core raised, the lease is tried again
            return False
        finally:
            busy.release()
            self._drop(name)

    def _authorize(self, body: dict, arrived: float) -> dict[str, object]:
        """Allow a slice for one lease. It is noted first, in case the core's answer is lost."""
        name = require_name(body.get("device_id"), "device_id")
        s_nssai = require_name(body.get("slice"), "slice")

        def change() -> None:
            """Note the lease, then ask the core."""
            with self._lock:
                self._until[name] = arrived + self._lease_s
                self._save()
            self._core.authorize(name, s_nssai)

        self._change(name, change, drop_if_late=True)
        return {}

    def _withdraw(self, body: dict, arrived: float) -> dict[str, object]:
        """Withdraw a slice at the Hub's request, also one that is not known here."""
        name = require_name(body.get("device_id"), "device_id")
        self._stop_renewal([name])
        self._change(name, lambda: self._end(name), drop_if_late=False)
        return {}

    def _stop_renewal(self, names: Collection[str]) -> None:
        """End leases at once, before any core call, so that no renewal extends them."""
        with self._lock:
            for name in names:
                if name in self._until:
                    self._until[name] = float("-inf")

    def _withdraw_all(self, body: dict, arrived: float) -> dict[str, object]:
        """Withdraw many slices at once, for example after a restart of the Hub.

        The answer comes within about a second and names the confirmed withdrawals.
        A device whose change is still under way is left for the next request.
        """
        names = body.get("device_ids")
        if not isinstance(names, list) or not all(map(is_name, names)):
            raise ValueError("expected a list of device names")
        names = list(dict.fromkeys(names))
        self._stop_renewal(names)
        started = {}
        for name in names:
            busy = self._take(name)
            if busy.acquire(blocking=False):
                try:
                    started[name] = _submit(self._pool, self._end_and_release, name, busy)
                except OSError:
                    busy.release()
                    self._drop(name)
                    raise
            else:
                self._drop(name)
        wait(started.values(), timeout=_ANSWER_S)
        return {"withdrawn": [
            name for name, future in started.items()
            if future.done() and future.exception() is None
        ]}

    def _end_and_release(self, name: str, busy: threading.Lock) -> None:
        """End one slice, then let the next change of this device begin."""
        try:
            self._end(name)
        finally:
            busy.release()
            self._drop(name)

    def _end(self, name: str) -> None:
        """Ask the core to withdraw a slice whose lease ``_stop_renewal`` has ended."""
        self._core.revoke(name)
        with self._lock:
            if self._until.get(name) == float("-inf"):
                del self._until[name]
                self._expiry_failures.pop(name, None)
                self._save()

    def _renew(self, body: dict, arrived: float) -> dict[str, object]:
        """Start a new lease, but only for slices that are still allowed."""
        names = body.get("device_ids")
        if not isinstance(names, list) or not all(map(is_name, names)):
            raise ValueError("expected a list of device names")
        with self._lock:
            ended = [name for name in names if name not in self._until or self._has_ended(name)]
            until = arrived + self._lease_s
            self._until.update(dict.fromkeys(set(names) - set(ended), until))
        return {"ended": ended}

    def _change(
        self, name: str, change: Callable[[], None], *, drop_if_late: bool
    ) -> None:
        """Run one change of a device in the background, and answer within a second.

        A change that has not started when the answer is given is dropped if
        ``drop_if_late``: the Hub has then been told that it failed.
        """
        deadline = time.monotonic() + _ANSWER_S  # One limit for waiting and running
        answered = threading.Event()
        busy = self._take(name)
        if not busy.acquire(timeout=_ANSWER_S):
            self._drop(name)
            raise OSError("an earlier change of this device is still under way")

        def run() -> None:
            """Hold the device until the change is complete."""
            try:
                if not (drop_if_late and answered.is_set()):
                    change()
            finally:
                busy.release()
                self._drop(name)

        try:
            future = _submit(self._pool, run)
        except OSError:
            busy.release()
            self._drop(name)
            raise
        try:
            future.result(timeout=max(0.0, deadline - time.monotonic()))
        except FutureTimeout as error:
            answered.set()
            raise OSError("the core did not answer in time") from error

    def _take(self, name: str) -> threading.Lock:
        """Return the lock for one device's core calls. Every call needs a ``_drop``."""
        with self._lock:
            lock, users = self._busy.get(name, (threading.Lock(), 0))
            self._busy[name] = lock, users + 1
            return lock

    def _drop(self, name: str) -> None:
        """Forget the lock of a device when nobody uses it any more."""
        with self._lock:
            lock, users = self._busy[name]
            if users > 1:
                self._busy[name] = lock, users - 1
            else:
                del self._busy[name]

    def _has_ended(self, name: str) -> bool:
        """Return whether the Hub renewed a device too long ago, or not at all."""
        return name not in self._until or self._clock() >= self._until[name]

    def _save(self) -> None:
        """Replace the file in one step, so that a crash or power loss leaves one of them."""
        temporary = self._path.with_name(self._path.name + ".tmp")
        with temporary.open("w", encoding="utf-8") as stream:
            names = sorted(self._until)
            saved = {"epoch": self._epoch, "devices": names} if self._epoch else names
            stream.write(json.dumps(saved))
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(self._path)
        if os.name == "posix":  # The rename itself must reach the disk too
            folder = os.open(self._path.parent, os.O_RDONLY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)


class RemoteSlices:
    """The Hub's side of a ``SliceWatchdog`` on another host. Every problem is an OSError.

    The Hub waits for each answer before it decides anything else. When the watchdog
    does not answer at all, further changes therefore fail at once for a few seconds.
    A refusal from a watchdog that did answer causes no pause. Renewals are always
    tried. A withdrawal that fails is safe: the Hub no longer renews the device, so its
    slice ends with the lease.

    The Hub holds all device states while it asks for a slice, but not during a renewal
    or withdrawal. After a missing answer, only those two find out whether the watchdog
    is back. A silent watchdog can thus hold up the other devices once, not repeatedly.

    With several Hubs, give each ``RemoteSlices`` the ``epoch`` of its Hub. The watchdog
    then refuses every Hub but the latest.
    """

    def __init__(
        self, client: Client, clock: Callable[[], float] = time.monotonic, *, epoch: int = 0
    ) -> None:
        self._client, self._clock, self._epoch = client, clock, epoch
        self._paused_until = float("-inf")
        self._silent = False  # Whether the last request got no answer

    def authorize(self, device_id: str, s_nssai: str) -> None:
        """Ask for a slice."""
        self._refuse_while_paused()
        if self._silent:
            raise OSError("the slice watchdog has not answered again yet")
        self._ask("/v1/authorize", {"device_id": device_id, "slice": s_nssai})

    def revoke(self, device_id: str) -> None:
        """Withdraw the slices of a device."""
        self._refuse_while_paused()
        self._ask("/v1/withdraw", {"device_id": device_id})

    def revoke_all(self, device_ids: Collection[str]) -> set[str]:
        """Withdraw many devices in requests of limited size. Return the confirmed ones."""
        self._refuse_while_paused()
        return self._each_batch("/v1/withdraw_all", "withdrawn", device_ids)

    def renew(self, device_ids: Collection[str]) -> set[str]:
        """Renew many devices. Return those whose slice has ended."""
        return self._each_batch("/v1/renew", "ended", device_ids)

    def _each_batch(self, path: str, key: str, device_ids: Collection[str]) -> set[str]:
        """Send the names in requests below the size limit, and join the answers."""
        found: set[str] = set()
        batch: list[str] = []
        size = 0
        for name in device_ids:
            length = len(json.dumps(name)) + 2
            if batch and size + length > _MAXIMUM_BATCH:
                found |= self._batch(path, key, batch)
                batch, size = [], 0
            batch.append(name)
            size += length
        return found | self._batch(path, key, batch) if batch else found

    def _batch(self, path: str, key: str, names: list[str]) -> set[str]:
        """Send one request and check the form of the answer."""
        answer = self._ask(path, {"device_ids": names}).get(key)
        if not isinstance(answer, list) or any(name not in names for name in answer):
            raise OSError("the slice watchdog did not answer properly")
        return set(answer)

    def _ask(self, path: str, body: dict[str, object]) -> dict[str, object]:
        """Send one request, and pause the changes if no answer came."""
        try:
            if self._epoch:
                body = {**body, "epoch": self._epoch}
            answer = self._client.post(path, body)
        except (PermissionError, ValueError) as error:
            self._answered()
            raise Refused(f"the slice watchdog refused: {error}") from error
        except Refused:
            self._answered()
            raise
        except OSError:
            self._silent, self._paused_until = True, self._clock() + _PAUSE_S
            raise
        self._answered()
        return answer

    def _answered(self) -> None:
        """Allow changes again: the watchdog is there, even if it refused."""
        self._silent, self._paused_until = False, float("-inf")

    def _refuse_while_paused(self) -> None:
        """Fail at once shortly after the watchdog did not answer."""
        if self._clock() < self._paused_until:
            raise OSError("the slice watchdog did not answer a moment ago")


class SeveralWatchdogs:
    """Slice watchdogs on different hosts, so that one of them may fail with the Hub.

    Each one keeps its own leases and withdraws a slice by itself. They do not talk to
    each other. The Hub renews every device with all of them, and goes on while at least
    one answers. A change that any of them refuses has failed.

    The strictest one counts. A watchdog that lost only the Hub ends its slices although
    the others go on. When it is back, it reports the devices that it does not know or
    has ended, and these have to be cleared again.
    """

    def __init__(self, watchdogs: Collection[SliceControl]) -> None:
        if not watchdogs:
            raise ValueError("at least one watchdog is needed")
        self._watchdogs = tuple(watchdogs)

    def authorize(self, device_id: str, s_nssai: str) -> None:
        """Ask every watchdog for a slice."""
        self._ask(lambda watchdog: watchdog.authorize(device_id, s_nssai))

    def revoke(self, device_id: str) -> None:
        """Withdraw the slices of a device through every watchdog."""
        self._ask(lambda watchdog: watchdog.revoke(device_id))

    def revoke_all(self, device_ids: Collection[str]) -> set[str]:
        """Withdraw many devices. Return those that every answer confirmed."""
        answers = self._ask(lambda watchdog: set(watchdog.revoke_all(device_ids)))
        return set.intersection(*answers)

    def renew(self, device_ids: Collection[str]) -> set[str]:
        """Renew many devices. Return those whose slice has ended at any watchdog."""
        answers = self._ask(lambda watchdog: set(watchdog.renew(device_ids)))
        return set.union(*answers)

    def _ask(self, request: Callable[[SliceControl], _Result]) -> list[_Result]:
        """Ask all of them, and only then report a refusal or that none answered."""
        answers: list[_Result] = []
        refusal: OSError | None = None
        silence: OSError = OSError("no slice watchdog answered")
        for watchdog in self._watchdogs:
            try:
                answers.append(request(watchdog))
            except Refused as error:
                refusal = error
            except OSError as error:
                silence = error
        if refusal:
            raise refusal
        if not answers:
            raise silence
        return answers
