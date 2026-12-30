#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Which network function may read the data of which subscriber, as a UDM decides it.

A token says "this AMF may use the subscriber data service". It does not say for which
subscribers, so without another check one compromised AMF could read all of them. The UDM
can do better, because it knows who serves a subscriber:

1. The AUSF confirms that a subscriber was authenticated through a certain network.
2. The AMF registers as the one that serves the subscriber. That needs a recent
   confirmation, which no other AMF has used. This is approach 1 in TS 33.501 clause
   6.1.4.2; that only one AMF can use a confirmation is this project's addition.
3. The AMF reads. It gets only what an AMF needs, and only for subscribers that it serves.

An SMF reads session data before it registers (TS 23.502 clause 4.3.2.2.1), so the UDM cannot
know yet that it serves the subscriber. It gets session data only, only for subscribers that
an AMF serves now, and only for a limited number of new subscribers in a period.

Everything is in memory. After a restart nobody is registered, so nobody can read until the
subscribers are authenticated again. A real UDM keeps this in the UDR.

``native/src/subscribers.cpp`` has the same rules in C++ with the same reasons.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass

from security_hub.checks import is_number

from .sba import CLOCK_SKEW_S, Consumer, SbaError

ACCESSES = ("amf-3gpp-access", "amf-non-3gpp-access")
# What each type needs (TS 23.502 clauses 4.2.2.2.2 and 4.3.2.2.1)
DATA_FOR_TYPE = {
    "AMF": frozenset({"am-data", "nssai", "smf-select-data", "ue-context-in-smf-data"}),
    "SMF": frozenset({"sm-data"}),
}
BEFORE_REGISTRATION = "nssai"  # For choosing another AMF (TS 23.502 clause 4.2.2.2.3)


@dataclass(frozen=True)
class SubscriberPolicy:
    """Lab defaults, not agreed values: an operator has to choose its own."""

    confirmation_s: int = 60  # How long after an authentication an AMF can register
    sessions_per_period: int = 100  # New subscribers that one SMF may ask about
    period_s: int = 60
    maximum: int = 100_000  # Confirmations, and as many subscribers with an AMF

    def __post_init__(self) -> None:
        values = (self.confirmation_s, self.sessions_per_period, self.period_s, self.maximum)
        if not all(type(value) is int and value > 0 for value in values):
            raise ValueError("each limit for subscribers must be a whole number from 1")


@dataclass(frozen=True)
class AuthEvent:
    """What an AUSF reports about one authentication (AuthEvent in TS 29.503)."""

    ausf_id: str
    success: bool
    time_s: float
    network: str  # Such as 5G:mnc001.mcc001.3gppnetwork.org


@dataclass(frozen=True)
class AmfRegistration:
    """Who claims to serve a subscriber (Amf3GppAccessRegistration in TS 29.503)."""

    amf_id: str
    guami: tuple[str, str]  # The network, such as 001-01, and the AMF's number in it


@dataclass
class _Confirmation:
    """A successful authentication, and the only AMF that can use it."""

    time_s: float
    used_by: str | None = None
    spent: bool = False


def network_name(plmn: str) -> str:
    """Return a network as authentication names it, always with three digits."""
    country, network = plmn.split("-")
    return f"5G:mnc{network.zfill(3)}.mcc{country}.3gppnetwork.org"


class SubscriberRegister:
    """Knows who serves whom, and decides about each access to a subscriber.

    ``confirm``, ``register``, and ``deregister`` only check. They return a function that
    makes the change, so that the caller can write its audit record in between. Hold ``lock``
    from the check to the change. An isolated function loses its subscribers at once.
    """

    def __init__(self, policy: SubscriberPolicy | None = None) -> None:
        self.policy = policy or SubscriberPolicy()
        self.lock = threading.RLock()
        self._confirmed: dict[tuple[str, str], _Confirmation] = {}
        self._serving: dict[str, dict[str, AmfRegistration]] = {}
        self._asked: dict[str, dict[str, float]] = {}  # For each SMF, who and when

    def confirm(
        self, supi: str, event: AuthEvent, consumer: Consumer, now: float
    ) -> Callable[[], None]:
        """Take the result of an authentication, but only from the AUSF that did it."""
        if consumer.nf_type != "AUSF":
            raise SbaError("consumer_type_not_allowed")
        if event.ausf_id != consumer.instance_id:
            raise SbaError("event_of_another_function")
        if not is_number(event.time_s) or event.time_s > now + CLOCK_SKEW_S:
            raise SbaError("event_time_not_valid")
        if now - event.time_s > self.policy.confirmation_s:
            raise SbaError("event_too_old")
        key = supi, event.network
        with self.lock:
            old = self._confirmed.get(key)
            # Anybody with a radio can make an authentication fail, so a failure changes
            # nothing. A repeated or older event must not renew a confirmation
            if not event.success or (old and event.time_s <= old.time_s):
                return lambda: None
            if old is None and len(self._confirmed) >= self.policy.maximum:
                self._forget_old_confirmations(now)
                if len(self._confirmed) >= self.policy.maximum:
                    raise SbaError("no_room_for_subscribers")

        def change() -> None:
            self._confirmed[key] = _Confirmation(event.time_s)

        return change

    def register(
        self, supi: str, access: str, claimed: AmfRegistration, consumer: Consumer, now: float
    ) -> Callable[[], bool]:
        """Let an AMF take over a subscriber. The change returns whether this is new."""
        # Behind a SEPP the type is not known, but only an AMF can have a confirmation
        if consumer.nf_type not in ("AMF", None):
            raise SbaError("consumer_type_not_allowed")
        if claimed.amf_id != consumer.instance_id:
            raise SbaError("registration_of_another_function")
        if claimed.guami[0] != consumer.plmn:
            raise SbaError("guami_of_another_network")
        with self.lock:
            entries = self._serving.get(supi, {})
            current = entries.get(access)
            confirmation = self._usable(supi, consumer, now)
            # Whoever serves the subscriber already gains nothing by an update. But it must
            # not push out another AMF without a new authentication
            serves = any(item.amf_id == consumer.instance_id for item in entries.values())
            free = current is None or current.amf_id == consumer.instance_id
            if confirmation is None and not (serves and free):
                raise SbaError("reauthentication_required")
            if not entries and len(self._serving) >= self.policy.maximum:
                raise SbaError("no_room_for_subscribers")

        def change() -> bool:
            if confirmation is not None:
                confirmation.used_by = consumer.instance_id
            self._serving.setdefault(supi, {})[access] = claimed
            return current is None

        return change

    def deregister(
        self, supi: str, access: str, guami: tuple[str, str], consumer: Consumer
    ) -> Callable[[], None]:
        """End a registration, but only for the AMF that has it."""
        with self.lock:
            current = self._serving.get(supi, {}).get(access)
        # One answer for "nobody" and "somebody else", so that asking reveals nothing
        if current != AmfRegistration(consumer.instance_id, guami):
            raise SbaError("not_the_registered_amf")

        def change() -> None:
            self._drop(supi, access)

        return change

    def read(self, supi: str, data: str, consumer: Consumer, now: float) -> None:
        """Refuse a function that does not serve this subscriber, or does not need the data."""
        if data not in DATA_FOR_TYPE.get(consumer.nf_type or "AMF", ()):
            raise SbaError("data_not_allowed")
        with self.lock:
            entries = self._serving.get(supi, {})
            if consumer.nf_type == "SMF":
                if not entries:
                    raise SbaError("subscriber_not_served")
                self._count(supi, consumer.instance_id, now)
            elif not any(item.amf_id == consumer.instance_id for item in entries.values()):
                if data != BEFORE_REGISTRATION or self._usable(supi, consumer, now) is None:
                    raise SbaError("subscriber_not_served")

    def isolation_changed(self, instance_id: str, isolated: bool) -> None:
        """Take every subscriber from an isolated function. A release gives none back."""
        if not isolated:
            return
        with self.lock:
            for supi, entries in list(self._serving.items()):
                for access in [a for a, x in entries.items() if x.amf_id == instance_id]:
                    self._drop(supi, access)

    def _usable(self, supi: str, consumer: Consumer, now: float) -> _Confirmation | None:
        """Return the recent confirmation for this network, unless another AMF has used it."""
        found = self._confirmed.get((supi, network_name(consumer.plmn)))
        if (
            found is None or found.spent or now - found.time_s > self.policy.confirmation_s
            or found.used_by not in (None, consumer.instance_id)
        ):
            return None
        return found

    def _drop(self, supi: str, access: str) -> None:
        """End one registration. The next one needs a new authentication."""
        gone = self._serving[supi].pop(access)
        if not self._serving[supi]:
            del self._serving[supi]
        found = self._confirmed.get((supi, network_name(gone.guami[0])))
        if found and found.used_by == gone.amf_id:
            found.spent = True

    def _count(self, supi: str, smf_id: str, now: float) -> None:
        """Count a subscriber once in a period, and refuse one too many."""
        asked = self._asked.setdefault(smf_id, {})
        while asked:  # The oldest entry comes first
            first = next(iter(asked))
            if now - asked[first] < self.policy.period_s:
                break
            del asked[first]
        if supi in asked:
            return
        if len(asked) >= self.policy.sessions_per_period:
            raise SbaError("too_many_subscribers")
        asked[supi] = now

    def _forget_old_confirmations(self, now: float) -> None:
        """Make room. A confirmation that is too old has no effect any more."""
        limit = self.policy.confirmation_s
        self._confirmed = {
            key: item for key, item in self._confirmed.items() if now - item.time_s <= limit
        }
