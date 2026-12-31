#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Zero trust between network functions: the decisions of an NRF, a producer, and a SEPP.

Being inside the core network gives no rights here. Every request is checked as if it came
from outside. Who does what:

- ``LabNrf`` knows the operator's profiles and issues tokens. It also isolates functions.
- ``LabProducer`` (for example a UDM) checks each request itself, even with a valid token.
- ``CallerCheck`` finds the real consumer when a proxy stands in between.
- ``LabSepp`` checks messages from a partner network.
- ``NfTrustController`` is the Hub: it turns reports about a function into an isolation.

These are decisions only. ``sba_service.py`` puts them behind real connections, and
``native/`` has the producer's checks in C++ with the same reasons. If a check changes here,
it has to change in ``native/src/checks.cpp`` too; ``test_sba_native.py`` compares both.
"""

from __future__ import annotations

import re
import threading
import time
import uuid
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol

from security_hub.checks import is_name, is_number, require_name
from security_hub.storage import IsolationStore

from . import jws
from ..audit.audit_log import AuditLog

POLICY_VERSION = "sba-lab-v1"
_PLMN = re.compile(r"[0-9]{3}-[0-9]{2,3}")
_SLICE = re.compile(r"(0|[1-9][0-9]{0,2})(?:-([0-9a-f]{6}))?")
_SERVICE = re.compile(r"[A-Za-z0-9_:-]+")
_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")
_VERSION = re.compile(r"[1-9][0-9]{0,2}(\.[0-9]{1,3}){2}")
_OWN = frozenset({"nnrf-nfm", "nnrf-disc"})  # The NRF's own services
Proof = Callable[[str], tuple["NfIdentity", dict[str, Any]]]
CLOCK_SKEW_S = 2  # The clocks of two hosts are never exactly equal


class SbaError(ValueError):
    """A refused request. The text is the reason, as it appears in the audit log."""


@dataclass(frozen=True)
class NfIdentity:
    """What a verified certificate says about its holder.

    The caller must establish it, normally from mutual TLS; this module does not.
    """

    instance_id: str  # A UUID of version 4 (TS 29.571 clause 5.3.2)
    nf_type: str
    plmn: str  # Country and network code, such as 001-01

    def __post_init__(self) -> None:
        for label in ("instance_id", "nf_type", "plmn"):
            require_name(getattr(self, label), label)
        try:
            number = uuid.UUID(self.instance_id)
        except ValueError:
            number = None
        if number is None or number.version != 4 or str(number) != self.instance_id:
            raise ValueError("instance_id must be a UUID of version 4 in lower case")
        if not _PLMN.fullmatch(self.plmn):
            raise ValueError("plmn must look like 001-01")


@dataclass(frozen=True)
class Consumer:
    """The function that a producer has established as the source of a request."""

    instance_id: str
    nf_type: str | None  # Unknown behind a SEPP, because a token does not name it
    plmn: str


# A producer's own rule for one request. It refuses by raising SbaError
Rule = Callable[[Consumer, float], None]


@dataclass(frozen=True)
class NfAddress:
    """Where other functions reach one function. The operator states it, not the function.

    ``host`` is a name, because a function that uses TLS is addressed by name (TS 29.510
    table 6.1.6.2.3-1). ``versions`` holds the full version of a service if it is not 1.0.0.
    """

    host: str
    port: int
    versions: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not _HOST.fullmatch(self.host):
            raise ValueError("host must be a name such as udm.example")
        if type(self.port) is not int or not 0 < self.port < 65_536:
            raise ValueError("port must be a number from 1 to 65535")
        if not all(
            isinstance(text, str) and _VERSION.fullmatch(text) for text in self.versions.values()
        ):
            raise ValueError("a version must look like 1.0.0")


@dataclass(frozen=True)
class NfProfile:
    """What the operator allows one network function to do.

    ``slices`` are written as the slice type, or as type and differentiator: ``1`` or
    ``1-0000a1``. ``services`` names, for each service, the NF types that may use it. A partner
    network in ``roaming_plmns`` may use the same services from its own NFs. ``address`` is
    what a consumer learns when it finds this function.
    """

    identity: NfIdentity
    slices: frozenset[str]
    services: Mapping[str, frozenset[str]] = field(default_factory=dict)
    roaming_plmns: frozenset[str] = frozenset()
    address: NfAddress | None = None

    def __post_init__(self) -> None:
        # One string would be read as a set of letters
        groups = [self.slices, self.roaming_plmns, *self.services.values()]
        if not all(isinstance(group, (set, frozenset)) for group in groups):
            raise ValueError("slices, networks, and consumer types must be sets of names")
        if not self.slices or not all(is_name(x) for g in [*groups, self.services] for x in g):
            raise ValueError("a profile needs a slice, and valid names everywhere")
        for item in self.slices:
            slice_claim(item)
        if not all(_SERVICE.fullmatch(name) for name in self.services):
            raise ValueError("a service name has only letters, digits, and _:-")
        if self.address and not set(self.address.versions) <= set(self.services):
            raise ValueError("a version belongs to a service of this function")

    def offers(self, service: str, consumer: NfIdentity) -> bool:
        """Return whether this function may serve that consumer."""
        return consumer.nf_type in self.services.get(service, ()) and (
            consumer.plmn == self.identity.plmn or consumer.plmn in self.roaming_plmns
        )


class _Clock:
    """A clock that never runs backwards, so that an expired token stays expired."""

    def __init__(self, source: Callable[[], float]) -> None:
        self._source, self._latest = source, 0.0
        self._lock = threading.Lock()

    def now(self) -> float:
        """Return the time, or refuse when the clock gives no number."""
        now = self._source()
        if not is_number(now):
            raise SbaError("clock_not_valid")
        with self._lock:
            self._latest = max(self._latest, now)
            return self._latest


def slice_claim(s_nssai: str) -> dict[str, object]:
    """Return a slice in the form of TS 29.571: ``{"sst": 1, "sd": "0000a1"}``."""
    match = _SLICE.fullmatch(s_nssai)
    if not match or int(match[1]) > 255:
        raise ValueError("a slice must look like 1 or 1-0000a1")
    return {"sst": int(match[1]), **({"sd": match[2]} if match[2] else {})}


def _plmn_claim(plmn: str) -> dict[str, str]:
    """Return a network in the form of TS 29.571."""
    country, network = plmn.split("-")
    return {"mcc": country, "mnc": network}


def _check_time(claims: Mapping[str, Any], now: float, longest_s: float, label: str) -> None:
    """Refuse claims from the future, expired ones, and ones that last too long."""
    issued, expires = claims.get("iat"), claims.get("exp")
    if type(issued) is not int or type(expires) is not int or now + CLOCK_SKEW_S < issued:
        raise SbaError(f"{label}_time_not_valid")
    if now >= expires:
        raise SbaError(f"{label}_expired")
    if expires - issued > longest_s:
        raise SbaError(f"{label}_lasts_too_long")


def sign_proof(
    key: jws.SignKey,
    consumer: NfIdentity,
    audience: Collection[str],
    *,
    lifetime_s: int = 5,
    clock: Callable[[], float] = time.time,
    **header: object,
) -> str:
    """Return a client credentials assertion (TS 29.500 clause 5.2.3.2.11).

    ``audience`` lists the NF types that may accept it.
    """
    if isinstance(audience, str):
        raise ValueError("audience must be a collection of NF types")
    now = int(clock())
    return jws.sign({
        "sub": consumer.instance_id, "iat": now, "exp": now + lifetime_s,
        "aud": sorted(audience),
    }, key, **header)


def known_keys(functions: Mapping[str, tuple[NfIdentity, jws.VerifyKey]]) -> Proof:
    """Return a check of proofs with keys that were handed out before, by key id.

    It keeps the demo free of other packages. ``ProofVerifier`` needs only the authority.
    """
    keys = {kid: key for kid, (_, key) in functions.items()}

    def verify(proof: str) -> tuple[NfIdentity, dict[str, Any]]:
        try:
            claims = jws.verify(proof, keys)
            return functions[jws.read(proof)[0]["kid"]][0], claims
        except jws.JwsError:
            raise SbaError("proof_not_authentic") from None

    return verify


class CallerCheck:
    """Find out who is really asking, also when a proxy (SCP) forwards the request.

    A proxy proves only its own identity. The consumer behind it must add its own signed
    proof, the client credentials assertion. 3GPP leaves that to the operator, and this
    model always needs it. ``verify_proof`` checks one, as ``ProofVerifier`` does.
    """

    def __init__(
        self,
        own_type: str,
        *,
        proxies: Collection[str] = (),
        verify_proof: Proof | None = None,
        longest_proof_s: int = 10,
    ) -> None:
        self._own_type = own_type
        self._proxies = frozenset(proxies)
        self._verify = verify_proof
        self._longest_s = longest_proof_s

    def consumer(self, caller: NfIdentity, proof: str | None, now: float) -> NfIdentity:
        """Return the consumer behind a request, or refuse."""
        if caller.instance_id not in self._proxies:
            if proof is not None:
                raise SbaError("proxy_not_trusted")
            return caller
        if proof is None or self._verify is None:
            raise SbaError("proof_missing")
        identity, claims = self._verify(proof)
        if claims.get("sub") != identity.instance_id:
            raise SbaError("proof_for_another_function")
        _check_time(claims, now, self._longest_s, "proof")
        audience = claims.get("aud")
        if not isinstance(audience, list) or self._own_type not in audience:
            raise SbaError("proof_for_another_audience")
        return identity


# TODO: N16 - Test against real network functions (Q1), and agree on Q13.
class LabNrf:
    """The NRF as authorization server and enforcement point (TS 33.501 clause 13.4.1).

    The operator supplies the profiles. A function only states that it is available, so
    a compromised one cannot give itself more slices or services.

    An isolated function gets no token, finds nobody, and is found by nobody. It cannot
    register again under the same identity until an operator releases it. Tokens that it
    already holds cannot be revoked; they end by themselves, so keep ``token_lifetime_s``
    short. Subscribers hear of the isolation at once. With a ``store``, isolations survive
    a restart.

    ``maximum_automatic`` limits how many functions can be isolated at a time without an
    operator, so that a wrong or compromised Hub cannot take down the core. It counts every
    isolation, also those by an operator.
    """

    def __init__(
        self,
        identity: NfIdentity,
        key: jws.SignKey,
        audit: AuditLog,
        profiles: Collection[NfProfile],
        *,
        callers: CallerCheck | None = None,
        token_lifetime_s: int = 120,
        maximum_automatic: int = 1,
        store: IsolationStore | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if type(token_lifetime_s) is not int or token_lifetime_s < 1:
            raise ValueError("token_lifetime_s must be a whole number from 1")
        if type(maximum_automatic) is not int or maximum_automatic < 0:
            raise ValueError("maximum_automatic must be a whole number from 0")
        self._profiles = {item.identity.instance_id: item for item in profiles}
        if len(self._profiles) != len(profiles):
            raise ValueError("each function needs its own instance id")
        if any(item.identity.plmn != identity.plmn for item in profiles):
            raise ValueError("an NRF holds only the functions of its own network")
        self.identity = identity
        self._key, self._audit = key, audit
        self._callers = callers or CallerCheck("NRF")
        self.token_lifetime_s = token_lifetime_s
        self._clock = _Clock(clock)
        self._available: set[str] = set()
        self._store, self._maximum_automatic = store, maximum_automatic
        self._isolated: set[str] = set(store.load()) if store else set()
        self._partners: dict[str, LabNrf] = {}
        self._subscribers: list[Callable[[str, bool], None]] = []
        self._lock = threading.RLock()

    def subscribe(self, listener: Callable[[str, bool], None]) -> None:
        """Tell a listener about each isolation (True), and each release or arrival (False)."""
        with self._lock:
            self._subscribers.append(listener)
            current = sorted(self._isolated)
        for name in current:
            listener(name, True)

    def connect(self, partner: LabNrf) -> None:
        """Allow token requests to a roaming partner's NRF. It stands for N32."""
        self._partners[partner.identity.plmn] = partner

    def register(self, caller: NfIdentity) -> bool:
        """Mark a function as available, and return whether it was not.

        Its rights come from the operator's profile.
        """
        with self._lock:
            with self.recorded("nf_register", caller.instance_id, "NRF"):
                self._known(caller)
            new = caller.instance_id not in self._available
            self._available.add(caller.instance_id)
        if new:
            self._notify(caller.instance_id, False)
        return new

    def isolated(self) -> tuple[str, ...]:
        """Return every isolated function."""
        with self._lock:
            return tuple(sorted(self._isolated))

    def deregister(self, caller: NfIdentity) -> None:
        """Mark a function as gone. It can register again."""
        with self._lock:
            with self.recorded("nf_deregister", caller.instance_id, "NRF"):
                self._known(caller)
            self._available.discard(caller.instance_id)

    def discover(
        self, caller: NfIdentity, nf_type: str, service: str, s_nssai: str | None,
        *, proof: str | None = None, claimed_type: str | None = None,
    ) -> tuple[str, ...]:
        """Return the producers that this consumer may use in one slice, or in any of its own."""
        with self._lock, self.recorded("nf_discover", caller.instance_id, nf_type):
            consumer = self._consumer(caller, proof, claimed_type)
            slices = self._slices(consumer, s_nssai)
            return self._producers(consumer.identity, nf_type, service, slices)

    def request_token(
        self, caller: NfIdentity, nf_type: str, service: str, s_nssai: str | None,
        *, proof: str | None = None, plmn: str | None = None, target: str | None = None,
        claimed_type: str | None = None, claimed_plmn: str | None = None,
    ) -> str:
        """Return a token for one consumer, service, slice, and short time.

        With ``plmn``, the home network's NRF decides after this one has checked the
        consumer. With ``target``, the token works only at that one producer. ``service``
        may name several services with spaces between them; one producer must offer all.
        What the consumer claims about itself must fit its certificate (TS 33.501
        clause 13.4.1.1.2).

        A consumer may leave the slice out. The token then lists each slice that it shares
        with a producer, which is no more than it could get by asking for one after the
        other. Only a request to another network must name the slice, because the partner
        does not know the consumer's profile.
        """
        with self._lock, self.recorded("token_request", caller.instance_id, nf_type):
            consumer = self._consumer(caller, proof, claimed_type, claimed_plmn)
            slices = self._slices(consumer, s_nssai)
            if plmn is None or plmn == self.identity.plmn:
                if nf_type == "NRF":
                    return self._issue_own(consumer.identity, service, target)
                return self._issue(consumer.identity, nf_type, service, slices, target)
            partner = self._partners.get(plmn)
            if partner is None:
                raise SbaError("no_roaming_partner")
            if s_nssai is None:
                raise SbaError("slice_not_allowed")
        # Outside the lock: two networks may ask each other at the same time
        return partner.request_token_for_partner(
            self.identity.plmn, consumer.identity, nf_type, service, s_nssai, target
        )

    def request_token_for_partner(
        self, serving_plmn: str, consumer: NfIdentity, nf_type: str, service: str,
        s_nssai: str, target: str | None = None,
    ) -> str:
        """Return a token for a partner's function. ``serving_plmn`` is proved by N32."""
        with self._lock, self.recorded("token_request", consumer.instance_id, nf_type):
            if serving_plmn == self.identity.plmn or consumer.plmn != serving_plmn:
                raise SbaError("network_does_not_match")
            return self._issue(consumer, nf_type, service, frozenset({s_nssai}), target)

    def isolate(self, instance_id: str, *, keep_last: bool = True) -> bool:
        """Cut a function off. Return False if an operator has to decide.

        ``keep_last`` is for automatic decisions. It protects the last function of a type
        and limits how many can be isolated. The caller records why.
        """
        with self._lock:
            profile = self._profiles.get(instance_id)
            if profile is None:
                raise ValueError("unknown network function")
            if instance_id in self._isolated:
                self._remember(instance_id)  # Saving it may have failed the first time
                return True
            if keep_last and len(self._isolated) >= self._maximum_automatic:
                return False
            # A function that is not available leaves no gap when it is isolated
            if keep_last and instance_id in self._available and not any(
                self._profiles[name].identity.nf_type == profile.identity.nf_type
                for name in self._available - {instance_id}
            ):
                return False
            # First here, so that no new token is issued, then in the file, then to others
            self._isolated.add(instance_id)
            self._available.discard(instance_id)
            failure = None
            try:
                self._remember(instance_id)
            except OSError as error:
                failure = error  # Others must still hear of it
        self._notify(instance_id, True)
        if failure:
            raise failure
        return True

    def nf_type(self, instance_id: str) -> str | None:
        """Return the type of an enrolled function."""
        profile = self._profiles.get(instance_id)
        return profile.identity.nf_type if profile else None

    def address(self, instance_id: str) -> NfAddress | None:
        """Return where an enrolled function is reached, if the operator has stated it."""
        profile = self._profiles.get(instance_id)
        return profile.address if profile else None

    def _remember(self, instance_id: str) -> None:
        """Keep an isolation for the next start."""
        if self._store:
            self._store.add(instance_id)

    def release(self, instance_id: str) -> None:
        """End an isolation. The function must register again before anyone finds it."""
        with self._lock:
            if instance_id not in self._profiles and instance_id not in self._isolated:
                raise ValueError("unknown network function")
            if self._store:
                self._store.remove(instance_id)
            self._isolated.discard(instance_id)
        self._notify(instance_id, False)

    def segments(self) -> frozenset[tuple[str, str]]:
        """Return each pair (consumer, producer) that may communicate directly now.

        A network policy or an eBPF filter on the hosts can allow these pairs and drop
        the rest. Both layers then follow the same profiles.
        """
        with self._lock:
            active = [self._profiles[name] for name in self._available]
        return frozenset(
            (consumer.identity.instance_id, producer.identity.instance_id)
            for consumer in active
            for producer in active
            if consumer is not producer
            and not consumer.slices.isdisjoint(producer.slices)
            and any(producer.offers(name, consumer.identity) for name in producer.services)
        )

    def _notify(self, instance_id: str, isolated: bool) -> None:
        """Tell every listener, also when one of them fails, then report the failure."""
        with self._lock:
            listeners = list(self._subscribers)
        failure: OSError | None = None
        for listener in listeners:
            try:
                listener(instance_id, isolated)
            except OSError as error:
                failure = failure or error
        if failure:
            raise failure

    def _known(self, caller: NfIdentity) -> NfProfile:
        """Return the operator's profile if the certificate matches it."""
        profile = self._profiles.get(caller.instance_id)
        if profile is None or profile.identity != caller:
            raise SbaError("function_not_enrolled")
        if caller.instance_id in self._isolated:
            raise SbaError("function_isolated")
        return profile

    def _consumer(
        self, caller: NfIdentity, proof: str | None, claimed_type: str | None = None,
        claimed_plmn: str | None = None,
    ) -> NfProfile:
        """Return the profile of the consumer. A proxy must be enrolled too."""
        self._known(caller)
        consumer = self._known(self._callers.consumer(caller, proof, self._clock.now()))
        who = consumer.identity
        if claimed_type not in (None, who.nf_type) or claimed_plmn not in (None, who.plmn):
            raise SbaError("claims_do_not_match_certificate")
        if consumer.identity.instance_id not in self._available:
            raise SbaError("function_not_registered")
        return consumer

    def _slices(self, consumer: NfProfile, s_nssai: str | None) -> frozenset[str]:
        """Return the slices of a request. Refuse one that the consumer does not serve itself."""
        if s_nssai is None:
            return consumer.slices
        if s_nssai not in consumer.slices:
            raise SbaError("slice_not_allowed")
        return frozenset({s_nssai})

    def _producers(
        self, consumer: NfIdentity, nf_type: str, service: str, slices: frozenset[str]
    ) -> tuple[str, ...]:
        """Return the available producers that may serve this consumer."""
        found = tuple(sorted(
            name for name in self._available
            if (profile := self._profiles[name]).identity.nf_type == nf_type
            and not slices.isdisjoint(profile.slices)
            and all(profile.offers(item, consumer) for item in service.split(" "))
        ))
        if not found:
            # One answer for "none exists" and "not allowed", so that asking reveals nothing
            raise SbaError("no_authorized_producer")
        return found

    def _issue(
        self, consumer: NfIdentity, nf_type: str, service: str, slices: frozenset[str],
        target: str | None,
    ) -> str:
        """Sign a token if a producer may serve the consumer (TS 29.510 clause 6.3.5.2.4)."""
        found = self._producers(consumer, nf_type, service, slices)
        if target is not None and target not in found:
            raise SbaError("no_authorized_producer")
        served = [self._profiles[name].slices for name in (found if target is None else [target])]
        shared = sorted(slices & frozenset().union(*served))
        return self._sign(consumer, nf_type if target is None else [target], service, {
            "producerSnssaiList": [slice_claim(item) for item in shared],
        })

    def _issue_own(self, consumer: NfIdentity, service: str, target: str | None) -> str:
        """Sign a token for the NRF's own services, which every registered function may use.

        Some cores ask for one before they register again or search. This NRF decides by
        the certificate alone, so such a token gives its holder nothing here.
        """
        if target not in (None, self.identity.instance_id) or not _OWN.issuperset(service.split(" ")):
            raise SbaError("no_authorized_producer")
        return self._sign(consumer, [self.identity.instance_id], service, {})

    def _sign(
        self, consumer: NfIdentity, audience: str | list[str], service: str,
        more: Mapping[str, object],
    ) -> str:
        """Sign the claims that every token has, and some more."""
        now = int(self._clock.now())
        return jws.sign({
            "iss": self.identity.instance_id,
            "sub": consumer.instance_id,
            "aud": audience,
            "scope": service,
            "iat": now,
            "exp": now + self.token_lifetime_s,
            "consumerPlmnId": _plmn_claim(consumer.plmn),
            "producerPlmnId": _plmn_claim(self.identity.plmn),
            **more,
        }, self._key)

    def recorded(self, event: str, subject: str, target: str) -> _Recorded:
        """Record the outcome of a block before its result leaves the NRF."""
        return _Recorded(self._audit, event, subject, target)


class LabProducer:
    """A network function that checks every request itself (TS 33.501 clause 13.4.1.1.2).

    It trusts no request because of where it comes from. It also checks the consumer's
    type against its own profile, so a wrong decision of the NRF is not enough.
    """

    def __init__(
        self,
        profile: NfProfile,
        nrf_id: str,
        nrf_keys: Mapping[str, jws.VerifyKey],
        audit: AuditLog,
        *,
        callers: CallerCheck | None = None,
        sepps: Collection[str] = (),
        longest_token_s: int = 300,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.profile = profile
        self._nrf_id, self._nrf_keys, self._audit = nrf_id, dict(nrf_keys), audit
        self._callers = callers or CallerCheck(profile.identity.nf_type)
        self._sepps = frozenset(sepps)
        self._longest_s = longest_token_s
        self._clock = _Clock(clock)
        self._isolated: frozenset[str] = frozenset()
        self._lock = threading.Lock()

    def isolation_changed(self, instance_id: str, isolated: bool) -> None:
        """Refuse an isolated function at once instead of when its token ends."""
        with self._lock:
            name = {instance_id}
            self._isolated = self._isolated | name if isolated else self._isolated - name

    def handle(
        self, caller: NfIdentity, token: str, service: str, s_nssai: str | None,
        *, proof: str | None = None, rule: Rule | None = None,
    ) -> str:
        """Return the consumer's instance id if the request is allowed, or refuse it.

        Without ``s_nssai``, the request concerns no slice. The token must then be for any
        slice of this producer. ``rule`` is asked last, and its refusal is recorded too.
        """
        own = self.profile
        with _Recorded(self._audit, "service_request", caller.instance_id,
                       own.identity.instance_id):
            now = self._clock.now()
            # 1. Is the token real? Nothing in it is used before the signature is checked
            try:
                claims = jws.verify(token, self._nrf_keys)
            except jws.JwsError:
                raise SbaError("token_not_authentic" if token else "token_missing") from None
            # 2. Is it from this network's NRF, valid now, and made for this producer?
            self._check_origin(claims, now)
            # 3. Does it cover this service and this slice?
            self._check_scope(claims, service, s_nssai)
            # 4. Is the caller the function that the token was issued to? This is what
            # makes a stolen token useless
            who = self._consumer(claims, caller, service, proof, now)
            # 5. Has the Hub isolated one of them since the token was issued?
            if not self._isolated.isdisjoint({caller.instance_id, who.instance_id}):
                raise SbaError("function_isolated")
            # 6. May it do this to this object? The token cannot answer that
            if rule:
                rule(who, now)
            return who.instance_id

    def _check_origin(self, claims: Mapping[str, Any], now: float) -> None:
        """Refuse a token of another NRF, time, network, or producer.

        Claims that this producer does not know are ignored, as TS 29.510 asks.
        """
        own = self.profile.identity
        if claims.get("iss") != self._nrf_id:
            raise SbaError("token_from_another_issuer")
        _check_time(claims, now, self._longest_s, "token")
        if claims.get("producerPlmnId") != _plmn_claim(own.plmn):
            raise SbaError("token_for_another_network")
        audience = claims.get("aud")
        if audience != own.nf_type and not (
            isinstance(audience, list) and own.instance_id in audience
        ):
            raise SbaError("token_for_another_audience")

    def _check_scope(self, claims: Mapping[str, Any], service: str, s_nssai: str | None) -> None:
        """Refuse a service or slice unless the token and the operator's profile allow it."""
        own, scope = self.profile, claims.get("scope")
        if (
            not isinstance(scope, str)
            or service not in scope.split(" ")
            or service not in own.services
        ):
            raise SbaError("service_not_allowed")
        allowed = claims.get("producerSnssaiList")
        wanted = own.slices if s_nssai is None else own.slices & {s_nssai}
        if not isinstance(allowed, list) or not any(
            slice_claim(item) in allowed for item in wanted
        ):
            raise SbaError("slice_not_allowed")

    def _consumer(
        self, claims: Mapping[str, Any], caller: NfIdentity, service: str, proof: str | None,
        now: float,
    ) -> Consumer:
        """Return who is asking, and refuse a token that belongs to somebody else."""
        own = self.profile
        subject, network = claims.get("sub"), claims.get("consumerPlmnId")
        if not isinstance(subject, str):
            raise SbaError("token_of_another_function")
        if caller.instance_id in self._sepps:
            # A proof cannot be checked across networks, so the SEPPs vouch
            for plmn in own.roaming_plmns:
                if network == _plmn_claim(plmn):
                    return Consumer(subject, None, plmn)
            raise SbaError("network_not_allowed")
        consumer = self._callers.consumer(caller, proof, now)
        if consumer.instance_id != subject or network != _plmn_claim(consumer.plmn):
            raise SbaError("token_of_another_function")
        if not own.offers(service, consumer):
            raise SbaError("consumer_type_not_allowed")
        return Consumer(subject, consumer.nf_type, consumer.plmn)


class LabSepp:
    """The receiving edge proxy: it ties a message to the network that sent it.

    ``partners`` lists the networks with an N32 connection. It models the checks of
    TS 33.501 clauses 5.9.3.2 and 13.4.1.2.2, not N32 itself.
    """

    def __init__(self, identity: NfIdentity, audit: AuditLog, partners: Collection[str]) -> None:
        self.identity, self._audit, self._partners = identity, audit, frozenset(partners)

    def forward(
        self, remote_plmn: str, originating_plmn: str, producer: LabProducer, token: str,
        service: str, s_nssai: str,
    ) -> str:
        """Pass a request to a producer. ``remote_plmn`` is what N32 has proved."""
        with _Recorded(self._audit, "n32_message", remote_plmn, self.identity.instance_id):
            if remote_plmn not in self._partners:
                raise SbaError("no_roaming_partner")
            if originating_plmn != remote_plmn:
                raise SbaError("network_does_not_match")
            # Only compared here; the producer checks the seal before it uses a claim
            if unverified_claim(token, "consumerPlmnId") != _plmn_claim(remote_plmn):
                raise SbaError("token_of_another_network")
        return producer.handle(self.identity, token, service, s_nssai)


def unverified_claim(text: str, name: str) -> object:
    """Return one claim without checking the seal. Use it only to refuse, never to allow."""
    try:
        return jws.read(text)[1].get(name)
    except jws.JwsError:
        return None


class _Recorded:
    """Write one audit record when a block ends. If that fails, the block fails."""

    def __init__(self, audit: AuditLog, event: str, subject: str, target: str) -> None:
        self._audit = audit
        self._fields = {"event": event, "subject": subject, "target": target}

    def __enter__(self) -> None:
        return None

    def __exit__(self, _kind: object, error: BaseException | None, _trace: object) -> None:
        if error is None or isinstance(error, SbaError):
            self._audit.append(
                **self._fields,
                outcome="deny" if error else "allow",
                reason=str(error) if error else "policy_allow",
                policy_version=POLICY_VERSION,
            )


class NfAction(str, Enum):
    """What the Hub concludes from a report about a network function."""

    KEEP = "keep"
    REVIEW = "review"
    ISOLATE = "isolate"


class Enforcer(Protocol):
    """Where a decision takes effect. ``LabNrf`` is one."""

    def isolate(self, instance_id: str, *, keep_last: bool = True) -> bool:
        """Keep a function out. Return False if it is the last of its kind and stays."""
        ...

    def release(self, instance_id: str) -> None:
        """Let a function in again."""
        ...


@dataclass(frozen=True)
class NfTrustPolicy:
    """Lab defaults, not agreed values: an operator has to choose its own.

    Without ``automatic_types`` the Hub never isolates anything by itself. For those
    types it does so after ``reports_needed`` bad reports in a row.
    """

    isolate_below_trust: float = 0.72
    review_below_trust: float = 0.90
    maximum_risk: float = 0.30
    reports_needed: int = 2
    automatic_types: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        limits = (self.isolate_below_trust, self.review_below_trust, self.maximum_risk)
        if not all(is_number(value) and 0 <= value <= 1 for value in limits):
            raise ValueError("trust and risk limits must be between 0 and 1")
        if self.isolate_below_trust > self.review_below_trust:
            raise ValueError("the limit for isolation must not be above the one for review")
        if type(self.reports_needed) is not int or self.reports_needed < 1:
            raise ValueError("reports_needed must be at least 1")
        if not isinstance(self.automatic_types, (set, frozenset)):
            raise ValueError("automatic_types must be a set of NF types")


class NfTrustController:
    """The Hub as decision point for network functions (TR 33.794 clause 8.2).

    It stays outside the signaling path: when the Hub is silent, the NRF and the
    producers go on with their own checks. An isolation lasts until an operator ends it.
    """

    def __init__(
        self, enforcer: Enforcer, audit: AuditLog, policy: NfTrustPolicy | None = None
    ) -> None:
        self._enforcer, self._audit = enforcer, audit
        self._policy = policy or NfTrustPolicy()
        self._bad_reports: dict[str, int] = {}
        self._lock = threading.Lock()

    def report(self, nf: NfIdentity, trust_score: float, risk_score: float) -> NfAction:
        """Judge one report of a monitor, and isolate only what the policy allows."""
        name, policy = nf.instance_id, self._policy
        with self._lock:
            if not all(is_number(x) and 0 <= x <= 1 for x in (trust_score, risk_score)):
                # A broken monitor is a reason to look, not to cut a function off
                return self._record(name, "monitor", NfAction.REVIEW, "scores_not_valid")
            # Good enough to stay. One such report also ends a row of bad ones
            if trust_score >= policy.isolate_below_trust:
                self._bad_reports.pop(name, None)
                if trust_score < policy.review_below_trust:
                    return self._record(name, "monitor", NfAction.REVIEW, "trust_low")
                if risk_score > policy.maximum_risk:
                    return self._record(name, "monitor", NfAction.REVIEW, "risk_high")
                return self._record(name, "monitor", NfAction.KEEP, "policy_allow")
            # Too low. Each condition below can still leave the decision to a person
            self._bad_reports[name] = self._bad_reports.get(name, 0) + 1
            if nf.nf_type not in policy.automatic_types:
                reason = "operator_must_decide"
            elif self._bad_reports[name] < policy.reports_needed:
                reason = "waiting_for_confirmation"
            elif not self._enforcer.isolate(name):
                reason = "limit_for_automatic_isolation"
            else:
                return self._record(name, "monitor", NfAction.ISOLATE, "trust_lost")
            return self._record(name, "monitor", NfAction.REVIEW, reason)

    def isolate(self, instance_id: str, operator: str) -> None:
        """Isolate on an operator's word, even the last function of its type."""
        require_name(operator, "operator")
        with self._lock:
            # Withdraw first, record second: a failing log must not keep access open
            self._enforcer.isolate(instance_id, keep_last=False)
            self._record(instance_id, operator, NfAction.ISOLATE, "operator_decision")

    def release(self, instance_id: str, operator: str) -> None:
        """End an isolation. Only an operator can."""
        require_name(operator, "operator")
        with self._lock:
            self._record(instance_id, operator, NfAction.KEEP, "operator_release")
            self._bad_reports.pop(instance_id, None)
            self._enforcer.release(instance_id)

    def _record(self, name: str, source: str, action: NfAction, reason: str) -> NfAction:
        """Write the decision, and return it."""
        self._audit.append(
            event="nf_trust", subject=source, target=name, outcome=action.value,
            reason=reason, policy_version=POLICY_VERSION,
        )
        return action
