#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Decide whether a device's radio path, on the ground (TN) or over a satellite
(NTN), is good enough for PS access, also while the device moves between them.

A satellite changes three things that a ground network takes for granted. Encryption may end
in orbit, so the links to the ground need their own protection. A radio key may have been
known to an earlier satellite. And a device can claim any position on Earth.

``AccessPathMonitor.report`` judges one report of the network in this order: is it new, are
the algorithms on, is the key fresh, are the links protected, does the orbit exist, and does
the position fit the measured delays. ``hub/service.py`` asks ``problem`` before each access.
Most classes above it only describe a report and refuse impossible values.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any, TypeVar

from security_hub.checks import is_name, is_number, require_name

from .orbit import (
    LocationCheck,
    Place,
    RoundTrip,
    SatelliteState,
    check_location,
    elevation_deg,
)

_MAXIMUM_TRIPS = 64


class RatType(str, Enum):
    """Radio access types, with the values of the 5G core (TS 29.571)."""

    NR = "NR"
    NR_LEO = "NR_LEO"
    NR_MEO = "NR_MEO"
    NR_GEO = "NR_GEO"
    NR_OTHER_SAT = "NR_OTHER_SAT"

    @property
    def is_satellite(self) -> bool:
        """Whether the radio link runs over a satellite."""
        return self is not RatType.NR


class Payload(str, Enum):
    """What the satellite does with the signal. It decides where encryption ends.

    ``transparent``: it only repeats the radio signal. The device's encryption ends on
    the ground, so the feeder link carries protected traffic.
    ``base_station``: a gNB in orbit removes the radio encryption. N2 and N3 then cross
    the feeder link and need their own protection.
    ``base_station_and_upf``: user data also leaves the UPF in orbit. N2, N4, and N9
    cross the feeder link.
    """

    NONE = "none"
    TRANSPARENT = "transparent"
    BASE_STATION = "base_station"
    BASE_STATION_AND_UPF = "base_station_and_upf"

    @property
    def decrypts_in_orbit(self) -> bool:
        """Whether radio keys and readable user data exist on the satellite."""
        return self in (Payload.BASE_STATION, Payload.BASE_STATION_AND_UPF)


class KeySource(str, Enum):
    """Who knew the radio key K_gNB before the present base station used it.

    ``core``: made from a value that only the AMF had, as at registration, in an N2
    handover, or in a key refresh after an Xn handover.
    ``previous_base_station``: calculated by the previous base station and handed over,
    as in every Xn handover (TS 33.501 clause 6.9.2.3.2).
    ``unchanged``: no new key.
    """

    CORE = "core"
    PREVIOUS_BASE_STATION = "previous_base_station"
    UNCHANGED = "unchanged"


class Transition(str, Enum):
    """What changed since the last report about a device."""

    FIRST_REPORT = "first_report"
    TN_TO_NTN = "tn_to_ntn"
    NTN_TO_TN = "ntn_to_tn"
    SATELLITE_SWITCH = "satellite_switch"
    FEEDER_LINK_SWITCH = "feeder_link_switch"
    BASE_STATION_CHANGE = "base_station_change"
    SAME_PATH = "same_path"


# The links that leave the satellite after its gNB has removed the radio encryption
_LINKS_FROM_ORBIT = {
    Payload.NONE: frozenset(),
    Payload.TRANSPARENT: frozenset(),
    Payload.BASE_STATION: frozenset({"N2", "N3"}),
    Payload.BASE_STATION_AND_UPF: frozenset({"N2", "N4", "N9"}),
}
_LINKS = frozenset({"N2", "N3", "N4", "N9", "Xn"})
_CIPHERING = ("NEA0", "128-NEA1", "128-NEA2", "128-NEA3")
_INTEGRITY = ("NIA0", "128-NIA1", "128-NIA2", "128-NIA3")

# Heights for LEO and MEO as in TS 22.261 table 7.4.1-1, with some room at each end
_HEIGHTS_KM = {
    RatType.NR_LEO: (250.0, 2_000.0),
    RatType.NR_MEO: (6_500.0, 25_500.0),
    RatType.NR_GEO: (35_586.0, 35_986.0),
    RatType.NR_OTHER_SAT: (150.0, 100_000.0),
}


@dataclass(frozen=True)
class Beam:
    """The area on the ground that a satellite cell covers."""

    centre: Place
    radius_km: float

    def __post_init__(self) -> None:
        if not is_number(self.radius_km) or not 0 < self.radius_km <= 2_000:
            raise ValueError("a beam needs a radius of at most 2000 km")

    def covers(self, place: Place, margin_km: float = 0.0) -> bool:
        """Return whether a place is inside the beam."""
        return self.centre.distance_km(place) <= self.radius_km + margin_km


@dataclass(frozen=True)
class Area:
    """A region between two latitudes and two longitudes, also across the date line."""

    south: float
    north: float
    west: float
    east: float

    def __post_init__(self) -> None:
        Place(self.south, self.west)
        Place(self.north, self.east)
        if self.south > self.north:
            raise ValueError("the southern edge must not be north of the northern edge")

    def contains(self, place: Place) -> bool:
        """Return whether a place is inside the region."""
        if not self.south <= place.latitude <= self.north:
            return False
        if self.west <= self.east:
            return self.west <= place.longitude <= self.east
        return place.longitude >= self.west or place.longitude <= self.east


@dataclass(frozen=True)
class SatelliteLink:
    """The satellite part of a path, with the evidence for the device's position.

    ``claimed_place`` is what the device says, usually from GNSS, and can be false.
    ``round_trips`` are the network's own measurements. ``located_by_network`` means that
    the core verified the position in another way, for example with several satellites.
    """

    payload: Payload
    satellite: SatelliteState
    gateway_id: str
    beam: Beam
    claimed_place: Place
    round_trips: tuple[RoundTrip, ...] = ()
    located_by_network: bool = False
    ground_contact: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.payload, Payload) or self.payload is Payload.NONE:
            raise ValueError("a satellite link needs the kind of payload")
        require_name(self.gateway_id, "gateway_id")
        if len(self.round_trips) > _MAXIMUM_TRIPS:
            raise ValueError(f"at most {_MAXIMUM_TRIPS} round trips are accepted")
        if not all(
            isinstance(flag, bool) for flag in (self.located_by_network, self.ground_contact)
        ):
            raise ValueError("located_by_network and ground_contact must be true or false")


@dataclass(frozen=True)
class AccessPath:
    """How the network says a device is connected now. The device never reports this.

    ``ciphering`` and ``integrity`` are the algorithms in use for user data.
    ``protected_links`` are the core links secured with IPsec (TS 33.501 clause 9).
    """

    device_id: str
    sequence: int
    reported_at: float
    rat_type: RatType
    base_station: str
    ciphering: str
    integrity: str
    key_source: KeySource
    protected_links: frozenset[str] = frozenset()
    satellite_link: SatelliteLink | None = None

    def __post_init__(self) -> None:
        require_name(self.device_id, "device_id")
        require_name(self.base_station, "base_station")
        if isinstance(self.sequence, bool) or not isinstance(self.sequence, int):
            raise ValueError("sequence must be a whole number")
        if not is_number(self.reported_at):
            raise ValueError("reported_at must be a time in seconds")
        if not isinstance(self.rat_type, RatType) or not isinstance(self.key_source, KeySource):
            raise ValueError("unknown radio access type or key source")
        if self.ciphering not in _CIPHERING or self.integrity not in _INTEGRITY:
            raise ValueError("unknown radio algorithm")
        if not self.protected_links <= _LINKS:
            raise ValueError(f"protected_links may contain: {', '.join(sorted(_LINKS))}")
        if self.rat_type.is_satellite is (self.satellite_link is None):
            raise ValueError("a satellite path, and only that, needs a satellite link")

    @property
    def payload(self) -> Payload:
        """The kind of satellite payload, or ``none`` on the ground."""
        return self.satellite_link.payload if self.satellite_link else Payload.NONE

    @classmethod
    def from_mapping(cls, value: object) -> AccessPath:
        """Read a report. Every field is required, so that nothing is assumed."""
        fields = _fields(value, cls)
        link = fields["satellite_link"]
        return cls(**{
            **fields,
            "rat_type": _choice(RatType, fields["rat_type"]),
            "key_source": _choice(KeySource, fields["key_source"]),
            "protected_links": frozenset(_names(fields["protected_links"])),
            "satellite_link": None if link is None else _satellite_link(link),
        })


def _fields(value: object, kind: Any) -> dict[str, Any]:
    """Return the fields of a JSON object if they are exactly those of a class."""
    expected = set(kind.__dataclass_fields__)
    if not isinstance(value, Mapping) or set(value) != expected:
        raise ValueError(f"{kind.__name__} needs exactly: {', '.join(sorted(expected))}")
    return dict(value)


_Kind = TypeVar("_Kind", bound=Enum)


def _choice(kind: type[_Kind], value: object) -> _Kind:
    """Return an enumeration value, or raise ValueError."""
    if not isinstance(value, str):
        raise ValueError(f"unknown {kind.__name__}")
    return kind(value)


def _names(value: object) -> list[str]:
    """Return a list of names."""
    if not isinstance(value, list) or not all(map(is_name, value)):
        raise ValueError("expected a list of names")
    return value


def _satellite_link(value: object) -> SatelliteLink:
    """Read the satellite part of a report."""
    fields = _fields(value, SatelliteLink)
    state = _fields(fields["satellite"], SatelliteState)
    beam = _fields(fields["beam"], Beam)
    trips = fields["round_trips"]
    if not isinstance(trips, list) or len(trips) > _MAXIMUM_TRIPS:
        raise ValueError(f"expected a list of at most {_MAXIMUM_TRIPS} round trips")
    for name in ("position", "velocity"):
        if not isinstance(state[name], list):
            raise ValueError(f"{name} must be a list of three numbers")
        state[name] = tuple(state[name])
    return SatelliteLink(**{
        **fields,
        "payload": _choice(Payload, fields["payload"]),
        "satellite": SatelliteState(**state),
        "beam": Beam(Place(**_fields(beam["centre"], Place)), beam["radius_km"]),
        "claimed_place": Place(**_fields(fields["claimed_place"], Place)),
        "round_trips": tuple(RoundTrip(**_fields(trip, RoundTrip)) for trip in trips),
    })


@dataclass(frozen=True)
class NtnPolicy:
    """The operator's limits. The defaults are lab values, except where a source is given.

    ``location_tolerance_km``: 3GPP regards a position as verified when it matches within
    5 to 10 km (TR 38.882). ``timing_error_us`` is the assumed error of one delay
    measurement. ``serving_areas`` limits where the network may serve a device; empty means
    no limit. ``trust_core_location`` names the access types for which ``located_by_network``
    is enough. A single GEO satellite needs it, because it does not move.
    ``maximum_path_age_s``: after this time every path has to be reported again.
    """

    allowed_rat_types: frozenset[RatType] = frozenset(RatType)
    serving_areas: tuple[Area, ...] = ()
    trust_core_location: frozenset[RatType] = frozenset()
    location_tolerance_km: float = 10.0
    timing_error_us: float = 1.0
    minimum_elevation_deg: float = 10.0
    maximum_report_age_s: float = 30.0
    clock_tolerance_s: float = 2.0
    maximum_path_age_s: float = 900.0
    maximum_measurement_age_s: float = 120.0
    maximum_speed_km_h: float = 1_200.0

    def __post_init__(self) -> None:
        if not all(isinstance(item, RatType) for item in self.allowed_rat_types) or not all(
            isinstance(item, RatType) for item in self.trust_core_location
        ):
            raise ValueError("access types must be RatType values")
        limits = (
            self.location_tolerance_km, self.timing_error_us, self.maximum_report_age_s,
            self.maximum_measurement_age_s, self.maximum_speed_km_h,
            self.clock_tolerance_s, self.maximum_path_age_s,
        )
        if not all(is_number(limit) and limit > 0 for limit in limits):
            raise ValueError("the limits must be positive numbers")
        if not is_number(self.minimum_elevation_deg) or not (
            0 <= self.minimum_elevation_deg < 90
        ):
            raise ValueError("minimum_elevation_deg must be from 0 to below 90")


@dataclass(frozen=True)
class PathDecision:
    """Whether a path is acceptable, the reason, and the evidence behind it."""

    accepted: bool
    reason: str
    transition: Transition
    location: LocationCheck | None = None


class RepeatedReport(ValueError):
    """An old report that arrived again. It says nothing about the present path."""


@dataclass(frozen=True)
class _Known:
    """What the monitor remembers about a device."""

    path: AccessPath
    sequence: int  # The newest one seen, also in a report that could not be used
    decision: PathDecision
    key_is_old: bool
    key_known_in_orbit: bool
    verified_place: Place | None
    verified_at: float


# TODO: N14 - Take the reports from the AMF, SMF, and LMF of a real network (Q1, Q12).
# TODO: N15 - Verify these rules with open-source 5G software (tasks V1 to V9).
class AccessPathMonitor:
    """Follow each device's path and decide whether it may carry PS traffic.

    The rules for user data are the same on the ground and in orbit, so a handover
    that switches either protection off ends the access. A satellite path has to pass further checks, in this
    order: ground contact, orbit, and position. Every path has to be reported again after
    a while, a satellite path at the latest when its ephemeris expires.

    It is not safe for several threads by itself. ``HubService`` calls it under its lock.
    """

    def __init__(
        self, policy: NtnPolicy | None = None, clock: Callable[[], float] = time.time
    ) -> None:
        self._policy = policy or NtnPolicy()
        self._clock = clock
        self._known: dict[str, _Known] = {}

    def report(self, path: AccessPath) -> PathDecision:
        """Judge a new report.

        A repeated one raises ``RepeatedReport`` and changes nothing. One with a wrong
        time raises ValueError; the caller should then ``invalidate`` the path.
        """
        now = self._clock()
        last = self._known.get(path.device_id)
        if last and path.sequence <= last.sequence:
            if path.reported_at <= last.path.reported_at:
                raise RepeatedReport("the path report is a repetition")
            # Perhaps the sender lost its count. Its news may be bad, so do not ignore it
            raise ValueError("the path report is out of order")
        age = now - path.reported_at
        if not -self._policy.clock_tolerance_s <= age <= self._policy.maximum_report_age_s:
            raise ValueError("the path report is too old, or from the future")
        # 1. What applies to every path: the algorithms, the key, and the links
        transition = _transition(last.path if last else None, path)
        key_is_old, known_in_orbit = _key_state(last, path)
        reason = self._protection_problem(path, last, key_is_old, known_in_orbit)
        now = max(now, path.reported_at)  # The network's clock may be slightly ahead
        # 2. What applies to satellites only: contact, orbit, and position
        location = None
        if not reason and path.satellite_link:
            reason, location = self._satellite_problem(path, path.satellite_link, last, now)
        # 3. Remember what the next report has to be compared with. A weak key stays weak
        # until the core supplies a new one
        if _links_carrying_the_key(path, last) - path.protected_links:
            key_is_old = True  # Someone may have read it, also if the link is protected later
        place, located_at = (last.verified_place, last.verified_at) if last else (None, 0.0)
        if path.satellite_link and not reason:
            place, located_at = path.satellite_link.claimed_place, path.reported_at
        decision = PathDecision(not reason, reason or "path_accepted", transition, location)
        self._known[path.device_id] = _Known(
            path, path.sequence, decision, key_is_old, known_in_orbit, place, located_at,
        )
        return decision

    def invalidate(self, device_id: str, sequence: object = None) -> None:
        """Stop trusting the present path and key, because a report could not be used.

        Otherwise a device could keep its old path by making the next report invalid,
        for example with an impossible position. The key counts as unclear too: the
        unknown path may have led over a satellite. Reports up to ``sequence`` are older.
        """
        if known := self._known.get(device_id):
            refused = replace(known.decision, accepted=False, reason="path_report_not_valid")
            newest = known.sequence
            if type(sequence) is int:
                newest = max(newest, sequence)
            self._known[device_id] = replace(
                known, decision=refused, key_is_old=True, sequence=newest
            )

    def problem(self, device_id: str) -> str:
        """Return why a device's present path is not acceptable, or an empty text."""
        known = self._known.get(device_id)
        if known is None:
            return "access_path_unknown"
        if not known.decision.accepted:
            return known.decision.reason
        now, link = self._clock(), known.path.satellite_link
        if link and now > link.satellite.epoch + link.satellite.valid_s:
            return "satellite_evidence_expired"
        age = now - known.path.reported_at
        # A negative age means that the clock was set back
        if not -self._policy.clock_tolerance_s <= age <= self._policy.maximum_path_age_s:
            return "access_path_not_current"
        return ""

    def _protection_problem(
        self, path: AccessPath, last: _Known | None, key_is_old: bool, known_in_orbit: bool
    ) -> str:
        """Check the algorithms, the key, and the links to the core."""
        if path.rat_type not in self._policy.allowed_rat_types:
            return "access_type_not_allowed"
        if path.ciphering == "NEA0":
            return "user_plane_not_encrypted"
        if path.integrity == "NIA0":
            return "user_plane_without_integrity"
        if key_is_old:
            return "key_needs_renewal_by_the_core"
        if known_in_orbit:
            return "key_known_to_a_previous_satellite"
        needed = _LINKS_FROM_ORBIT[path.payload] | _links_carrying_the_key(path, last)
        if missing := sorted(needed - path.protected_links):
            return f"link_not_protected_{missing[0]}"
        return ""

    def _satellite_problem(
        self, path: AccessPath, link: SatelliteLink, last: _Known | None, now: float
    ) -> tuple[str, LocationCheck | None]:
        """Check what applies to satellites only."""
        if not link.ground_contact:
            # Store and forward: the Hub could not withdraw the access
            return "satellite_without_ground_contact", None
        if reason := self._orbit_problem(path, link, now):
            return reason, None
        place = link.claimed_place
        if self._policy.serving_areas and not any(
            area.contains(place) for area in self._policy.serving_areas
        ):
            return "outside_the_serving_area", None
        if not link.beam.covers(place, self._policy.location_tolerance_km):
            return "location_outside_the_beam", None
        if self._moved_too_fast(path, place, last):
            return "location_changed_too_fast", None
        if link.located_by_network and path.rat_type in self._policy.trust_core_location:
            return "", None
        return self._location_problem(path, link)

    def _orbit_problem(self, path: AccessPath, link: SatelliteLink, now: float) -> str:
        """Check that the satellite's data is current, possible, and fits the access type."""
        state = link.satellite
        if not state.is_valid_at(now) or not state.is_valid_at(path.reported_at):
            return "ephemeris_not_current"
        lowest, highest = _HEIGHTS_KM[path.rat_type]
        try:
            low, high = state.orbit_heights_km()
        except ValueError:
            return "ephemeris_not_possible"
        if low < lowest or high > highest:
            return "ephemeris_does_not_fit_the_access_type"
        position = state.position_at(path.reported_at)
        if elevation_deg(link.claimed_place, position) < self._policy.minimum_elevation_deg:
            return "satellite_not_visible_from_there"
        return ""

    def _moved_too_fast(self, path: AccessPath, place: Place, last: _Known | None) -> bool:
        """Compare with the last verified position. Both may be off by the tolerance."""
        if last is None or last.verified_place is None:
            return False
        hours = max(0.0, path.reported_at - last.verified_at) / 3600
        allowed = 2 * self._policy.location_tolerance_km + hours * self._policy.maximum_speed_km_h
        # The straight line is shorter than the way over the ground, so this never
        # accuses a device wrongly
        return last.verified_place.distance_km(place) > allowed

    def _location_problem(
        self, path: AccessPath, link: SatelliteLink
    ) -> tuple[str, LocationCheck | None]:
        """Compare the claimed position with the delays that the network measured."""
        policy = self._policy
        # Copies of one measurement would only make the result look more precise
        moments = len({trip.measured_at for trip in link.round_trips})
        if moments < 3 or moments < len(link.round_trips):
            return "location_not_measured", None
        for trip in link.round_trips:
            age = path.reported_at - trip.measured_at
            if not 0 <= age <= policy.maximum_measurement_age_s:
                return "location_measurement_not_current", None
        # Now the geometry: where would the device have to be to cause these delays?
        check = check_location(link.claimed_place, link.satellite, link.round_trips)
        # A false height could hide a false place, so the claim must also fit a device
        # on the ground. This makes the check stricter for aircraft and high mountains.
        ground = check_location(
            replace(link.claimed_place, height_km=0.0), link.satellite, link.round_trips
        )
        if not all(map(math.isfinite, (check.error_km, check.misfit_km, ground.error_km))):
            return "location_measurements_contradict", check
        check = replace(check, error_km=max(check.error_km, ground.error_km))
        if not check.precision_km * policy.timing_error_us <= policy.location_tolerance_km:
            return "location_cannot_be_measured", check
        # Half the light path of the timing error, three times over
        if check.misfit_km > 3 * policy.timing_error_us * 0.149_896_229:
            return "location_measurements_contradict", check
        if check.error_km > policy.location_tolerance_km:
            return "location_does_not_match", check
        distance = link.claimed_place.distance_km(check.mirror)
        if distance > policy.location_tolerance_km and link.beam.covers(
            check.mirror, policy.location_tolerance_km
        ):
            return "location_has_two_solutions", check
        return "", check


def _transition(last: AccessPath | None, path: AccessPath) -> Transition:
    """Name the most important change between two reports."""
    if last is None:
        return Transition.FIRST_REPORT
    before, after = last.satellite_link, path.satellite_link
    if before is None or after is None:
        if after:
            return Transition.TN_TO_NTN
        if before:
            return Transition.NTN_TO_TN
    elif before.satellite.satellite_id != after.satellite.satellite_id:
        return Transition.SATELLITE_SWITCH
    elif before.gateway_id != after.gateway_id:
        return Transition.FEEDER_LINK_SWITCH
    if last.base_station != path.base_station:
        return Transition.BASE_STATION_CHANGE
    return Transition.SAME_PATH


def _key_state(last: _Known | None, path: AccessPath) -> tuple[bool, bool]:
    """Return whether the key's source is unclear, and whether an earlier satellite knows it.

    Both stay true, over any number of reports, until the core supplies a fresh key.
    """
    if path.key_source is KeySource.CORE:
        return False, False
    if last is None:
        return True, False
    known_in_orbit = last.key_known_in_orbit
    if path.key_source is KeySource.PREVIOUS_BASE_STATION:
        return last.key_is_old, known_in_orbit or last.path.payload.decrypts_in_orbit
    if _base_station(last.path) == _base_station(path):
        return last.key_is_old, known_in_orbit
    return True, known_in_orbit or last.path.payload.decrypts_in_orbit


def _links_carrying_the_key(path: AccessPath, last: _Known | None) -> frozenset[str]:
    """Return the links to or from orbit over which the present key was delivered."""
    if path.key_source is KeySource.CORE and path.payload.decrypts_in_orbit:
        return frozenset({"N2"})
    if path.key_source is KeySource.PREVIOUS_BASE_STATION and (
        path.payload.decrypts_in_orbit or last and last.path.payload.decrypts_in_orbit
    ):
        return frozenset({"Xn"})
    return frozenset()


def _base_station(path: AccessPath) -> tuple[str, str]:
    """Identify what holds the radio key: a base station, and the satellite it is on."""
    if path.satellite_link and path.payload.decrypts_in_orbit:
        return path.base_station, path.satellite_link.satellite.satellite_id
    return path.base_station, ""
