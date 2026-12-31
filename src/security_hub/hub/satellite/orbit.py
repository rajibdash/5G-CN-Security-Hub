#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Satellite geometry: check an orbit, and check a claimed position by radio delay.

Pure mathematics without any policy. ``SatelliteState`` calculates where a satellite is and
whether its orbit is possible. ``check_location`` takes the position that a device claims and
the radio delays that the network measured, and says how well they fit. ``ntn.py`` decides
what is good enough. The orbit was compared with SGP4 in ``external-models/``.

Units: kilometres, seconds, and degrees. Coordinates turn with the Earth, so ``_acceleration``
has to include the forces that this causes.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass

from security_hub.checks import is_number, require_name

LIGHT_KM_S = 299_792.458
_GRAVITY = 398_600.4418  # km^3/s^2
_ROTATION = 7.292115e-5  # rad/s
_RADIUS = 6_378.137  # km, WGS 84 equator
_FLATTENING = 1 / 298.257223563
_J2 = 1.08262668e-3
_STEP_S = 10.0
_LONGEST_FORECAST_S = 900.0

Vector = tuple[float, float, float]


def _dot(a: Vector, b: Vector) -> float:
    """Return the scalar product."""
    return sum(x * y for x, y in zip(a, b, strict=True))


def _minus(a: Vector, b: Vector) -> Vector:
    """Return a - b."""
    return a[0] - b[0], a[1] - b[1], a[2] - b[2]


def _plus(a: Vector, b: Vector, factor: float = 1.0) -> Vector:
    """Return a + factor * b."""
    return a[0] + factor * b[0], a[1] + factor * b[1], a[2] + factor * b[2]


def _cross(a: Vector, b: Vector) -> Vector:
    """Return the vector product."""
    return (
        a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]
    )


@dataclass(frozen=True)
class Place:
    """A point on or near the ground, in degrees and kilometres (WGS 84)."""

    latitude: float
    longitude: float
    height_km: float = 0.0

    def __post_init__(self) -> None:
        for value, low, high in (
            (self.latitude, -90, 90), (self.longitude, -180, 180), (self.height_km, -1, 20)
        ):
            if not is_number(value) or not low <= value <= high:
                raise ValueError("a place needs a valid latitude, longitude, and height")

    @property
    def axes(self) -> tuple[Vector, Vector, Vector]:
        """The directions east, north, and up at this place."""
        lat, lon = math.radians(self.latitude), math.radians(self.longitude)
        return (
            (-math.sin(lon), math.cos(lon), 0.0),
            (-math.sin(lat) * math.cos(lon), -math.sin(lat) * math.sin(lon), math.cos(lat)),
            (math.cos(lat) * math.cos(lon), math.cos(lat) * math.sin(lon), math.sin(lat)),
        )

    @property
    def vector(self) -> Vector:
        """The position in Earth-fixed coordinates, in kilometres."""
        lat, lon = math.radians(self.latitude), math.radians(self.longitude)
        squared = _FLATTENING * (2 - _FLATTENING)
        normal = _RADIUS / math.sqrt(1 - squared * math.sin(lat) ** 2)
        flat = (normal + self.height_km) * math.cos(lat)
        return (
            flat * math.cos(lon), flat * math.sin(lon),
            (normal * (1 - squared) + self.height_km) * math.sin(lat),
        )

    def distance_km(self, other: Place) -> float:
        """The straight distance, which is close to the ground distance when it is short."""
        return math.dist(self.vector, other.vector)


@dataclass(frozen=True)
class SatelliteState:
    """Where a satellite is and how it moves at one moment.

    This is the position and velocity form of the ephemeris that a cell broadcasts in
    SIB19: Earth-fixed coordinates, in kilometres and kilometres per second. The state
    may be used until ``valid_s`` seconds after ``epoch``.
    """

    satellite_id: str
    epoch: float
    position: Vector
    velocity: Vector
    valid_s: float

    def __post_init__(self) -> None:
        require_name(self.satellite_id, "satellite_id")
        for vector in (self.position, self.velocity):
            if (
                not isinstance(vector, tuple)
                or len(vector) != 3
                or not all(map(is_number, vector))
            ):
                raise ValueError("position and velocity need three numbers each")
        if not is_number(self.epoch) or not is_number(self.valid_s):
            raise ValueError("epoch and valid_s must be numbers")
        if not 0 < self.valid_s <= _LONGEST_FORECAST_S:
            raise ValueError(f"valid_s must be above 0 and at most {_LONGEST_FORECAST_S:.0f}")
        if not _RADIUS < math.hypot(*self.position) < 1e6:
            raise ValueError("the satellite is not in space near the Earth")
        if math.hypot(*self.velocity) > 100:
            raise ValueError("the satellite is too fast for any orbit around the Earth")

    def is_valid_at(self, when: float) -> bool:
        """Return whether the state may still be used."""
        return self.epoch <= when <= self.epoch + self.valid_s

    def orbit_heights_km(self) -> tuple[float, float]:
        """Return the lowest and highest point of the orbit above the equator's radius.

        An impossible state, such as a satellite that would fall down or escape, raises
        ValueError. A forged position rarely comes with a speed that fits it.
        """
        inertial = _plus(self.velocity, _cross((0.0, 0.0, _ROTATION), self.position))
        distance = math.hypot(*self.position)
        energy = _dot(inertial, inertial) / 2 - _GRAVITY / distance
        if energy >= 0:
            raise ValueError("the satellite would leave the Earth")
        axis = -_GRAVITY / (2 * energy)
        momentum = _cross(self.position, inertial)
        eccentricity = math.sqrt(max(0.0, 1 - _dot(momentum, momentum) / (_GRAVITY * axis)))
        return axis * (1 - eccentricity) - _RADIUS, axis * (1 + eccentricity) - _RADIUS

    def position_at(self, when: float) -> Vector:
        """Follow the orbit to another moment, with the Earth's flattening included."""
        remaining = when - self.epoch
        if abs(remaining) > _LONGEST_FORECAST_S:
            raise ValueError("the moment is too far from the epoch of the satellite state")
        place, speed = self.position, self.velocity
        while remaining:
            step = max(-_STEP_S, min(_STEP_S, remaining))
            place, speed = _advance(place, speed, step)
            remaining = 0.0 if abs(remaining) <= _STEP_S else remaining - step
        return place


def _acceleration(place: Vector, speed: Vector) -> Vector:
    """Gravity with flattening, seen from the rotating Earth."""
    x, y, z = place
    distance = math.hypot(x, y, z)
    pull = -_GRAVITY / distance**3
    bulge = 1.5 * _J2 * (_RADIUS / distance) ** 2
    tilt = 5 * (z / distance) ** 2
    return (
        pull * x * (1 + bulge * (1 - tilt)) + 2 * _ROTATION * speed[1] + _ROTATION**2 * x,
        pull * y * (1 + bulge * (1 - tilt)) - 2 * _ROTATION * speed[0] + _ROTATION**2 * y,
        pull * z * (1 + bulge * (3 - tilt)),
    )


def _advance(place: Vector, speed: Vector, step: float) -> tuple[Vector, Vector]:
    """One step of the classical Runge-Kutta method."""
    k1 = speed, _acceleration(place, speed)
    k2 = _slope(place, speed, k1, step / 2)
    k3 = _slope(place, speed, k2, step / 2)
    k4 = _slope(place, speed, k3, step)
    for slope, weight in ((k1, 1), (k2, 2), (k3, 2), (k4, 1)):
        place = _plus(place, slope[0], step * weight / 6)
        speed = _plus(speed, slope[1], step * weight / 6)
    return place, speed


def _slope(place: Vector, speed: Vector, last: tuple[Vector, Vector], step: float):
    """Speed and acceleration after a trial step."""
    moved = _plus(speed, last[1], step)
    return moved, _acceleration(_plus(place, last[0], step), moved)


def elevation_deg(place: Place, satellite: Vector) -> float:
    """Return how high a satellite stands above the horizon."""
    line = _minus(satellite, place.vector)
    return math.degrees(math.asin(_dot(line, place.axes[2]) / math.hypot(*line)))


@dataclass(frozen=True)
class RoundTrip:
    """The radio delay between a device and the satellite, there and back.

    The network measures it. The known part between the satellite and the ground station
    has already been subtracted.
    """

    measured_at: float
    round_trip_s: float

    def __post_init__(self) -> None:
        if not is_number(self.measured_at) or not is_number(self.round_trip_s):
            raise ValueError("a round trip needs two numbers")
        if not 0 < self.round_trip_s <= 1:  # 150,000 km, beyond every satellite here
            raise ValueError("a round trip takes time, but at most one second")

    @property
    def distance_km(self) -> float:
        """The distance that the signal travelled in one direction."""
        return self.round_trip_s * LIGHT_KM_S / 2


@dataclass(frozen=True)
class LocationCheck:
    """What the delays say about a claimed position.

    ``error_km`` is the distance from the claimed place to a place that fits the delays.
    If the claim is far off, that can be the wrong one of the two solutions, so this is
    not always the distance to the true place. ``misfit_km``
    is what no position explains, for example a relay that adds delay. ``precision_km``
    is how far the result may be off for one microsecond of measuring error; it is
    infinite if the satellite hardly moved. ``mirror`` is the second position, on the
    other side of the satellite's path, that would give the same delays.
    """

    error_km: float
    misfit_km: float
    precision_km: float
    mirror: Place


def check_location(
    claimed: Place, satellite: SatelliteState, trips: Sequence[RoundTrip]
) -> LocationCheck:
    """Compare a claimed position with delays measured at different moments.

    This is the principle of multi-RTT with one satellite (TS 38.305). It needs at least
    three moments: two unknowns, and one more to notice a contradiction. The height is
    taken from the claim, so a caller has to try other heights too.
    """
    if len({trip.measured_at for trip in trips}) < 3:
        raise ValueError("round trips at three different moments are needed")
    trips = sorted(trips, key=lambda trip: trip.measured_at)
    points = [satellite.position_at(trip.measured_at) for trip in trips]
    # Least squares (Gauss-Newton): start at the claimed place and move east and north until
    # the distances to the satellite fit the measured delays as well as possible
    east = north = 0.0
    inverse = None
    gaps: list[float] = []
    for _ in range(20):
        estimate = _shifted(claimed, east, north)
        rows, gaps = [], []
        for point, trip in zip(points, trips, strict=True):
            line = _minus(estimate, point)
            distance = math.hypot(*line)
            rows.append(tuple(_dot(line, axis) / distance for axis in claimed.axes[:2]))
            gaps.append(trip.distance_km - distance)
        inverse = _inverse(rows)
        if inverse is None:
            break
        right = [sum(row[i] * gap for row, gap in zip(rows, gaps, strict=True)) for i in (0, 1)]
        step_east = inverse[0][0] * right[0] + inverse[0][1] * right[1]
        step_north = inverse[1][0] * right[0] + inverse[1][1] * right[1]
        # Long steps would jump over the solution
        limit = min(1.0, 500 / max(math.hypot(step_east, step_north), 1e-9))
        east, north = east + limit * step_east, north + limit * step_north
        if math.hypot(step_east, step_north) < 1e-6:
            break
    # How far it had to move is the error. What is left over is the misfit
    misfit = math.sqrt(sum(gap * gap for gap in gaps) / len(gaps))
    precision = (
        math.inf
        if inverse is None
        else math.sqrt(inverse[0][0] + inverse[1][1]) * LIGHT_KM_S * 1e-6 / 2
    )
    return LocationCheck(
        math.hypot(east, north), misfit, precision, _mirror(claimed, points[0], points[-1])
    )


def _shifted(place: Place, east: float, north: float) -> Vector:
    """Move along the ground by some kilometres and stay at the same height."""
    axes = place.axes
    flat = _plus(_plus(place.vector, axes[0], east), axes[1], north)
    # Without this, a point far away would float above the curved ground
    scale = math.hypot(*place.vector) / math.hypot(*flat)
    return flat[0] * scale, flat[1] * scale, flat[2] * scale


def _inverse(rows: Sequence[tuple[float, ...]]):
    """Invert the 2x2 matrix of the least-squares problem, or return None."""
    a = sum(row[0] * row[0] for row in rows)
    b = sum(row[0] * row[1] for row in rows)
    c = sum(row[1] * row[1] for row in rows)
    determinant = a * c - b * b
    if determinant < 1e-12:
        return None
    return (c / determinant, -b / determinant), (-b / determinant, a / determinant)


def _mirror(place: Place, first: Vector, last: Vector) -> Place:
    """Reflect a place across the plane through the Earth's centre and the path."""
    normal = _cross(first, last)
    length = math.hypot(*normal)
    if length < 1e-9:
        return place  # The satellite did not move
    normal = normal[0] / length, normal[1] / length, normal[2] / length
    point = place.vector
    x, y, z = _plus(point, normal, -2 * _dot(point, normal))
    # Good enough for a comparison over many kilometres
    latitude = math.degrees(math.atan2(z / (1 - _FLATTENING) ** 2, math.hypot(x, y)))
    return Place(latitude, math.degrees(math.atan2(y, x)), place.height_km)
