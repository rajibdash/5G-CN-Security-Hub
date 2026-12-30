#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: A device moves between a ground cell and satellites (TN-NTN). No network needed.
"""

import math
from dataclasses import replace

from security_hub.hub.satellite.ntn import (
    AccessPath,
    AccessPathMonitor,
    Beam,
    KeySource,
    NtnPolicy,
    Payload,
    RatType,
    SatelliteLink,
)
from security_hub.hub.satellite.orbit import LIGHT_KM_S, Place, RoundTrip, SatelliteState

EARTH_KM, GRAVITY, ROTATION = 6_378.137, 398_600.4418, 7.292115e-5
HOME = Place(48.0, 14.0)


def satellite(
    name: str, below: Place, height_km: float, heading_deg: float, epoch: float,
    valid_s: float = 240.0,
) -> SatelliteState:
    """Return a satellite on a circular orbit that is above a place at the epoch."""
    east, north, up = below.axes
    radius = EARTH_KM + height_km
    speed, heading = math.sqrt(GRAVITY / radius), math.radians(heading_deg)
    x, y, z = (radius * item for item in up)
    # The broadcast speed is relative to the rotating Earth
    turning = (-ROTATION * y, ROTATION * x, 0.0)
    speed_x, speed_y, speed_z = (
        speed * (math.sin(heading) * e + math.cos(heading) * n) - t
        for e, n, t in zip(east, north, turning)
    )
    return SatelliteState(
        name, epoch, (x, y, z), (speed_x, speed_y, speed_z), valid_s
    )


def round_trips(
    state: SatelliteState, true_place: Place, times, relay_s: float = 0.0
) -> tuple[RoundTrip, ...]:
    """Return the delays that a network would measure for a device at its true place."""
    return tuple(
        RoundTrip(
            when,
            2 * math.dist(true_place.vector, state.position_at(when)) / LIGHT_KM_S + relay_s,
        )
        for when in times
    )


def ground_path(now: float, sequence: int = 1) -> AccessPath:
    """Return a protected path through a ground cell."""
    return AccessPath(
        "sensor-7", sequence, now, RatType.NR, "gnb-ground", "128-NEA2", "128-NIA2",
        KeySource.CORE,
    )


def leo_path(now: float, sequence: int = 1, true_place: Place = HOME) -> AccessPath:
    """Return a path over a LEO satellite with a base station on board."""
    state = satellite("leo-1", Place(50.0, 10.0), 600.0, 50.0, now - 60)
    link = SatelliteLink(
        Payload.BASE_STATION, state, "gateway-1", Beam(HOME, 200.0), HOME,
        round_trips(state, true_place, (now - 45, now - 30, now - 15, now)),
    )
    return AccessPath(
        "sensor-7", sequence, now, RatType.NR_LEO, "gnb-leo-1", "128-NEA2", "128-NIA2",
        KeySource.CORE, frozenset({"N2", "N3"}), link,
    )


def main() -> None:
    """Move one device through good and bad paths and print each decision."""
    now = [1_000.0]
    monitor = AccessPathMonitor(NtnPolicy(), clock=lambda: now[0])
    sequence = 0

    def show(label: str, path: AccessPath) -> None:
        nonlocal sequence
        sequence += 1
        decision = monitor.report(replace(path, sequence=sequence))
        found = decision.location
        detail = (
            f"; measured {found.error_km:.1f} km from the claimed place" if found else ""
        )
        print(
            f"{label}: {'accepted' if decision.accepted else 'refused'} "
            f"({decision.transition.value}, {decision.reason}{detail})"
        )

    show("Ground cell", ground_path(now[0]))
    now[0] += 10
    show("Handover to a LEO satellite", leo_path(now[0]))
    show(
        "Same, but the feeder link is not protected",
        replace(leo_path(now[0]), protected_links=frozenset({"N2"})),
    )
    show(
        "Same, but user data has no integrity protection",
        replace(leo_path(now[0]), integrity="NIA0"),
    )
    show(
        "Same, but the device is really 111 km away",
        leo_path(now[0], true_place=Place(49.0, 14.0)),
    )
    show("Honest report again", leo_path(now[0]))
    now[0] += 10
    show(
        "Back to the ground with a key from the satellite",
        replace(ground_path(now[0]), key_source=KeySource.PREVIOUS_BASE_STATION),
    )
    show("Back to the ground with a fresh key from the core", ground_path(now[0]))
    now[0] += 10
    show("On the LEO satellite again", leo_path(now[0]))
    now[0] += 200
    print(f"Without a new report after 200 seconds: {monitor.problem('sensor-7')}")


if __name__ == "__main__":
    main()
