#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Compare the Hub's orbit calculation with SGP4, the standard model for published orbits (needs ``pip install sgp4``).
"""

import math
import sys
from pathlib import Path

from sgp4.api import WGS72, Satrec
from sgp4.propagation import gstime

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from security_hub.hub.satellite.orbit import SatelliteState  # noqa: E402

EARTH_RADIUS_KM, GRAVITY = 6378.135, 398600.8  # WGS 72, as SGP4 uses them
ROTATION = 7.292115e-5
EPOCH = 27_000.5  # Days since 1949-12-31, in 2023
TIMES_S = (60, 300, 900)
# Height, inclination, eccentricity: two LEO constellations, a polar LEO, two MEO
ORBITS = {
    "LEO 550 km, 53°": (550, 53.0, 0.0001),
    "LEO 1,200 km, 87.9°": (1200, 87.9, 0.0002),
    "LEO 600 km, 97.8° (sun-synchronous)": (600, 97.8, 0.001),
    "MEO 8,062 km, 0°": (8062, 0.05, 0.0003),
    "MEO 20,200 km, 55°": (20200, 55.0, 0.01),
}


def satellite(height_km: float, inclination: float, eccentricity: float) -> Satrec:
    """Create an orbit from mean elements, without air drag."""
    axis = EARTH_RADIUS_KM + height_km
    mean_motion = math.sqrt(GRAVITY / axis**3) * 60  # Radians per minute
    record = Satrec()
    record.sgp4init(
        WGS72, "i", 1, EPOCH, 0.0, 0.0, 0.0, eccentricity, math.radians(40.0),
        math.radians(inclination), math.radians(10.0), mean_motion, math.radians(70.0),
    )
    return record


def earth_fixed(record: Satrec, seconds: float) -> tuple[tuple, tuple]:
    """Return position and velocity in Earth-fixed coordinates, without polar motion."""
    error, position, velocity = record.sgp4_tsince(seconds / 60)
    if error:
        raise RuntimeError(f"SGP4 error {error}")
    angle = gstime(record.jdsatepoch + record.jdsatepochF + seconds / 86400)
    cos, sin = math.cos(angle), math.sin(angle)
    x, y, z = position
    fixed = (cos * x + sin * y, -sin * x + cos * y, z)
    vx, vy, vz = velocity
    turned = (cos * vx + sin * vy, -sin * vx + cos * vy, vz)
    # The rotating Earth sees the satellite slower by ω × r
    speed = (turned[0] + ROTATION * fixed[1], turned[1] - ROTATION * fixed[0], turned[2])
    return fixed, speed


def main() -> None:
    """Start both models from the same state and print how far apart they drift."""
    print("| Orbit | " + " | ".join(f"After {t} s" for t in TIMES_S) + " | Delay error at 900 s |")
    print("| --- |" + " --- |" * (len(TIMES_S) + 1))
    for label, elements in ORBITS.items():
        record = satellite(*elements)
        position, velocity = earth_fixed(record, 0)
        state = SatelliteState("s", 0.0, position, velocity, 900)
        errors = [
            math.dist(state.position_at(t), earth_fixed(record, t)[0]) for t in TIMES_S
        ]
        delay_us = 2 * errors[-1] / 299_792.458 * 1e6
        cells = " | ".join(f"{error * 1000:,.0f} m" for error in errors)
        print(f"| {label} | {cells} | {delay_us:.2f} µs |")


if __name__ == "__main__":
    main()
