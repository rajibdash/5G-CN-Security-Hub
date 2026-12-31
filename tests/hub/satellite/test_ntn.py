#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for ground (TN) and satellite (NTN) paths, orbits, and handovers.
"""

import contextlib
import io
import json
import math
import re
import sys
import tempfile
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any
from unittest import TestCase
from unittest.mock import patch

from security_hub.agents import GovernanceAgent, GrantAuthority
from security_hub.hub import (
    AccessPath,
    AccessPathMonitor,
    AccessPolicy,
    AttestationPolicy,
    AttestationService,
    AuditLog,
    LabCore,
    NtnPolicy,
    PsDomainGateway,
    QuarantineController,
    agent_subject,
    verify_audit_log,
)
from security_hub.hub.satellite.ntn import (
    Area, Beam, KeySource, Payload, RatType, RepeatedReport, SatelliteLink,
    Transition,
)
from security_hub.hub.satellite.orbit import Place, RoundTrip, check_location, elevation_deg
from security_hub.hub.service import HubService
from security_hub.keys import SharedKey
from security_hub.simulation.ota.reporting import LocalJsonlSink

from tests.hub.lab import NETWORKS

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "examples/demos"))
import run_ntn_demo as lab  # noqa: E402

KEY = b"k" * 32
NOW = 1_000.0
ORBIT = Payload.BASE_STATION


def as_json(path: AccessPath) -> dict:
    """Return a report as the network would send it."""
    value = asdict(path)
    value["protected_links"] = sorted(value["protected_links"])
    return json.loads(json.dumps(value))


class OrbitTests(TestCase):
    def test_places_match_known_coordinates(self) -> None:
        # WGS 84: 6378.137 km at the equator and 6356.752 km at the poles
        self.assertAlmostEqual(Place(0, 0).vector[0], 6378.137, 3)
        self.assertAlmostEqual(Place(90, 0).vector[2], 6356.752, 3)
        self.assertAlmostEqual(Place(0, 0).distance_km(Place(1, 0)), 110.57, 1)
        for values in list[Any]([(91, 0), (0, 181), (0, 0, 50), (math.nan, 0), ("1", 0), (True, 0)]):
            with self.subTest(values=values), self.assertRaises(ValueError):
                Place(*values)

    def test_heights_and_forecast_of_an_orbit(self) -> None:
        for height in (300, 600, 1_500, 8_000, 35_786):
            state = lab.satellite("s", Place(10, 20), height, 30, 0, 600)
            low, high = state.orbit_heights_km()
            self.assertAlmostEqual(low, height, 3)
            self.assertAlmostEqual(high, height, 3)
            # There and back again
            later = replace(state, epoch=600, position=state.position_at(600))
            self.assertGreater(math.dist(later.position, state.position), 0 if height > 35_000 else 100)
        leo = lab.satellite("s", Place(0, 0), 600, 90, 0, 600)
        # A circular orbit at 600 km takes 96.7 minutes; the Earth turns in the same direction
        moved = math.degrees(math.atan2(*leo.position_at(300)[1::-1]))
        self.assertAlmostEqual(moved, 360 * 300 / (96.69 * 60) - 360 * 300 / 86_164, 1)
        geo = lab.satellite("g", Place(0, 10), 35_786, 90, 0, 900)
        self.assertLess(math.dist(geo.position_at(900), geo.position), 1)

    def test_impossible_states_are_refused(self) -> None:
        good = lab.satellite("s", Place(0, 0), 600, 90, 0)
        x, y, z = good.position
        for change in (
            {"position": (0.0, 0.0, 0.0)}, {"position": (1e7, 0.0, 0.0)}, {"position": (x, y)},
            {"position": [x, y, z]}, {"velocity": (200.0, 0.0, 0.0)},
            {"velocity": (math.nan, 0.0, 0.0)}, {"valid_s": 0}, {"valid_s": 901},
            {"epoch": None}, {"satellite_id": ""},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(good, **change)
        with self.assertRaisesRegex(ValueError, "leave the Earth"):
            replace(good, velocity=(0.0, 12.0, 0.0)).orbit_heights_km()
        with self.assertRaisesRegex(ValueError, "too far"):
            good.position_at(1_000)

    def test_a_false_place_is_measured(self) -> None:
        state = lab.satellite("s", Place(50, 10), 600, 50, 0)
        for true in (Place(48, 14), Place(52, 5), Place(45, 12, 2)):
            for claimed in (true, Place(true.latitude + 0.1, true.longitude), Place(47, 9)):
                trips = lab.round_trips(state, true, (0, 20, 40, 60))
                found = check_location(replace(claimed, height_km=true.height_km), state, trips)
                with self.subTest(true=true, claimed=claimed):
                    mirror = check_location(true, state, trips).mirror
                    distance = min(
                        replace(claimed, height_km=0.0).distance_km(replace(place, height_km=0.0))
                        for place in (true, mirror)
                    )
                    self.assertAlmostEqual(found.error_km, distance, delta=0.03 * distance + 0.01)

    def test_what_one_satellite_cannot_measure(self) -> None:
        geo = lab.satellite("g", Place(0, 10), 35_786, 90, 0, 900)
        found = check_location(
            Place(48, 14), geo, lab.round_trips(geo, Place(40, 30), (0, 300, 600))
        )
        self.assertGreater(found.precision_km, 1_000)
        leo = lab.satellite("s", Place(50, 10), 600, 50, 0)
        true = Place(48, 14)
        trips = lab.round_trips(leo, true, (0, 20, 40, 60))
        mirror = check_location(true, leo, trips).mirror
        self.assertGreater(mirror.distance_km(true), 500)
        # The wrong side of the path fits the same delays almost as well
        self.assertLess(check_location(mirror, leo, trips).error_km, 10)
        with self.assertRaisesRegex(ValueError, "three"):
            check_location(true, leo, trips[:2])

    def test_elevation(self) -> None:
        self.assertAlmostEqual(elevation_deg(Place(0, 0), (7_000.0, 0.0, 0.0)), 90)
        self.assertLess(elevation_deg(Place(0, 180), (7_000.0, 0.0, 0.0)), 0)


class PathTests(TestCase):
    def setUp(self) -> None:
        self.now = NOW
        self.sequence = 0
        self.monitor = self.start()

    def start(self, **limits) -> AccessPathMonitor:
        return AccessPathMonitor(NtnPolicy(**limits), clock=lambda: self.now)

    def report(self, path: AccessPath, monitor: AccessPathMonitor | None = None):
        self.sequence += 1
        return (monitor or self.monitor).report(replace(path, sequence=self.sequence))

    def link(self) -> SatelliteLink:
        """The satellite part of a good LEO path."""
        link = self.leo().satellite_link
        assert link
        return link

    def leo(self, **changes) -> AccessPath:
        """A good LEO path. Names of the satellite link's fields change that link."""
        path = lab.leo_path(self.now)
        link = path.satellite_link
        assert link
        inner = {k: changes.pop(k) for k in list(changes) if hasattr(link, k)}
        return replace(path, satellite_link=replace(link, **inner), **changes)

    def expect(self, reason: str, path: AccessPath, **limits) -> None:
        self.assertEqual(self.report(path, self.start(**limits)).reason, reason)

    def test_the_same_data_protection_everywhere(self) -> None:
        for path in (lab.ground_path(NOW), self.leo()):
            self.expect("path_accepted", path)
            self.expect("user_plane_not_encrypted", replace(path, ciphering="NEA0"))
            self.expect("user_plane_without_integrity", replace(path, integrity="NIA0"))
            for source in (KeySource.UNCHANGED, KeySource.PREVIOUS_BASE_STATION):
                self.expect("key_needs_renewal_by_the_core", replace(path, key_source=source))
            self.expect(
                "access_type_not_allowed", path, allowed_rat_types=frozenset({RatType.NR_GEO})
            )

    def test_links_to_protect_depend_on_where_encryption_ends(self) -> None:
        self.expect(
            "path_accepted", self.leo(payload=Payload.TRANSPARENT, protected_links=frozenset())
        )
        for payload, needed in (
            (ORBIT, {"N2", "N3"}), (Payload.BASE_STATION_AND_UPF, {"N2", "N4", "N9"}),
        ):
            self.expect(
                "path_accepted", self.leo(payload=payload, protected_links=frozenset(needed))
            )
            for link in needed:
                self.expect(
                    f"link_not_protected_{link}",
                    self.leo(payload=payload, protected_links=frozenset(needed - {link})),
                )

    def test_false_or_old_satellite_data(self) -> None:
        good = self.link().satellite
        self.expect("satellite_without_ground_contact", self.leo(ground_contact=False))
        self.expect("ephemeris_not_current", self.leo(satellite=replace(good, epoch=NOW - 500)))
        self.expect("ephemeris_not_current", self.leo(satellite=replace(good, epoch=NOW + 5)))
        slow = tuple(0.9 * item for item in good.velocity)
        self.expect(
            "ephemeris_does_not_fit_the_access_type", self.leo(satellite=replace(good, velocity=slow))
        )
        fast = tuple(1.6 * item for item in good.velocity)
        self.expect("ephemeris_not_possible", self.leo(satellite=replace(good, velocity=fast)))
        self.expect("ephemeris_does_not_fit_the_access_type", self.leo(rat_type=RatType.NR_MEO))
        far = lab.satellite("s", Place(-50, 10), 600, 0, NOW - 60)
        self.expect("satellite_not_visible_from_there", self.leo(satellite=far))

    def test_false_positions(self) -> None:
        self.expect("location_does_not_match", lab.leo_path(NOW, true_place=Place(48.2, 14)))
        self.expect("path_accepted", lab.leo_path(NOW, true_place=Place(48.02, 14)))
        self.expect("location_outside_the_beam", self.leo(claimed_place=Place(60, 14)))
        self.expect("location_not_measured", self.leo(round_trips=()))
        trips = self.link().round_trips
        self.expect(
            "location_measurement_not_current",
            self.leo(round_trips=(*trips, RoundTrip(NOW + 1, 0.01))),
        )
        state = self.link().satellite
        times = (NOW - 45, NOW - 30, NOW - 15, NOW)
        # A relay that adds 0.1 ms moves the measured place by many kilometres
        relayed = lab.round_trips(state, lab.HOME, times, relay_s=1e-4)
        self.assertFalse(self.report(self.leo(round_trips=relayed)).accepted)
        one_wrong = (replace(trips[0], round_trip_s=trips[0].round_trip_s + 1e-4), *trips[1:])
        self.expect("location_measurements_contradict", self.leo(round_trips=one_wrong))
        short = lab.round_trips(state, lab.HOME, (NOW - 1, NOW - 0.5, NOW))
        self.expect("location_cannot_be_measured", self.leo(round_trips=short))
        wide = Beam(lab.HOME, 1_500.0)
        self.expect("location_has_two_solutions", self.leo(beam=wide))
        # The core's word counts only where the operator trusts it
        self.expect("location_not_measured", self.leo(round_trips=(), located_by_network=True))

    def test_a_geostationary_satellite_needs_another_method(self) -> None:
        state = lab.satellite("geo", Place(0, 10), 35_786, 90, NOW - 100, 900)
        times = (NOW - 100, NOW - 50, NOW)
        path = self.leo(
            rat_type=RatType.NR_GEO, payload=Payload.TRANSPARENT, satellite=state,
            round_trips=lab.round_trips(state, lab.HOME, times), located_by_network=True,
        )
        self.expect("location_cannot_be_measured", path)
        self.expect("path_accepted", path, trust_core_location=frozenset({RatType.NR_GEO}))
        self.expect("location_cannot_be_measured", path, trust_core_location=frozenset({RatType.NR_LEO}))

    def test_serving_area_and_impossible_movement(self) -> None:
        europe = Area(35, 70, -10, 30)
        self.expect("path_accepted", self.leo(), serving_areas=(europe,))
        self.expect("outside_the_serving_area", self.leo(), serving_areas=(Area(50, 70, -10, 30),))
        pacific = Area(-10, 10, 170, -170)
        self.assertTrue(pacific.contains(Place(0, -175)) and pacific.contains(Place(0, 175)))
        self.assertFalse(pacific.contains(Place(0, 0)))
        self.assertTrue(self.report(self.leo()).accepted)
        there = Place(49.5, 14)
        state = self.link().satellite
        moved = self.leo(
            claimed_place=there, beam=Beam(there, 200.0),
            round_trips=lab.round_trips(state, there, (NOW - 45, NOW - 30, NOW - 15, NOW)),
        )
        self.assertEqual(self.report(moved).reason, "location_changed_too_fast")
        self.now += 3_600
        self.assertTrue(self.report(self.leo()).accepted)

    def test_edges_of_areas_and_beams(self) -> None:
        area = Area(35, 70, -10, 30)
        for latitude, longitude, inside in (
            (35, -10, True), (70, 30, True), (34.9, 0, False), (70.1, 0, False),
            (50, -10.1, False), (50, 30.1, False),
        ):
            with self.subTest(latitude=latitude, longitude=longitude):
                self.assertIs(area.contains(Place(latitude, longitude)), inside)
        date_line = Area(-10, 10, 170, -170)
        for longitude, inside in ((170, True), (169, False), (-170, True), (-169, False)):
            self.assertIs(date_line.contains(Place(0, longitude)), inside)
        with self.assertRaises(ValueError):
            Area(70, 35, -10, 30)
        beam = Beam(Place(0, 0), Place(0, 0).distance_km(Place(1, 0)))
        self.assertTrue(beam.covers(Place(1, 0)))
        self.assertFalse(beam.covers(Place(1.01, 0)))

    def test_wrong_types_are_refused(self) -> None:
        path = self.leo()
        for change in ({"rat_type": "NR_LEO"}, {"key_source": "core"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(path, **change)
        for trip in list[Any]([(None, 0.01), (1.0, None), (1.0, -1.0), ("1", "1")]):
            with self.subTest(trip=trip), self.assertRaises(ValueError):
                RoundTrip(*trip)
        with self.assertRaises(ValueError):
            replace(self.link(), round_trips=self.link().round_trips * 17)

    def test_ephemeris_must_be_valid_at_the_report_and_now(self) -> None:
        state = self.link().satellite
        path = self.leo(satellite=replace(state, valid_s=60.0))  # Ends at this moment
        self.expect("path_accepted", path)
        self.now += 1
        self.expect("ephemeris_not_current", path)

    def test_a_key_that_a_satellite_knows_is_not_used_afterwards(self) -> None:
        ground, core = lab.ground_path(NOW), KeySource.CORE
        handed_over, unchanged = KeySource.PREVIOUS_BASE_STATION, KeySource.UNCHANGED
        links = frozenset({"N2", "N3", "Xn"})
        self.report(ground)
        # From the ground to orbit over Xn: the key travels over Xn
        self.assertEqual(
            self.report(self.leo(key_source=handed_over)).reason, "link_not_protected_Xn"
        )
        self.monitor = self.start()
        self.report(ground)
        answer = self.report(self.leo(key_source=handed_over, protected_links=links))
        self.assertTrue(answer.accepted)
        self.assertIs(answer.transition, Transition.TN_TO_NTN)
        self.assertTrue(self.report(self.leo(key_source=unchanged)).accepted)
        back = replace(ground, key_source=handed_over, protected_links=links)
        for path in (
            back, replace(back, base_station="gnb-2"),
            replace(ground, base_station="gnb-2", key_source=unchanged),
        ):
            self.assertEqual(self.report(path).reason, "key_known_to_a_previous_satellite")
        self.assertTrue(self.report(replace(ground, key_source=core)).accepted)
        # Without any new key, and it does not help to report the same again
        other = replace(ground, base_station="gnb-3", key_source=unchanged)
        for _ in range(2):
            self.assertEqual(self.report(other).reason, "key_needs_renewal_by_the_core")

    def test_the_key_rules_match_the_proverif_model(self) -> None:
        """The Hub accepts a key exactly when external-models/handover_keys.pv proves it secret."""
        model = (Path(__file__).resolve().parents[3] / "external-models/handover_keys.pv").read_text()
        # ProVerif 2.05: "not attacker(...) is true" means secret
        secret = {
            "after_xn": False, "after_n2": True, "after_open_n2": False,
            "after_refresh": True, "unchanged": False,
        }
        self.assertEqual(re.findall(r"^query attacker\((\w+)\)", model, re.M), list(secret))
        ground, links = lab.ground_path(NOW), frozenset({"N2", "N3", "Xn"})
        cases = {
            "after_xn": [replace(
                ground, key_source=KeySource.PREVIOUS_BASE_STATION, protected_links=links
            )],
            "after_n2": [replace(ground, key_source=KeySource.CORE)],
            # The next base station is in orbit too, and its N2 link is open
            "after_open_n2": [self.leo(base_station="gnb-leo-2", protected_links=frozenset({"N3"}))],
            "after_refresh": [
                replace(ground, key_source=KeySource.PREVIOUS_BASE_STATION, protected_links=links),
                replace(ground, key_source=KeySource.CORE),
            ],
            "unchanged": [replace(ground, key_source=KeySource.UNCHANGED)],
        }
        for name, paths in cases.items():
            with self.subTest(case=name):
                self.monitor = self.start()
                self.assertTrue(self.report(self.leo()).accepted)  # On a satellite gNB
                decisions = [self.report(path) for path in paths]
                self.assertIs(decisions[-1].accepted, secret[name])

    def test_a_refused_key_stays_refused_until_the_core_renews_it(self) -> None:
        ground = lab.ground_path(NOW)
        handed_over, unchanged = KeySource.PREVIOUS_BASE_STATION, KeySource.UNCHANGED
        # Nothing is known about the first key, and repeating the claim does not help
        for source in (unchanged, unchanged, handed_over, unchanged):
            decision = self.report(replace(ground, key_source=source))
            self.assertEqual(decision.reason, "key_needs_renewal_by_the_core")
        # A key from orbit cannot be cleaned by passing it on
        links = frozenset({"N2", "N3", "Xn"})
        for first in (unchanged, handed_over):
            self.assertTrue(self.report(self.leo()).accepted)
            for name, source in (("a", first), ("b", handed_over), ("c", handed_over)):
                path = replace(
                    ground, base_station=name, key_source=source, protected_links=links
                )
                self.assertFalse(self.report(path).accepted, (first, name))
        self.assertTrue(self.report(ground).accepted)
        # The same name on another satellite is another base station
        self.report(self.leo())
        state = replace(self.link().satellite, satellite_id="leo-2")
        moved = self.leo(satellite=state, key_source=unchanged)
        self.assertFalse(self.report(moved).accepted)
        # A transparent satellite does not hold the key
        clear = {"payload": Payload.TRANSPARENT, "protected_links": frozenset()}
        self.report(self.leo(**clear))
        self.assertTrue(
            self.report(self.leo(**clear, satellite=state, key_source=unchanged)).accepted
        )

    def test_a_key_sent_over_an_open_link_stays_refused(self) -> None:
        ground, unchanged = lab.ground_path(NOW), {"key_source": KeySource.UNCHANGED}
        handed_over = {"key_source": KeySource.PREVIOUS_BASE_STATION}
        for first, reason in (
            (self.leo(**handed_over, protected_links=frozenset({"N2", "N3"})),
             "link_not_protected_Xn"),
            (self.leo(protected_links=frozenset({"N3"})), "link_not_protected_N2"),
        ):
            self.assertTrue(self.report(ground).accepted)
            self.assertEqual(self.report(first).reason, reason)
            # Protecting the link afterwards does not make the key secret again
            for later in (self.leo(**unchanged), replace(ground, **handed_over)):
                self.assertEqual(self.report(later).reason, "key_needs_renewal_by_the_core")
            self.assertTrue(self.report(self.leo()).accepted)
            self.assertTrue(self.report(self.leo(**unchanged)).accepted)

    def test_an_unusable_report_makes_the_key_unclear(self) -> None:
        # The report that could not be read may have been about a satellite
        ground = lab.ground_path(NOW)
        self.report(ground)
        self.monitor.invalidate("sensor-7", self.sequence + 2)
        next_cell = replace(
            ground, base_station="gnb-2", key_source=KeySource.PREVIOUS_BASE_STATION
        )
        with self.assertRaises(RepeatedReport):  # Older than the unusable one
            self.report(ground)
        self.sequence += 1
        self.assertEqual(self.report(next_cell).reason, "key_needs_renewal_by_the_core")
        self.assertTrue(self.report(ground).accepted)
        self.monitor.invalidate("unknown")
        self.assertEqual(self.monitor.problem("unknown"), "access_path_unknown")

    def test_a_sender_that_lost_its_count_is_not_ignored(self) -> None:
        self.report(lab.ground_path(NOW))
        self.sequence -= 1
        with self.assertRaisesRegex(ValueError, "out of order") as caught:
            self.report(lab.ground_path(NOW + 1))
        self.assertNotIsInstance(caught.exception, RepeatedReport)

    def test_a_false_height_does_not_hide_a_false_place(self) -> None:
        for bearing in range(0, 360, 15):
            for height in (2, 5, 10, 20):
                angle = math.radians(bearing)
                claimed = Place(48 + 0.27 * math.cos(angle), 14 + 0.4 * math.sin(angle), height)
                decision = self.report(self.leo(claimed_place=claimed), self.start())
                self.assertFalse(decision.accepted, (bearing, height))
        for height in (0.5, 1.5):
            state = self.link().satellite
            there = replace(lab.HOME, height_km=height)
            trips = lab.round_trips(state, there, (NOW - 45, NOW - 30, NOW - 15, NOW))
            self.expect("path_accepted", self.leo(claimed_place=there, round_trips=trips))

    def test_measurements_that_try_to_confuse_the_check(self) -> None:
        trips = self.link().round_trips
        for wrong in (1e308, 1.1):
            with self.assertRaises(ValueError):
                RoundTrip(NOW, wrong)
        huge = (trips[0], RoundTrip(trips[1].measured_at, 1.0), *trips[2:])
        self.assertFalse(self.report(self.leo(round_trips=huge)).accepted)
        self.expect("location_not_measured", self.leo(round_trips=(*trips[:2], *trips[:2])))
        self.expect("location_not_measured", self.leo(round_trips=trips * 5))
        # The order must not hide that two places fit
        self.expect(
            "location_has_two_solutions",
            self.leo(beam=Beam(lab.HOME, 1_500.0), round_trips=(*trips[1:], trips[0])),
        )

    def test_transitions(self) -> None:
        now = self.now
        state = self.link().satellite
        for path, expected in (
            (lab.ground_path(now), Transition.FIRST_REPORT),
            (replace(lab.ground_path(now), base_station="b"), Transition.BASE_STATION_CHANGE),
            (self.leo(), Transition.TN_TO_NTN), (self.leo(), Transition.SAME_PATH),
            (self.leo(gateway_id="g2"), Transition.FEEDER_LINK_SWITCH),
            (self.leo(gateway_id="g2", satellite=replace(state, satellite_id="s2")),
             Transition.SATELLITE_SWITCH),
            (lab.ground_path(now), Transition.NTN_TO_TN),
        ):
            self.assertIs(self.report(path).transition, expected)

    def test_replayed_and_outdated_reports_change_nothing(self) -> None:
        good = replace(self.leo(), sequence=5)
        self.monitor.report(replace(good, integrity="NIA0"))
        for path in (good, replace(good, sequence=4)):
            with self.assertRaisesRegex(ValueError, "repetition"):
                self.monitor.report(path)
        for when in (NOW - 31, NOW + 3):
            with self.assertRaisesRegex(ValueError, "too old"):
                self.monitor.report(replace(good, sequence=6, reported_at=when))
        self.assertEqual(self.monitor.problem("sensor-7"), "user_plane_without_integrity")
        self.assertEqual(self.monitor.problem("other"), "access_path_unknown")

    def test_satellite_evidence_expires(self) -> None:
        self.report(self.leo())
        self.now += 180
        self.assertEqual(self.monitor.problem("sensor-7"), "")
        self.now += 1
        self.assertEqual(self.monitor.problem("sensor-7"), "satellite_evidence_expired")
        self.report(lab.ground_path(self.now))
        self.now += 900
        self.assertEqual(self.monitor.problem("sensor-7"), "")
        self.now += 1
        self.assertEqual(self.monitor.problem("sensor-7"), "access_path_not_current")
        self.report(lab.ground_path(self.now))
        self.now -= 3  # The clock was set back
        self.assertEqual(self.monitor.problem("sensor-7"), "access_path_not_current")

    def test_a_clock_slightly_ahead_is_accepted(self) -> None:
        for path in (lab.ground_path(NOW + 1), lab.leo_path(NOW + 1)):
            self.assertTrue(self.report(path).accepted)
            self.assertEqual(self.monitor.problem("sensor-7"), "")

    def test_reports_are_read_strictly(self) -> None:
        good = as_json(self.leo())
        self.assertEqual(AccessPath.from_mapping(good), self.leo())
        ground = as_json(lab.ground_path(NOW))
        self.assertEqual(AccessPath.from_mapping(ground), lab.ground_path(NOW))
        link = good["satellite_link"]
        for change in (
            {"rat_type": "LEO"}, {"rat_type": []}, {"key_source": None}, {"ciphering": []},
            {"integrity": "nia2"}, {"protected_links": "N2"}, {"protected_links": ["N1"]},
            {"protected_links": [[]]}, {"sequence": True}, {"sequence": "1"},
            {"reported_at": None}, {"device_id": ""}, {"extra": 1}, {"satellite_link": None},
            {"rat_type": "NR"}, {"satellite_link": []},
            *({"satellite_link": {**link, **inner}} for inner in (
                {"payload": "none"}, {"payload": 1}, {"satellite": None}, {"gateway_id": 5},
                {"beam": {"centre": link["claimed_place"], "radius_km": "9"}},
                {"beam": {"centre": None, "radius_km": 9}}, {"claimed_place": {}},
                {"round_trips": {}}, {"round_trips": [1]},
                {"round_trips": link["round_trips"] * 20},
                {"round_trips": [{"measured_at": 1, "round_trip_s": 0}]},
                {"ground_contact": 1}, {"located_by_network": "yes"},
                {"satellite": {**link["satellite"], "position": "xyz"}},
                {"satellite": {**link["satellite"], "position": [1, 2, None]}},
            )),
        ):
            with self.subTest(change=str(change)[:80]), self.assertRaises(ValueError):
                AccessPath.from_mapping({**good, **change})
        for name in good:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                AccessPath.from_mapping({k: v for k, v in good.items() if k != name})
        for value in list[Any]([None, [], "x"]):
            with self.assertRaises(ValueError):
                AccessPath.from_mapping(value)
        for limits in list[Any]([
            {"location_tolerance_km": 0}, {"timing_error_us": math.nan},
            {"minimum_elevation_deg": 90}, {"allowed_rat_types": frozenset({"NR"})},
        ]):
            with self.subTest(limits=limits), self.assertRaises(ValueError):
                NtnPolicy(**limits)

    def test_the_demo(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            lab.main()
        for text in (
            "tn_to_ntn, path_accepted", "link_not_protected_N3", "measured 110.7 km",
            "key_known_to_a_previous_satellite", "satellite_evidence_expired",
        ):
            self.assertIn(text, output.getvalue())


# TODO: N14 - Test with a report from the AMF, SMF, and LMF of a real network.
# TODO: N15 - Test the rules against open-source 5G software (tasks V1 to V9).
class HandoverTests(TestCase):
    """The Hub acts on the path: slice, PS access, and audit log."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        folder = Path(directory.name)
        self.now, self.sequence = NOW, 0
        self.log = folder / "audit.jsonl"
        audit = AuditLog(self.log, KEY)
        self.core = LabCore()
        self.core.register("sensor-7")
        self.verifier = AttestationService("v", SharedKey(KEY))
        self.grants = GrantAuthority("lab", KEY)
        self.devices = QuarantineController(
            AccessPolicy(), audit, slices=self.core,
            attestation=AttestationPolicy("v", SharedKey(KEY), {"good"}),
        )
        gateway = PsDomainGateway(
            self.devices, self.grants, GovernanceAgent({"lab"}, {"ps_domain.connect"}), audit, NETWORKS
        )
        self.service = HubService(
            self.devices, gateway, {"sensor-7": ["ps"]}, LocalJsonlSink(folder / "events"),
            access_paths=AccessPathMonitor(clock=lambda: self.now), clock=lambda: self.now,
        )
        self.ask("m", "monitor", "/v1/assessment",
                 {"device_id": "sensor-7", "trust_score": 0.95, "risk_score": 0.1})
        self.ask("sensor-7", "device", "/v1/admit", {})

    def ask(self, name: str, role: str, path: str, body: dict, status: int = 200) -> dict:
        actual, answer = self.service.handle(name, role, path, body)
        self.assertEqual(actual, status, answer)
        return answer

    def report(self, path: AccessPath, status: int = 200) -> dict:
        self.sequence += 1
        body = as_json(replace(path, sequence=self.sequence))
        return self.ask("amf", "network", "/v1/path", body, status)

    def clear(self, status: int = 200) -> dict:
        nonce = self.ask("sensor-7", "device", "/v1/nonce", {})["nonce"]
        body = {"nonce": nonce, "slice": "ps"}
        body["attestation"] = self.verifier.attest("sensor-7", nonce, "good")
        return self.ask("sensor-7", "device", "/v1/evidence", body, status)

    def connect(self, status: int = 200) -> dict:
        grant = self.grants.issue(
            subject=agent_subject("sensor-7", "a"), audience="ps-domain-gateway",
            capabilities=["ps_domain.connect"], targets=["n"],
        )
        body = {"agent": "a", "grant": grant, "network": "n"}
        return self.ask("sensor-7", "device", "/v1/connect", body, status)

    def state(self) -> str:
        return self.ask("sensor-7", "device", "/v1/state", {})["state"]

    def test_a_device_without_a_known_path_is_not_cleared(self) -> None:
        self.assertIn("access_path_unknown", self.clear(status=400)["error"])
        self.report(lab.ground_path(self.now))
        self.assertEqual(self.clear()["state"], "production")

    def test_access_continues_over_a_good_handover(self) -> None:
        self.report(lab.ground_path(self.now))
        self.clear()
        for path in (lab.leo_path(self.now), lab.ground_path(self.now)):
            self.assertTrue(self.report(path)["accepted"])
            self.service.maintain()
            self.assertEqual(self.connect()["outcome"], "allow")

    def test_access_ends_at_once_after_a_bad_handover(self) -> None:
        self.report(lab.ground_path(self.now))
        for bad in (
            replace(lab.leo_path(self.now), protected_links=frozenset()),
            lab.leo_path(self.now, true_place=Place(49, 14)),
            replace(lab.ground_path(self.now), integrity="NIA0"),
        ):
            self.clear()
            self.assertIn("ps", self.core.allowed("sensor-7"))
            answer = self.report(bad)
            self.assertFalse(answer["accepted"])
            self.assertEqual(self.state(), "quarantined")
            self.assertNotIn("ps", self.core.allowed("sensor-7"))
            self.assertIn(answer["reason"], self.log.read_text().splitlines()[-1])
            self.connect(status=400)
            self.clear(status=400)
            # Once the path is good again, the device still needs fresh evidence
            self.report(lab.leo_path(self.now))
            self.assertEqual(self.connect()["outcome"], "deny")
        verify_audit_log(self.log, KEY)

    def test_the_network_changes_in_the_middle_of_a_clearance(self) -> None:
        """Each change between the nonce and the evidence stops the clearance."""
        def assess(trust: float) -> None:
            self.ask("m", "monitor", "/v1/assessment",
                     {"device_id": "sensor-7", "trust_score": trust, "risk_score": 0.1})

        def unregister() -> None:
            """The device leaves the network, so the core cannot allow a slice."""
            del self.core._devices["sensor-7"]

        changes = [
            ("bad handover", lambda: self.report(
                replace(lab.leo_path(self.now), integrity="NIA0"), status=200),
             400, "access path refused"),
            ("unusable path report", lambda: self.ask(
                "amf", "network", "/v1/path",
                {"device_id": "sensor-7", "sequence": self.sequence + 1}, status=400),
             400, "path_report_not_valid"),
            ("monitor falls silent", lambda: setattr(self, "now", self.now + 61),
             400, "no recent assessment"),
            ("trust drops", lambda: assess(0.80), 200, "trust_below_production"),
            ("operator blocks", lambda: self.ask(
                "alice", "operator", "/v1/block", {"device_id": "sensor-7"}),
             200, "device_blocked"),
            ("core refuses the slice", unregister, 503, "cannot decide"),
        ]
        for what, change, status, reason in changes:
            with self.subTest(what=what):
                self.setUp()
                self.report(lab.ground_path(self.now))
                nonce = self.ask("sensor-7", "device", "/v1/nonce", {})["nonce"]
                attestation = self.verifier.attest("sensor-7", nonce, "good")
                change()
                body = {"nonce": nonce, "slice": "ps", "attestation": attestation}
                answer = self.ask("sensor-7", "device", "/v1/evidence", body, status)
                self.assertIn(reason, answer.get("reason", answer.get("error", "")))
                self.assertNotEqual(self.state(), "production")
                self.assertNotIn("ps", self.core.allowed("sensor-7"))
                self.connect(status=400 if status == 400 else 200)
        self.assertIn("slice_change_failed", self.log.read_text())

    def test_access_ends_when_the_satellite_evidence_expires(self) -> None:
        self.report(lab.leo_path(self.now))
        self.clear()
        self.now += 181
        self.ask("m", "monitor", "/v1/assessment",  # Only the satellite evidence is old
                 {"device_id": "sensor-7", "trust_score": 0.95, "risk_score": 0.1})
        self.connect(status=400)
        self.service.maintain()
        self.assertEqual(self.state(), "quarantined")
        self.assertIn("satellite_evidence_expired", self.log.read_text().splitlines()[-1])

    def test_a_failed_withdrawal_is_not_hidden(self) -> None:
        self.report(lab.leo_path(self.now))
        self.clear()
        self.now += 901
        with patch.object(self.devices, "withdraw", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(OSError, "disk full"):
                self.service.maintain()

    def test_an_unusable_report_ends_the_old_path(self) -> None:
        good = as_json(lab.leo_path(self.now))
        link = good["satellite_link"]
        place = {**link["claimed_place"], "height_km": 25}
        for bad in (
            {**good, "satellite_link": {**link, "claimed_place": place}},
            {**good, "reported_at": self.now + 60}, {"device_id": "sensor-7"},
        ):
            self.report(lab.ground_path(self.now))
            self.clear()
            self.ask("amf", "network", "/v1/path", {**bad, "sequence": self.sequence + 1}, status=400)
            self.sequence += 1
            self.assertEqual(self.state(), "quarantined")
            self.assertIn("path_report_not_valid", self.clear(status=400)["error"])
        # A repeated report is only ignored
        self.report(lab.ground_path(self.now))
        self.clear()
        self.sequence -= 1
        self.report(replace(lab.ground_path(self.now), integrity="NIA0"), status=400)
        self.assertEqual(self.state(), "production")

    def test_an_operator_can_block_a_device(self) -> None:
        self.report(lab.ground_path(self.now))
        self.clear()
        self.ask("sensor-7", "device", "/v1/block", {"device_id": "sensor-7"}, status=403)
        answer = self.ask("alice", "operator", "/v1/block", {"device_id": "sensor-7"})
        self.assertEqual(answer["state"], "blocked")
        self.assertNotIn("ps", self.core.allowed("sensor-7"))
        self.assertIn("operator:alice", self.log.read_text().splitlines()[-1])
        self.assertEqual(self.connect()["outcome"], "deny")

    def test_a_device_can_be_blocked_before_it_arrives(self) -> None:
        self.service._slices["later"] = frozenset({"ps"})
        for name, status in (("later", 200), ("stranger", 400)):
            self.ask("alice", "operator", "/v1/block", {"device_id": name}, status)
        self.ask("later", "device", "/v1/admit", {}, status=400)

    def test_a_hub_without_path_checks_says_so(self) -> None:
        self.service._access_paths = None
        self.assertIn("does not check", self.report(lab.ground_path(NOW), status=400)["error"])

    def test_only_the_network_reports_paths(self) -> None:
        good = as_json(lab.leo_path(self.now))
        for role in ("device", "monitor", "operator"):
            self.ask("sensor-7", role, "/v1/path", good, status=403)
        self.ask("amf", "network", "/v1/path", {**good, "device_id": "x"}, status=400)
        self.ask("amf", "network", "/v1/path", {}, status=400)
        self.report(lab.ground_path(self.now))
        self.sequence -= 1
        self.report(lab.ground_path(self.now), status=400)
