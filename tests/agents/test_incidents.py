#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests of the rules that join signs into incidents.
"""

import threading
from unittest import TestCase

from security_hub.agents import IncidentAgent
from security_hub.agents.analysis import incidents
from security_hub.agents.analysis.incidents import (
    Action,
    Incident,
    Priority,
    Signal,
    SignalKind,
    Source,
    SubjectType,
)

NOW = 1_000_000.0
KIND = SignalKind


def sign(
    kind: SignalKind = KIND.FORBIDDEN_REQUESTS, source: Source = Source.SIGNALING,
    subject: str = "amf-1", at: float = NOW, name: str = "",
    subject_type: SubjectType = SubjectType.NETWORK_FUNCTION,
) -> Signal:
    name = name or f"{subject}-{kind.value}-{source.value}-{at}"
    return Signal(name, at, source, kind, subject_type, subject, "detail")


class IncidentTests(TestCase):
    def setUp(self) -> None:
        self.told: list[Incident] = []
        self.agent = IncidentAgent(self.told.append, clock=lambda: NOW)

    def add(self, signal: Signal) -> Incident:
        incident = self.agent.add(signal)
        assert incident
        return incident

    def test_one_source_alone_only_asks_for_a_review(self) -> None:
        self.add(sign())
        incident = self.add(sign(KIND.SLOW_ATTEMPTS))
        self.assertEqual(incident.priority, Priority.REVIEW)
        self.assertEqual(incident.proposal.action, Action.INVESTIGATE)
        self.assertEqual(incident.signal_count, 2)

    def test_two_independent_sources_lead_to_a_strong_proposal(self) -> None:
        self.add(sign())
        incident = self.add(sign(KIND.UNUSUAL_TELEMETRY, Source.TELEMETRY))
        self.assertEqual(incident.priority, Priority.HIGH)
        self.assertEqual(incident.proposal.action, Action.ISOLATE_FUNCTION)
        self.assertFalse(incident.proposal.executable)
        self.assertTrue(incident.proposal.human_approval_required)
        device = SubjectType.DEVICE
        self.add(sign(KIND.LOST_TRUST, Source.TELEMETRY, "d", subject_type=device))
        incident = self.add(sign(KIND.REFUSED_EVIDENCE, Source.HUB, "d", subject_type=device))
        self.assertEqual(incident.proposal.action, Action.BLOCK_DEVICE)

    def test_harmless_load_confirms_nothing(self) -> None:
        self.add(sign(KIND.UNUSUAL_TELEMETRY, Source.TELEMETRY))
        for kind in (KIND.REQUEST_RATE, KIND.NEW_OPERATION):
            self.assertEqual(self.add(sign(kind)).proposal.action, Action.INVESTIGATE)

    def test_signs_far_apart_do_not_confirm_each_other(self) -> None:
        self.add(sign(at=NOW - incidents.WINDOW_S - 1))
        incident = self.add(sign(KIND.UNUSUAL_TELEMETRY, Source.TELEMETRY))
        self.assertEqual((incident.priority, incident.signal_count), (Priority.REVIEW, 2))
        self.add(sign(at=NOW - incidents.WINDOW_S, subject="b"))
        incident = self.add(sign(KIND.UNUSUAL_TELEMETRY, Source.TELEMETRY, "b"))
        self.assertEqual(incident.priority, Priority.HIGH)

    def test_the_same_sign_in_many_places_is_not_blamed_on_one(self) -> None:
        for name in ("amf-1", "amf-2"):
            self.add(sign(subject=name))
            self.add(sign(KIND.UNUSUAL_TELEMETRY, Source.TELEMETRY, name))
        self.assertEqual(self.agent.incidents()[0].proposal.action, Action.ISOLATE_FUNCTION)
        # The third one changes the proposal for all
        incident = self.add(sign(subject="amf-3"))
        self.assertEqual(incident.also_affected, ("amf-1", "amf-2"))
        for item in self.agent.incidents():
            self.assertEqual(item.proposal.action, Action.INVESTIGATE)
            self.assertEqual(item.priority, Priority.HIGH)
        # A device with the same kind of sign is another matter
        other = self.add(sign(subject="d", subject_type=SubjectType.DEVICE))
        self.assertEqual(other.also_affected, ())
        self.agent.close(incident.incident_id)
        self.assertEqual(self.agent.incidents()[0].also_affected, ())

    def test_a_person_is_told_once_and_again_when_it_gets_worse(self) -> None:
        self.add(sign())
        self.add(sign(at=NOW - 1))
        self.assertEqual([item.priority for item in self.told], [Priority.REVIEW])
        self.add(sign(KIND.UNUSUAL_TELEMETRY, Source.TELEMETRY))
        self.add(sign(KIND.UNUSUAL_TELEMETRY, Source.TELEMETRY, at=NOW - 1))
        self.assertEqual([item.priority for item in self.told], [Priority.REVIEW, Priority.HIGH])
        # A shared cause raises the priority of the others, and they are told too
        for name in ("x", "y", "z"):
            self.add(sign(KIND.REQUEST_RATE, subject=name))
        high = {item.subject for item in self.told if item.priority is Priority.HIGH}
        self.assertEqual(high, {"amf-1", "x", "y", "z"})

    def test_a_message_that_fails_is_sent_again(self) -> None:
        calls: list[str] = []

        def fail_once(incident: Incident) -> None:
            calls.append(incident.subject)
            if len(calls) == 1:
                raise OSError("no connection")

        agent = IncidentAgent(fail_once, clock=lambda: NOW)
        agent.add(sign())
        self.assertEqual(len(agent.incidents()), 1)
        self.assertEqual(agent.notify_pending(), 0)
        self.assertEqual(agent.notify_pending(), 0)
        self.assertEqual(calls, ["amf-1", "amf-1"])

    def test_repeated_and_future_signs(self) -> None:
        self.add(sign(name="same"))
        self.assertIsNone(self.agent.add(sign(name="same")))
        self.assertEqual(self.agent.incidents()[0].signal_count, 1)
        with self.assertRaisesRegex(ValueError, "future"):
            self.agent.add(sign(at=NOW + 6))

    def test_only_a_person_ends_an_incident(self) -> None:
        first = self.add(sign())
        self.agent.close(first.incident_id)
        self.assertEqual(self.agent.incidents(), ())
        for call in (self.agent.close, self.agent.get):
            with self.assertRaises(KeyError):
                call(first.incident_id)
        self.assertNotEqual(self.add(sign(at=NOW - 1)).incident_id, first.incident_id)

    def test_the_memory_is_limited(self) -> None:
        for number in range(incidents.MAXIMUM_SIGNALS + 4):
            self.add(sign(at=NOW - 500 + number))
        incident = self.add(sign(at=NOW - 100))
        self.assertEqual(incident.signal_count, incidents.MAXIMUM_SIGNALS + 5)
        self.assertEqual(len(incident.signals), incidents.MAXIMUM_SIGNALS)
        self.assertEqual(incident.signals[0].at, NOW - 500)
        for number in range(incidents.MAXIMUM_OPEN - 1):
            self.add(sign(subject=f"nf-{number}"))
        self.assertIsNone(self.agent.add(sign(subject="one-more")))
        self.assertEqual(self.agent.ignored, 1)
        self.assertEqual(self.add(sign(at=NOW - 2)).subject, "amf-1")

    def test_wrong_signs_are_refused(self) -> None:
        good = ("s", NOW, Source.HUB, KIND.LOST_TRUST, SubjectType.DEVICE, "d", "x")
        for place, wrong in ((0, ""), (1, float("nan")), (2, "hub"), (3, "x"), (4, "x"), (5, "a\n")):
            fields: list = list(good)
            fields[place] = wrong
            with self.subTest(place=place), self.assertRaises(ValueError):
                Signal(*fields)

    def test_many_threads_lose_no_sign(self) -> None:
        def work(part: int) -> None:
            for number in range(200):
                self.agent.add(sign(name=f"{part}-{number}"))

        threads = [threading.Thread(target=work, args=(part,)) for part in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(self.agent.incidents()[0].signal_count, 1_600)
        self.assertEqual(len(self.told), 1)
