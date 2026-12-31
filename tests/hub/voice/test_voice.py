#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for voice over 5G and 6G: attacks, emergency calls, failures, and the traffic.
"""

import random
import tempfile
from pathlib import Path
from typing import Any
from unittest import TestCase
from unittest.mock import Mock

from security_hub.agents.analysis.incidents import SignalKind
from security_hub.hub import (
    AuditLog,
    FlowCounters,
    Media,
    SpeechBaseline,
    VoiceAccess,
    VoiceError,
    VoiceGuard,
    VoicePolicy,
)
from security_hub.hub.response.signals import from_audit_record
from security_hub.hub.voice.traffic import SpeechWatch
from security_hub.simulation.voice import HiddenData, conversation, good_call, hidden_data

PROXY, OTHER_PROXY = "p-cscf-1", "p-cscf-2"
ALICE, BOB = "device-a", "device-b"
ADDRESS = {ALICE: "2001:db8::a", BOB: "2001:db8::b"}
NUMBER = {ALICE: "+4910000001", BOB: "+4910000002"}
GATEWAY = ("2001:db8:1::1", 40_000)
BASELINE = SpeechBaseline(1.3, 0.8)
SPEECH = FlowCounters(10, 260, 21_000, 260, 21_000)
BUSY = FlowCounters(10, 500, 46_500, 500, 46_500)


class Core:
    """The SMF and the policy function, with failures on demand."""

    def __init__(self) -> None:
        self.addresses = {address: supi for supi, address in ADDRESS.items()}
        self.open_flows: dict[str, Any] = {}
        self.fails: set[str] = set()

    def _try(self, step: str) -> None:
        if step in self.fails:
            raise TimeoutError(step)

    def subscriber_at(self, address: str) -> str | None:
        self._try("subscriber_at")
        return self.addresses.get(address)

    def open(self, flow: Any) -> None:
        self._try("open")
        self.open_flows[flow.flow_id] = flow

    def close(self, flow_id: str) -> None:
        self._try("close")
        self.open_flows.pop(flow_id, None)

    def is_emergency(self, flow_id: str) -> bool:
        self._try("is_emergency")
        return flow_id in self.open_flows and self.open_flows[flow_id].emergency


class BrokenAudit(AuditLog):
    """A log that can be made to fail, like a full disk."""

    broken = False

    def append(self, **fields: str) -> dict[str, object]:
        if self.broken:
            raise OSError("disk full")
        return super().append(**fields)


class VoiceTestCase(TestCase):
    policy = VoicePolicy()

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.now, self.cleared, self.core = 1_000.0, {ALICE, BOB}, Core()
        self.audit = BrokenAudit(Path(folder.name) / "audit.jsonl", b"k" * 32)
        self.guard = VoiceGuard(
            proxies={PROXY, OTHER_PROXY}, core=self.core, cleared=lambda supi: supi in self.cleared,
            audit=self.audit, speech=BASELINE, policy=self.policy, clock=lambda: self.now,
        )
        for who in (ALICE, BOB):
            self.register(who)

    def register(self, who: str = ALICE, **changes: Any) -> None:
        self.guard.register(**{
            "proxy": PROXY, "supi": who, "address": ADDRESS[who], "numbers": {NUMBER[who]},
            "lasts_s": 3_600, "protected": True, **changes,
        })

    def call(self, call_id: str = "call-1", who: str = ALICE, **changes: Any) -> None:
        self.guard.start_call(**{
            "proxy": PROXY, "call_id": call_id, "address": ADDRESS[who], "shown": NUMBER[who],
            "called": "+4910000009", **changes,
        })

    def flow(self, call_id: str = "call-1", **changes: Any) -> Any:
        return self.guard.open_flow(**{
            "proxy": PROXY, "call_id": call_id, "media": Media.AUDIO, "remote": GATEWAY,
            "bps": 49_000, **changes,
        })

    def refused(self, reason: str, step: Any, *arguments: Any, **changes: Any) -> None:
        """The step must fail for this reason, and the audit log must say so."""
        with self.assertRaises(VoiceError) as caught:
            step(*arguments, **changes)
        self.assertEqual(str(caught.exception), reason)
        self.assertEqual(self.last()["reason"], reason)

    def last(self) -> Any:
        return list(self.audit.records())[-1]

    def reasons(self) -> list[str]:
        return [str(record["reason"]) for record in self.audit.records()]


class RestartTests(VoiceTestCase):
    """What the guard does about flows and registrations when something has failed before."""

    def test_an_unknown_flow_stays_open_if_the_core_cannot_say_what_it_is(self) -> None:
        self.call()
        flow = self.flow()
        self.guard._calls.clear()
        self.core.fails.add("is_emergency")
        self.assertIsNone(self.guard.counters(flow.flow_id, SPEECH))
        self.assertIn(flow.flow_id, self.core.open_flows)
        self.core.fails.clear()
        self.assertEqual(self.guard.counters(flow.flow_id, SPEECH), "flow_without_call")
        self.assertNotIn(flow.flow_id, self.core.open_flows)

    def test_an_unknown_emergency_flow_is_recorded_once_an_hour(self) -> None:
        self.call(emergency=True)
        flow = self.flow()
        self.guard._calls.clear()
        self.audit.broken = True  # A failing log changes nothing for the call
        self.assertIsNone(self.guard.counters(flow.flow_id, SPEECH))
        self.audit.broken = False
        for hours, expected in ((0, 0), (0.9, 0), (0.2, 1), (0.1, 1)):
            self.now += hours * 3600
            self.guard.tick()
            self.guard.counters(flow.flow_id, SPEECH)
            self.assertEqual(self.reasons().count("flow_without_call"), expected)

    def test_a_lost_clearance_is_found_without_a_message(self) -> None:
        self.call()
        self.flow()
        self.call("sos", emergency=True)
        sos = self.flow("sos")
        self.guard._cleared = lambda supi: supi == BOB
        self.guard.tick()
        self.assertEqual(set(self.core.open_flows), {sos.flow_id})
        self.assertEqual(set(self.guard._subscribers), {BOB})

        def fails(_: str) -> bool:
            raise TimeoutError

        self.guard._cleared = fails
        self.guard.tick()
        self.assertFalse(self.guard._subscribers)
        self.assertEqual(set(self.core.open_flows), {sos.flow_id})

    def test_a_failing_log_does_not_keep_calls_open(self) -> None:
        for name, step in (("one", lambda: self.guard.withdraw(ALICE)), ("all", self.guard.tick)):
            self.audit.broken = False
            self.cleared = {ALICE, BOB}
            for who in (ALICE, BOB):
                self.register(who)
                self.call(f"{name}-{who}", who)
                self.flow(f"{name}-{who}")
            self.audit.broken = True
            self.cleared = set()
            with self.assertRaises(OSError):
                step()
            self.assertNotIn(f"{name}-{ALICE}/audio", self.core.open_flows)
        self.assertFalse(self.core.open_flows)  # Those of both, although the first record failed


class CallTests(VoiceTestCase):
    def test_a_normal_call_over_5g_and_6g(self) -> None:
        for number, access in enumerate((VoiceAccess.NR, VoiceAccess.SIX_G)):
            with self.subTest(access=access):
                call_id = f"normal-{number}"
                self.guard.moved(ALICE, access, ADDRESS[ALICE])
                self.call(call_id)
                flow = self.flow(call_id)
                self.assertEqual((flow.qos, flow.supi, flow.address), (1, ALICE, ADDRESS[ALICE]))
                self.assertEqual(self.flow(call_id, media=Media.VIDEO, bps=900_000).qos, 2)
                self.guard.answered(PROXY, call_id)
                for _ in range(30):
                    self.assertIsNone(self.guard.counters(flow.flow_id, SPEECH))
                self.guard.end_call(PROXY, call_id)
                self.assertEqual((self.core.open_flows, self.guard.flows()), ({}, ()))
                # The UPF sends its last counters after the end. That is no attack
                self.assertIsNone(self.guard.counters(flow.flow_id, SPEECH))

    def test_a_call_goes_on_when_the_device_moves_from_6g_to_5g(self) -> None:
        self.guard.moved(ALICE, VoiceAccess.SIX_G, ADDRESS[ALICE])
        self.call()
        self.flow()
        self.guard.moved(ALICE, VoiceAccess.NR, ADDRESS[ALICE])
        self.assertEqual(len(self.core.open_flows), 1)
        # With another address, the IMS no longer knows who it is
        self.guard.moved(ALICE, VoiceAccess.NR, "2001:db8::aa")
        self.assertEqual(self.core.open_flows, {})
        self.refused("not_registered", self.call, "call-2")

    def test_only_a_known_proxy_and_only_for_its_own_calls(self) -> None:
        self.refused("proxy_not_known", self.register, proxy="p-cscf-9")
        self.refused("proxy_not_known", self.call, proxy="p-cscf-9")
        self.refused("proxy_not_known", self.call, proxy="p-cscf-9", emergency=True)
        self.refused("proxy_not_known", self.guard.deregister, "p-cscf-9", ALICE)
        self.call()
        self.refused("call_not_known", self.flow, proxy=OTHER_PROXY)
        self.refused("call_not_known", self.guard.end_call, OTHER_PROXY, "call-1")
        self.refused("call_not_known", self.guard.answered, PROXY, "call-9")
        self.refused("call_exists_already", self.call, who=BOB)

    def test_a_registration_belongs_to_the_device_with_this_address(self) -> None:
        self.refused("address_of_another_device", self.register, address=ADDRESS[BOB])
        self.refused("address_of_another_device", self.register, address="2001:db8::c")
        self.refused("signaling_not_protected", self.register, protected=False)
        self.refused("signaling_not_protected", self.register, protected=1)
        for wrong in list[Any]([
            {"address": "2001:DB8::A"}, {"address": "x"}, {"address": None}, {"numbers": ()},
            {"numbers": NUMBER[ALICE]}, {"numbers": {""}}, {"lasts_s": 0}, {"lasts_s": float("inf")},
            {"lasts_s": True}, {"supi": ""},
        ]):
            with self.subTest(wrong=wrong):
                self.refused("registration_not_valid", self.register, **wrong)

    def test_a_false_number_is_refused(self) -> None:
        self.refused("number_of_another_subscriber", self.call, shown=NUMBER[BOB])
        signal = from_audit_record(self.last())
        assert signal
        self.assertEqual((signal.kind, signal.subject), (SignalKind.VOICE_MISUSE, ALICE))
        self.refused("call_not_valid", self.call, shown="")
        self.refused("call_not_valid", self.call, address="nowhere")

    def test_a_device_without_clearance_or_registration_cannot_call(self) -> None:
        self.guard.deregister(PROXY, ALICE)
        self.refused("not_registered", self.call)
        self.register()
        self.cleared.remove(ALICE)
        self.refused("device_not_cleared", self.call)
        self.refused("device_not_cleared", self.register)
        self.now += 3_600
        self.refused("not_registered", self.call, who=BOB)

    def test_lost_trust_ends_calls_but_not_an_emergency_call(self) -> None:
        self.call()
        self.flow()
        self.call("sos", emergency=True)
        self.flow("sos")
        self.guard.withdraw(ALICE)
        self.assertEqual(list(self.core.open_flows), ["sos/audio"])
        self.refused("not_registered", self.call, "call-2")

    def test_a_new_address_ends_the_calls_of_the_old_one(self) -> None:
        self.call()
        self.flow()
        self.core.addresses["2001:db8::aa"] = ALICE
        self.register(address="2001:db8::aa")
        self.assertEqual(self.core.open_flows, {})
        self.refused("not_registered", self.call)  # From the old address

    def test_a_flow_needs_a_registration_that_is_still_valid(self) -> None:
        self.now += 3_599
        self.call()
        self.now += 2  # Before anybody has cleaned up
        self.refused("not_registered", self.flow)

    def test_a_flood_of_calls_is_stopped(self) -> None:
        self.call("a")
        self.call("b")
        self.refused("too_many_calls", self.call, "c")
        self.call("d", who=BOB)  # Another subscriber is not affected
        self.guard.end_call(PROXY, "a")
        for number in range(3):
            self.call(f"n{number}")
            self.guard.end_call(PROXY, f"n{number}")
        self.refused("too_many_attempts", self.call, "e")
        self.now += 61
        self.call("f")

    def test_a_robot_that_calls_many_people_is_reported_once(self) -> None:
        for number in range(60):
            self.now += 20
            self.call(f"n{number}", called=f"+49200{number:04}")
            self.guard.end_call(PROXY, f"n{number}")
        self.assertEqual(self.reasons().count("many_different_numbers"), 1)
        self.assertLessEqual(len(self.guard._people[ALICE]), 41)  # A robot cannot fill the memory

    def test_a_call_that_nobody_answers_does_not_stay(self) -> None:
        self.call()
        self.flow()
        self.now += 181
        self.guard.tick()
        self.assertEqual((self.core.open_flows, self.last()["reason"]), ({}, "not_answered"))

    def test_an_old_registration_ends_with_its_calls(self) -> None:
        self.call()
        self.flow()
        self.guard.answered(PROXY, "call-1")
        self.now += 3_601
        self.guard.tick()
        self.assertEqual(self.core.open_flows, {})

    def test_repeated_fallback_to_lte_is_reported(self) -> None:
        for _ in range(2):
            self.guard.moved(ALICE, VoiceAccess.NR, ADDRESS[ALICE])
            self.guard.moved(ALICE, VoiceAccess.LTE, ADDRESS[ALICE])
            self.guard.moved(ALICE, VoiceAccess.LTE, ADDRESS[ALICE])  # Not a new one
        self.assertNotIn("repeated_fallback", self.reasons())
        self.guard.moved(ALICE, VoiceAccess.SIX_G, ADDRESS[ALICE])
        self.guard.moved(ALICE, VoiceAccess.LTE, ADDRESS[ALICE])
        self.assertEqual((self.last()["reason"], self.last()["outcome"]), ("repeated_fallback", "review"))
        with self.assertRaises(ValueError):
            self.guard.moved(ALICE, "LTE", ADDRESS[ALICE])  # type: ignore[arg-type]


class FlowTests(VoiceTestCase):
    def test_a_flow_needs_a_call_and_fits_it(self) -> None:
        self.refused("call_not_known", self.flow)
        self.call()
        for reason, wrong in list[Any]([
            ("media_not_valid", {"media": "audio"}), ("media_not_valid", {"bps": 0}),
            ("media_not_valid", {"bps": True}), ("media_not_valid", {"remote": ("0.0.0.0", 1)}),
            ("media_not_valid", {"remote": ("224.0.0.1", 1)}), ("media_not_valid", {"remote": ("127.0.0.1", 1)}),
            ("media_not_valid", {"remote": (GATEWAY[0], 0)}), ("media_not_valid", {"remote": GATEWAY[0]}),
            ("bit_rate_too_high", {"bps": 64_001}),
        ]):
            with self.subTest(wrong=wrong):
                self.refused(reason, self.flow, **wrong)
        self.flow()
        self.refused("flow_exists_already", self.flow)
        self.assertEqual(len(self.core.open_flows), 1)
        self.cleared.remove(ALICE)
        self.refused("device_not_cleared", self.flow, media=Media.VIDEO)

    def test_a_flow_without_a_call_is_closed(self) -> None:
        self.core.open_flows["x/audio"] = Mock(emergency=False)  # Opened by somebody else
        self.assertEqual(self.guard.counters("x/audio", SPEECH), "flow_without_call")
        self.assertEqual(self.core.open_flows, {})
        self.assertIsNone(from_audit_record(self.last()))  # Nobody can be named for it

    def test_traffic_that_is_not_speech_ends_the_call(self) -> None:
        for reason, items in {
            "more_than_agreed": [FlowCounters(10, 500, 600_000, 0, 0)],
            "more_packets_than_speech": [FlowCounters(10, 700, 46_000, 0, 0)],
            "does_not_look_like_speech": [BUSY] * 6,
        }.items():
            with self.subTest(reason=reason):
                self.now += 61
                self.call(reason)
                flow = self.flow(reason)
                self.guard.answered(PROXY, reason)
                results = [self.guard.counters(flow.flow_id, item) for item in items]
                self.assertEqual(results, [None] * (len(items) - 1) + [reason])
                self.assertEqual(self.core.open_flows, {})
                signal = from_audit_record(self.last())
                assert signal
                self.assertEqual((signal.kind, signal.subject), (SignalKind.VOICE_MISUSE, ALICE))

    def test_each_of_the_two_limits_counts(self) -> None:
        def side(share: float) -> tuple[int, int]:
            return int(500 * share), int(46_500 * share)

        for up, down, ended in ((1.0, 0.35, True), (0.7, 0.55, False), (0.5, 0.75, False)):
            watch = SpeechWatch(BASELINE)
            results = [watch.add(FlowCounters(10, *side(up), *side(down)), True) for _ in range(6)]
            self.assertEqual(results[-1] is not None, ended)
        watch = SpeechWatch(SpeechBaseline(1.9, 0.8))
        self.assertTrue([watch.add(FlowCounters(10, *side(0.85), *side(0.85)), True) for _ in range(6)][-1])

    def test_a_free_channel_before_the_answer_is_closed(self) -> None:
        self.call()
        flow = self.flow()
        ringing = FlowCounters(10, 60, 4_000, 500, 46_500)  # A ring tone from the network
        for _ in range(4):
            self.assertIsNone(self.guard.counters(flow.flow_id, ringing))
        self.assertEqual(self.guard.counters(flow.flow_id, ringing), "traffic_before_the_answer")

    def test_counters_that_cannot_be_right(self) -> None:
        for wrong in list[Any]([
            (0, 1, 1, 1, 1), (-1, 1, 1, 1, 1), (float("nan"), 1, 1, 1, 1), (True, 1, 1, 1, 1),
            (1, -1, 1, 1, 1), (1, 1.5, 1, 1, 1), (1, 1, 1, 1, None),
        ]):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                FlowCounters(*wrong)


class EmergencyTests(VoiceTestCase):
    def test_an_emergency_call_passes_when_everything_else_fails(self) -> None:
        self.guard.deregister(PROXY, ALICE)
        self.cleared.clear()
        self.core.fails.add("subscriber_at")
        self.audit.broken = True
        for number in range(12):  # Neither the limit of attempts nor that of calls counts
            self.call(f"sos-{number}", emergency=True)
            self.flow(f"sos-{number}")
        self.assertEqual(len(self.core.open_flows), 12)

    def test_an_emergency_call_is_watched_but_never_ended(self) -> None:
        self.call("sos", emergency=True, shown=NUMBER[BOB])
        self.assertEqual(self.last()["reason"], "number_not_confirmed")
        flow = self.flow("sos")
        self.assertIsNone(self.guard.counters(flow.flow_id, FlowCounters(10, 500, 600_000, 0, 0)))
        self.assertEqual((self.last()["outcome"], self.last()["reason"]), ("review", "more_than_agreed"))
        self.now += 10_000
        self.guard.tick()
        self.guard.moved(ALICE, VoiceAccess.LTE, "2001:db8::aa")
        self.assertEqual(list(self.core.open_flows), ["sos/audio"])
        self.guard.end_call(PROXY, "sos")
        self.assertEqual(self.core.open_flows, {})

    def test_an_emergency_flow_can_be_asked_for_again_after_a_failure(self) -> None:
        self.call("sos", emergency=True)
        self.core.fails = {"open", "close"}
        self.refused("core_does_not_answer", self.flow, "sos")
        self.core.fails = {"close"}
        self.flow("sos")
        self.core.fails = set()
        self.guard.tick()  # The failed attempt must not close the new flow
        self.assertEqual(list(self.core.open_flows), ["sos/audio"])

    def test_only_the_word_true_makes_an_emergency_call(self) -> None:
        self.cleared.remove(ALICE)
        self.refused("device_not_cleared", self.call, emergency=1)


class FailureTests(VoiceTestCase):
    def test_nothing_opens_without_an_audit_record(self) -> None:
        self.call()
        self.audit.broken = True
        with self.assertRaises(OSError):
            self.flow()
        with self.assertRaises(OSError):
            self.call("call-2")
        self.assertEqual(self.core.open_flows, {})

    def test_misuse_ends_also_when_the_log_fails(self) -> None:
        self.call()
        flow = self.flow()
        self.audit.broken = True
        with self.assertRaises(OSError):
            self.guard.counters(flow.flow_id, FlowCounters(10, 500, 600_000, 0, 0))
        self.assertEqual(self.core.open_flows, {})

    def test_a_flow_that_the_core_does_not_close_is_tried_again(self) -> None:
        self.call()
        flow = self.flow()
        self.core.fails.add("close")
        self.guard.end_call(PROXY, "call-1")
        self.assertEqual(len(self.core.open_flows), 1)
        self.call()  # The same name again: the old flow must be gone first
        self.refused("core_does_not_answer", self.flow)
        self.core.fails.clear()
        self.guard.tick()
        self.assertNotIn(flow.flow_id, self.core.open_flows)
        self.flow()

    def test_an_old_flow_of_the_same_name_does_not_end_an_emergency_call(self) -> None:
        self.call()
        flow = self.flow()
        self.core.fails.add("close")
        self.guard.end_call(PROXY, "call-1")
        self.call(emergency=True)
        self.flow()
        self.core.fails.clear()
        self.guard.tick()
        self.assertTrue(self.core.open_flows[flow.flow_id].emergency)

    def test_a_flow_that_may_have_opened_is_closed(self) -> None:
        self.call()
        self.core.fails = {"open"}
        self.refused("core_does_not_answer", self.flow)
        self.core.open_flows["call-1/audio"] = "opened, but the answer was lost"
        self.core.fails = set()
        self.guard.tick()
        self.assertEqual(self.core.open_flows, {})

    def test_settings_that_make_no_sense(self) -> None:
        for wrong in list[Any]([
            {"calls_at_a_time": 0}, {"attempts": True}, {"unanswered_s": 0}, {"unanswered_s": float("nan")},
            {"maximum_bps": {Media.AUDIO: 1}}, {"maximum_bps": {Media.AUDIO: 0, Media.VIDEO: 1}},
        ]):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                VoicePolicy(**wrong)
        with self.assertRaises(ValueError):
            VoiceGuard(proxies=PROXY, core=self.core, cleared=bool, audit=self.audit, speech=BASELINE)


class FullTests(VoiceTestCase):
    policy = VoicePolicy(maximum=2)

    def test_a_full_register_still_serves_those_who_are_in_it(self) -> None:
        self.core.addresses["2001:db8::c"] = "device-c"
        self.cleared.add("device-c")
        self.refused("no_room_for_subscribers", self.guard.register, PROXY, "device-c", "2001:db8::c",
                     {"+4910000003"}, 60, protected=True)
        self.register()


# TODO: N17 - Compare with counters of real calls from a UPF.
class SpeechTests(TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        rng = random.Random(5)
        calls = [good_call(rng, 120) for _ in range(1_400)]
        cls.baseline = SpeechBaseline.learn(calls[:1_200], 0.01)
        cls.others, cls.rng = calls[1_200:], rng

    def ended(self, call: list[FlowCounters]) -> bool:
        watch = SpeechWatch(self.baseline)
        return any(item.above(64_000) or watch.add(item, True) for item in call)

    def test_a_call_over_a_satellite_still_looks_like_speech(self) -> None:
        """The answer comes half a second later, but nobody speaks more because of it."""
        rng = random.Random(11)
        ended = sum(self.ended(good_call(rng, 120, round_trip_s=0.544)) for _ in range(300))
        self.assertLessEqual(ended, 12)  # The limit was learned for 1 in 100
        self.assertTrue(self.ended(hidden_data(rng, HiddenData.BOTH_WAYS)))

    def test_the_simulated_conversations_follow_the_recommendation(self) -> None:
        """ITU-T P.59 table 1: speech 38.53 %, both 6.59 %, silence 22.48 %."""
        rng, both, silence, speech, count = random.Random(1), 0, 0, 0, 0
        for _ in range(150):
            one, other = conversation(rng, 60)
            count += len(one)
            speech += sum(one) + sum(other)
            both += sum(a and b for a, b in zip(one, other))
            silence += sum(not a and not b for a, b in zip(one, other))
        self.assertAlmostEqual(speech / count / 2, 0.3853, delta=0.06)
        self.assertAlmostEqual(both / count, 0.0659, delta=0.02)
        self.assertAlmostEqual(silence / count, 0.2248, delta=0.03)

    def test_good_calls_go_on_and_busy_flows_end(self) -> None:
        self.assertLessEqual(sum(map(self.ended, self.others)), 8)
        for kind in (HiddenData.BULK, HiddenData.BOTH_WAYS):
            self.assertTrue(all(self.ended(hidden_data(self.rng, kind, 120)) for _ in range(20)))

    def test_hidden_data_that_behaves_like_a_call_is_not_noticed(self) -> None:
        """This limit is known. The test fails if it changes, so that the documents follow."""
        for kind in (HiddenData.ONE_WAY, HiddenData.IN_TURNS):
            self.assertLessEqual(sum(self.ended(hidden_data(self.rng, kind, 120)) for _ in range(20)), 1)

    def test_a_baseline_needs_enough_calls(self) -> None:
        calls = [[SPEECH] * 6] * 1_000
        SpeechBaseline.learn(calls, 0.01)
        for wrong_calls, share in list[Any]([
            (calls[:999], 0.01), (calls, 0.001), (calls, 0), (calls, 1), (calls, None),
            ([*calls, [SPEECH] * 5], 0.01),
        ]):
            with self.assertRaises(ValueError):
                SpeechBaseline.learn(wrong_calls, share)
        for wrong in list[Any]([(0, 1), (1, 0), (1, float("nan")), (True, 1)]):
            with self.assertRaises(ValueError):
                SpeechBaseline(*wrong)
