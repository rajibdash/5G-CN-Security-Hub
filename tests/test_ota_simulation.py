#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the OTA experiment runner and reporting.
"""

import json
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest import TestCase

from security_hub.simulation.ota import (
    ExperimentRunner,
    PacketModelAdapter,
    PrivateContext,
    ScenarioConfig,
)
from security_hub.simulation.ota.config import ScenarioConfigurationError
from security_hub.simulation.ota.packets import (
    APP_AUTH_LAYOUT,
    BASELINE_LAYOUT,
    build_authenticated_packet,
    build_packet,
    flip_bits,
)
from security_hub.simulation.ota.reporting import (
    LocalJsonlSink,
    persist_and_export,
    persist_report,
    sanitized_hub_event,
)


def scenario(*, protection: str = "cipher_only", packets: int = 4) -> ScenarioConfig:
    return ScenarioConfig.from_mapping(
        {
            "schema_version": 1,
            "scenario_id": f"test-{protection}",
            "tier": "packet_model",
            "mode": "controlled_mutation",
            "traffic": {
                "profile": "ipv4_udp_float3_be_v1",
                "packets_per_run": packets,
                "interval_ms": 0,
                "distribution": "fixed_float3",
                "seed": 11,
            },
            "attack": {
                "family": "checksum_payload",
                "total_flipped_bits": 2,
                "target": "acceleration_exponent_lsb",
                "seed": 12,
            },
            "protection": {
                "mode": protection,
                "private_context_ref": "lab-test-context",
            },
            "channel": {"model": "noiseless", "seed": 13},
            "receiver": {
                "delivery_deadline_ms": 100,
                "schema_policy": "finite_float3",
            },
            "output": {"lab_only": True, "retain_raw_iq": False},
        }
    )


def context() -> PrivateContext:
    return PrivateContext(b"c" * 32, b"i" * 32, b"s" * 32, "lab-test-context")


# TODO: P6 - Test export to a Hub that rejects an unauthenticated sender.
# TODO: N10 - Test a waveform run and a run through a real 5G stack.
# TODO: N12 - Test 6G radio protection.
class OtaSimulationTests(TestCase):
    def test_cipher_only_accepts_deterministic_modified_fixture(self) -> None:
        report = ExperimentRunner().run(
            scenario(), context(), run_id="cipher-only", enforce_pacing=False
        )
        counts = report.metrics["disposition_counts"]
        self.assertEqual(report.state, "COMPLETED")
        self.assertEqual(counts["accepted_modified"], 4)
        self.assertEqual(report.metrics["rates"]["accepted_mutation_rate"], 1.0)
        self.assertEqual(report.metrics["rates"]["targeted_mutation_rate"], 1.0)
        self.assertEqual(report.metrics["publication_gates"]["minimum_packet_count"], False)

    def test_cipher_nia_rejects_without_recalculating_tag(self) -> None:
        report = ExperimentRunner().run(
            scenario(protection="cipher_nia"),
            context(),
            run_id="cipher-nia",
            enforce_pacing=False,
        )
        self.assertEqual(
            report.metrics["disposition_counts"]["pdcp_integrity_reject"], 4
        )
        self.assertEqual(report.metrics["disposition_counts"]["accepted_modified"], 0)

    def test_shuffle_breaks_nominal_field_alignment(self) -> None:
        report = ExperimentRunner().run(
            scenario(protection="cipher_shuffle", packets=8),
            context(),
            run_id="cipher-shuffle",
            enforce_pacing=False,
        )
        self.assertEqual(report.metrics["disposition_counts"]["accepted_modified"], 0)
        self.assertGreaterEqual(
            report.metrics["disposition_counts"]["transport_reject"]
            + report.metrics["disposition_counts"]["application_schema_reject"],
            1,
        )

    def test_pdu_mutation_region_uses_sdu_offsets(self) -> None:
        adapter = PacketModelAdapter()
        config = scenario()
        adapter.validate_capabilities(config)
        adapter.reset_session(context())
        try:
            pdu = adapter.protect(build_packet(), 0)
            self.assertEqual(pdu.sdu_offset_bytes, 3)
            self.assertEqual(pdu.sdu_length_bytes, BASELINE_LAYOUT.sdu_length_bytes)
            self.assertEqual(len(pdu.wire), 43)
        finally:
            adapter.close()

    def test_report_export_is_sanitized_and_deduplicated(self) -> None:
        report = ExperimentRunner().run(
            scenario(packets=2),
            context(),
            run_id="export-test",
            enforce_pacing=False,
        )
        event = sanitized_hub_event(report)
        serialized = json.dumps(event)
        self.assertNotIn("mutation_positions", serialized)
        self.assertNotIn("lab-test-context", serialized)
        self.assertNotIn("cipher_key", serialized)
        self.assertEqual(event["environment"], "simulation")
        with tempfile.TemporaryDirectory() as directory:
            sink_path = Path(directory) / "events.jsonl"
            first = persist_and_export(
                report, directory, LocalJsonlSink(sink_path), attempts=1
            )
            second = persist_and_export(
                report, directory, LocalJsonlSink(sink_path), attempts=1
            )
            self.assertEqual(first["state"], "published")
            self.assertEqual(second["state"], "published")
            self.assertEqual(len(sink_path.read_text(encoding="utf-8").splitlines()), 1)

    def test_run_id_cannot_escape_the_output_directory(self) -> None:
        for run_id in ("", "../escaped", "/tmp/x", "a/b", "a\\b", "..", "x\n", "a.", "CON", "nul.txt"):
            with self.subTest(run_id=run_id):
                with self.assertRaisesRegex(ValueError, "run_id must be"):
                    ExperimentRunner().run(
                        scenario(), context(), run_id=run_id, enforce_pacing=False
                    )
        report = ExperimentRunner().run(
            scenario(), context(), run_id="ok", enforce_pacing=False
        )
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            with self.assertRaisesRegex(ValueError, "run_id must be"):
                persist_report(replace(report, run_id="../escaped"), output)
            self.assertEqual(list(Path(directory).rglob("*")), [])

    def test_configuration_rejects_fallback_and_waveform_requests(self) -> None:
        base = scenario().to_mapping()
        base["tier"] = "nr_loopback"
        with self.assertRaisesRegex(
            ScenarioConfigurationError, "no fallback is allowed"
        ):
            ScenarioConfig.from_mapping(base)
        base = scenario().to_mapping()
        base["mode"] = "waveform_impairment"
        with self.assertRaisesRegex(
            ScenarioConfigurationError, "not implemented"
        ):
            ScenarioConfig.from_mapping(base)

    def test_authenticated_record_rejects_changes_and_replays(self) -> None:
        keys = replace(context(), application_key=b"a" * 32)
        adapter = PacketModelAdapter()
        adapter.validate_capabilities(scenario(protection="cipher_app_auth"))
        with self.assertRaisesRegex(ValueError, "requires an application key"):
            adapter.reset_session(context())
        adapter.reset_session(keys)

        def send(count: int, sequence: int, *flips: int, key: bytes = b"a" * 32) -> str:
            pdu = adapter.protect(
                build_authenticated_packet((1.0, 2.0, 3.0), sequence=sequence, key=key),
                count,
            )
            wire = pdu.wire[:3] + flip_bits(pdu.wire[3:], flips)
            return adapter.transmit_and_receive(replace(pdu, wire=wire), 1.0).final_stage

        self.assertEqual(send(1, 7), "application_accepted")
        self.assertEqual(send(2, 7), "application_auth_reject")  # Same record again
        self.assertEqual(send(3, 8, key=b"x" * 32), "application_auth_reject")
        # Every single flip fails, at the checksum or at the tag
        for bit in range(8 * APP_AUTH_LAYOUT.sdu_length_bytes):
            self.assertNotEqual(send(100 + bit, 1_000 + bit, bit), "application_accepted")

    def test_authenticated_run_blocks_what_encryption_lets_through(self) -> None:
        keys = replace(context(), application_key=b"a" * 32)
        for mode, blocked in (("cipher_only", False), ("cipher_app_auth", True)):
            report = ExperimentRunner().run(
                scenario(protection=mode, packets=60), keys, enforce_pacing=False
            )
            accepted = report.metrics["accepted_modified_packets"]
            self.assertEqual(accepted == 0, blocked)
        self.assertEqual(report.baseline["profile"], APP_AUTH_LAYOUT.name)

    def test_each_role_needs_its_own_key(self) -> None:
        same = b"k" * 32
        with self.assertRaisesRegex(ValueError, "its own key"):
            PrivateContext(same, same, b"s" * 32, "ref")
        with self.assertRaisesRegex(ValueError, "its own key"):
            PrivateContext(b"c" * 32, same, b"s" * 32, "ref", same)

    def test_oversized_paced_runs_are_refused(self) -> None:
        value = scenario().to_mapping()
        value["traffic"] = {**value["traffic"], "interval_ms": 1e300}
        with self.assertRaisesRegex(ScenarioConfigurationError, "one hour"):
            ScenarioConfig.from_mapping(value)
