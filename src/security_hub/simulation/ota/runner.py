"""
Author: Rajib Dash
Description: OTA experiment execution lifecycle.

It joins the other files of this folder: ``traffic.py`` creates a packet, ``adapters.py``
protects it, ``attacks.py`` chooses the bits, ``adapters.py`` receives it, and ``outcomes.py``
keeps the result. A run counts only as a whole. If anything fails, the caller gets a record
of the failure instead of a partial result.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from datetime import datetime, timezone

from .adapters import (
    PacketModelAdapter,
    PrivateContext,
    ProtectedPdu,
    StackAdapter,
)
from .attacks import AttackPlanner
from .config import ScenarioConfig
from .outcomes import ExperimentReport, OutcomeLedger, build_hash, validate_run_id
from .packets import flip_bits, hamming_distance, layout_for
from .traffic import TrafficGenerator


class ExperimentRunError(RuntimeError):
    """The run failed. ``failure_record`` says how far it got and why."""

    def __init__(self, message: str, failure_record: dict[str, object]) -> None:
        super().__init__(message)
        self.failure_record = failure_record


class ExperimentCancelled(ExperimentRunError):
    """The run was stopped before it finished; its record is not a result."""


class ExperimentRunner:
    """Run one isolated packet-model scenario; no live network integration."""

    def __init__(self, adapter: StackAdapter | None = None) -> None:
        self._adapter = adapter or PacketModelAdapter()

    def run(
        self,
        scenario: ScenarioConfig,
        private_context: PrivateContext,
        *,
        run_id: str | None = None,
        enforce_pacing: bool = True,
    ) -> ExperimentReport:
        """Send every packet through protection, attack, and receiver.

        The run starts only if an untouched packet passes. A run that fails or is
        cancelled raises an error with a record and never returns a partial result.
        """
        scenario.validate()
        selected_run_id = validate_run_id(
            uuid.uuid4().hex if run_id is None else run_id
        )
        config_hash = hashlib.sha256(
            json.dumps(
                scenario.to_mapping(), sort_keys=True, separators=(",", ":")
            ).encode()
        ).hexdigest()
        planner = AttackPlanner(
            scenario.attack, layout_for(scenario.protection.mode)
        )
        ledger = OutcomeLedger(selected_run_id, scenario.scenario_id)
        completed = 0
        try:
            # Set up the session and prove that an untouched packet passes
            self._adapter.validate_capabilities(scenario)
            self._adapter.reset_session(private_context)
            traffic = TrafficGenerator(
                scenario.traffic,
                private_context.application_key
                if scenario.protection.mode == "cipher_app_auth"
                else None,
            )
            baseline = self._verify_baseline(scenario, traffic)
            next_send = time.monotonic()
            for fixture in traffic.generate(start_id=1):
                if enforce_pacing:
                    delay = next_send - time.monotonic()
                    if delay > 0:
                        time.sleep(delay)
                next_send = max(time.monotonic(), next_send) + (
                    scenario.traffic.interval_ms / 1000
                )

                # The sender protects the packet
                protected = self._adapter.protect(fixture.sdu, fixture.packet_id)
                begin = protected.sdu_offset_bytes
                end = begin + protected.sdu_length_bytes
                if (
                    begin < 0
                    or protected.sdu_length_bytes != len(fixture.sdu)
                    or end > len(protected.wire)
                ):
                    raise ValueError("adapter supplied an invalid mutation region")
                # The attacker flips bits without seeing the keys or the plain data
                plan = planner.select(fixture.packet_id)
                original_region = protected.wire[begin:end]
                mutated_region = flip_bits(original_region, plan.positions)
                actual_flips = hamming_distance(original_region, mutated_region)
                if actual_flips != plan.requested_flips:
                    raise RuntimeError("mutation hook did not apply every requested flip")
                attacked = ProtectedPdu(
                    wire=protected.wire[:begin]
                    + mutated_region
                    + protected.wire[end:],
                    sdu_offset_bytes=begin,
                    sdu_length_bytes=protected.sdu_length_bytes,
                    packet_id=protected.packet_id,
                    context_ref=protected.context_ref,
                )
                if (
                    attacked.wire[:begin] != protected.wire[:begin]
                    or attacked.wire[end:] != protected.wire[end:]
                ):
                    raise RuntimeError("mutation changed a non-SDU PDU region")
                # The receiver decides, and the ledger keeps exactly one result
                ledger.begin(
                    fixture,
                    plan.positions,
                    plan.target_fields,
                    actual_flips,
                )
                received = self._adapter.transmit_and_receive(
                    attacked,
                    scenario.receiver.delivery_deadline_ms / 1000,
                )
                ledger.finalize(
                    fixture.packet_id,
                    received,
                    mode=scenario.mode,
                    protection=scenario.protection.mode,
                )
                completed += 1
            if ledger.pending_count:
                raise RuntimeError("outstanding packets remained after the run drain")
            return ExperimentReport.completed(
                run_id=selected_run_id,
                scenario_id=scenario.scenario_id,
                tier=scenario.tier,
                config_hash=config_hash,
                baseline=baseline,
                records=ledger.records,
            )
        except (Exception, KeyboardInterrupt) as error:
            if isinstance(error, ExperimentRunError):
                raise
            cancelled = isinstance(error, KeyboardInterrupt)
            failure = {
                "schema_version": 1,
                "run_id": selected_run_id,
                "scenario_id": scenario.scenario_id,
                "state": "CANCELLED" if cancelled else "FAILED",
                "ended_at": datetime.now(timezone.utc).isoformat(),
                "error_type": type(error).__name__,
                "message": str(error),
                "completed_packets": completed,
                "incomplete_packets": scenario.traffic.packets_per_run - completed,
                "config_hash": config_hash,
                "build_hash": build_hash(),
            }
            if cancelled:
                raise ExperimentCancelled(
                    f"scenario {scenario.scenario_id!r} was cancelled", failure
                ) from error
            raise ExperimentRunError(
                f"scenario {scenario.scenario_id!r} failed: {error}", failure
            ) from error
        finally:
            self._adapter.close()

    def _verify_baseline(
        self, scenario: ScenarioConfig, traffic: TrafficGenerator
    ) -> dict[str, object]:
        """Send one untouched packet.

        If that fails, a later rejection would say nothing about the protection.
        """
        fixture = traffic.fixture(0, (300.0, 25.0, 2.0))
        scenario_sdu = fixture.sdu
        pdu = self._adapter.protect(scenario_sdu, packet_id=0)
        received = self._adapter.transmit_and_receive(
            pdu, deadline_s=1.0
        )
        if (
            received.final_stage != "application_accepted"
            or received.delivered_payload != scenario_sdu
        ):
            raise RuntimeError("noiseless no-attack baseline did not round-trip exactly")
        return {
            "profile": fixture.layout.name,
            "protection": scenario.protection.mode,
            "state": "passed",
            "packet_id": 0,
            "evidence_ref": received.evidence_ref,
        }
