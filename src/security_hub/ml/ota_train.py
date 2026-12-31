#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Train and validate the OTA simulation anomaly baseline on simulator runs.

The steps: simulate protected runs, learn what is normal, then test with new runs, both
protected and unprotected. The same seed gives the same model to the last byte. The CI trains
it again and compares it with the packaged file, so nobody can exchange that file unnoticed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import signal
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager
from typing import Any

from security_hub.files import command
from security_hub.ml.ota_detector import (
    OTA_FEATURE_NAMES,
    OtaSimulationDetector,
    validate_detector,
)
from security_hub.simulation.ota.adapters import PrivateContext
from security_hub.simulation.ota.config import ScenarioConfig
from security_hub.simulation.ota.runner import ExperimentRunner


DATASET_VERSION = "packet-model-runs-v1"
DATASET_SEED = 20261229
TRAINING_PACKETS = 100
VALIDATION_PACKETS = 5_000  # The minimum the simulation design asks for
THRESHOLD = 3.5

# The label is the configured protection, not the outcome of the run. A run is
# nominal when the protection authenticates every byte that the attack can change.
NOMINAL_MODES = ("cipher_nia", "cipher_app_auth")
# Shuffling lets so few altered packets through that some runs contain none. Those
# runs look the same as protected ones, so its recall is reported but not gated.
GATED_REVIEW_MODE = "cipher_only"
REVIEW_MODES = (GATED_REVIEW_MODE, "cipher_shuffle")
PAIRED_ATTACKS = (
    ("checksum_payload", "acceleration_exponent_lsb"),
    ("checksum_payload", "acceleration_fraction_msb"),
    ("checksum_payload", "acceleration_sign"),
    ("payload_payload", "position_velocity_fraction_msb"),
)
RANDOM_ATTACK = ("random_bits", None)
# Application authentication does not cover packet headers, which random flips can
# change. That combination is neither nominal nor unprotected, so it is left out.
NOMINAL_CASES = tuple(
    (mode, *attack)
    for attack in (*PAIRED_ATTACKS, RANDOM_ATTACK)
    for mode in NOMINAL_MODES
    if (mode, attack) != ("cipher_app_auth", RANDOM_ATTACK)
)
REVIEW_CASES = tuple(
    (mode, *attack) for attack in PAIRED_ATTACKS for mode in REVIEW_MODES
)


def simulate(
    *, mode: str, family: str, target: str | None, flips: int, packets: int, seed: int
) -> dict[str, Any]:
    """Run one isolated attack scenario and return its report."""
    scenario = ScenarioConfig.from_mapping(
        {
            "schema_version": 1,
            "scenario_id": f"model-{mode}-{family}",
            "tier": "packet_model",
            "mode": "controlled_mutation",
            "traffic": {
                "profile": "ipv4_udp_float3_be_v1",
                "packets_per_run": packets,
                "interval_ms": 0,
                "distribution": "varied_finite_float32",
                "seed": seed,
            },
            "attack": {
                "family": family,
                "total_flipped_bits": flips,
                "target": target,
                "seed": seed + 1,
            },
            "protection": {"mode": mode, "private_context_ref": "model-training"},
            "channel": {"model": "noiseless", "seed": seed + 2},
            "receiver": {
                "delivery_deadline_ms": 100,
                "schema_policy": "finite_float3",
            },
            "output": {"lab_only": True, "retain_raw_iq": False},
        }
    )

    def key(label: str) -> bytes:
        return hashlib.sha256(f"model-training:{seed}:{label}".encode()).digest()

    context = PrivateContext(
        key("cipher"),
        key("integrity"),
        key("shuffle"),
        "model-training",
        key("application"),
    )
    report = ExperimentRunner().run(scenario, context, enforce_pacing=False)
    return report.to_mapping(include_positions=False)


def _simulated_row(arguments: dict[str, Any]) -> dict[str, float]:
    """Simulate one run and keep the rates that the model uses."""
    rates = simulate(**arguments)["metrics"]["rates"]
    return {name: rates[name] for name in OTA_FEATURE_NAMES}


@contextmanager
def _interrupts_delayed() -> Iterator[None]:
    """Hold Ctrl+C back until the workers have started.

    Workers inherit the setting, so only the main process sees the interrupt. A
    worker that is interrupted while it starts can leave the pool waiting forever.
    """
    if not hasattr(signal, "pthread_sigmask"):  # Windows
        yield
        return
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def generate_dataset(
    *,
    seed: int = DATASET_SEED,
    training_rows: int = 320,
    nominal_validation_rows: int = 60,
    review_validation_rows: int = 60,
    validation_packets: int = VALIDATION_PACKETS,
    workers: int = 1,
) -> tuple[list[dict[str, float]], list[dict[str, float]], list[bool]]:
    """Simulate every row. The result does not depend on the number of workers."""
    if min(training_rows, nominal_validation_rows, review_validation_rows) < 20:
        raise ValueError("each split requires at least 20 simulator runs")
    runs = []
    # Each split has its own random stream, so no seed or key is shared by design
    for split, cases, count, packets in (
        ("training", NOMINAL_CASES, training_rows, TRAINING_PACKETS),
        ("nominal", NOMINAL_CASES, nominal_validation_rows, validation_packets),
        ("review", REVIEW_CASES, review_validation_rows, validation_packets),
    ):
        rng = random.Random(f"{seed}:{split}")
        for index in range(count):
            mode, family, target = cases[index % len(cases)]
            runs.append(
                {
                    "mode": mode,
                    "family": family,
                    "target": target,
                    "flips": rng.choice((2, 4)),
                    "packets": packets,
                    "seed": rng.randrange(1 << 31),
                }
            )
    if workers > 1:
        with ProcessPoolExecutor(workers) as pool:
            try:
                with _interrupts_delayed():
                    results = pool.map(_simulated_row, runs)
                rows = list(results)
            except KeyboardInterrupt:
                pool.shutdown(cancel_futures=True)
                raise
    else:
        rows = [_simulated_row(run) for run in runs]
    labels = [False] * nominal_validation_rows + [True] * review_validation_rows
    return rows[:training_rows], rows[training_rows:], labels


def train_validated_model(
    *,
    seed: int = DATASET_SEED,
    model_version: str = "ota-simulation-anomaly-v2",
    workers: int = 1,
) -> OtaSimulationDetector:
    """Train on protected runs and validate on new ones.

    Labels come from the configured protection, not from the outcome, so the test cannot
    confirm itself. A model that misses its limits is never returned.
    """
    # 1. Simulate. 2. Learn from protected runs only. 3. Test with runs it has not seen
    training, validation_rows, labels = generate_dataset(seed=seed, workers=workers)
    dataset_bytes = json.dumps(
        {"training": training, "validation": validation_rows, "labels": labels},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    model = OtaSimulationDetector.fit(
        training,
        resolution=3 / (len(training) * TRAINING_PACKETS),
        threshold=THRESHOLD,
        model_version=model_version,
    )
    first_review = labels.index(True)
    nominal, review = validation_rows[:first_review], validation_rows[first_review:]
    by_mode = {
        mode: review[index :: len(REVIEW_MODES)]
        for index, mode in enumerate(REVIEW_MODES)
    }
    # Only this mode has to pass. The other one is reported, but known to look normal
    # when no altered packet gets through
    gated = by_mode[GATED_REVIEW_MODE]
    validation = validate_detector(
        model, nominal + gated, [False] * len(nominal) + [True] * len(gated)
    )
    validation.update(
        {
            "dataset": DATASET_VERSION,
            "dataset_seed": seed,
            "dataset_sha256": hashlib.sha256(dataset_bytes).hexdigest(),
            "gated_review_mode": GATED_REVIEW_MODE,
            "label": "configured protection mode, not the run outcome",
            "packets_per_training_run": TRAINING_PACKETS,
            "packets_per_validation_run": VALIDATION_PACKETS,
            "review_modes": {
                mode: {
                    "runs": len(rows),
                    "flagged": sum(model.score(row).anomaly for row in rows),
                    "runs_with_an_accepted_altered_packet": sum(
                        row["accepted_mutation_rate"] > 0 for row in rows
                    ),
                }
                for mode, rows in by_mode.items()
            },
            "threshold_selection": "fixed robust-z design threshold",
        }
    )
    if validation["gates"]["passed"] is not True:
        raise RuntimeError(f"OTA validation gates did not pass: {validation}")
    return model.with_validation(validation)


@command
def main() -> None:
    """Train the model, validate it, and save it."""
    parser = argparse.ArgumentParser(
        description=(
            "Train and validate the dependency-free OTA simulation anomaly baseline."
        )
    )
    parser.add_argument(
        "output",
        nargs="?",
        default="artifacts/ota-simulation-anomaly-v2.json",
        help="destination JSON model artifact",
    )
    parser.add_argument("--seed", type=int, default=DATASET_SEED)
    parser.add_argument("--model-version", default="ota-simulation-anomaly-v2")
    parser.add_argument(
        "--workers",
        type=int,
        default=max(1, min(8, (os.cpu_count() or 1) - 1)),
        help="parallel processes; the result is the same for any number",
    )
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be at least 1")
    model = train_validated_model(
        seed=args.seed, model_version=args.model_version, workers=args.workers
    )
    model.save(args.output)
    validation = model.validation
    print(
        f"trained and validated {model.model_version}: "
        f"rows={validation['rows']} recall={validation['recall']:.3f} "
        f"fpr={validation['false_positive_rate']:.3f} saved={args.output}"
    )


if __name__ == "__main__":
    main()
