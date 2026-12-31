#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Run the main simulation scenarios and write docs/evidence/results.md.
"""

from __future__ import annotations

import os
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from security_hub.ml.ota_train import simulate  # noqa: E402
from security_hub.simulation.ota.outcomes import build_hash, wilson_interval  # noqa: E402

RUNS = 5
PACKETS = 5_000
MODES = {
    "cipher_only": "Encryption only",
    "cipher_shuffle": "Encryption and bit shuffling",
    "cipher_nia": "Encryption and integrity protection",
    "cipher_app_auth": "Encryption and application authentication",
}
ATTACKS = {
    "Checksum and payload": ("checksum_payload", "acceleration_exponent_lsb"),
    "Two payload fields": ("payload_payload", "position_velocity_fraction_msb"),
    "Random bits": ("random_bits", None),
}


def run(case: tuple[str, str, int]) -> int:
    """Simulate one case and return how many altered packets were accepted."""
    mode, attack, index = case
    family, target = ATTACKS[attack]
    metrics = simulate(
        mode=mode, family=family, target=target, flips=2, packets=PACKETS,
        seed=1_000 * (index + 1) + 100 * list(ATTACKS).index(attack),
    )["metrics"]
    if not all(metrics["publication_gates"].values()):
        raise RuntimeError(f"{case} does not meet the publication gates")
    return metrics["accepted_modified_packets"]


def main() -> None:
    """Run every case and write the results page."""
    cases = [(m, a, i) for a in ATTACKS for m in MODES for i in range(RUNS)]
    with ProcessPoolExecutor(max(1, min(8, (os.cpu_count() or 1) - 1))) as pool:
        accepted = dict(zip(cases, pool.map(run, cases)))
    total = RUNS * PACKETS
    lines = [
        '<h1 align="center">Simulation results</h1>',
        "",
        f"Each row covers {RUNS} independent runs of {PACKETS:,} packets. Every packet had "
        "two bits flipped after encryption. The tables show how many altered packets the "
        "receiver still accepted as valid.",
        "",
        "These are packet-model results on synthetic data. They do not describe a radio "
        "link, a real 5G stack, or an operator's network.",
        "",
    ]
    for attack in ATTACKS:
        lines += [
            f"## {attack}",
            "",
            "| Protection | Accepted | Rate | 95% interval | Lowest and highest run |",
            "| --- | --- | --- | --- | --- |",
        ]
        for mode, label in MODES.items():
            counts = [accepted[mode, attack, index] for index in range(RUNS)]
            hits = sum(counts)
            low, high = wilson_interval(hits, total)
            lines.append(
                f"| {label} | {hits:,} of {total:,} | {hits / total:.2%} | "
                f"{low:.3%} to {high:.3%} | {min(counts):,} and {max(counts):,} |"
            )
        lines.append("")
    lines += [
        "## What the results show",
        "",
        "- **Encryption alone does not detect changes.** An attacker who flips matching "
        "bits gets about half of the altered packets accepted.",
        "- **Shuffling helps but does not replace integrity protection.** Some altered "
        "packets still get through.",
        "- **Integrity protection rejected every altered packet** in these runs. That is "
        "not proof that a forgery is impossible.",
        "- **Application authentication protects the data, not the packet headers.** Random "
        "flips that cancel out inside the header can pass while the data stays correct.",
        "",
        "## Reproduce",
        "",
        "```sh",
        "python scripts/data/run_evidence.py",
        "```",
        "",
        "The seeds are fixed, so the tables come out the same. Code version (`build_hash`): "
        f"`{build_hash()[:16]}`.",
        "",
    ]
    (ROOT / "docs/evidence/results.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines[6:-10]))


if __name__ == "__main__":
    main()
