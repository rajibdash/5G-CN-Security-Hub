#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for 128-NEA2 and 128-NIA2 in the packet model (clearance extra).
"""

import json
import unittest
from pathlib import Path
from typing import Any

try:
    from security_hub.simulation.ota.nr_aes import NrAesAdapter, nea2, nia2
except ModuleNotFoundError as error:
    if error.name != "cryptography":
        raise
    raise unittest.SkipTest("requires the optional clearance extra") from error

from security_hub.simulation.ota.adapters import PacketModelAdapter
from security_hub.simulation.ota.cli import demo_context
from security_hub.simulation.ota.config import ScenarioConfig
from security_hub.simulation.ota.packets import build_packet
from security_hub.simulation.ota.runner import ExperimentRunner

ROOT = Path(__file__).resolve().parents[2]
KEY = bytes.fromhex("d3c5d592327fb11c4035c6680af8c6d1")


def scenario(mode: str) -> ScenarioConfig:
    settings = json.loads((ROOT / "examples/data/ota_packet_scenario.json").read_text())
    settings["protection"]["mode"] = mode
    return ScenarioConfig.from_mapping(settings)


class NrAesTests(unittest.TestCase):
    def test_published_vectors(self) -> None:
        """TS 33.401 Annex C.1 and C.2, which TS 33.501 Annex D.4 uses for 5G."""
        plain = bytes.fromhex(
            "981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0"
        )
        expected = bytes.fromhex(
            "e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e78"
        )
        result = nea2(KEY, 0x398A59B4, 0x15, 1, plain)
        # The vector is 253 bits long, so the last three bits do not count
        self.assertEqual(result[:-1] + bytes([result[-1] & 0xF8]), expected)
        self.assertEqual(
            nia2(KEY, 0x398A59B4, 0x1A, 1, bytes.fromhex("484583d5afe082ae")).hex(),
            "b93787e6",
        )

    def test_every_parameter_matters(self) -> None:
        usual: list[Any] = [KEY, 5, 1, 0, b"data"]
        for function in (nea2, nia2):
            results = {function(*usual)}
            for index, value in ((0, bytes(16)), (1, 6), (2, 2), (3, 1)):
                changed = list(usual)
                changed[index] = value
                results.add(function(*changed))
            self.assertEqual(len(results), 5)
            for wrong in ((KEY, -1, 0, 0), (KEY, 1 << 32, 0, 0), (KEY, 0, 32, 0),
                          (KEY, 0, 0, 2), (KEY[:15], 0, 0, 0)):
                with self.subTest(wrong=wrong[1:]), self.assertRaises(ValueError):
                    function(*wrong, b"data")

    def test_real_algorithms_give_the_same_outcome_as_the_stand_ins(self) -> None:
        """Bit flips work on any stream cipher, and any good MAC stops them."""
        for mode in ("cipher_only", "cipher_nia", "cipher_shuffle", "cipher_app_auth"):
            config, metrics = scenario(mode), []
            for adapter in (PacketModelAdapter(), NrAesAdapter()):
                report = ExperimentRunner(adapter).run(
                    config, demo_context("lab-context-01"), enforce_pacing=False
                )
                metrics.append(report.metrics)
            with self.subTest(mode=mode):
                self.assertEqual(metrics[0], metrics[1])
        self.assertEqual(metrics[1]["accepted_modified_packets"], 0)

    def test_every_single_bit_flip_is_caught_with_integrity(self) -> None:
        adapter = NrAesAdapter()
        adapter.validate_capabilities(scenario("cipher_nia"))
        adapter.reset_session(demo_context("lab-context-01"))
        header = (7).to_bytes(3, "big")
        body = adapter._seal(header, build_packet())
        self.assertEqual(adapter._open(header, body), build_packet())
        for bit in range(len(body) * 8):  # The data and the encrypted MAC-I
            flipped = bytearray(body)
            flipped[bit // 8] ^= 0x80 >> bit % 8
            self.assertIsNone(adapter._open(header, bytes(flipped)))
        self.assertIsNone(adapter._open((8).to_bytes(3, "big"), body))
