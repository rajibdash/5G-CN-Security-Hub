#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the shared checks of numbers, names, and JSON.
"""

import math
from datetime import datetime, timezone
from typing import Any
from unittest import TestCase

from security_hub.checks import is_name, is_number
from security_hub.files import parse_json
from security_hub.models import (
    ComputeClass,
    DeadlineClass,
    Intent,
    IntentScope,
    NetworkEvent,
    Principal,
)


class CheckTests(TestCase):
    def test_numbers(self) -> None:
        for value in (0, -1, 2.5, 10**300, 5e-324):
            self.assertTrue(is_number(value), value)
        for value in (True, None, "1", math.nan, math.inf, 10**400, 1j, [1]):
            self.assertFalse(is_number(value))

    def test_names(self) -> None:
        for value in ("a", "gNB-SE-001", "caf\u00e9", "a b", "x" * 256):
            self.assertTrue(is_name(value), value)
        for value in (
            "", " ", " a", "a ", "a\n", "a\x00b", "\x1b[2J", "e\u0301", "\u202ea",
            "x" * 257, None, 5, b"a", ["a"],
        ):
            self.assertFalse(is_name(value), value)

    def test_ambiguous_json_is_refused(self) -> None:
        self.assertEqual(parse_json('{"a": {"b": 1}, "c": {"b": 2}}')["c"]["b"], 2)
        for text in ('{"a": 1, "a": 2}', '[{"x": {"b": 1, "b": 1}}]', "[" * 100_000):
            with self.subTest(text=text[:20]), self.assertRaises(ValueError):
                parse_json(text)

    def test_models_refuse_wrong_types(self) -> None:
        now = datetime.now(timezone.utc)
        names = frozenset({"a"})
        event, principal, intent = list[Any]([NetworkEvent, Principal, Intent])
        for build in (
            lambda: event("e", now, "n", {"m": 10**400}),
            lambda: event("e", now, "n", {5: 1.0}),
            lambda: event("e", now.replace(tzinfo=None), "n", {"m": 1.0}),
            lambda: event(None, now, "n", {"m": 1.0}),
            lambda: principal("p", "i", frozenset({5}), names),
            lambda: principal("p", "i", "read", names),
            lambda: intent(
                None, "c", IntentScope.LOCAL_NF, DeadlineClass.SHORT, True,
                ComputeClass.SUFFICIENT, "t",
            ),
        ):
            with self.assertRaises(ValueError):
                build()
