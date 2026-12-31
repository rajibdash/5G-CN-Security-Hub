#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Shared JSON loading and error reporting for the command-line tools.

The configuration, the models, and all messages between hosts are JSON, and this is the one
place that reads it strictly. ``command`` wraps the ``main`` function of each command-line
tool, so that an operator sees one clear line instead of a traceback.
"""

from __future__ import annotations

import functools
import json
import math
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any


def parse_json(text: str) -> Any:
    """Parse JSON, reporting any malformed input as ValueError.

    A repeated key is refused: programs differ in which value they keep, so a
    reviewer and this code could read the same file differently. ``NaN`` and ``Infinity``
    are refused, because they are not JSON, although Python would accept them. So are
    numbers that are too large, which Python would turn into ``Infinity``.
    """
    try:
        return json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_no_number,
                          parse_float=_finite)
    except RecursionError:
        raise ValueError("JSON is nested too deeply") from None


def _no_number(name: str) -> None:
    """Refuse a word that Python would read as a number."""
    raise ValueError(f"{name} is not JSON")


def _finite(text: str) -> float:
    """Read a number that is not too large."""
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("a number is too large")
    return value


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build a JSON object and refuse one that repeats a key."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("a JSON object repeats a key")
    return result


def read_json_object(path: str | Path) -> dict:
    """Load a file that must contain one JSON object."""
    try:
        value = parse_json(Path(path).read_text(encoding="utf-8"))
    except ValueError as error:
        raise ValueError(f"{path}: {error}") from error
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return value


def command(main: Callable[[], None]) -> Callable[[], None]:
    """Report bad input as one line and exit status 2, without a traceback."""

    @functools.wraps(main)
    def wrapper() -> None:
        try:
            main()
            sys.stdout.flush()
        except BrokenPipeError:
            # The reader, such as ``head``, has stopped; that is not an error here
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except KeyboardInterrupt:
            print("error: interrupted", file=sys.stderr)
            raise SystemExit(130) from None
        except (OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)
            raise SystemExit(2) from error

    return wrapper
