#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Shared checks for numbers and names that come from outside.

Everything that arrives from outside passes through here first: names, scores, and times.
Two mistakes are easy to make and hard to see. NaN passes most range checks, because every
comparison with it is false. Two names can look the same in a log and still differ. The
functions below refuse both, so that the other modules need not think about it.
"""

import math
import unicodedata
from collections.abc import Mapping
from typing import TypeGuard

MAXIMUM_NAME_LENGTH = 256


def is_number(value: object) -> TypeGuard[float]:
    """True for a finite int or float, but not for bool or an int beyond float range."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def is_name(value: object) -> TypeGuard[str]:
    """True for text that identifies one thing without ambiguity.

    Control characters, surrounding spaces, and decomposed Unicode are refused,
    because they let two different names look the same in a log.
    """
    return (
        isinstance(value, str)
        and 0 < len(value) <= MAXIMUM_NAME_LENGTH
        and value.isprintable()
        and value == value.strip()
        and unicodedata.is_normalized("NFC", value)
    )


def require_name(value: object, label: str) -> str:
    """Return a valid name, or raise an error that says which value is wrong."""
    if not is_name(value):
        raise ValueError(
            f"{label} must be 1-{MAXIMUM_NAME_LENGTH} printable characters "
            "without surrounding spaces"
        )
    return value


def certificate_name(certificate: Mapping | None) -> tuple[str, str]:
    """Return the name and role in a certificate that TLS has already verified.

    ``certificate`` is what ``getpeercert`` returns. Two empty texts match no role.
    """
    subject = [item for part in (certificate or {}).get("subject", ()) for item in part]
    names = [value for key, value in subject if key == "commonName"]
    roles = [value for key, value in subject if key == "organizationalUnitName"]
    if len(names) != 1 or len(roles) != 1 or not is_name(names[0]):
        return "", ""
    return names[0], roles[0]
