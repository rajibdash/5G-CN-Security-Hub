#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tamper-evident audit log: JSON lines chained with a keyed hash.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path

from security_hub.files import parse_json

FIELDS = ("event", "subject", "target", "outcome", "reason", "policy_version")
_START = "0" * 64


# TODO: N3 - Add protected storage and retention (Q6).
class AuditLog:
    """Append-only log with one writer. Changed or reordered records fail verification.

    A second writer would break the chain, so ``append`` refuses to continue when
    the file has changed since the last record.

    Records removed from the end can only be noticed by comparing ``count`` and
    ``head`` with a copy that is stored somewhere else.
    """

    def __init__(
        self,
        path: str | Path,
        key: bytes,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        _check_key(key)
        self._path = Path(path)
        self._key = key
        self._clock = clock
        self._lock = threading.Lock()
        self.count, self.head = (
            verify_audit_log(self._path, key) if self._path.exists() else (0, _START)
        )
        self._size = self._path.stat().st_size if self._path.exists() else 0

    def append(self, **fields: str) -> dict[str, object]:
        """Record one decision. Only the listed text fields are accepted."""
        if set(fields) != set(FIELDS) or not all(
            isinstance(value, str) for value in fields.values()
        ):
            raise ValueError(f"an audit record needs text for: {', '.join(FIELDS)}")
        with self._lock:
            return self._append(fields)

    def _append(self, fields: dict[str, str]) -> dict[str, object]:
        size = self._path.stat().st_size if self._path.exists() else 0
        if size != self._size:
            raise OSError("the audit log was changed by something else")
        record: dict[str, object] = {
            "sequence": self.count + 1,
            "recorded_at": self._clock().isoformat(),
            **fields,
        }
        record["mac"] = _mac(self._key, self.head, record)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with self._path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record, sort_keys=True) + "\n")
        self._size = self._path.stat().st_size
        self.count, self.head = self.count + 1, str(record["mac"])
        return record


def verify_audit_log(path: str | Path, key: bytes) -> tuple[int, str]:
    """Return the record count and last hash, or raise ValueError at the first fault."""
    count, head = 0, _START
    for record in _verified(path, key):
        count, head = count + 1, str(record["mac"])
    return count, head


def export_siem(path: str | Path, key: bytes, destination: str | Path) -> int:
    """Write a verified log as RFC 5424 syslog lines and return their number.

    Nothing is written if the log fails verification. The operator still has to
    choose the fields and the format that its own SIEM expects (Q6).
    """
    lines = [_syslog(record) for record in _verified(path, key)]
    # Exclusive: never replace an earlier export, or the log itself
    with Path(destination).open("x", encoding="utf-8", newline="\n") as stream:
        stream.writelines(line + "\n" for line in lines)
    return len(lines)


def _syslog(record: dict[str, object]) -> str:
    # Facility 13 (log audit); refusals are warnings, everything else is a notice
    priority = 13 * 8 + (4 if record["outcome"] == "deny" else 5)
    # RFC 5424 allows six decimals at most and Z or a numeric offset
    values = "".join(
        f' {name}="{_escape(str(record[name]))}"' for name in ("sequence", *FIELDS, "mac")
    )
    return (
        f"<{priority}>1 {record['recorded_at']} - security-hub - - "
        f"[audit@32473{values}]"
    )


def _escape(value: str) -> str:
    # One record must stay one line, whatever a name contains
    value = json.dumps(value, ensure_ascii=False)[1:-1].replace('\\"', '"')
    value = value.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return re.sub(r'([\\"\]])', r"\\\1", value)


def _verified(path: str | Path, key: bytes) -> Iterator[dict[str, object]]:
    """Yield each record, or raise ValueError at the first fault."""
    _check_key(key)
    count, head = 0, _START
    with Path(path).open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            try:
                record = parse_json(line)
                mac = record.pop("mac")
                valid = record["sequence"] == count + 1 and hmac.compare_digest(
                    mac, _mac(key, head, record)
                )
            except (AttributeError, KeyError, TypeError, ValueError):
                valid = False
            if not valid:
                raise ValueError(f"audit log fails verification at line {line_number}")
            count, head = count + 1, mac
            yield {**record, "mac": mac}


def _mac(key: bytes, previous: str, record: dict[str, object]) -> str:
    body = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return hmac.new(key, f"{previous}{body}".encode(), hashlib.sha256).hexdigest()


def _check_key(key: bytes) -> None:
    if not isinstance(key, bytes) or len(key) < 16:
        raise ValueError("the audit key must contain at least 16 bytes")
