#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Show failed tests on the page of a CI run, where everyone can read them.

    python scripts/show_failures.py tests.log

The log of a CI run needs a GitHub account, but its annotations do not. This program turns the
output of ``unittest`` into one annotation for each failed test, with the end of its traceback.
It only reports: the step that runs the tests is the one that fails.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

LIMIT = 10  # GitHub shows no more errors than this from one step
LONGEST = 3000  # Characters of one traceback. The end says what went wrong


def annotation(title: str, text: str) -> str:
    """Return the line that GitHub reads as an error. Nothing in it can start another one."""
    for old, new in (("%", "%25"), ("\r", "%0D"), ("\n", "%0A")):
        title, text = title.replace(old, new), text.replace(old, new)
    title = title.replace(":", "%3A").replace(",", "%2C")
    return f"::error title={title}::{text}"


def failures(log: str) -> list[str]:
    """Return an annotation for each failed test, or for the end of a log that names none."""
    blocks = re.split(r"^={70}\n(?=(?:FAIL|ERROR): )", log, flags=re.MULTILINE)[1:]
    if not blocks:
        return [annotation("The tests stopped", log.strip()[-LONGEST:] or "The log is empty")]
    # The summary of the whole run follows the last traceback
    blocks[-1] = re.split(r"^-{70}\nRan \d+ test", blocks[-1], flags=re.MULTILINE)[0]
    shown = blocks if len(blocks) <= LIMIT else blocks[:LIMIT - 1]
    lines = []
    for block in shown:
        title, _, rest = block.partition("\n")
        lines.append(annotation(title, rest.strip("-\n ")[-LONGEST:]))
    if len(blocks) > len(shown):
        lines.append(annotation("More failures", f"{len(blocks) - len(shown)} more are in the log"))
    return lines


def main() -> int:
    """Read the log named on the command line."""
    if len(sys.argv) != 2:
        print("usage: show_failures.py LOG", file=sys.stderr)
        return 2
    print("\n".join(failures(Path(sys.argv[1]).read_text("utf-8", "replace"))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
