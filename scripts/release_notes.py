#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Check a version tag and print its release notes from CHANGELOG.md.
"""

import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/rajibdash/Security-Hub-framework-design-for-5G-CN"


def release_notes(tag: str, project: str, changelog: str) -> str:
    """Return the notes for a tag, or stop if the tag, package, and changelog differ."""
    version = re.search(r'^version = "([^"]+)"$', project, re.MULTILINE)[1]
    if tag != f"v{version}":
        raise SystemExit(f"tag {tag} does not match the package version {version}")
    section = re.search(
        rf"^## {re.escape(version)} \((\d{{4}}-\d\d-\d\d)\)\n(.*?)(?=^## |\Z)",
        changelog,
        re.MULTILINE | re.DOTALL,
    )
    if section is None:
        raise SystemExit(f"CHANGELOG.md has no dated section for {version}")
    # Links in the file are relative; on the release page they need a full address
    notes = re.sub(
        r"\]\((?![a-z]+:|#)([^)]+)\)", rf"]({REPOSITORY}/blob/{tag}/\1)", section[2]
    )
    return f"""> Research prototype. Do not use it to protect a live network.

**Install:** `python -m pip install security_hub_ai-{version}-py3-none-any.whl`
**Container:** `docker run --rm --network none ghcr.io/rajibdash/security-hub:{version}`

{notes.strip()}
"""


def main() -> None:
    """Read the project files and print the notes for one tag."""
    parser = argparse.ArgumentParser(description="Print the release notes of a tag.")
    parser.add_argument("tag", help="for example v0.2.0")
    tag = parser.parse_args().tag
    print(
        release_notes(
            tag,
            (ROOT / "pyproject.toml").read_text(encoding="utf-8"),
            (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
        )
    )


if __name__ == "__main__":
    main()
