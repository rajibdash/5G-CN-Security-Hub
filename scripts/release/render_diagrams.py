#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Draw the PlantUML diagrams of the design document as SVG files.

Requires Java, Graphviz, and ``plantuml.jar`` from https://plantuml.com/download. Each SVG
file ends with the SHA-256 of its source, so a test finds a drawing that is out of date.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
from pathlib import Path

DIAGRAMS = Path(__file__).resolve().parents[2] / "docs" / "diagrams"


def fingerprint(source: Path) -> str:
    """Return the line that names the source of a drawing, with the common style."""
    data = source.read_bytes() + (source.parent / "style.iuml").read_bytes()
    return f"<!-- source sha256: {hashlib.sha256(data).hexdigest()} -->"


def main() -> None:
    """Draw every diagram. An error in one of them stops the script."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jar", type=Path, help="path of plantuml.jar")
    parser.add_argument("--java", default=shutil.which("java") or "java")
    options = parser.parse_args()
    sources = sorted(DIAGRAMS.glob("*.puml"))
    subprocess.run([
        options.java, "-Djava.awt.headless=true", "-jar", str(options.jar.resolve()), "-tsvg",
        "-nometadata", "-failfast2", "-nbthread", "auto", *map(str, sources),
    ], check=True)
    for source in sources:
        drawing = source.with_suffix(".svg")
        text = drawing.read_text("utf-8").rstrip()
        drawing.write_text(f"{text}\n{fingerprint(source)}\n", "utf-8")
    print(f"drew {len(sources)} diagrams in {DIAGRAMS}")


if __name__ == "__main__":
    main()
