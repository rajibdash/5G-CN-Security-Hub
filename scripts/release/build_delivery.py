"""
Author: Rajib Dash
Description: Build the customer delivery ZIP from the repository checkout.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "dist" / "security-hub-delivery.zip"
CONTENTS = (
    "README.md",
    "CHANGELOG.md",
    "DELIVERY.md",
    "LICENSE",
    "SECURITY.md",
    "bpf",
    "deploy",
    "docs",
    "examples",
    "native",
    "external-models",
)
SOURCES = (
    "README.md",
    "CHANGELOG.md",
    "DELIVERY.md",
    "LICENSE",
    "MANIFEST.in",
    "SECURITY.md",
    "pyproject.toml",
    "bpf",
    "docs/guides/pypi.md",
    "examples",
    "native",
    "external-models/handover_keys.pv",
    "src",
    "tests",
)


def build_info(version: str) -> str:
    """Record what was built, including whether it had uncommitted changes."""

    def git(*arguments: str) -> str | None:
        try:
            return subprocess.run(
                ["git", *arguments], cwd=ROOT, check=True, capture_output=True, text=True
            ).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return None

    status = git("status", "--porcelain")
    info = {
        "version": version,
        "source_commit": git("rev-parse", "HEAD"),
        "uncommitted_changes": None if status is None else bool(status),
    }
    return json.dumps(info, indent=2) + "\n"


def tracked_files(*paths: str) -> list[str]:
    """List files known to git, so that local leftovers are never packaged."""
    names = subprocess.run(
        ["git", "ls-files", "-z", "--", *paths],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout
    return [name for name in names.split("\0") if name]


def main() -> None:
    """Build the packages and put them in a ZIP with documents and checksums."""
    with tempfile.TemporaryDirectory() as temporary:
        # Build from a clean copy: files in the checkout stay as they are.
        source = Path(temporary) / "source"
        for name in tracked_files(*SOURCES):
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        packages = Path(temporary) / "packages"
        subprocess.run(
            [sys.executable, "-m", "build", "--outdir", str(packages), str(source)],
            check=True,
        )
        files = {
            f"packages/{path.name}": path
            for path in packages.iterdir()
            if path.is_file()
        }
        wheel = next(packages.glob("*.whl"))
        info = Path(temporary) / "BUILD_INFO.json"
        info.write_text(build_info(wheel.name.split("-")[1]), encoding="utf-8")
        files[info.name] = info
        for name in tracked_files(*CONTENTS):
            files[name] = ROOT / name

        checksums = "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n"
            for name, path in sorted(files.items())
        )
        OUTPUT.parent.mkdir(parents=True, exist_ok=True)
        with ZipFile(OUTPUT, "w", compression=ZIP_DEFLATED) as archive:
            for name, path in sorted(files.items()):
                archive.write(path, name)
            archive.writestr("SHA256SUMS", checksums)
    print(f"Created {OUTPUT}")


if __name__ == "__main__":
    main()
