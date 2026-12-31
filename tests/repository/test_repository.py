#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests that the verification agents pass here and find planted faults.
"""

import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from unittest import TestCase

from security_hub.agents.repository import (
    CodeSafetyAgent,
    DocumentationAgent,
    ModelIntegrityAgent,
    PurposeAgent,
    Repository,
    RepositoryVerificationCoordinator,
    SecretScanAgent,
    SupplyChainAgent,
)

ROOT = Path(__file__).resolve().parents[2]


class RepositoryTests(TestCase):
    def test_this_repository_passes(self) -> None:
        if not (ROOT / ".git").exists():
            self.skipTest("requires a git checkout")
        report: dict[str, Any] = RepositoryVerificationCoordinator().verify(ROOT)
        self.assertEqual(report["findings"], [])
        self.assertEqual(set(report["agents"].values()), {"passed"})
        self.assertFalse(report["executable"])

    def inspect(self, agent, files: dict[str, str]) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            try:
                subprocess.run(["git", "init", "-q", directory], check=True)
            except (OSError, subprocess.CalledProcessError):
                self.skipTest("requires git")
            for name, text in {"pyproject.toml": "dependencies = []\n", **files}.items():
                path = Path(directory) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            return [
                f"{finding.path}:{finding.line}"
                for finding in agent.inspect(Repository(directory))
            ]

    def test_planted_faults_are_found(self) -> None:
        # Built from parts, so that this file does not look like a leaked secret
        secret = "AKIA" + "A" * 16
        action = "uses: actions/checkout@"
        read_only = "permissions:\n  contents: read\n"
        workflow = ".github/workflows/w.yml"
        for agent, name, text, line in (
            (SecretScanAgent(), "a.txt", f"x\nkey={secret}\n", 2),
            (CodeSafetyAgent(), "scripts/a.py", "eval('1')\n", 1),
            (CodeSafetyAgent(), "scripts/a.py", "import subprocess as s\ns.run('x', shell=True)\n", 2),
            (CodeSafetyAgent(), "scripts/a.py", "import pickle\n", 1),
            (CodeSafetyAgent(), "scripts/a.py", "def (\n", 1),
            (CodeSafetyAgent(), "src/a.py", "import socket\n", 1),
            (CodeSafetyAgent(), "src/security_hub/hub/network_functions/sba_service.py", "import socket\n", 1),
            (CodeSafetyAgent(), "src/a.py", "from urllib.request import urlopen\n", 1),
            (PurposeAgent(), "src/a.py", "f(\n  executable=True)\n", 2),
            (SupplyChainAgent(), workflow, "on: push\n", 0),
            (SupplyChainAgent(), workflow, f"{read_only}{action}v4\n", 3),
            (SupplyChainAgent(), "Dockerfile", "FROM x\nUSER a\nUSER root\n", 0),
            (DocumentationAgent(), "a.py", "x = 1\n", 1),
            (DocumentationAgent(), "a.md", "text\n[x](missing.md)\n", 2),
        ):
            with self.subTest(agent=agent.name, text=text):
                files = {"README.md": "research, not a production", name: text}
                files["DELIVERY.md"] = files["README.md"]
                self.assertIn(f"{name}:{line}", self.inspect(agent, files))

    def test_safe_code_is_not_reported(self) -> None:
        text = (
            "# Author: Rajib Dash\nfrom urllib.parse import unquote\n"
            "import subprocess\nsubprocess.run(['x'], shell=False)\n"
        )
        self.assertEqual(self.inspect(CodeSafetyAgent(), {"src/a.py": text}), [])
        for name in ("service", "network_functions/http2"):
            files = {f"src/security_hub/hub/{name}.py": "import socket\n"}
            self.assertEqual(self.inspect(CodeSafetyAgent(), files), [])
        self.assertEqual(
            self.inspect(DocumentationAgent(), {"a.md": "```\n[x](no.md)\n```\n"}),
            ["pyproject.toml:1"],
        )

    def test_a_missing_model_is_reported(self) -> None:
        self.assertEqual(len(self.inspect(ModelIntegrityAgent(), {})), 1)

    def test_a_folder_without_git_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "not a readable git checkout"):
                Repository(directory)

    def test_every_test_file_can_be_found_from_its_folder(self) -> None:
        # ``discover -s tests`` makes ``tests`` the top. ``from ..hub`` would leave it, and fail
        for path in sorted((ROOT / "tests").glob("*/*.py")):
            with self.subTest(path.name):
                self.assertIsNone(re.search(r"^\s*from \.\.", path.read_text("utf-8"), re.M))
