#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Read-only agents that verify this repository and its stated purpose.

``security-hub-verify-repo`` and the CI run these agents. Each one checks one promise of this
project: no secrets in the files, no unsafe calls, network code only in two known modules, no
result that can be executed, a model that still works, pinned build steps, and documents
whose links resolve. They read files and run small simulations, and change nothing.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import unquote

from security_hub.agents.analysis.ota_simulation import OtaSimulationAnalysisAgent
from security_hub.files import command
from security_hub.hub.access.policy import AccessContext, AccessOutcome, AccessPolicy
from security_hub.ml.ota_detector import PRETRAINED_MODEL, OtaSimulationDetector
from security_hub.ml.ota_train import simulate
from security_hub.models import AgentPlan, Placement, ServiceRequest


@dataclass(frozen=True)
class Finding:
    """One problem, with the file and line where it was found."""

    agent: str
    path: str
    line: int
    message: str


class Repository:
    """The tracked files of a checkout. Nothing here writes to it."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()
        try:
            names = subprocess.run(
                ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                cwd=self.root, check=True, capture_output=True, text=True,
            ).stdout.split("\0")
        except (OSError, subprocess.CalledProcessError) as error:
            raise ValueError(f"{self.root} is not a readable git checkout") from error
        self.files = sorted({n for n in names if n and (self.root / n).is_file()})
        if "pyproject.toml" not in self.files:
            raise ValueError("run this from the root of the repository")

    def text(self, name: str) -> str:
        """Return the content of a file as text."""
        return (self.root / name).read_text(encoding="utf-8", errors="replace")

    def matching(self, pattern: str) -> list[str]:
        """Return the names of files that match a pattern."""
        return [name for name in self.files if re.search(pattern, name)]


class VerificationAgent(Protocol):
    """An agent that inspects the repository and reports what it finds."""

    name: str

    def inspect(self, repository: Repository) -> Iterator[Finding]:
        """Yield each problem that was found."""
        ...


class SecretScanAgent:
    """Look for credentials with a recognizable format."""

    name = "secret-scan"
    _PATTERNS = {
        "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        "AWS access key": r"\bAKIA[0-9A-Z]{16}\b",
        "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})",
        "Slack token": r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
        "API key": r"\bsk-[A-Za-z0-9_-]{32,}",
    }

    def inspect(self, repository: Repository) -> Iterator[Finding]:
        """Search every text file for the known credential formats."""
        for name in repository.matching(r"^(?!.*\.pdf$)"):
            for number, line in enumerate(repository.text(name).splitlines(), start=1):
                for kind, pattern in self._PATTERNS.items():
                    if re.search(pattern, line):
                        # Never repeat the value itself in a report
                        yield Finding(self.name, name, number, f"possible {kind}")


class CodeSafetyAgent:
    """Check that code cannot run input as code or reach a network."""

    name = "code-safety"
    _UNSAFE_CALLS = {"eval", "exec", "os.system", "os.popen"}
    _UNSAFE_IMPORTS = {"pickle", "marshal", "shelve"}
    _NETWORK_IMPORTS = {
        "aiohttp", "ftplib", "http", "httpx", "paramiko", "requests", "scapy",
        "smtplib", "socket", "socketserver", "telnetlib", "urllib", "urllib3",
    }

    # The only exceptions. Each requires a certificate from every client, and listens on
    # this computer only unless told otherwise
    _NETWORK_MODULES = frozenset({
        "src/security_hub/hub/service.py", "src/security_hub/hub/network_functions/http2.py",
        "src/security_hub/hub/core_network/aaa.py",
    })

    def inspect(self, repository: Repository) -> Iterator[Finding]:
        """Read the syntax tree of each Python file. The code is not executed."""
        for name in repository.matching(r"\.py$"):
            try:
                tree = ast.parse(repository.text(name))
            except SyntaxError as error:
                yield Finding(self.name, name, error.lineno or 0, "does not parse")
                continue
            for node in ast.walk(tree):
                for message in self._problems(node, name):
                    yield Finding(self.name, name, getattr(node, "lineno", 0), message)

    def _problems(self, node: ast.AST, name: str) -> Iterator[str]:
        """Return what is unsafe about one element of the syntax tree."""
        if isinstance(node, ast.Call):
            call = ast.unparse(node.func)
            if call in self._UNSAFE_CALLS:
                yield f"calls {call}"
            if any(
                keyword.arg == "shell"
                and not (
                    isinstance(keyword.value, ast.Constant) and not keyword.value.value
                )
                for keyword in node.keywords
            ):
                yield "runs a command through a shell"
        imported = set()
        if isinstance(node, ast.Import):
            imported = {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            imported = {node.module.split(".")[0]}
            if node.module == "urllib" and {a.name for a in node.names} <= {"parse"}:
                imported = set()
            if node.module == "urllib.parse":
                imported = set()
        for module in sorted(imported & self._UNSAFE_IMPORTS):
            yield f"imports {module}, which can run code from a data file"
        if name.startswith("src/") and name not in self._NETWORK_MODULES:
            for module in sorted(imported & self._NETWORK_IMPORTS):
                yield f"imports {module}, but only the Hub and network function servers may use the network"


class PurposeAgent:
    """Check by running it that the prototype still does what it claims."""

    name = "purpose"
    _HUB = "src/security_hub/hub/access/policy.py"
    _SIMULATION = "src/security_hub/simulation/ota/adapters.py"

    def inspect(self, repository: Repository) -> Iterator[Finding]:
        """Run small examples and check that the safety promises still hold."""
        plan = AgentPlan("check", Placement("host", "reason"), "review")
        request = ServiceRequest("monitoring", "target", {})
        if plan.executable or not plan.human_approval_required or not request.read_only:
            yield Finding(
                self.name, "src/security_hub/models.py", 0,
                "agent output is no longer advisory and read-only by default",
            )
        for name in repository.matching(r"^src/.*\.py$"):
            for node in ast.walk(ast.parse(repository.text(name))):
                if (
                    isinstance(node, ast.keyword)
                    and node.arg == "executable"
                    and not (
                        isinstance(node.value, ast.Constant)
                        and node.value.value is False
                    )
                ):
                    yield Finding(
                        self.name, name, node.value.lineno,
                        "an agent result can become executable",
                    )
        unknown = AccessContext("d", "s", frozenset({"s"}), False, True, 1.0, 0.0, 0.0)
        if AccessPolicy().evaluate(unknown).outcome is not AccessOutcome.DENY:
            yield Finding(self.name, self._HUB, 0, "an unverified device is not denied")
        for mode, must_accept in (
            ("cipher_only", True), ("cipher_nia", False), ("cipher_app_auth", False)
        ):
            accepted = _attack(mode)["metrics"]["accepted_modified_packets"]
            if (accepted > 0) is not must_accept:
                yield Finding(
                    self.name, self._SIMULATION, 0,
                    f"{mode} accepted {accepted} altered packets",
                )
        for name in ("README.md", "DELIVERY.md"):
            if "research" not in repository.text(name) or not re.search(
                r"not\s+a\s+production", repository.text(name)
            ):
                yield Finding(self.name, name, 0, "does not state the prototype limits")


class ModelIntegrityAgent:
    """Check the packaged model file and its behavior on new simulator runs."""

    name = "model-integrity"

    def inspect(self, repository: Repository) -> Iterator[Finding]:
        """Load the packaged model and test it on an attack that works and one that is
        blocked.
        """
        path = "src/security_hub/ml/pretrained/" + PRETRAINED_MODEL.name
        try:
            agent = OtaSimulationAnalysisAgent(
                OtaSimulationDetector.load(repository.root / path)
            )
        except (OSError, KeyError, TypeError, ValueError) as error:
            yield Finding(self.name, path, 0, f"cannot be used: {error}")
            return
        for mode, expected in (("cipher_only", True), ("cipher_nia", False)):
            if agent.analyze(_attack(mode)).anomaly is not expected:
                yield Finding(self.name, path, 0, f"gives the wrong result for {mode}")


class SupplyChainAgent:
    """Check the build, workflow, and container settings."""

    name = "supply-chain"

    def inspect(self, repository: Repository) -> Iterator[Finding]:
        """Check pinned actions, workflow permissions, and the container user."""
        for name in ("SECURITY.md", ".github/dependabot.yml", "LICENSE"):
            if name not in repository.files:
                yield Finding(self.name, name, 0, "is missing")
        if not re.search(r"^dependencies = \[\]$", repository.text("pyproject.toml"), re.M):
            yield Finding(
                self.name, "pyproject.toml", 0, "adds a mandatory runtime dependency"
            )
        for name in repository.matching(r"^\.github/workflows/.*\.ya?ml$"):
            text = repository.text(name)
            if not re.search(r"^permissions:\n  contents: read$", text, re.M):
                yield Finding(self.name, name, 0, "is not read-only by default")
            for number, line in enumerate(text.splitlines(), start=1):
                if re.search(r"pull_request_target|write-all", line):
                    yield Finding(self.name, name, number, "gives untrusted code access")
                if re.search(r"uses: (?!\./)", line) and not re.search(
                    r"@[0-9a-f]{40}\b", line
                ):
                    yield Finding(
                        self.name, name, number, "action is not pinned to a commit"
                    )
        for name in repository.matching(r"(^|/)Dockerfile$"):
            users = re.findall(r"^USER (\S+)", repository.text(name), re.M)
            if not users or users[-1] in {"root", "0"}:
                yield Finding(self.name, name, 0, "container runs as root")


class DocumentationAgent:
    """Check local links and the author line of every code file."""

    name = "documentation"
    _LINK = re.compile(r"\]\(([^()\s]+)\)|(?:href|src)=\"([^\"]+)\"")
    _CODE = r"\.(py|c|sh|yml|yaml)$|(^|/)Dockerfile$|^pyproject\.toml$"

    def inspect(self, repository: Repository) -> Iterator[Finding]:
        """Check author lines and local links."""
        for name in repository.matching(self._CODE):
            if "Rajib Dash" not in "\n".join(repository.text(name).splitlines()[:12]):
                yield Finding(self.name, name, 1, "has no author line")
        for name in repository.matching(r"\.md$"):
            fenced = False
            for number, line in enumerate(repository.text(name).splitlines(), start=1):
                if line.lstrip().startswith("```"):
                    fenced = not fenced
                if fenced:
                    continue
                for first, second in self._LINK.findall(line):
                    link = first or second
                    if re.match(r"[a-z]+:|#", link):
                        continue
                    target = (repository.root / name).parent / unquote(link.split("#")[0])
                    if not target.exists():
                        yield Finding(self.name, name, number, f"broken link: {link}")


AGENTS: tuple[VerificationAgent, ...] = (
    SecretScanAgent(),
    CodeSafetyAgent(),
    PurposeAgent(),
    ModelIntegrityAgent(),
    SupplyChainAgent(),
    DocumentationAgent(),
)


class RepositoryVerificationCoordinator:
    """Run every agent and report. It never changes a file."""

    def __init__(self, agents: tuple[VerificationAgent, ...] = AGENTS) -> None:
        self._agents = agents

    def verify(self, root: str | Path) -> dict[str, object]:
        """Return a report on all agents. One finding is enough to fail."""
        repository = Repository(root)
        results: dict[str, str] = {}
        findings: list[Finding] = []
        for agent in self._agents:
            found = list(agent.inspect(repository))
            findings += found
            results[agent.name] = "failed" if found else "passed"
        return {
            "passed": not findings,
            "files": len(repository.files),
            "agents": results,
            "findings": [asdict(finding) for finding in findings],
            "executable": False,
        }


def _attack(mode: str) -> dict:
    """Simulate a small targeted attack against one kind of protection."""
    return simulate(
        mode=mode, family="checksum_payload", target="acceleration_sign",
        flips=2, packets=60, seed=7,
    )


@command
def main() -> None:
    """Verify a checkout, print the report, and exit with 1 if anything was found."""
    parser = argparse.ArgumentParser(
        description="Verify a repository checkout. Read-only; exits 1 on any finding."
    )
    parser.add_argument("root", nargs="?", default=".")
    args = parser.parse_args()
    report = RepositoryVerificationCoordinator().verify(args.root)
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
