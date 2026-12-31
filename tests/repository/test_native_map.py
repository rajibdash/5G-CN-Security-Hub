#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Check the list that says which C++ file does the work of which Python file.
"""

import re
from pathlib import Path
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / "native/README.md"
TEXT = README.read_text(encoding="utf-8")
SOURCES = {path.name for folder in ("include/sba", "src") for path in (ROOT / "native" / folder).iterdir()}
PACKAGE = ROOT / "src/security_hub"


def rows(title: str) -> list[list[str]]:
    """Return the cells of the table under a heading."""
    part = TEXT.partition(f"## {title}\n")[2].partition("\n## ")[0]
    lines = [line for line in part.splitlines() if line.startswith("|")][2:]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines]


def constant(path: str, name: str) -> str:
    """Return the text of a constant in a source file."""
    text = (ROOT / path).read_text(encoding="utf-8")
    match = re.search(rf'\b{name}\b[^"\n]*=[^"\n]*"([^"]*)"', text)
    assert match, f"{name} is not in {path}"
    return match[1]


class NativeMapTests(TestCase):
    def test_every_cpp_file_is_described(self) -> None:
        listed = set(re.findall(r"`(\w+\.[ch]pp)`", TEXT.partition("## Parts")[2]))
        self.assertEqual(listed & SOURCES, SOURCES)
        self.assertEqual(listed - SOURCES, set())

    def test_every_python_file_has_its_place(self) -> None:
        """A new file of the Hub needs a decision: in C++ too, or in Python only and why."""
        found = {path.relative_to(PACKAGE).as_posix() for folder in ("hub", "agents")
                 for path in (PACKAGE / folder).rglob("*.py") if path.name != "__init__.py"}
        named = re.findall(r"`((?:hub|agents)/[\w/]+\.py)`", TEXT.partition("## Python and C++")[2])
        self.assertEqual(sorted(named), sorted(found))

    def test_the_named_cpp_files_exist(self) -> None:
        for python, cpp, *_ in rows("Python and C++"):
            for name in re.findall(r"`([\w.]+)`", cpp):
                with self.subTest(python=python):
                    self.assertIn(name, SOURCES)

    def test_both_versions_use_the_same_names(self) -> None:
        """A different purpose would refuse every seal, and a different version hides a change."""
        for (python, name), (cpp, other) in {
            ("src/security_hub/hub/ai_domain/requests.py", "_PURPOSE"):
                ("native/src/agents.cpp", "kRequestPurpose"),
            ("src/security_hub/agents/identity/grants.py", "_PURPOSE"): ("native/src/agents.cpp", "kGrantPurpose"),
            ("src/security_hub/hub/ai_domain/gate.py", "_VERSION"): ("native/src/gate.cpp", "kGateVersion"),
            ("src/security_hub/hub/device/on_device.py", "_VERSION"): ("native/src/gate.cpp", "kPsVersion"),
            ("src/security_hub/hub/ai_domain/gate.py", "AUDIENCE"): ("native/src/gate.cpp", "kGateAudience"),
            ("src/security_hub/hub/device/on_device.py", "AUDIENCE"): ("native/src/gate.cpp", "kPsAudience"),
        }.items():
            with self.subTest(python=python, name=name):
                self.assertEqual(constant(python, name), constant(cpp, other))
        reasons = re.compile(r'"([a-z]+(?:_[a-z]+)+)"')
        gate = (ROOT / "native/src/gate.cpp").read_text(encoding="utf-8")
        gate += (ROOT / "native/src/agents.cpp").read_text(encoding="utf-8")
        python_text = "".join((PACKAGE / name).read_text(encoding="utf-8") for name in (
            "hub/ai_domain/gate.py", "hub/device/on_device.py", "agents/identity/governance.py", "agents/identity/guardrails.py"))
        refused = {name for name in reasons.findall(python_text)
                   if re.search(rf'(?:_Refused\(|return |reason = |, )"{name}"', python_text)}
        for name in ("target_is_another_device", "limit_of_the_host", "too_many_reviews", "budget_used_up"):
            self.assertIn(name, refused)  # So that the pattern finds reasons at all
        self.assertEqual({name for name in refused if f'"{name}"' not in gate} - PYTHON_ONLY, set())


# Words that look like a reason but are a field, an event, or part of another check
PYTHON_ONLY = {
    "identity_not_verified",  # In C++, a name exists only after its signature was checked
    "output_can_be_executed",  # The core returns data, never a plan with such a field
    "human_approval_required",  # A field of an action, not a reason
    "agent_approved", "code_not_text", "agent_not_approved", "agent_code_changed", "sockets_locked",  # On the device
}
