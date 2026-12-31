#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Keep documentation links, indexes, and the packaged files consistent.
"""

import ast
import importlib.util
import re
import subprocess
from pathlib import Path
from unittest import TestCase
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[2]
LINK = re.compile(r"\]\(([^()\s]+)\)|(?:href|src)=\"([^\"]+)\"")


def local_links(page: Path) -> set[Path]:
    text = re.sub(r"^```.*?^```", "", page.read_text(encoding="utf-8"), flags=re.S | re.M)
    links = {first or second for first, second in LINK.findall(text)}
    return {
        (page.parent / unquote(link.split("#")[0])).resolve()
        for link in links
        if not re.match(r"[a-z]+:|#", link)
    }


class DocumentationTests(TestCase):
    def setUp(self) -> None:
        if not (ROOT / "references").is_dir():
            self.skipTest("requires a repository checkout")

    def test_local_links_resolve(self) -> None:
        pages = [*ROOT.glob("*.md"), *ROOT.glob("docs/**/*.md"), *ROOT.glob("references/*.md")]
        broken = [
            f"{page.relative_to(ROOT)} -> {target}"
            for page in pages
            for target in local_links(page)
            if not target.exists()
        ]
        self.assertEqual(broken, [])

    def test_the_pypi_page_has_only_full_links(self) -> None:
        """PyPI shows this page outside the repository, where relative links break."""
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        page = ROOT / re.findall(r'^readme = "(.+)"$', project, re.MULTILINE)[0]
        self.assertEqual(local_links(page), set())
        self.assertIn("pip install security-hub-ai", page.read_text(encoding="utf-8"))

    def test_indexes_list_every_document(self) -> None:
        for folder, pattern in (("docs", "**/*.md"), ("references", "**/*.pdf")):
            index = ROOT / folder / "README.md"
            expected = {path.resolve() for path in (ROOT / folder).glob(pattern)} - {index}
            self.assertEqual(expected - local_links(index), set())

    def test_reference_names_are_consistent(self) -> None:
        names = [path.name for path in (ROOT / "references").glob("**/*.pdf")]
        self.assertEqual(
            [name for name in names if not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.pdf", name)], []
        )

    def test_shipped_files_are_not_ignored(self) -> None:
        files = [str(path) for path in (ROOT / "src").rglob("*.json")]
        self.assertTrue(files)
        try:
            result = subprocess.run(
                ["git", "check-ignore", "--no-index", *files], cwd=ROOT, capture_output=True
            )
        except OSError:
            self.skipTest("requires git")
        if result.returncode == 128:
            self.skipTest("requires a git checkout")
        self.assertEqual(result.stdout, b"")

    def test_every_function_and_class_is_explained(self) -> None:
        """Special methods and the bodies of protocols speak for themselves."""
        missing = []
        for path in sorted(p for f in ("src", "scripts", "bpf") for p in (ROOT / f).rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                for item in node.body if isinstance(node, (ast.Module, ast.ClassDef)) else []:
                    if (
                        isinstance(item, (ast.FunctionDef, ast.ClassDef))
                        and not item.name.startswith("__")
                        and "Protocol" not in map(ast.unparse, getattr(node, "bases", []))
                        and not ast.get_docstring(item)
                    ):
                        missing.append(f"{path.relative_to(ROOT)}:{item.lineno} {item.name}")
        self.assertEqual(missing, [])

    def test_every_source_file_says_what_it_is_for(self) -> None:
        """One line names a file. A reader also needs its purpose and its place."""
        short = [
            str(path.relative_to(ROOT)) for path in sorted((ROOT / "src").rglob("*.py"))
            if "\n\n" not in (ast.get_docstring(ast.parse(path.read_text("utf-8"))) or "")
        ]
        self.assertEqual(short, [])

    def test_the_tests_named_in_documents_exist(self) -> None:
        files = list((ROOT / "tests").rglob("*.py")) + list((ROOT / "bpf").glob("*.py"))
        known = {path.stem for path in files}
        for path in files:
            known |= set(re.findall(r"def (test_\w+)", path.read_text(encoding="utf-8")))
        for path in sorted((ROOT / "docs").rglob("*.md")):
            named = set(re.findall(r"`(test_\w+)`", path.read_text(encoding="utf-8")))
            with self.subTest(document=path.name):
                self.assertEqual(named - known, set())

    def test_the_version_is_the_same_everywhere(self) -> None:
        if not (ROOT / "scripts").is_dir():
            self.skipTest("the source archive has no release files")
        path = ROOT / "scripts/release/release_notes.py"
        spec = importlib.util.spec_from_file_location("release_notes", path)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        version = re.findall(r'^version = "(.+)"$', project, re.MULTILINE)[0]
        for name in ("README.md", "deploy/Dockerfile", "docs/guides/deployment.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            found = re.findall(r"security-hub:(\d+\.\d+\.\d+)|/v(\d+\.\d+\.\d+)/", text)
            self.assertEqual({a or b for a, b in found}, {version}, name)
        with self.assertRaises(SystemExit):
            module.release_notes("v9.9.9", project, changelog)
        dated = re.sub(r"\(not released yet\)", "(2026-01-01)", changelog)
        notes = module.release_notes(f"v{version}", project, dated)
        self.assertNotRegex(notes, r"\]\((?!https?:)")

    def test_every_open_item_has_a_todo_in_source_and_tests(self) -> None:
        status = (ROOT / "docs/project/status.md").read_text(encoding="utf-8")
        unfinished = status.split("## Partially done")[1].split("## Needs more")[0]
        open_items = set(re.findall(r"^\| ([PN]\d+) \|", unfinished, re.M))
        self.assertTrue(open_items)
        for folder in ("src", "tests"):
            code = "".join(
                path.read_text(encoding="utf-8") for path in (ROOT / folder).rglob("*.py")
            )
            with self.subTest(folder=folder):
                self.assertEqual(set(re.findall(r"# TODO: (\w+) - ", code)), open_items)
