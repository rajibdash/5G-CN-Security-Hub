#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Keep documentation links, indexes, and the packaged files consistent.
"""

import re
import subprocess
from pathlib import Path
from unittest import TestCase
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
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

    def test_every_open_item_has_a_todo_in_source_and_tests(self) -> None:
        status = (ROOT / "docs" / "status.md").read_text(encoding="utf-8")
        unfinished = status.split("## Partially done")[1].split("## Needs more")[0]
        open_items = set(re.findall(r"^\| ([PN]\d+) \|", unfinished, re.M))
        self.assertTrue(open_items)
        for folder in ("src", "tests"):
            code = "".join(
                path.read_text(encoding="utf-8") for path in (ROOT / folder).rglob("*.py")
            )
            with self.subTest(folder=folder):
                self.assertEqual(set(re.findall(r"# TODO: (\w+) - ", code)), open_items)
