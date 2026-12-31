#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Check the BibTeX entries in the documents: their form, their keys, and whether any is missing.
"""

import re
from pathlib import Path
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[2]
PAGES = "README.md", "docs/citations.md"
ENTRY = re.compile(r"^@(\w+)\{([a-zA-Z][\w.-]*),\n(.*?)^\}$", re.S | re.M)
FIELD = re.compile(r"^  (\w+) +?= (\{.*\}|[a-z]{3}),?$")
NEEDED = {
    "article": {"author", "title", "journal", "year"},
    "inproceedings": {"author", "title", "booktitle", "year"},
    "incollection": {"author", "title", "booktitle", "year"},
    "techreport": {"author", "title", "institution", "number", "year"},
    "misc": {"author", "title"},
}


class CitationTests(TestCase):
    def setUp(self) -> None:
        if not (ROOT / "docs/citations.md").is_file():
            self.skipTest("requires a repository checkout")
        self.blocks = [
            block for page in PAGES for block in re.findall(
                r"^```bibtex\n(.*?)^```$", (ROOT / page).read_text(encoding="utf-8"), re.S | re.M)
        ]
        self.entries = [entry for block in self.blocks for entry in ENTRY.findall(block)]

    def test_every_entry_has_the_right_form(self) -> None:
        self.assertEqual(sum(block.count("@") for block in self.blocks), len(self.entries))
        for kind, key, body in self.entries:
            with self.subTest(entry=key):
                self.assertEqual(body.count("{"), body.count("}"))
                lines = body.splitlines()
                fields = [FIELD.match(line) for line in lines]
                self.assertTrue(all(fields), body)
                self.assertTrue(all(line.endswith(",") for line in lines[:-1]))
                names = [field[1] for field in fields if field]
                self.assertEqual(len(names), len(set(names)))
                self.assertLessEqual(NEEDED[kind], set(names))

    def test_no_key_is_used_twice(self) -> None:
        keys = [key.lower() for _, key, _ in self.entries]
        self.assertEqual(len(keys), len(set(keys)))

    def test_every_external_reference_has_an_entry(self) -> None:
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        section = text.split("### External References", 1)[1].split("\n## ", 1)[0]
        links = {link.rstrip("/)") for link in re.findall(r"https?://[^\s)?#]+", section)}
        cited = {link.rstrip("/") for _, _, body in self.entries
                 for link in re.findall(r"url += \{(.+)\}", body)}
        self.assertGreater(len(links), 5)
        self.assertEqual(links - cited, set())
