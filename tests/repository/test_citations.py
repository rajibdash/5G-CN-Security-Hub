#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Check the BibTeX entry of the project in the README.
"""

import re
from pathlib import Path
from unittest import TestCase

ROOT = Path(__file__).resolve().parents[2]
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
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        self.blocks = re.findall(r"^```bibtex\n(.*?)^```$", text, re.S | re.M)
        self.entries = [entry for block in self.blocks for entry in ENTRY.findall(block)]

    def test_every_entry_has_the_right_form(self) -> None:
        self.assertEqual(len(self.entries), 1)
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
