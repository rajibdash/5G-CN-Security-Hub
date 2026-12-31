#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests that the signaling chapter, its diagrams, and the code say the same.
"""

import json
import re
import sys
from dataclasses import fields
from importlib.util import find_spec
from pathlib import Path
from typing import Any
from unittest import SkipTest, TestCase, skipUnless

ROOT = Path(__file__).resolve().parents[2]
if not (ROOT / "scripts").is_dir():
    raise SkipTest("requires a repository checkout")
sys.path.insert(0, str(ROOT / "scripts" / "release"))

from security_hub.hub.access.policy import AccessContext, AccessPolicy  # noqa: E402
from render_diagrams import DIAGRAMS, fingerprint  # type: ignore[import-not-found]  # noqa: E402

DOCUMENT = (ROOT / "docs/design/security-hub-design.md").read_text("utf-8")
CODE = {
    name: "".join(path.read_text("utf-8") for path in sorted((ROOT / folder).rglob("*.*"))
                  if path.suffix in (".py", ".cpp"))
    for name, folder in (("hub", "src/security_hub/hub"), ("native", "native/src"))
}


class DiagramTests(TestCase):
    def test_each_drawing_belongs_to_its_source(self) -> None:
        sources = sorted(DIAGRAMS.glob("*.puml"))
        self.assertEqual({path.stem for path in sources},
                         {path.stem for path in DIAGRAMS.glob("*.svg")})
        for source in sources:
            with self.subTest(source.name):
                self.assertIn(fingerprint(source), source.with_suffix(".svg").read_text("utf-8"),
                              "draw it again with scripts/release/render_diagrams.py")

    def test_the_design_document_shows_each_diagram(self) -> None:
        shown = set(re.findall(r"\]\(\.\./diagrams/([\w-]+)\.svg\)", DOCUMENT))
        self.assertEqual(shown, {path.stem for path in DIAGRAMS.glob("*.puml")})


class ContentTests(TestCase):
    def test_every_address_of_the_code_is_described(self) -> None:
        found = set(re.findall(r'"(/(?:v1|lab-[a-z]+/v1)/[a-z_/-]+)', CODE["hub"] + CODE["native"]))
        # Between the Hub and its own helpers. Other pages describe them
        internal = ("/v1/keeper", "/v1/head", "/v1/last", "/v1/authorize", "/v1/renew",
                    "/v1/withdraw", "/v1/hubs", "/v1/event", "/v1/revoke", "/v1/revoked")
        missing = {name.rstrip("/") for name in found if not name.startswith(internal)
                   and name.rstrip("/") not in DOCUMENT}
        self.assertEqual(missing, set())

    def test_every_refusal_of_a_slice_is_described(self) -> None:
        folder = ROOT / "src/security_hub/hub/core_network"
        code = (folder / "slice_authentication.py").read_text("utf-8")
        reasons = set(re.findall(r'return "([a-z_]+)"', code))
        reasons |= set(re.findall(r'else "([a-z]+_[a-z_]+)"', code))
        reasons |= set(re.findall(r'_fail\("([a-z_]+)"\)', (folder / "eap.py").read_text("utf-8")))
        self.assertGreater(len(reasons), 10)
        self.assertEqual({name for name in reasons if f"`{name}`" not in DOCUMENT}, set())


class ContextTests(TestCase):
    """The chapter on security contexts names what the policy and the path monitor really use."""

    def setUp(self) -> None:
        self.chapter = DOCUMENT.split("\n## Security contexts\n")[1].split("\n## ")[0]

    def test_every_field_and_limit_is_listed_with_its_value(self) -> None:
        part = self.chapter.split("### The context of the Hub")[1].split("\n### ")[0]
        fields_part, _, limits_part = part.partition("| Limit | Lab value |")
        cells = [line.split(" | ")[0] for line in fields_part.splitlines() if line.startswith("| `")]
        self.assertEqual(sorted(re.findall(r"`(\w+)`", " ".join(cells))),
                         sorted(field.name for field in fields(AccessContext)))
        shown = {name: float(value) for name, value in
                 re.findall(r"^\| `(\w+)` \| ([\d.]+) \|", limits_part, re.M)}
        self.assertEqual(shown, {field.name: field.default for field in fields(AccessPolicy)
                                 if field.name != "version"})

    def test_every_reason_is_listed(self) -> None:
        folder = ROOT / "src/security_hub/hub"
        policy = (folder / "access/policy.py").read_text("utf-8")
        reasons = set(re.findall(r'_decide\((?:deny|quarantine), "(\w+)"\)', policy))
        self.assertEqual(len(reasons), 9)
        path = (folder / "satellite/ntn.py").read_text("utf-8")
        path = path.split("def _protection_problem")[1].split("\n    def ")[0]
        found = set(re.findall(r'return f?"(\w+?)(?:\{.*)?"', path))
        self.assertEqual(len(found), 6)
        self.assertEqual({name for name in reasons | found if f"`{name}`" not in self.chapter}, set())


@skipUnless(find_spec("cryptography") and find_spec("h2"), "requires the sba extra")
class ExampleTests(TestCase):
    """Read each message of the document with the code that receives it."""

    def setUp(self) -> None:
        blocks = re.findall(r"<!-- message: ([\w-]+) -->\n```json\n(.*?)```", DOCUMENT, re.S)
        self.messages: dict[str, Any] = {name: json.loads(text) for name, text in blocks}

    def test_the_events_are_understood(self) -> None:
        from security_hub.hub.core_network import messages as m
        amf, smf, nwdaf = (self.messages.pop(f"{name}-notification") for name in ("amf", "smf", "nwdaf"))
        found = [event.kind.value for event in (
            *m.read_amf_notification(amf, amf["notifyCorrelationId"]),
            *m.read_smf_notification(smf, smf["notifId"]),
            *m.read_nwdaf_notification(nwdaf, nwdaf[0]["notifCorrId"], 0.0),
        )]
        for name in ("ran-threshold", "ran-alarm"):
            event = m.read_ran_notification(self.messages.pop(name)).event
            assert event
            found.append(event.kind.value)
        self.assertEqual(found, ["deregistered", "radio_lost", "session_started",
                                 "abnormal_behaviour", "cell_load", "ran_security_alarm"])
        self.assertEqual(set(self.messages), {"amf-subscription", "nssaa-request", "slice-revocation"})

    def test_what_is_sent_looks_like_this(self) -> None:
        import base64

        from security_hub.hub.core_network import eap, messages as m, nas
        from security_hub.hub.network_functions.udm_service import read_time
        shown = self.messages["amf-subscription"]
        item = shown["subscription"]
        self.assertEqual(shown, m.amf_subscription(
            item["nfId"], item["eventNotifyUri"], item["notifyCorrelationId"],
            read_time(item["options"]["expiry"])))
        request = self.messages["nssaa-request"]
        packet = eap.read_packet(base64.b64decode(request["eapIdRsp"]))
        self.assertEqual(packet, eap.Packet(eap.RESPONSE, 0, eap.IDENTITY, b"@hub.example"))
        for body in (request, self.messages["slice-revocation"]):
            self.assertEqual(m.read_snssai(body["snssai"]), "1-0000a1")
        # The bytes of the table about N1
        self.assertEqual(
            nas.read_message(bytes.fromhex("7e0050" "04010000a1" "0005" "0100000501")),
            nas.SliceMessage(nas.COMMAND, "1-0000a1", bytes.fromhex("0100000501")))


@skipUnless(find_spec("markdown_it") and find_spec("pygments") and find_spec("pypdf"), "needs the PDF tools")
class PrintTests(TestCase):
    """The page of the PDF is narrower than most drawings. The Hub is often in the last column."""

    def test_every_drawing_shrinks_to_the_page(self) -> None:
        from build_pdf import fit  # type: ignore[import-not-found]

        for path in sorted((ROOT / "docs/diagrams").glob("*.svg")):
            with self.subTest(path.name):
                before = path.read_text("utf-8")
                after = fit(before)
                opening = after[after.index("<svg"):].partition(">")[0]
                self.assertIn("width:100%", opening)
                self.assertNotRegex(opening, r'preserveAspectRatio| (?:width|height)="')
                self.assertEqual(opening.count("style="), 1)
                self.assertEqual(after.partition("<defs")[2], before.partition("<defs")[2])
        self.assertEqual(fit("<svg>no size</svg>"), "<svg>no size</svg>")
