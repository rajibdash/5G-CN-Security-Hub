#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Build the PDF edition, a research report, from the repository Markdown.

The order follows the usual one of technical reports, as NIST describes it after ANSI/NISO
Z39.18: cover, title page, abstract and keywords, contents, list of figures, body, references,
and appendices. Links to other works become numbered references.

Requires Google Chrome or Chromium plus ``pip install markdown-it-py pygments
pypdf``. Mermaid is loaded from a pinned CDN URL unless ``--mermaid`` names a
local copy of ``mermaid.min.js``. The document is printed repeatedly until the
page numbers in its contents list match the finished pages.
"""

from __future__ import annotations

import argparse
import html
import os
import posixpath
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from urllib.parse import unquote

from markdown_it import MarkdownIt
from markdown_it.token import Token
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexers import get_lexer_by_name
from pygments.util import ClassNotFound
from pypdf import PdfReader, PdfWriter

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "docs" / "security-hub-framework-design-for-5g-core-networks.pdf"
REPOSITORY = "https://github.com/rajibdash/5G-CN-Security-Hub"
MERMAID = "https://cdn.jsdelivr.net/npm/mermaid@11.17.2/dist/mermaid.min.js"
TITLE = "Security Hub Framework Design for 5G Core Networks"
SUBTITLE = "Access security for devices, AI agents, and network functions in mission-critical 5G and 6G"
AUTHOR = "Rajib Dash"
COVER = ROOT / "docs/poster/cover.svg"
FRONT = "docs/project/research-method.md"  # Has the abstract and the keywords


@dataclass(frozen=True)
class Part:
    """One chapter or appendix: a source document, its title, and its summary."""

    label: str
    title: str
    source: str
    summary: str
    sections: tuple[str, ...] = ()  # Level-two headings to print; empty means all
    image: str = ""  # SVG file to print below the part opener
    group: str = ""  # Set for the first chapter of a group

    @property
    def number(self) -> str:
        """The chapter number or appendix letter."""
        return self.label.split()[-1]

    @property
    def anchor(self) -> str:
        """The link target of the part's first page."""
        return f"chapter-{self.number.lower()}"


PARTS = (
    Part(
        "Chapter 1",
        "Overview and Background",
        "README.md",
        "Explains why a Security Hub is needed: operational resilience, AI-related "
        "cryptographic risk, and the move to post-quantum cryptography. It then lists "
        "the telecom security standards that the design builds on.",
        ("Overview", "Background", "Mission-Critical Standards"),
        group="Introduction",
    ),
    Part(
        "Chapter 2",
        "Research Questions and Method",
        "docs/project/research-method.md",
        "States the questions of this work with short answers, its contributions, the method, "
        "and what limits the validity of the results.",
        ("Research questions", "Contributions", "Method", "Threats to validity"),
    ),
    Part(
        "Chapter 3",
        "Security Reference Synthesis",
        "docs/project/reference-synthesis.md",
        "Summarizes the source publications, their limits, and what each one means for "
        "the Security Hub design.",
    ),
    Part(
        "Chapter 4",
        "Security Hub Design for 5G Core Networks",
        "docs/design/security-hub-design.md",
        "The main design. It covers recommended technologies, layered controls, the 5G "
        "SA, EPC, and EN-DC network flows, zero-trust access, cyberphysical security, "
        "and a review of 5G control-plane and user-plane vulnerabilities.",
        group="Design",
    ),
    Part(
        "Chapter 5",
        "Implementation Design Notes",
        "docs/design/design-notes.md",
        "Turns the design into components. It describes where the Hub sits, how it "
        "integrates with each network function, how data is handled, and how an "
        "untrusted device is held in a quarantine slice.",
    ),
    Part(
        "Chapter 6",
        "Security Algorithms for On-Device AI Agents",
        "docs/design/security-algorithms.md",
        "Lists every security algorithm that protects an on-device AI agent with a 5G SA "
        "core, the new post-quantum methods tested for it, what they cost, and what is "
        "still open.",
    ),
    Part(
        "Chapter 7",
        "Zero Trust for the Service-Based Architecture",
        "docs/design/zero-trust-sba.md",
        "Covers trust between network functions: how each request is checked, how "
        "micro-segmentation, API security, and eBPF fit together, how a compromised "
        "function is isolated, and how this maps to NIST and 3GPP.",
    ),
    Part(
        "Chapter 8",
        "Security of the SA Core, the PS Domain, and the AI Domain",
        "docs/design/ps-and-ai-domain-security.md",
        "Goes through every function of the 5G standalone core with its threat and state, "
        "and shows how AI agents on devices and at edge sites could attack the PS domain "
        "through the AI domain, what stops each attack, and what stays open.",
    ),
    Part(
        "Chapter 9",
        "Agentic AI Identity and Access Management",
        "docs/design/agentic-ai-identity-framework.md",
        "Shows how AI agents receive verifiable identities, narrow and short-lived "
        "permissions, and coordinated revocation, and gives a phased plan for adding "
        "these controls around a 5G core.",
    ),
    Part(
        "Chapter 10",
        "Security of Voice over 5G and 6G",
        "docs/design/voice-security.md",
        "Covers voice calls over 5G (VoNR) and what is known about them in 6G: attacks, the "
        "checks of each step, emergency calls, and hidden data in a voice flow.",
    ),
    Part(
        "Chapter 11",
        "Security When Ground and Satellite Networks Connect",
        "docs/design/ntn-security.md",
        "Describes what changes when a device moves between a ground network and a "
        "satellite network, what the Hub checks, how well the position check resists "
        "attacks, what simulations with SGP4, ProVerif, and ns-3 showed, and how to "
        "verify it with open-source 5G software.",
    ),
    Part(
        "Chapter 12",
        "Security When the Hub Is Down or Overloaded",
        "docs/design/hub-outage-security.md",
        "Describes the threats while the Hub is down, frozen, or overloaded, how fast "
        "access ends, how fast devices get it back, and how a watchdog outside the Hub "
        "withdraws network slices.",
    ),
    Part(
        "Chapter 13",
        "Hubs on Several Hosts",
        "docs/design/several-hubs.md",
        "Describes how several Hubs work as one, how another one takes over within seconds "
        "without forgetting a decision, which faults were tested, and what stays open.",
    ),
    Part(
        "Chapter 14",
        "Defense in Depth for the Security Hub",
        "docs/design/defense-in-depth.md",
        "Goes through each layer from the AI agent to the operator: its controls, what "
        "they stop, what still holds when the layer fails, the stricter trust limit for "
        "devices with AI agents, and what happens when the network changes during a "
        "clearance.",
    ),
    Part(
        "Chapter 15",
        "6G Access-Stratum Security",
        "docs/design/6g-access-stratum-security.md",
        "Looks ahead to 6G radio security: 256-bit algorithms, authenticated "
        "encryption, protection of MAC control elements, signed system information "
        "against false base stations, and key separation.",
    ),
    Part(
        "Chapter 16",
        "AI Infusion in the 6G Core",
        "docs/design/6g-core-ai-infusion.md",
        "Compares AI placed inside network functions with a separate AI subsystem, and "
        "proposes how both can work together while each network function keeps its "
        "authority over network actions.",
    ),
    Part(
        "Chapter 17",
        "Threat and Risk Analysis",
        "docs/design/threat-and-risk-analysis.md",
        "Rates each threat and shows what prevents, detects, and stops it, with a test as "
        "proof. It also lists the threats that nothing here handles, and the weaknesses "
        "of the code.",
        group="Threats",
    ),
    Part(
        "Chapter 18",
        "OTA Bit-Flip Simulation Design",
        "docs/design/ota-bit-flip-simulation-design.md",
        "Specifies a safe, isolated simulation of bit-flipping attacks on encrypted 5G "
        "traffic, with worked examples, outcome metrics, acceptance gates, and the "
        "status of the current implementation.",
        group="Experiments",
    ),
    Part(
        "Chapter 19",
        "AI Agents and ML Baseline Guide",
        "docs/guides/ai-agents.md",
        "A practical guide to the prototype code: safety boundaries, components, "
        "training the baseline model, and running the demonstrations.",
    ),
    Part(
        "Chapter 20",
        "Use Cases",
        "docs/project/use-cases.md",
        "Describes twelve uses of the Hub, how to try each one, the test that proves it, and "
        "the cases that are not covered.",
    ),
    Part(
        "Chapter 21",
        "Simulation Results",
        "docs/evidence/results.md",
        "Lists how many altered packets each protection mode let through, measured over "
        "five independent runs of 5,000 packets for each attack.",
        group="Results",
    ),
    Part(
        "Chapter 22",
        "Claims and Measurements",
        "docs/evidence/measurements.md",
        "Compares each claim with the measured value, shows plots of the results, and names "
        "the claims that do not hold.",
    ),
    Part(
        "Chapter 23",
        "Scope and Limitations",
        "docs/project/scope.md",
        "Defines what the project covers and what it does not, lists its limitations and "
        "their consequences, compares the design with the code, and says who can use it.",
        group="Discussion and Conclusion",
    ),
    Part(
        "Chapter 24",
        "Conclusion",
        "docs/project/conclusion.md",
        "Summarizes what the design establishes, what the prototype shows, the limits "
        "of the work, and the recommended next steps.",
    ),
    Part(
        "Appendix A",
        "Project Poster",
        "docs/poster/poster.md",
        "A visual summary of the whole project: the problem, the architecture, how a "
        "device gets access, the simulation results, and what exists today.",
        image="docs/poster/poster.svg",
        group="Appendices",
    ),
    Part(
        "Appendix B",
        "Deployment Guide",
        "docs/guides/deployment.md",
        "Explains how to install the prototype directly or in a container, check that "
        "it works, operate it safely in a lab, and remove it.",
    ),
    Part(
        "Appendix C",
        "Repository Guide and Sources",
        "README.md",
        "Lists the commands for getting started, the files in the repository, the "
        "reference links, and how to cite this work.",
        ("Getting Started", "Repository Structure", "Reference Material", "Citation"),
    ),
)

REFERENCES_ROW = (
    '<tr><td><a href="#references">References</a></td><td><strong>Works of others</strong><br>'
    'Numbered in the order in which the text mentions them.</td><td class="page">{}</td></tr>'
)

STYLE = """
@page { size: A4; margin: 20mm 17mm 18mm;
  @top-left { content: "Security Hub Framework Design for 5G Core Networks"; font: 8pt Helvetica, Arial, sans-serif; color: #5b6b7c; }
  @bottom-left { content: "Rajib Dash | Research report | EDITION_DATE"; font: 8pt Helvetica, Arial, sans-serif; color: #5b6b7c; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 8pt Helvetica, Arial, sans-serif; color: #5b6b7c; } }
@page cover { margin: 0; @top-left { content: none; } @bottom-left { content: none; } @bottom-right { content: none; } }
PART_PAGES
* { box-sizing: border-box; }
body { font: 10pt/1.5 Helvetica, Arial, sans-serif; color: #1c2733; margin: 0; }
.cover { page: cover; position: relative; width: 100%; aspect-ratio: 210 / 296.8; overflow: hidden; color: #fff; }
.cover > svg { position: absolute; left: 0; top: 0; width: 100%; height: auto; }
.cover .top { position: absolute; left: 20mm; right: 20mm; top: 17mm; }
.cover .kind { font-size: 10.5pt; font-weight: bold; letter-spacing: 1.2mm; color: #5cc8ff; }
.cover h1 { font-size: 30pt; line-height: 1.12; border: 0; color: #fff; margin: 4mm 0; padding: 0; }
.cover .sub { font-size: 12.5pt; line-height: 1.4; text-wrap: balance; color: #d9ecfb; }
.cover .foot { position: absolute; left: 20mm; right: 20mm; bottom: 13mm; display: flex; justify-content: space-between; align-items: flex-end; font-size: 10pt; color: #d9ecfb; }
.cover .author { font-size: 21pt; font-weight: bold; color: #fff; } .cover .right { text-align: right; }
.titlepage h1 { font-size: 25pt; border: 0; margin: 22mm 0 4mm; padding: 0; } .titlepage .sub { font-size: 13pt; color: #44566a; }
.titlepage .by { font-size: 15pt; font-weight: bold; margin: 14mm 0 10mm; } .titlepage table { font-size: 9.5pt; }
.titlepage th { width: 38mm; } .abstract p { font-size: 10.5pt; line-height: 1.6; text-align: justify; }
.group { font-size: 12.5pt; font-weight: bold; color: #fff; background: #12395f; padding: 1mm 3mm; margin-top: 6mm; break-after: avoid; }
.guide .group td { font-size: 8.5pt; color: #fff; background: #12395f; font-weight: bold; }
sup.cite { font-size: 6.5pt; line-height: 0; } sup.cite a { overflow-wrap: normal; }
.references li { font-size: 9pt; margin-bottom: 1.6mm; padding-left: 2mm; break-inside: avoid; } .references .publisher { color: #44566a; }
.front, article { break-before: page; }
h1, h2, h3, h4, h5 { color: #12395f; line-height: 1.25; break-after: avoid; }
h1 { font-size: 21pt; border-bottom: 2px solid #12395f; padding-bottom: 3mm; margin-top: 0; }
h2 { font-size: 15pt; margin-top: 8mm; } h3 { font-size: 12pt; } h4, h5 { font-size: 10.5pt; }
p, li { orphans: 3; widows: 3; } a { color: #14599c; text-decoration: none; overflow-wrap: anywhere; }
table { border-collapse: collapse; width: 100%; font-size: 8.5pt; margin: 4mm 0; }
th, td { border: 1px solid #c3ccd6; padding: 1.2mm 2mm; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { background: #e8eef5; overflow-wrap: break-word; } thead { display: table-header-group; } tr { break-inside: avoid; }
code { font: 8.5pt Menlo, Consolas, monospace; background: #f1f4f7; overflow-wrap: anywhere; }
pre { background: #f6f8fa; border: 1px solid #d6dde5; padding: 3mm; font: 7.6pt/1.4 Menlo, Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
pre code { font: inherit; background: none; } pre.diagram-text { font-size: 6.6pt; white-space: pre; break-inside: avoid; }
blockquote { margin: 3mm 0; padding: 1mm 4mm; border-left: 3px solid #9db4cc; color: #44566a; }
figure { margin: 5mm 0; text-align: center; break-inside: avoid; }
figure svg { max-width: 100% !important; height: auto; max-height: 205mm; }
figure.poster svg { width: 145mm; max-height: none; }
figure .messageText { paint-order: stroke; stroke: #fff !important; stroke-width: 5px !important; }
p:has(+ figure) { break-after: avoid; }
figcaption { font-size: 8.5pt; color: #44566a; margin-top: 2mm; }
.opener { border-left: 5px solid #12395f; background: #eef3f8; padding: 6mm 7mm; margin-bottom: 8mm; break-inside: avoid; }
.opener .label { font-size: 10pt; color: #44566a; } .opener h1 { border: 0; margin: 1mm 0 3mm; padding: 0; font-size: 22pt; }
.opener p { margin: 0; } .opener .source { font-size: 8.5pt; color: #44566a; margin-top: 3mm; }
.toc a { display: flex; align-items: baseline; color: #1c2733; break-inside: avoid; }
.toc a i { flex: 1; min-width: 6mm; border-bottom: 1px dotted #8b9aab; margin: 0 2mm; }
.toc a b { font-weight: inherit; min-width: 7mm; text-align: right; }
.toc .part { font-weight: bold; color: #12395f; margin-top: 3.5mm; break-after: avoid; }
.diagrams .part { margin-top: 2mm; } .diagrams a { line-height: 1.35; }
.toc .l2 { padding-left: 6mm; font-size: 9.5pt; } .toc .l3 { padding-left: 14mm; font-size: 8.5pt; color: #44566a; }
.guide { font-size: 7.8pt; line-height: 1.3; } .guide td, .guide th { padding: 0.8mm 2mm; }
td.page { text-align: right; white-space: nowrap; }
"""

RENDER = """
(async () => {
  mermaid.initialize({startOnLoad: false, theme: 'default', flowchart: {useMaxWidth: true}});
  let index = 0;
  const draw = async source => {
    const {svg} = await mermaid.render('diagram' + index++, source);
    const holder = document.createElement('div');
    holder.innerHTML = svg;
    const box = holder.querySelector('svg').viewBox.baseVal;
    return {svg, scale: Math.min(1, 665 / box.width, 775 / box.height)};
  };
  for (const target of document.querySelectorAll('figure .mermaid')) {
    try {
      const source = target.textContent;
      let best = await draw(source);
      // Print wide left-to-right flows top-down when that makes them larger.
      if (best.scale < 0.6 && /^\\s*flowchart LR/.test(source)) {
        const tall = await draw(source.replace('flowchart LR', 'flowchart TB'));
        if (tall.scale > best.scale) best = tall;
      }
      target.innerHTML = best.svg;
      const svg = target.querySelector('svg');
      // Slightly below full size, diagram text matches the body text.
      svg.style.width = svg.viewBox.baseVal.width * Math.min(0.78, best.scale) + 'px';
    } catch (error) { target.textContent = 'DIAGRAM ERROR ' + error; }
  }
})();
"""


def slugify(text: str) -> str:
    """Match GitHub heading anchors closely enough for the repository links."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def section_anchor(source: str, slug: str) -> str:
    """Return a link target that is unique across all source documents."""
    return re.sub(r"[^a-z0-9]+", "-", source.lower()).strip("-") + "--" + slug


def resolve_link(source: str, target: str, anchors: set[str]) -> str:
    """Point links at the matching place in the PDF, or else at the repository."""
    if re.match(r"[a-z]+:", target):
        return target
    path, _, fragment = target.partition("#")
    resolved = (
        posixpath.normpath(posixpath.join(posixpath.dirname(source), path))
        if path
        else source
    )
    if fragment and section_anchor(unquote(resolved), fragment) in anchors:
        return "#" + section_anchor(unquote(resolved), fragment)
    for part in PARTS:
        if not fragment and part.source == unquote(resolved) and not part.sections:
            return "#" + part.anchor
    kind = "tree" if path.endswith("/") else "blob"
    suffix = f"#{fragment}" if fragment else ""
    return f"{REPOSITORY}/{kind}/main/{resolved}{suffix}"


class References:
    """Numbers the works of others in the order in which the text links to them."""

    def __init__(self) -> None:
        self._titles: dict[str, str] = {}
        library = (ROOT / "references/README.md").read_text(encoding="utf-8")
        self._library = {
            f"{REPOSITORY}/blob/main/references/{path}": (title, publisher)
            for title, path, publisher in re.findall(
                r"^\| \[(.+?)\]\(([\w/.-]+\.pdf)\) \| (.+?) \|", library, re.MULTILINE)
        }

    def cite(self, link: str, text: str) -> int:
        """Return the number of a work, or 0 if the link leads into this project."""
        link = link.partition("#")[0].rstrip("/")
        if not link.startswith("http") or (
            link.startswith(REPOSITORY) and link not in self._library
        ):
            return 0
        text = " ".join(text.split())
        # The longest text names a work best. Others only say "clause 5"
        if len(text) > len(self._titles.setdefault(link, text)) and not text.startswith("http"):
            self._titles[link] = text
        return list(self._titles).index(link) + 1

    def html(self) -> str:
        """Return the list of all works that were cited."""
        items = []
        for number, (link, text) in enumerate(self._titles.items(), 1):
            title, publisher = self._library.get(link, (text, ""))
            publisher = publisher.rstrip(".")
            shown = "" if title.startswith("http") else html.escape(title) + ". "
            by = f'<span class="publisher">{html.escape(publisher)}.</span> ' if publisher else ""
            address = html.escape(link)
            items.append(f'<li id="reference-{number}">{shown}{by}<a href="{address}">{address}</a></li>')
        return "<ol>" + "".join(items) + "</ol>"


def render_code(content: str, language: str) -> str:
    """Return a code block as HTML, highlighted if the language is known."""
    if language in ("", "text"):
        lines = content.splitlines()
        wide = max(map(len, lines), default=0) > 90
        css = ' class="diagram-text"' if wide else ""
        # A block taller than a page has to be allowed to break.
        style = ' style="break-inside: auto"' if len(lines) > 60 else ""
        return f"<pre{css}{style}><code>{html.escape(content)}</code></pre>"
    try:
        return highlight(content, get_lexer_by_name(language), HtmlFormatter())
    except ClassNotFound:
        return f"<pre><code>{html.escape(content)}</code></pre>"


def fit(image: str) -> str:
    """Let an SVG shrink to the width of the page. PlantUML writes a fixed size into it."""
    opening = re.search(r"<svg\b[^>]*>", image)
    size = re.search(r'viewBox="0 0 ([\d.]+) [\d.]+"', opening[0]) if opening else None
    if not opening or not size:
        return image
    tag = re.sub(r' (?:width|height|style|preserveAspectRatio)="[^"]*"', "", opening[0])
    style = f' style="width:100%;max-width:{size[1]}px;height:auto;max-height:225mm"'
    return tag[:-1] + style + ">" + image[opening.end():]


def split_image(image: str) -> list[str]:
    """Cut a tall SVG at its ``data-print-break`` height, so it prints on several pages."""
    match = re.search(r'viewBox="0 0 (\d+) (\d+)" data-print-break="([\d ]+)"', image)
    if not match:
        return [image]
    width, height = match[1], int(match[2])
    cuts = [0, *map(int, match[3].split()), height]
    return [
        image.replace(match[0], f'viewBox="0 {top} {width} {bottom - top}"')
        for top, bottom in zip(cuts, cuts[1:])
    ]


@dataclass(frozen=True)
class Entry:
    """One line in the table of contents or the list of diagrams."""

    level: int
    anchor: str
    title: str


def heading_text(token: Token) -> str:
    """Return the plain text of a heading."""
    return "".join(
        child.content
        for child in token.children or []
        if child.type in ("text", "code_inline")
    )


class Numbering:
    """Number headings within a part, keeping numbers the source already has."""

    def __init__(self, part: Part, titles: list[str]) -> None:
        self._prefix = part.number
        self._numbered = any(re.match(r"\d+\. ", title) for title in titles)
        self._section = self._subsection = 0

    def apply(self, level: int, title: str) -> str:
        """Return a heading with its number."""
        if self._numbered:
            match = re.match(r"(\d+(?:\.\d+)?)\.? (.+)", title)
            return f"{self._prefix}.{match[1]} {match[2]}" if match else title
        if level == 2:
            self._section, self._subsection = self._section + 1, 0
            return f"{self._prefix}.{self._section} {title}"
        self._subsection += 1
        return f"{self._prefix}.{self._section}.{self._subsection} {title}"


def parse(part: Part) -> list[Token]:
    """Read a source document and keep only the sections that the part needs."""
    text = (ROOT / part.source).read_text(encoding="utf-8")
    # The part opener replaces the centered title, badges, and author line.
    text = re.sub(r"^<h1 .*</h1>\n", "", text)
    text = re.sub(r"^<p align.*?</p>\n", "", text, flags=re.MULTILINE | re.DOTALL)
    tokens = MarkdownIt("commonmark", {"html": True}).enable("table").parse(text)
    if not part.sections:
        return tokens
    grouped: dict[str, list[Token]] = {}
    current = None
    for index, token in enumerate(tokens):
        if token.type == "heading_open" and token.tag == "h2":
            current = heading_text(tokens[index + 1])
        if current in part.sections:
            grouped.setdefault(current, []).append(token)
    return [token for name in part.sections for token in grouped[name]]


def heading_anchors(part: Part, tokens: list[Token]) -> dict[int, str]:
    """Return a link target for every heading. Repeated titles get a number."""
    seen: dict[str, int] = {}
    anchors = {}
    for index, token in enumerate(tokens):
        if token.type == "heading_open":
            slug = slugify(heading_text(tokens[index + 1]))
            count = seen.get(slug, 0)
            seen[slug] = count + 1
            anchors[index] = section_anchor(
                part.source, slug + (f"-{count}" if count else "")
            )
    return anchors


def draw_images(part: Part, token: Token, figure: Callable[[str, str], str]) -> bool:
    """Put the drawings into the text. Return True if the paragraph is one figure.

    They are inline, because the page is printed without access to other files.
    """
    children = token.children or []
    alone = False
    for child in children:
        if child.type == "image" and str(child.attrGet("src")).endswith(".svg"):
            picture = (ROOT / part.source).parent / str(child.attrGet("src"))
            drawing = fit(picture.read_text(encoding="utf-8"))
            alone = len(children) == 1
            child.type = "html_inline"
            child.content = figure(child.content, drawing) if alone else drawing
    return alone


def resolve_links(
    part: Part, token: Token, anchors: set[str], references: References | None
) -> None:
    """Point each link into this document, and add its number to a work of others."""
    href = text = ""
    for child in token.children or []:
        if child.type == "link_open":
            href, text = resolve_link(part.source, str(child.attrGet("href")), anchors), ""
            child.attrSet("href", href)
        elif child.type != "link_close":
            text += child.content
        elif references and (number := references.cite(href, text)):
            child.type, child.tag = "html_inline", ""
            child.content = (f'</a><sup class="cite"><a href="#reference-{number}">'
                             f"[{number}]</a></sup>")


def render_part(
    part: Part, tokens: list[Token], ids: dict[int, str], anchors: set[str],
    references: References,
) -> tuple[str, list[Entry], list[Entry]]:
    """Return a part as HTML, with its contents entries and diagrams."""
    sections, diagrams = [], []
    numbering = Numbering(
        part, [heading_text(tokens[i + 1]) for i in ids if tokens[i].tag == "h2"]
    )
    heading = part.title

    def figure(title: str, content: str) -> str:
        """Number a figure, add it to the list, and return it with its caption."""
        anchor = f"{part.anchor}-figure-{len(diagrams) + 1}"
        title = re.sub(r"^Figure \d+ \S ", "", title)  # The source has a number of its own
        caption = f"Figure {part.number}.{len(diagrams) + 1}. {title}"
        diagrams.append(Entry(2, anchor, caption))
        return (f'<figure id="{anchor}">{content}'
                f"<figcaption>{html.escape(caption)}</figcaption></figure>")

    for index, token in enumerate(tokens):
        if index in ids:
            token.attrSet("id", ids[index])
            heading = title = heading_text(tokens[index + 1])
            level = int(token.tag[1])
            if level <= 3:
                numbered = numbering.apply(level, title)
                if numbered != title:
                    text = Token("text", "", 0, content=numbered)
                    tokens[index + 1].children = [text]
                heading = re.sub(r"^[\dA-Z]+(\.\d+)+ ", "", numbered)
                # Unnumbered subsections, such as figure titles, would clutter the list.
                if level == 2 or numbered != title:
                    sections.append(Entry(level, ids[index], numbered))
        elif token.type == "fence" and token.info.strip() == "mermaid":
            named = re.search(r"^\s*accTitle: (.+)$", token.content, re.MULTILINE)
            title = named[1] if named else heading
            token.type, token.content = "html_block", figure(
                title, f'<div class="mermaid">{html.escape(token.content)}</div>'
            )
        if token.type == "inline":
            if draw_images(part, token, figure):
                tokens[index - 1].hidden = tokens[index + 1].hidden = True
            resolve_links(part, token, anchors, None if index - 1 in ids else references)
    markdown = MarkdownIt("commonmark", {"html": True}).enable("table")
    markdown.add_render_rule(
        "fence",
        lambda _self, items, i, _options, _env: render_code(
            items[i].content, items[i].info.strip()
        ),
    )
    body = markdown.renderer.render(tokens, markdown.options, {})
    opener = (
        f'<div class="opener"><div class="label">{part.label}</div>'
        f"<h1>{html.escape(part.title)}</h1><p>{html.escape(part.summary)}</p>"
        f'<p class="source">Source: <code>{part.source}</code></p></div>'
    )
    if part.image:
        # Inline SVG keeps the text sharp and searchable in the PDF.
        opener += "".join(
            f'<figure class="poster">{piece}</figure>'
            for piece in split_image((ROOT / part.image).read_text(encoding="utf-8"))
        )
    article = (
        f'<article id="{part.anchor}" style="page: {part.anchor}">{opener}{body}</article>'
    )
    return article, sections, diagrams


class Book:
    """The rendered document; only the page numbers change between passes."""

    def __init__(self, edition: str, mermaid: str) -> None:
        self.edition, self.mermaid = edition, mermaid
        parsed = [(part, parse(part)) for part in PARTS]
        identifiers = [heading_anchors(part, tokens) for part, tokens in parsed]
        anchors = {anchor for ids in identifiers for anchor in ids.values()}
        self.references = References()
        self.parts = [
            (part, *render_part(part, tokens, ids, anchors, self.references))
            for (part, tokens), ids in zip(parsed, identifiers)
        ]
        self.diagrams = [entry for *_, found in self.parts for entry in found]
        self.anchors = [
            anchor
            for part, _, sections, found in self.parts
            for anchor in (part.anchor, *(e.anchor for e in (*sections, *found)))
        ] + ["references"]
        project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.version = re.findall(r'^version = "(.+)"$', project, re.MULTILINE)[0]
        front = (ROOT / FRONT).read_text(encoding="utf-8")
        self.abstract, self.keywords = (
            front.split(f"\n## {name}\n")[1].split("\n## ")[0].strip()
            for name in ("Abstract", "Keywords")
        )

    def cover(self) -> str:
        """Return the cover: the picture on the full page, the title, and the author."""
        picture = COVER.read_text(encoding="utf-8")
        return (
            f'<section class="cover">{picture}<div class="top"><div class="kind">RESEARCH REPORT</div>'
            f'<h1>{TITLE}</h1><div class="sub">{SUBTITLE}</div></div>'
            f'<div class="foot"><div>Author<div class="author">{AUTHOR}</div></div>'
            f'<div class="right">{self.edition}<br>Version {self.version}, research prototype<br>'
            f'{REPOSITORY.removeprefix("https://")}</div></div></section>'
        )

    def title_page(self) -> str:
        """Return the page that identifies the report, followed by abstract and keywords."""
        rows = "".join(f"<tr><th>{name}</th><td>{value}</td></tr>" for name, value in (
            ("Type of document", "Research report with a software prototype. Self-published, not peer reviewed"),
            ("Date and version", f"{self.edition}, describes the state after version {self.version}"),
            ("Repository", f'<a href="{REPOSITORY}">{REPOSITORY.removeprefix("https://")}</a>'),
            ("License", "GPL-3.0-only. The publications in the references belong to their publishers"),
            ("How to cite", f"See section C.4, or use: {AUTHOR}, <em>{TITLE}</em>, {self.edition}"),
            ("Cover picture", "The vision of this work: devices and AI agents reach the core only through "
                              "the Hub, one that is not trusted is stopped, and a person decides. "
                              "It is an illustration, not a network plan"),
        ))
        return (
            f'<section class="front titlepage"><h1>{TITLE}</h1><div class="sub">{SUBTITLE}</div>'
            f'<div class="by">{AUTHOR}</div><table>{rows}</table>'
            "<h2>Disclaimer</h2><p>This is a research design and an isolated prototype. It is not a "
            "production security product, not evidence of compliance with 3GPP, and was never connected "
            "to a commercial core or a radio. Check standards against the applicable edition before use.</p>"
            '</section><section class="front abstract"><h2>Abstract</h2>'
            f'{MarkdownIt("commonmark").render(self.abstract)}'
            f"<h2>Keywords</h2><p>{html.escape(self.keywords)}</p></section>"
        )

    def reference_list(self) -> str:
        """Return the list of the works that the text cites."""
        return (
            '<article id="references" class="references"><h1>References</h1><p>These works are linked '
            "from the text, in the order of their first mention. Titles are those used in the text or "
            f"in the reference library of the project.</p>{self.references.html()}</article>"
        )

    def html(self, pages: dict[str, int]) -> str:
        """Return the complete document with the given page numbers."""
        def row(css: str, anchor: str, title: str) -> str:
            return (
                f'<a class="{css}" href="#{anchor}"><span>{html.escape(title)}</span>'
                f"<i></i><b>{pages.get(anchor, 0)}</b></a>"
            )

        groups = [part.group for part in PARTS if part.group]

        def group(part: Part, form: str) -> str:
            """Return a line for the group, if this chapter is its first one."""
            if not part.group:
                return ""
            number = groups.index(part.group)
            name = part.group if number == len(groups) - 1 else (
                f"Part {('I', 'II', 'III', 'IV', 'V', 'VI')[number]}: {part.group}")
            before = ""
            if number == len(groups) - 1:
                before = REFERENCES_ROW.format(pages.get("references", 0)) if "<tr" in form else (
                    row("part", "references", "References"))
            return before + form.format(name)

        contents = "".join(
            group(part, '<div class="group">{}</div>')
            + row("part", part.anchor, f"{part.label}. {part.title}")
            + "".join(row(f"l{e.level}", e.anchor, e.title) for e in sections)
            for part, _, sections, _ in self.parts
        )
        figures = "".join(
            row("part", part.anchor, f"{part.label}. {part.title}")
            + "".join(row("l2", e.anchor, e.title) for e in found)
            for part, _, _, found in self.parts
            if found
        )
        glance = "".join(
            group(part, '<tr class="group"><td colspan="3">{}</td></tr>')
            + f'<tr><td><a href="#{part.anchor}">{part.label}</a></td>'
            f"<td><strong>{html.escape(part.title)}</strong><br>"
            f"{html.escape(part.summary)}</td>"
            f'<td class="page">{pages.get(part.anchor, 0)}</td></tr>'
            for part in PARTS
        )
        part_pages = "".join(
            f'@page {part.anchor} {{ @top-right {{ content: "{part.label}: '
            f'{part.title}"; font: 8pt Helvetica, Arial, sans-serif; color: #5b6b7c; }} '
            "@top-left { content: none; } }\n"
            for part in PARTS
        )
        style = STYLE.replace("EDITION_DATE", self.edition).replace(
            "PART_PAGES", part_pages
        )
        body = "".join(
            (self.reference_list() if part.label == "Appendix A" else "") + article
            for part, article, _, _ in self.parts
        )
        return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{TITLE}</title>
<style>{style}{HtmlFormatter().get_style_defs(".highlight")}</style></head><body>
{self.cover()}{self.title_page()}
<section class="front"><h2>Document Guide</h2>
<p>Sections and figures are numbered by chapter. Where the text mentions another section by number, it means a section of the same chapter: "Section 5" in Chapter 7 is section 7.5. Numbers in brackets, such as [1], lead to the references.</p>
<table class="guide"><thead><tr><th style="width: 23mm">Chapter</th><th>What it covers</th><th style="width: 14mm">Page</th></tr></thead><tbody>{glance}</tbody></table></section>
<section class="front toc"><h2>Table of Contents</h2>{contents}</section>
<section class="front toc diagrams"><h2>List of Figures</h2>{figures}</section>
{body}<script src="{html.escape(self.mermaid)}"></script><script>{RENDER}</script></body></html>"""


def find_browser() -> str:
    """Return the path of Chrome or Chromium, which prints the PDF."""
    candidates = (
        os.environ.get("CHROME"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        *(shutil.which(name) for name in ("google-chrome", "chromium", "chrome")),
    )
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return candidate
    raise SystemExit("Chrome or Chromium not found; set the CHROME variable")


def print_pdf(page: str, output: Path) -> None:
    """Print an HTML page to a PDF file with a browser that has no window."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory:
        source = Path(directory) / "book.html"
        source.write_text(page, encoding="utf-8")
        subprocess.run(
            [
                find_browser(),
                "--headless=new",
                "--disable-gpu",
                "--allow-file-access-from-files",
                f"--user-data-dir={directory}/profile",
                "--virtual-time-budget=60000",
                "--no-pdf-header-footer",
                "--generate-pdf-document-outline",
                f"--print-to-pdf={output}",
                source.as_uri(),
            ],
            check=True,
            capture_output=True,
            timeout=120,
        )


def page_numbers(reader: PdfReader, anchors: list[str]) -> dict[str, int]:
    """Return the page on which each link target ended up."""
    destinations = reader.named_destinations
    pages = {}
    for anchor in anchors:
        destination = destinations.get(anchor) or destinations.get("/" + anchor)
        if destination is None:
            raise SystemExit(f"no page found for {anchor}")
        page = reader.get_destination_page_number(destination)
        if page is None:
            raise SystemExit(f"no page found for {anchor}")
        pages[anchor] = page + 1
    return pages


def main() -> None:
    """Print until the page numbers stop changing, then check and save the PDF.

    The contents list can change the length of the document, so one pass is not enough.
    """
    parser = argparse.ArgumentParser(description="Build the consolidated PDF edition.")
    parser.add_argument("--mermaid", type=Path, help="local mermaid.min.js")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    mermaid = args.mermaid.resolve().as_uri() if args.mermaid else MERMAID
    today = date.today()
    book = Book(f"{today.day} {today:%B %Y}", mermaid)

    with tempfile.TemporaryDirectory() as directory:
        raw = Path(directory) / "book.pdf"
        pages = {anchor: 100 for anchor in book.anchors}
        for _ in range(4):
            print_pdf(book.html(pages), raw)
            reader = PdfReader(raw)
            found = page_numbers(reader, book.anchors)
            if found == pages:
                break
            pages = found
        else:
            raise SystemExit("page numbers did not settle")
        text = "".join(page.extract_text() for page in reader.pages)
        if "DIAGRAM ERROR" in text or re.search(r"flowchart (LR|TB)", text):
            raise SystemExit("at least one Mermaid diagram did not render")
        writer = PdfWriter(clone_from=reader)
        writer.add_metadata(
            {
                "/Title": TITLE,
                "/Author": AUTHOR,
                "/Subject": SUBTITLE,
                "/Keywords": book.keywords,
            }
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        writer.write(args.output)
    print(
        f"Created {args.output}: {len(reader.pages)} pages, "
        f"{len(book.diagrams)} figures"
    )


if __name__ == "__main__":
    main()
