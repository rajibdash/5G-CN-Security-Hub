#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Draw the plots in docs/plots from the stored results of the measurements.

Each measurement writes Markdown tables, which are kept unchanged in ``docs/measurements``.
This script reads the numbers from those tables, so nobody types a number into a plot. With
``--check`` it compares the stored plots with new ones and changes nothing. The tests do that.
"""

from __future__ import annotations

import argparse
import html
import sys
from collections.abc import Sequence
from pathlib import Path

DOCS = Path(__file__).resolve().parents[2] / "docs"
WIDTH = 760
COLORS = ("#257de0", "#f47230")  # Easy to tell apart, also with color blindness
INK, QUIET, GRID, PAPER = "#191919", "#666666", "#e5e5e5", "#ffffff"
FONT = "font-family=\"-apple-system, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif\""
BAR = 14
Rows = dict[str, dict[str, str]]


def table(file: str, first: str, *, after: str = "") -> Rows:
    """Read the table whose first column is called ``first``, below the text ``after``."""
    text = (DOCS / file).read_text(encoding="utf-8")
    lines = text[text.index(after) :].splitlines()
    start = next(n for n, line in enumerate(lines) if line.startswith(f"| {first} |"))
    names = _cells(lines[start])
    rows: Rows = {}
    for line in lines[start + 2 :]:
        if not line.startswith("|"):
            break
        cells = _cells(line)
        rows[cells[0]] = dict(zip(names, cells))
    return rows


def _cells(line: str) -> list[str]:
    """Split a table row and remove the marks for bold text and code."""
    return [cell.strip(" *`") for cell in line.strip().strip("|").split("|")]


def number(text: str) -> float:
    """Return the first number in a cell such as ``1,182 µs`` or ``6 of 8``."""
    return float(text.split()[0].rstrip("%").replace(",", ""))


def text_at(x: float, y: float, text: str, *, size: int = 13, color: str = INK,
            anchor: str = "start", weight: int = 400) -> str:
    """Return one line of text."""
    return (f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{color}" '
            f'text-anchor="{anchor}" font-weight="{weight}">{html.escape(text)}</text>')


def frame(title: str, subtitle: str, series: Sequence[str], height: float,
          body: list[str]) -> str:
    """Put the title, the legend, and the drawing on a white page."""
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height:.0f}" '
        f'role="img" {FONT}>',
        f"<title>{html.escape(title)}</title>",
        f'<rect width="{WIDTH}" height="{height:.0f}" fill="{PAPER}"/>',
        text_at(24, 32, title, size=17, weight=600),
        text_at(24, 53, subtitle, color=QUIET),
    ]
    x = 24.0
    if len(series) > 1:
        for color, name in zip(COLORS, series):
            parts.append(f'<rect x="{x:.1f}" y="67" width="12" height="12" rx="3" fill="{color}"/>')
            parts.append(text_at(x + 18, 77.5, name, color=QUIET))
            x += 40 + 7.2 * len(name)
    return "\n".join([*parts, *body, "</svg>"]) + "\n"


def bars(title: str, subtitle: str, series: Sequence[str],
         rows: Sequence[tuple[str, Sequence[tuple[float, str] | None]]], highest: float) -> str:
    """Draw horizontal bars. Each has a value and its label; None leaves the place out."""
    left = 34 + 7.0 * max(len(name) for name, _ in rows)
    scale = (WIDTH - left - 90) / highest
    y = 96.0 if len(series) > 1 else 76.0
    body = []
    top = y - 6
    for name, values in rows:
        present = [(k, item) for k, item in enumerate(values) if item]
        height = len(present) * (BAR + 2)
        body.append(text_at(left - 10, y + height / 2 + 3.5, name, anchor="end"))
        for place, (k, (value, label)) in enumerate(present):
            at = y + place * (BAR + 2)
            long = value * scale
            if long > 0.5:  # Round at the end, square at the start
                r = min(4.0, long / 2)
                body.append(
                    f'<path d="M{left:.1f} {at:.1f}h{long - r:.1f}q{r:.1f} 0 {r:.1f} {r:.1f}'
                    f'v{BAR - 2 * r:.1f}q0 {r:.1f} {-r:.1f} {r:.1f}h{r - long:.1f}z" '
                    f'fill="{COLORS[k]}"/>'
                )
            body.append(text_at(left + long + 6, at + 11.5, label, size=12))
        y += height + 12
    axis = f'<line x1="{left:.1f}" y1="{top:.1f}" x2="{left:.1f}" y2="{y - 6:.1f}" stroke="#b3b3b3"/>'
    return frame(title, subtitle, series, y + 10, [*body, axis])


def lines(title: str, subtitle: str, series: Sequence[str], x_name: str,
          xs: Sequence[float], values: Sequence[Sequence[float]]) -> str:
    """Draw percentages over numbers. The places on the x axis are equally far apart."""
    left, right, top, bottom = 70.0, WIDTH - 40.0, 104.0, 330.0
    step = (right - left) / (len(xs) - 1)

    def at(value: float) -> float:
        return bottom - (bottom - top) * value / 100

    body = []
    for tick in (0, 25, 50, 75, 100):
        body.append(f'<line x1="{left}" y1="{at(tick):.1f}" x2="{right}" y2="{at(tick):.1f}" '
                    f'stroke="{GRID}"/>')
        body.append(text_at(left - 10, at(tick) + 4, f"{tick}%", size=12, color=QUIET,
                            anchor="end"))
    for index, x in enumerate(xs):
        body.append(text_at(left + index * step, bottom + 20, f"{x:g}", size=12, color=QUIET,
                            anchor="middle"))
    body.append(text_at((left + right) / 2, bottom + 44, x_name, color=QUIET, anchor="middle"))
    for color, line in zip(COLORS, values):
        points = [(left + index * step, at(value)) for index, value in enumerate(line)]
        path = " ".join(f"{x:.1f},{y:.1f}" for x, y in points)
        body.append(f'<polyline points="{path}" fill="none" stroke="{color}" stroke-width="2" '
                    'stroke-linejoin="round" stroke-linecap="round"/>')
        body += [f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{color}" stroke="{PAPER}" '
                 'stroke-width="2"/>' for x, y in points]
    return frame(title, subtitle, series, bottom + 62, body)


def percent(cell: str) -> tuple[float, str]:
    """Return the value and the label of a percentage."""
    return number(cell), cell


def plots() -> dict[str, str]:
    """Return the name and the content of every plot."""
    result = {}

    flips = table("results.md", "Protection", after="## Checksum and payload")
    result["altered-packets"] = bars(
        "Only authentication stops altered packets",
        "Altered packets that the receiver accepted, of 25,000 for each protection (simulation)",
        ("Accepted",),
        [(name, [percent(row["Rate"])]) for name, row in flips.items()], 100,
    )

    sba = "measurements/sba.txt"
    stopped = table(sba, "Attack")["Stopped"]
    levels = [name for name in stopped if name != "Attack"]
    result["attacks-stopped"] = bars(
        "Each check stops attacks that the one before lets through",
        "Attacks stopped, of 12 kinds tried against the lab network functions", ("Stopped",),
        [(name, [(number(stopped[name]), stopped[name])]) for name in levels], 12,
    )
    speed = table(sba, "Version")
    pairs = (
        ("All checks", "all checks"), ("Through the proxy", "through the proxy"),
        ("A token from the NRF", "a token from the NRF"),
    )
    for file, column, title, subtitle, unit in (
        ("request-time", "Median, one at a time", "C++ answers about four times as fast",
         "Median time of one request, on one laptop", " µs"),
        ("request-rate", "Requests per second, 32 at once", "C++ serves more requests",
         "Requests per second, 32 at once, on one laptop", ""),
    ):
        found = [
            (label, [
                (number(speed[f"{kind}, {name}"][column]),
                 f"{number(speed[f'{kind}, {name}'][column]):,.0f}{unit}")
                for kind in ("Python", "C++")
            ]) for label, name in pairs
        ]
        highest = max(value for _, row in found for value, _ in row)
        result[file] = bars(title, subtitle, ("Python", "C++"), found, highest)

    agents = "measurements/agents.txt"
    rare = table(agents, "Attempts per minute")
    result["rare-attempts"] = lines(
        "Adding up small signs finds rare forbidden attempts",
        "Simulated attacks noticed within 15 minutes, 200 runs for each point",
        ("Each window alone", "Sum over windows"), "Forbidden attempts per minute (steps not to scale)",
        [float(name) for name in rare],
        [[number(row[name]) for row in rare.values()]
         for name in ("Each window alone", "Sum over windows")],
    )
    result["agents-together"] = bars(
        "The agents notice faults and forbidden attempts, but not quiet theft",
        "Share of 100 simulated runs for each case", ("Person told", "Isolation proposed"),
        [(name, [percent(row["Person told"]), percent(row["Proposes to isolate that function"])])
         for name, row in table(agents, "Case").items()], 100,
    )

    training = table("measurements/training.txt", "Attack")
    result["training"] = bars(
        "Training that knows the hour and the load notices more at night",
        "Share of events that raise an alarm during an attack at 1:00 UTC (synthetic traffic)",
        ("Simple training", "Validated training"),
        [(name, [percent(row["Simple, night"]), percent(row["Validated, night"])])
         for name, row in training.items()], 100,
    )

    outage = table("measurements/outage.txt", "Hub")
    cut = [
        (f"Device asks every {name}", row["Longest of 10"])
        for name, row in table("measurements/hub.txt", "Device asks every").items()
    ] + [
        (f"{label}, Hub {hub.lower()}", row[column].split(", ")[1])
        for column, label in (
            ("Filter locked, median and longest", "Device filter"),
            ("Slice withdrawn, median and longest", "Slice"),
        ) for hub, row in outage.items()
    ]
    result["time-to-cut-off"] = bars(
        "Access ends within seconds, even if the Hub fails",
        "Longest measured time until access ended, on one computer", ("Time",),
        [(name, [(number(value), value)]) for name, value in cut], 16,
    )

    ntn = {
        name: row for name, row in table("measurements/ntn.txt", "Report").items()
        if name in NTN_ROWS
    }
    result["satellite-position"] = bars(
        "The position check misses lies below about 10 km",
        "Position reports accepted, of 2,000 simulated satellite passes for each row",
        ("Honest report", "False report"),
        [(name, [percent(row["Accepted"]), None] if name.startswith("Honest")
          else [None, percent(row["Accepted"])]) for name, row in ntn.items()], 100,
    )
    return result


NTN_ROWS = (
    "Honest", "Honest, beam of 500 km radius", "Claims a place 5 km away",
    "Claims a place 9 km away", "Claims a place 11 km away", "Claims a place 20 km away",
    "Relay adds 10 microseconds", "Relay adds 30 microseconds", "Relay adds 100 microseconds",
)


def main() -> None:
    """Write the plots, or compare them with the stored ones."""
    parser = argparse.ArgumentParser(description="Draw the plots from the stored measurements.")
    parser.add_argument("--check", action="store_true", help="only compare, change nothing")
    args = parser.parse_args()
    folder = DOCS / "plots"
    drawn = plots()
    if args.check:
        stored = {path.stem: path.read_text(encoding="utf-8") for path in folder.glob("*.svg")}
        wrong = sorted(name for name in drawn | stored if drawn.get(name) != stored.get(name))
        if wrong:
            sys.exit(f"these plots do not match the measurements: {', '.join(wrong)}")
        return
    folder.mkdir(exist_ok=True)
    for name, content in drawn.items():
        (folder / f"{name}.svg").write_text(content, encoding="utf-8")
    print(f"{len(drawn)} plots in {folder}")


if __name__ == "__main__":
    main()
