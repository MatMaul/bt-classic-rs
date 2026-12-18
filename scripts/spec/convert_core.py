#!/usr/bin/env python3
"""Convert the Bluetooth Core Specification v6.3 PDF to Markdown.

Every part in the PDF outline is emitted except:
  * the Volume 0 consolidated table of contents (replaced by ``index.md``);
  * parts/volumes marked "[This ... Is No Longer Used]".

Parts are discovered from the PDF outline, so no page map needs maintenance
when the specification is updated.  Volume 4, Part E (HCI) is split by
chapter for easier navigation.
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import sys
import unicodedata
from collections import defaultdict
from pathlib import Path

import pdfplumber

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent.parent
SPEC = ROOT / "spec"
if not SPEC.is_dir():
    SPEC = ROOT.parent / "spec"
HERE = SPEC / "core"
PDF = SPEC / "_pdfs" / "Core_v6.3.pdf"
OUT = HERE

PAGE_OFFSET = 0  # printed page == PDF page in v6.3
SPEC_VERSION = "6.3"
SPEC_DATE = "2026-05-05"
SOURCE_NAME = "Core_v6.3.pdf"

# ---------------------------------------------------------------------------
# Part map derived from the PDF outline.  start/end are 1-based PDF pages.
#
# The v6.3 PDF has no appended amendment; every part is a normal part of the
# outline.  Parts/volumes marked "[This ... Is No Longer Used]" and the Vol 0
# consolidated TOC are skipped.
# ---------------------------------------------------------------------------


# Short, stable file slugs per part.  Only names live here; page ranges and
# titles come from the outline.
PART_SLUGS = {
    "0C": "version-history", "0D": "core-configurations",
    "1A": "architecture", "1B": "acronyms", "1C": "change-history",
    "1E": "terminology", "1F": "error-codes",
    "2A": "radio", "2B": "baseband", "2C": "lmp", "2F": "msc",
    "2G": "sample-data", "2H": "security",
    "3A": "l2cap", "3B": "sdp", "3C": "gap", "3D": "test-support",
    "3F": "att", "3G": "gatt", "3H": "security-manager",
    "4A": "uart", "4B": "usb", "4C": "sd", "4D": "3wire-uart",
    "4E": "hci",
    "6A": "phy", "6B": "link-layer", "6C": "sample-data", "6D": "msc",
    "6E": "le-link-layer-security", "6F": "rfphy-test-modes",
    "6G": "isoal", "6H": "channel-sounding",
    "7A": "mws-logical", "7B": "wci-1", "7C": "wci-2",
}


def load_parts(pdf_path: Path = PDF) -> list[dict]:
    """Build the part list from the PDF outline (bookmarks)."""
    import pymupdf

    doc = pymupdf.open(str(pdf_path))
    try:
        outline = doc.get_toc(simple=True)
        n_pages = len(doc)
    finally:
        doc.close()

    items: list[dict] = []
    vol = None
    for level, title, page in outline:
        if level == 2:
            m = re.match(r"Vol\s+(\d+)\s*:", title)
            if m:
                vol = int(m.group(1))
                items.append({"kind": "vol", "vol": vol, "start": page})
        elif level == 3 and vol is not None:
            m = re.match(r"Part\s+([A-Z])\s*[:.]\s*(.*)$", title)
            if m:
                items.append({"kind": "part", "vol": vol,
                              "letter": m.group(1),
                              "title": m.group(2).strip(),
                              "start": page})

    parts: list[dict] = []
    for i, item in enumerate(items):
        if item["kind"] != "part":
            continue
        title = item["title"]
        if "no longer used" in title.lower():
            continue
        if item["vol"] == 0 and item["letter"] == "A":
            continue  # consolidated TOC is replaced by the generated index
        end = items[i + 1]["start"] - 1 if i + 1 < len(items) else n_pages
        key = f"{item['vol']}{item['letter']}"
        parts.append({
            "key": key,
            "vol": item["vol"],
            "letter": item["letter"],
            "title": title,
            "start": item["start"],
            "end": end,
            "emit": True,
            "slug": PART_SLUGS.get(key, slug(title, 50)),
            "hci_split": item["vol"] == 4 and item["letter"] == "E",
        })
    return parts

# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------

def norm(s: str) -> str:
    s = unicodedata.normalize("NFKD", s).lower()
    s = re.sub(r"[^a-z0-9]+", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def slug(s: str, maxlen: int = 60) -> str:
    s = unicodedata.normalize("NFKD", s).lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    s = re.sub(r"-+", "-", s)
    return s[:maxlen].rstrip("-") or "section"


def clean_text(s: str) -> str:
    s = s.replace("\u00ad", "")
    s = re.sub(r"\(cid:\d+\)", "", s)
    s = re.sub(r"[ \t]+", " ", s)
    return s.strip()


# ---------------------------------------------------------------------------
# PDF line extraction
# ---------------------------------------------------------------------------

def page_lines(page) -> list[dict]:
    out = []
    for ln in page.extract_text_lines(return_chars=True):
        if not ln["text"].strip():
            continue
        chars = ln["chars"]
        fonts: dict[tuple[str, float], int] = {}
        for ch in chars:
            k = (ch["fontname"].split("+")[-1], round(ch["size"], 1))
            fonts[k] = fonts.get(k, 0) + 1
        font, size = max(fonts, key=fonts.get)
        out.append({
            "text": clean_text(ln["text"]),
            "x0": ln["x0"], "x1": ln["x1"], "top": ln["top"], "bottom": ln["bottom"],
            "font": font, "size": size,
            "bold": "bold" in font.lower(),
            "italic": "italic" in font.lower(),
            "chars": chars,
        })
    return out


def is_header_footer(line: dict) -> bool:
    # The running header sits at the top of every content page: the first
    # line (BLUETOOTH CORE SPECIFICATION ...) at y~26 and the italic part
    # title at y~47.  Body text starts at y>=66.
    if line["top"] < 50 or line["top"] > 780:
        return True
    t = line["text"]
    if "BLUETOOTH CORE SPECIFICATION Version" in t:
        return True
    if "Version Date:" in t or "Bluetooth SIG Proprietary" in t:
        return True
    if re.match(r"^Page \d+ of \d+$", t):
        return True
    return False


def body_lines(page) -> list[dict]:
    return [l for l in page_lines(page) if not is_header_footer(l)]


# ---------------------------------------------------------------------------
# TOC parsing
# ---------------------------------------------------------------------------

NUM_RE = re.compile(r"^\s*((?:\d+|[A-Z])(?:\.\d+)*)\s*(.*)$")


def make_entry(text: str, page_no: int, x0: float) -> dict | None:
    text = clean_text(text).rstrip(" .")
    nm = NUM_RE.match(text)
    if nm and nm.group(1) and any(c.isdigit() for c in nm.group(1)) and nm.group(2).strip():
        number, name = nm.group(1), re.sub(r"(\w)- (\w)", r"\1-\2", nm.group(2).strip())
        return {"number": number, "title": f"{number} {name}",
                "name": name, "depth": number.count("."),
                "page": page_no, "x0": x0}
    if text.startswith("Appendix"):
        return {"number": None, "title": text, "name": text,
                "depth": 0, "page": page_no, "x0": x0}
    return None


def split_trailing_page(text: str, max_page: int = 9999):
    m = re.match(r"^(.*?)(\d+)$", text.rstrip())
    if not m:
        return None
    title, digits = m.group(1).rstrip(" ."), m.group(2)
    pageno = int(digits)
    if 1 <= pageno <= max_page:
        return title, pageno
    # The page number can be glued to a title ending in a digit (e.g.
    # "...function h4" + "3297" -> "...function h43297").  Try the
    # usual 4- and 3-digit page-number widths.
    for k in (4, 3):
        if len(digits) > k:
            p = int(digits[-k:])
            t = (title + digits[:-k]).rstrip(" .")
            if 1 <= p <= max_page:
                return t, p
    return None


def parse_toc(pdf, start_pdf: int, max_pages: int = 200,
              page_offset: int = 1) -> list[dict]:
    """Parse a table of contents.

    ``page_offset`` is ``pdf_page - printed_page``: 1 for the core spec,
    whose printed page numbers start at 2 on PDF page 3, and 0 for profile
    specifications whose printed and PDF page numbers agree.
    """
    entries: list[dict] = []
    pending = None
    for pn in range(start_pdf, start_pdf + max_pages):
        if pn > len(pdf.pages):
            break
        # The TOC ends immediately before the first page referenced by it.
        if entries and (pn - page_offset) >= min(e["page"] for e in entries):
            break
        page = pdf.pages[pn - 1]
        hits = 0
        for l in body_lines(page):
            txt = l["text"].strip()
            if pending and re.fullmatch(r"\d+", txt):
                hits += 1
                e = make_entry(pending["text"], int(txt), pending["x0"])
                if e:
                    entries.append(e)
                pending = None
                continue
            has_page_column = (re.search(r"\.{2,}", txt) is not None
                               or l["x1"] >= pdf.pages[0].width * 0.8)
            sp = (split_trailing_page(txt, max_page=len(pdf.pages))
                  if has_page_column else None)
            if sp:
                title, page_no = sp
                if pending:
                    hits += 1
                    e = make_entry((pending["text"] + " " + title).strip(),
                                   page_no, pending["x0"])
                    if e:
                        entries.append(e)
                    pending = None
                    continue
                nm = NUM_RE.match(title)
                if ((nm and nm.group(1) and any(c.isdigit() for c in nm.group(1))
                     and nm.group(2).strip()) or title.startswith("Appendix")):
                    hits += 1
                    e = make_entry(title, page_no, l["x0"])
                    if e:
                        entries.append(e)
                    continue
            nm = NUM_RE.match(txt)
            if (nm and nm.group(1) and any(c.isdigit() for c in nm.group(1))
                    and nm.group(2).strip() and l["x0"] < 260):
                pending = {"text": txt, "x0": l["x0"]}
                continue
            # Appendix headings have no numeric prefix, and their titles can
            # wrap onto a continuation line before the page number.
            if re.match(r"^Appendix\s+[A-Z]\b", txt) and l["x0"] < 260:
                pending = {"text": txt, "x0": l["x0"]}
                continue
            if pending and l["x0"] > pending["x0"]:
                pending = {"text": pending["text"] + " " + txt, "x0": pending["x0"]}
        if entries and hits == 0:
            break
    return entries


# ---------------------------------------------------------------------------
# Scope filter
# ---------------------------------------------------------------------------

def excluded_numbers(entries: list[dict], part: dict) -> set[str]:
    """Return section numbers that are out of scope.

    The full specification is now emitted, so nothing is excluded.  The
    function and the ``ex`` plumbing are kept so a future profile- or
    scope-restricted conversion can re-enable filters here.
    """
    return set()


def entry_excluded(entry: dict, ex: set[str]) -> bool:
    n = entry.get("number")
    if not n:
        return False
    if n in ex:
        return True
    return any(n.startswith(x + ".") for x in ex)


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------

def _lineify_chars(chars: list[dict]) -> str:
    if not chars:
        return ""
    chars = sorted(chars, key=lambda c: (c["top"], c["x0"]))
    lines: list[list] = []
    for c in chars:
        if not lines or abs(c["top"] - lines[-1][0]) > 3:
            lines.append([c["top"], []])
        lines[-1][1].append(c)
    out_lines = []
    for _, cs in lines:
        cs.sort(key=lambda c: c["x0"])
        s = ""
        prev = None
        for c in cs:
            if prev is not None and c["x0"] - prev["x1"] > 1.2:
                s += " "
            s += c["text"]
            prev = c
        if s.strip():
            out_lines.append(s.strip())
    return "<br>".join(out_lines)


def _cluster(values: list[float], tol: float = 1.5) -> list[float]:
    """Collapse near-identical coordinates into single grid boundaries."""
    groups: list[list[float]] = []
    for v in sorted(values):
        if groups and v - groups[-1][-1] <= tol:
            groups[-1].append(v)
        else:
            groups.append([v])
    return [sum(g) / len(g) for g in groups]


def table_rules(page, bbox) -> tuple[list, list]:
    """Horizontal and vertical rules drawn inside ``bbox``.

    Merged cells cannot be read back from pdfplumber's grid: it snaps partial
    rules into full ones, so one tall cell looks like several short cells and
    its text is scattered over them.  The drawn segments are collected
    separately, because a missing rule between two grid slots means the slots
    belong to the same cell.

    Tables also separate cells with the edge of a background fill instead of a
    line, so fill borders count as rules as well.  Two kinds of fill border
    must not: one drawn inside another fill (shading is often painted twice
    per cell) and one that crosses a shape spanning several cells (a band of
    shading over a cell that continues below it).
    """
    hs: list[tuple[float, float, float]] = []
    vs: list[tuple[float, float, float]] = []
    drawn: list[tuple[float, float, float]] = []
    shapes: list[tuple[float, float, float, float]] = []
    fills: list[tuple[float, float, float, float]] = []
    for attr in ("lines", "rects", "curves"):
        for o in getattr(page, attr, ()) or ():
            if o["x1"] < bbox[0] - 2 or o["x0"] > bbox[2] + 2:
                continue
            if o["bottom"] < bbox[1] - 2 or o["top"] > bbox[3] + 2:
                continue
            box = (o["x0"], o["top"], o["x1"], o["bottom"])
            width, height = o["x1"] - o["x0"], o["bottom"] - o["top"]
            if height <= 1.5 and width > 1.5:
                hs.append((o["x0"], o["x1"], (o["top"] + o["bottom"]) / 2))
            elif width <= 1.5 and height > 1.5:
                vs.append((o["top"], o["bottom"], (o["x0"] + o["x1"]) / 2))
                drawn.append((o["top"], o["bottom"], (o["x0"] + o["x1"]) / 2))
            elif attr == "rects" and width > 1.5 and height > 1.5:
                shapes.append(box)
                if not o.get("stroke"):
                    fills.append(box)

    def inside(i: int, x0, top, x1, bottom) -> bool:
        area = (x1 - x0) * (bottom - top)
        return any(j != i and bx0 <= x0 + 1 and bx1 >= x1 - 1
                   and btop <= top + 1 and bbottom >= bottom - 1
                   and (bx1 - bx0) * (bbottom - btop) > area + 1
                   for j, (bx0, btop, bx1, bbottom) in enumerate(fills))

    def crosses_h(y: float, x0: float, x1: float) -> bool:
        return any(top + 0.5 < y < bottom - 0.5
                   and min(x1, sx1) - max(x0, sx0) > 1
                   for sx0, top, sx1, bottom in shapes)

    def crosses_v(x: float, top: float, bottom: float) -> bool:
        return any(sx0 + 0.5 < x < sx1 - 0.5
                   and min(bottom, sbot) - max(top, stop) > 1
                   for sx0, stop, sx1, sbot in shapes)

    for i, (x0, top, x1, bottom) in enumerate(fills):
        if inside(i, x0, top, x1, bottom):
            continue
        if not crosses_h(top, x0, x1):
            hs.append((x0, x1, top))
        if not crosses_h(bottom, x0, x1):
            hs.append((x0, x1, bottom))
        if not crosses_v(x0, top, bottom):
            vs.append((top, bottom, x0))
        if not crosses_v(x1, top, bottom):
            vs.append((top, bottom, x1))
    # Where a drawn vertical rule ends between two rows, the row boundary is
    # that ending rather than a horizontal rule.
    hs.extend((x, x, top) for top, _bottom, x in drawn)
    hs.extend((x, x, bottom) for _top, bottom, x in drawn)
    return hs, vs


# Tolerance for matching a rule against a cell edge. One table's rules line up
# to well under a point; distinct rules are never this close together.
RULE_SNAP = 1.5


def _at(rules: list, pos: float) -> list[tuple[float, float]]:
    """The rule extents drawn at ``pos``, as ``(start, end)`` pairs."""
    pos = round(pos, 1)
    return [(round(a, 1), round(b, 1)) for a, b, at in rules
            if abs(round(at, 1) - pos) <= RULE_SNAP]


def has_h_rule(hs, x0: float, x1: float, y: float) -> bool:
    """Whether a rule separates the slots above and below ``y``.

    Tables are ruled cell by cell, so the boundary of a row can be drawn as
    short segments that only meet at the table's edges, which is why the
    extent of everything found at ``y`` counts rather than one segment.
    """
    extents = _at(hs, y)
    if not extents:
        return False
    return (min(a for a, _b in extents) <= round(x0, 1) + RULE_SNAP
            and max(b for _a, b in extents) >= round(x1, 1) - RULE_SNAP)


def has_v_rule(vs, y0: float, y1: float, x: float) -> bool:
    """Whether a rule separates the slots left and right of ``x``.

    Unlike a row boundary, the rules along a column boundary stop where the
    cells beside them are merged, so the segments have to cover the slot
    instead of merely reaching past its ends.
    """
    spans = sorted(_at(vs, x))
    if not spans:
        return False
    end = round(y0, 1)
    limit = round(y1, 1)
    for start, stop in spans:
        if start > end + RULE_SNAP:
            break
        end = max(end, stop)
        if end >= limit - RULE_SNAP:
            return True
    return end >= limit - RULE_SNAP


def table_grid(page, t, rules, pad: float = 4.0) -> dict:
    """Extract the table's cells, honouring merged rows and columns.

    The grid comes from the drawn rules, not from pdfplumber's cell slots:
    pdfplumber snaps its grid to the page's edges, so a reported boundary can
    sit several points away from the rule that actually separates two columns.
    Returns the grid boundaries, the logical cells, a text grid in which the
    top-left slot of a merged cell holds its text and the slots it covers stay
    empty, and the cell occupancy used to decide whether the table is real.
    """
    hs, vs = rules
    empty = {"xs": [], "ys": [], "cells": [], "grid": [], "filled": 0,
             "slots": 0}
    if not hs or not vs:
        return empty
    xs = _cluster([t.bbox[0], t.bbox[2]] + [x for _a, _b, x in vs])
    ys = _cluster([t.bbox[1], t.bbox[3]] + [y for _a, _b, y in hs])
    ncols, nrows = len(xs) - 1, len(ys) - 1
    if ncols < 1 or nrows < 1:
        return empty
    # Rowspan: a band ends where a rule crosses it.
    spans = []
    for c in range(ncols):
        r = 0
        while r < nrows:
            start = r
            while r < nrows - 1 and not has_h_rule(hs, xs[c], xs[c + 1],
                                                    ys[r + 1]):
                r += 1
            spans.append([c, c, start, r])
            r += 1
    # Colspan: adjacent columns sharing a band range with no rule between.
    cells = []
    for span in sorted(spans, key=lambda s: (s[2], s[0])):
        last = cells[-1] if cells else None
        if (last is not None and last[2] == span[2] and last[3] == span[3]
                and last[1] + 1 == span[0]
                and not has_v_rule(vs, ys[span[2]], ys[span[3] + 1],
                                   xs[span[0]])):
            last[1] = span[1]
        else:
            cells.append(span)
    chars: list[list[dict]] = [[] for _ in cells]
    for ch in page.chars:
        cx = (ch["x0"] + ch["x1"]) / 2
        cy = (ch["top"] + ch["bottom"]) / 2
        if not ys[0] - 2 <= cy <= ys[-1] + 2:
            continue
        target = near = None
        for i, (c0, c1, r0, r1) in enumerate(cells):
            if not ys[r0] - 2 <= cy <= ys[r1 + 1] + 2:
                continue
            if xs[c0] - 2 <= cx <= xs[c1 + 1] + 2:
                target = i
                break
            if near is None and xs[c0] - pad <= cx <= xs[c1 + 1] + pad:
                near = i
        chosen = target if target is not None else near
        if chosen is not None:
            chars[chosen].append(ch)
    grid = [["" for _ in range(ncols)] for _ in range(nrows)]
    filled = 0
    for (c0, _c1, r0, _r1), bucket in zip(cells, chars):
        text = _lineify_chars(bucket)
        if text:
            filled += 1
        grid[r0][c0] = text
    return {"xs": xs, "ys": ys, "cells": cells, "grid": grid,
            "filled": filled, "slots": nrows * ncols}


def table_stats(t, grid) -> tuple[int, int, int, float, float, float, list]:
    rows = len(grid["grid"])
    cols = len(grid["xs"]) - 1 if len(grid["xs"]) > 1 else 0
    nonempty = grid["filled"]
    ratio = nonempty / grid["slots"] if grid["slots"] else 0.0
    x0, top, x1, bottom = t.bbox
    return rows, cols, nonempty, ratio, x1 - x0, bottom - top, grid["grid"]


def good_table(t, grid, has_fig_caption=False, has_table_caption=False) -> bool:
    rows, cols, nonempty, ratio, w, h, data = table_stats(t, grid)
    if rows < 2 or cols < 2 or nonempty < 4:
        return False
    if w < 35 or h < 12:
        return False
    if has_table_caption:
        return True
    if has_fig_caption:
        return False
    header = " ".join((c or "") for c in data[0]).lower() if data else ""
    first_col = " ".join((r[0] or "") for r in data if r).lower()
    bit_like = ("bit" in header or "bits" in header or
                "bit" in first_col or "value" in header or "parameter" in header)
    if ratio >= 0.5 or (bit_like and ratio >= 0.25):
        return True
    return False


def page_tables(page) -> list[dict]:
    lines = body_lines(page)
    fig_caps = [(l["top"], l["text"]) for l in lines
                if CAPTION_RE.match(l["text"]) and l["text"].lower().startswith("figure")]
    tab_caps = [(l["top"], l["text"]) for l in lines
                if CAPTION_RE.match(l["text"]) and l["text"].lower().startswith("table")]

    def near(caps, bbox):
        top, bottom = bbox[1], bbox[3]
        return any(top - 130 <= t <= bottom + 130 for t, _ in caps)

    found = []
    for t in page.find_tables(table_settings={
            "vertical_strategy": "lines", "horizontal_strategy": "lines"}):
        grid = table_grid(page, t, table_rules(page, t.bbox))
        if not good_table(t, grid, near(fig_caps, t.bbox),
                          near(tab_caps, t.bbox)):
            continue
        _rows, _cols, _nonempty, _ratio, w, h, _grid = table_stats(t, grid)
        caption = None
        for l in lines:
            if CAPTION_RE.match(l["text"]):
                cy = (l["top"] + l["bottom"]) / 2
                x0, top, x1, bottom = t.bbox
                if top - 2 <= cy <= bottom + 2:
                    caption = l["text"]
                    break
        found.append({"bbox": t.bbox, "bottom": t.bbox[3], "xs": grid["xs"],
                      "grid": grid["grid"], "area": w * h,
                      "caption": caption})
    # Drop nested / duplicate tables, keeping the larger one.
    found.sort(key=lambda t: t["area"], reverse=True)
    kept = []
    for t in found:
        bx0, btop, bx1, bbot = t["bbox"]
        dup = False
        for k in kept:
            kx0, ktop, kx1, kbot = k["bbox"]
            ix0, itop = max(bx0, kx0), max(btop, ktop)
            ix1, ibot = min(bx1, kx1), min(bbot, kbot)
            if ix1 > ix0 and ibot > itop:
                inter = (ix1 - ix0) * (ibot - itop)
                if inter > 0.7 * min(t["area"], k["area"]):
                    dup = True
                    break
        if not dup:
            kept.append(t)
    return kept


def line_in_table(line: dict, tables: list[dict]) -> bool:
    chars = line.get("chars") or []
    if not chars:
        return False
    inside = 0
    for ch in chars:
        cx = (ch["x0"] + ch["x1"]) / 2
        cy = (ch["top"] + ch["bottom"]) / 2
        for t in tables:
            x0, top, x1, bottom = t["bbox"]
            if x0 - 2 <= cx <= x1 + 2 and top - 2 <= cy <= bottom + 2:
                inside += 1
                break
    return inside >= max(1, int(0.6 * len(chars)))


def cell_md(s: str | None) -> str:
    if not s:
        return ""
    s = s.replace("\r", "").replace("\n", "<br>")
    s = s.replace("|", "\\|")
    s = re.sub(r"[ \t]+", " ", s).strip()
    return s


def table_md(grid: list[list[str]]) -> str:
    """Render a text grid as a Markdown table.

    Every cell keeps its column: merged cells put their text in the top-left
    slot they cover, and the covered slots stay empty, which is how the table
    reads on the page.  Columns and rows that carry no text at all are
    dropped.
    """
    rows = [[cell_md(c) for c in r] for r in grid]
    rows = [r for r in rows if any(r)]
    if len(rows) < 2:
        return ""
    cols = len(rows[0])
    keep = [j for j in range(cols) if any(r[j] for r in rows)]
    if len(keep) < 2:
        return ""
    rows = [[r[j] for j in keep] for r in rows]
    out = ["| " + " | ".join(rows[0]) + " |",
           "|" + "|".join(["---"] * len(keep)) + "|"]
    for r in rows[1:]:
        out.append("| " + " | ".join(r) + " |")
    return "\n".join(out)


def merge_continuation(prev: dict, cont: dict) -> bool:
    """Append ``cont`` to ``prev`` when ``cont`` continues the same table.

    Both tables must share their column boundaries; the header rows the
    specification repeats on a continuation page are dropped.
    """
    if not prev.get("xs") or not cont.get("xs"):
        return False
    if len(prev["xs"]) != len(cont["xs"]):
        return False
    if any(abs(a - b) > 2.5 for a, b in zip(prev["xs"], cont["xs"])):
        return False
    if not cont["grid"]:
        return False
    repeat = 0
    for head, row in zip(prev["grid"], cont["grid"]):
        if not any(head) or head != row:
            break
        repeat += 1
    prev["grid"].extend(cont["grid"][repeat:])
    prev["bottom"] = cont["bottom"]
    return True


# ---------------------------------------------------------------------------
# Heading matching
# ---------------------------------------------------------------------------

def heading_level(entry: dict) -> int:
    return min(entry["depth"] + 2, 6)


def find_heading(lines: list[dict], used: set[int], entry: dict,
                 min_size: float = 13, fuzzy: bool = True):
    exp = norm(entry["title"])
    if not exp:
        return None, 0
    # Pass 1: exact / prefix / fuzzy over bold lines.
    best = None
    for i, l in enumerate(lines):
        if i in used or l.get("in_table"):
            continue
        if not (l["bold"] or l["size"] >= min_size):
            continue
        txt = norm(l["text"])
        if not txt:
            continue
        if txt == exp:
            return i, 1
        if exp.startswith(txt) and len(txt) >= 8:
            joined = txt
            cnt = 1
            j = i + 1
            while j < len(lines) and cnt < 5 and j not in used:
                nl = lines[j]
                if not nl["bold"] or nl.get("in_table"):
                    break
                if nl["top"] - lines[j - 1]["bottom"] > 9:
                    break
                joined = norm(joined + " " + nl["text"])
                cnt += 1
                if joined == exp:
                    return i, cnt
                if len(joined) > len(exp) + 12:
                    break
                j += 1
        if txt.startswith(exp) and len(exp) >= 8:
            return i, 1
        if fuzzy:
            ratio = difflib.SequenceMatcher(None, txt, exp).ratio()
            if ratio > 0.93:
                if best is None or ratio > best[2]:
                    best = (i, 1, ratio)
    if best:
        return best[0], best[1]
    return None, 0


def fallback_heading(line: dict):
    """Return (level, title) for a numbered heading not present in the TOC."""
    txt = line["text"].strip()
    if not line["bold"]:
        return None
    if not re.search(r"[A-Za-z]", txt):
        return None
    m = re.match(r"^(\d+(?:\.\d+)+)\s+(\S.*)$", txt)
    if m:
        return min(m.group(1).count(".") + 2, 6), txt
    m = re.match(r"^(\d+)\s+([A-Z][^.]{3,})$", txt)
    if m:
        return 2, txt
    m = re.match(r"^(Appendix\s+[A-Z])\b[ .:]*(.*)$", txt, re.I)
    if m:
        return 2, txt
    if line["size"] >= 15.5 and len(txt) < 120:
        return 2, txt
    return None


# ---------------------------------------------------------------------------
# Page rendering
# ---------------------------------------------------------------------------

def join_para(par: list[dict]) -> str:
    if not par:
        return ""
    text = par[0]["text"]
    for prev, cur in zip(par, par[1:]):
        nxt = cur["text"]
        if text.endswith("-") and nxt[:1].islower():
            text = text + nxt
        else:
            text = text.rstrip() + " " + nxt.lstrip()
    return re.sub(r"\s+", " ", text).strip()


def ends_terminal(text: str) -> bool:
    return bool(re.search(r"[.!?:;)\]}\"”’]\s*$", text.strip()))


BULLET_RE = re.compile(r"^[•▪●■◦‣·–—-]\s*")
LIST_RE = re.compile(r"^(\d+|[a-zA-Z]|[ivxIVX]+)[.)]\s+|^\(\d+\)\s+|^\(\w\)\s+")
CAPTION_RE = re.compile(r"^(Figure|Table)\s+\d+(?:\.\d+)*\s*[:.]", re.I)
NOTICE_RE = re.compile(r"^This [Ss]ection was amended on 2024-06-11")
LABEL_RE = re.compile(r"^[A-Z][A-Za-z0-9 /()&,_'\-]{0,70}:$")


def is_layout_line(line: dict) -> bool:
    t = line["text"]
    if len(re.findall(r"\s{3,}", t)) >= 2:
        return True
    if re.search(r"_{4,}|\.{6,}", t):
        return True
    return False


def is_data_line(line: dict) -> bool:
    """Detect hex/register sample data and bit diagrams worth preserving."""
    t = line["text"].strip()
    if not t or len(t) > 220:
        return False
    # Register-style assignments: K_enc: ..., g1: [8] ..., CL[0] = ...
    if re.match(r"^(K_[A-Za-z0-9_]+|g[12]|BD_ADDR[_A-Za-z0-9]*|CLK?\[|CLK\b|L\s*=|"
                r"Rand|AU_RAND|SRES|ACO|COF|E_?[123]|A[_r]|"
                r"Link key|Encryption key|PIN|IN_RAND)", t, re.I):
        if re.search(r"\b[0-9a-f]{4,}\b", t, re.I) or re.search(r"[0-9a-f]{2}(\s+[0-9a-f]{2}){4,}", t, re.I):
            return True
    if len(re.findall(r"\b[0-9a-f]{6,}\b", t, re.I)) >= 2:
        return True
    if re.match(r"^[0-9a-f]{2}(\s+[0-9a-f]{2}){5,}", t, re.I):
        return True
    # Lines with many short numeric tokens (bit/clock diagrams).
    if re.match(r"^L\s*=\s*\d+$", t):
        return True
    nums = re.findall(r"\b\d{1,3}\b", t)
    words = re.findall(r"[A-Za-z]{3,}", t)
    if len(t) < 160 and len(nums) >= 7 and len(words) <= 4 and len(t.split()) >= 8:
        return True
    return False


def render_page(page, printed_page: int, expected: list[dict],
                ex: set[str], state: dict, min_heading_size: float = 13,
                collect_footnotes: bool = True) -> list[dict]:
    """Render one PDF page to a list of element dicts.

    state carries the current heading/chunk/exclusion across pages.
    collect_footnotes can be disabled for documents (such as profile specs)
    whose body text uses the same size as footnote text.
    """
    lines = body_lines(page)
    footnotes = []
    keep = []
    i = 0
    while i < len(lines):
        l = lines[i]
        if (collect_footnotes and l["size"] <= 10.2 and l["top"] > 700
                and re.match(r"^\d+\.", l["text"])):
            fn = l["text"]
            j = i + 1
            while (j < len(lines) and lines[j]["size"] <= 10.2
                   and lines[j]["top"] - lines[j - 1]["bottom"] <= 8):
                fn += " " + lines[j]["text"]
                j += 1
            footnotes.append(fn)
            i = j
            continue
        keep.append(l)
        i += 1
    lines = keep
    tables = page_tables(page)
    for i, l in enumerate(lines):
        l["idx"] = i
        l["in_table"] = line_in_table(l, tables)

    used: set[int] = set()
    heads: dict[int, dict] = {}
    # Match every expected heading, including excluded ones (the latter are
    # needed to know where excluded content begins/ends).
    for entry in expected:
        idx, cnt = find_heading(lines, used, entry, min_heading_size)
        if idx is None:
            state.setdefault("missing", []).append(
                {"page": printed_page, "title": entry["title"]})
            continue
        for j in range(idx, idx + cnt):
            used.add(j)
        heads[idx] = {"entry": entry, "count": cnt,
                      "excluded": entry_excluded(entry, ex)}

    # Fallback headings for numbered headings the TOC missed.
    for i, l in enumerate(lines):
        if i in used or l.get("in_table") or i in heads:
            continue
        fb = fallback_heading(l)
        if fb:
            level, title = fb
            m = re.match(r"^(\d+(?:\.\d+)*)\s", title)
            number = m.group(1) if m else None
            entry = {"number": number, "title": title, "name": title,
                     "depth": (number.count(".") if number else 0),
                     "page": printed_page, "x0": l["x0"], "fallback": True}
            if entry_excluded(entry, ex):
                heads[i] = {"entry": entry, "count": 1, "excluded": True}
            else:
                heads[i] = {"entry": entry, "count": 1, "excluded": False}
            used.add(i)

    # Build ordered items: text lines outside tables + table items.
    items: list[dict] = []
    for i, l in enumerate(lines):
        if l.get("in_table"):
            continue
        items.append({"kind": "line", "top": l["top"], "x0": l["x0"], "line": l, "idx": i})
    for t in tables:
        items.append({"kind": "table", "top": t["bbox"][1], "x0": t["bbox"][0],
                      "table": t})
    items.sort(key=lambda it: (it["top"], it["x0"]))

    # A table that runs into the bottom of the previous page is carried in
    # state; the next page's first table is its continuation.
    carried = state.pop("pending_table", None)
    if carried is not None:
        items.insert(0, {"kind": "table", "top": -1.0, "x0": 0.0,
                         "table": carried["table"], "chunk": carried["chunk"],
                         "page": carried["page"]})
        if (len(items) > 1 and items[1]["kind"] == "table"
                and merge_continuation(carried["table"], items[1]["table"])):
            del items[1]

    out: list[dict] = []

    def emit_heading(idx: int):
        h = heads[idx]
        entry = h["entry"]
        state["current_entry"] = entry
        state["current_excluded"] = h["excluded"]
        state["current_chunk"] = chunk_for_entry(entry, state)
        if h["excluded"]:
            return
        title = entry.get("display_title", entry["title"])
        level = heading_level(entry)
        out.append({"kind": "heading", "text": title, "level": level,
                    "entry": entry, "chunk": state["current_chunk"],
                    "page": printed_page})

    def flush_para(par: list[dict]):
        if not par:
            return
        text = join_para(par)
        if text:
            out.append({"kind": "para", "text": text,
                        "chunk": state["current_chunk"], "page": printed_page})
        par.clear()

    par: list[dict] = []
    # Continue a paragraph carried over from the previous page.
    pending = state.pop("pending_para", None)
    if pending:
        first = items[0] if items else None
        seed = False
        if first and first["kind"] == "line":
            idx = first["idx"]
            l = first["line"]
            special = (idx in heads or state["current_excluded"] or
                       NOTICE_RE.match(l["text"]) or CAPTION_RE.match(l["text"]) or
                       BULLET_RE.match(l["text"]) or LIST_RE.match(l["text"]) or
                       (l["bold"] and LABEL_RE.match(l["text"])) or is_layout_line(l) or is_data_line(l))
            if not special:
                par = [{"text": pending, "top": l["top"] - 14,
                        "bottom": l["top"] - 2, "x0": l["x0"], "chars": []}]
                seed = True
        if not seed:
            out.append({"kind": "para", "text": pending,
                        "chunk": state["current_chunk"], "page": printed_page})

    list_prefix = state.pop("pending_list", None)
    if list_prefix:
        first = items[0] if items else None
        special = True
        if first and first["kind"] == "line" and not state["current_excluded"]:
            idx = first["idx"]
            l = first["line"]
            special = (idx in heads or
                       NOTICE_RE.match(l["text"]) or CAPTION_RE.match(l["text"]) or
                       BULLET_RE.match(l["text"]) or LIST_RE.match(l["text"]) or
                       (l["bold"] and LABEL_RE.match(l["text"])) or is_layout_line(l))
        if special:
            out.append({"kind": "list", "text": list_prefix,
                        "chunk": state["current_chunk"], "page": printed_page})
            list_prefix = None
    i = 0
    while i < len(items):
        it = items[i]
        if it["kind"] == "table":
            flush_para(par)
            if not state["current_excluded"]:
                chunk = it.get("chunk", state["current_chunk"])
                start = it.get("page", printed_page)
                out.append({"kind": "table", "table": it["table"],
                            "chunk": chunk, "page": start})
                if it["table"].get("caption"):
                    out.append({"kind": "caption", "text": it["table"]["caption"],
                                "chunk": chunk, "page": start})
            i += 1
            continue

        l = it["line"]
        idx = it["idx"]
        if idx in heads:
            flush_para(par)
            emit_heading(idx)
            # Skip continuation lines belonging to this heading.
            cnt = heads[idx]["count"]
            i += 1
            while i < len(items) and items[i]["kind"] == "line" and items[i]["idx"] < idx + cnt:
                i += 1
            continue

        if state["current_excluded"]:
            i += 1
            continue

        txt = l["text"]
        # Amendment notice
        if NOTICE_RE.match(txt):
            flush_para(par)
            note = txt
            j = i + 1
            while j < len(items) and items[j]["kind"] == "line":
                nt = items[j]["line"]["text"]
                if ("Configuration and Compliance Updates" in nt or
                        nt.startswith("See page 0")):
                    note += " " + nt
                    j += 1
                else:
                    break
            out.append({"kind": "notice", "text": note,
                        "chunk": state["current_chunk"], "page": printed_page})
            i = j
            continue

        # Caption
        if CAPTION_RE.match(txt) and (l["italic"] or l["size"] <= 11):
            flush_para(par)
            cap = txt
            j = i + 1
            while j < len(items) and items[j]["kind"] == "line":
                nl = items[j]["line"]
                if (nl["italic"] and CAPTION_RE.match(nl["text"]) is None
                        and nl["top"] - items[j - 1]["line"]["bottom"] <= 8
                        and len(cap) < 200):
                    cap += " " + nl["text"]
                    j += 1
                else:
                    break
            out.append({"kind": "caption", "text": cap,
                        "chunk": state["current_chunk"], "page": printed_page})
            i = j
            continue

        # Bullets
        if ((BULLET_RE.match(txt) or LIST_RE.match(txt))
                and not is_data_line(l)
                and not re.match(r"^-\s*-{3,}", txt)):
            flush_para(par)
            item = BULLET_RE.sub("", txt).strip()
            j = i + 1
            while j < len(items) and items[j]["kind"] == "line":
                nl = items[j]["line"]
                if (BULLET_RE.match(nl["text"]) or LIST_RE.match(nl["text"])
                        or nl["top"] - items[j - 1]["line"]["bottom"] > 8
                        or nl.get("bold")
                        or (ends_terminal(item) and nl["text"][:1].isupper())):
                    break
                item = item.rstrip() + " " + nl["text"].lstrip()
                j += 1
            out.append({"kind": "list", "text": item,
                        "chunk": state["current_chunk"], "page": printed_page})
            i = j
            continue

        # Continuation of a list item from the previous page.
        if list_prefix is not None:
            flush_para(par)
            item = list_prefix + " " + txt
            j = i + 1
            while j < len(items) and items[j]["kind"] == "line":
                nl = items[j]["line"]
                if (BULLET_RE.match(nl["text"]) or LIST_RE.match(nl["text"])
                        or nl["top"] - items[j - 1]["line"]["bottom"] > 8
                        or nl.get("bold")
                        or (ends_terminal(item) and nl["text"][:1].isupper())):
                    break
                item = item.rstrip() + " " + nl["text"].lstrip()
                j += 1
            out.append({"kind": "list", "text": item,
                        "chunk": state["current_chunk"], "page": printed_page})
            list_prefix = None
            i = j
            continue

        # Layout / preformatted block
        if (is_layout_line(l) or is_data_line(l)
                or re.match(r"^-\s*-{3,}", txt)):
            flush_para(par)
            block = [l]
            j = i + 1
            while j < len(items) and items[j]["kind"] == "line":
                nl = items[j]["line"]
                if not (is_layout_line(nl) or is_data_line(nl)
                        or re.match(r"^-\s*-{3,}", nl["text"])):
                    break
                if nl["top"] - items[j - 1]["line"]["bottom"] > 10:
                    break
                block.append(nl)
                j += 1
            out.append({"kind": "pre", "text": "\n".join(b["text"] for b in block),
                        "chunk": state["current_chunk"], "page": printed_page})
            i = j
            continue

        # Bold label (e.g. "Description:")
        if l["bold"] and LABEL_RE.match(txt):
            flush_para(par)
            out.append({"kind": "label", "text": f"**{txt}**",
                        "chunk": state["current_chunk"], "page": printed_page})
            i += 1
            continue

        # Regular paragraph accumulation.
        if par:
            prev = par[-1]
            gap = l["top"] - prev["bottom"]
            if gap > 8 or abs(l["x0"] - prev["x0"]) > 14:
                flush_para(par)
        par.append(l)
        i += 1

    if out and out[-1]["kind"] == "list" and not ends_terminal(out[-1]["text"]):
        state["pending_list"] = out.pop()["text"]

    if par:
        text = join_para(par)
        last = par[-1]["text"].strip()
        if (text and not ends_terminal(last) and len(text) > 15
                and par[-1] is not None and par[-1].get("chars")):
            state["pending_para"] = text
            par.clear()
        else:
            flush_para(par)

    # A table still open at the bottom margin may continue on the next page.
    # A header plus one row that happens to end there is far more often a
    # complete small table than a table split in two, so those stay put.
    if (out and out[-1]["kind"] == "table"
            and out[-1]["table"].get("bottom", 0) >= page.height - 100
            and len(out[-1]["table"]["grid"]) >= 3):
        held = out.pop()
        state["pending_table"] = {"table": held["table"],
                                  "chunk": held["chunk"],
                                  "page": held["page"]}

    for el in out:
        if el["kind"] == "table":
            el["text"] = table_md(el.pop("table")["grid"])
    kept: list[dict] = []
    for i, el in enumerate(out):
        if el["kind"] == "table":
            if el["text"]:
                kept.append(el)
            continue
        if (el["kind"] == "caption" and i > 0
                and out[i - 1]["kind"] == "table" and not out[i - 1]["text"]):
            # The caption belongs to a table that rendered empty.
            continue
        kept.append(el)
    out[:] = kept

    if not state["current_excluded"]:
        for fn in footnotes:
            out.append({"kind": "footnote", "text": fn,
                        "chunk": state["current_chunk"], "page": printed_page})
    return out


# ---------------------------------------------------------------------------
# Anchors / chunks / naming
# ---------------------------------------------------------------------------

def github_slug(text: str) -> str:
    """Slug used by GitHub-flavoured Markdown for heading anchors."""
    s = text.strip().lower()
    s = re.sub(r"[^\w\s-]", "", s, flags=re.UNICODE)
    s = re.sub(r"\s+", "-", s).strip("-")
    return s or "section"


def compute_slugs(elements: list[dict]) -> dict[int, str]:
    """Map heading entry ids to GitHub-style heading slugs, in document order."""
    used: dict[str, int] = {}
    by_entry: dict[int, str] = {}
    for el in elements:
        if el["kind"] != "heading":
            continue
        base = github_slug(el["text"])
        n = used.get(base, 0)
        used[base] = n + 1
        by_entry[id(el["entry"])] = base if n == 0 else f"{base}-{n}"
    return by_entry


def chunk_for_entry(entry: dict, state: dict) -> str:
    if not state.get("hci_split"):
        return "main"
    n = entry.get("number") or ""
    if n.startswith("7."):
        parts = n.split(".")
        return f"{parts[0]}.{parts[1]}"
    if n == "7":
        return "7"
    if (entry.get("name") or "").startswith("Appendix") or n.startswith("Appendix"):
        m = re.match(r"Appendix\s+([A-Z])", entry.get("name") or entry.get("title") or "")
        return f"appendix-{m.group(1).lower()}" if m else "appendix"
    return n.split(".")[0] or "intro"


def part_filename(part: dict) -> str:
    name = part.get("slug") or slug(part["title"], 50)
    return f"vol{part['vol']}-part-{part['letter'].lower()}-{name}.md"


def chunk_filename(part: dict, chunk: str, title: str) -> str:
    short = re.sub(r"^[\d.]+\s+", "", title)
    short = re.sub(r"^Appendix\s+[A-Z]\s*", "", short, flags=re.I)
    return (f"vol{part['vol']}-part-{part['letter'].lower()}-hci-"
            f"{slug(chunk, 20)}-{slug(short, 40)}.md")


# ---------------------------------------------------------------------------
# Part conversion
# ---------------------------------------------------------------------------

def find_content_end(pdf, part: dict) -> int:
    """Last page carrying this part's running header.

    Trailing volume/part cover pages have no header and belong to the next
    part, so including them in the previous part creates garbage headings.
    """
    pat = re.compile(rf"Vol\s+{part['vol']},\s*Part\s+{part['letter']}\b")
    for pn in range(part["end"], part["start"], -1):
        txt = pdf.pages[pn - 1].extract_text() or ""
        if pat.search(txt[:800]):
            return pn
    return part["end"]


def convert_part(pdf, part: dict, out_dir: Path) -> dict:
    entries = parse_toc(pdf, part["start"], page_offset=PAGE_OFFSET)
    if not entries:
        raise RuntimeError(f"no TOC entries for {part['key']}")
    ex = excluded_numbers(entries, part)
    body_start = min(e["page"] for e in entries) + PAGE_OFFSET  # PDF page

    by_page: dict[int, list[dict]] = defaultdict(list)
    for e in entries:
        by_page[e["page"]].append(e)

    state = {
        "current_entry": None,
        "current_excluded": False,
        "current_chunk": "intro",
        "missing": [],
        "hci_split": bool(part.get("hci_split")),
    }
    content_end = find_content_end(pdf, part)
    elements: list[dict] = []
    for pdf_page in range(body_start, content_end + 1):
        printed = pdf_page - PAGE_OFFSET
        elements.extend(render_page(pdf.pages[pdf_page - 1], printed,
                                    by_page.get(printed, []), ex, state))

    if state.get("pending_list"):
        elements.append({"kind": "list", "text": state.pop("pending_list"),
                         "chunk": state["current_chunk"],
                         "page": content_end - PAGE_OFFSET})

    if state.get("pending_para"):
        elements.append({"kind": "para", "text": state.pop("pending_para"),
                         "chunk": state["current_chunk"],
                         "page": content_end - PAGE_OFFSET})

    if state.get("pending_table"):
        held = state.pop("pending_table")
        md = table_md(held["table"]["grid"])
        if md:
            elements.append({"kind": "table", "text": md,
                             "chunk": held["chunk"], "page": held["page"]})

    # Build chunks.
    chunks: dict[str, list[dict]] = defaultdict(list)
    for el in elements:
        chunks[el["chunk"]].append(el)

    # Stable chunk ordering by first occurrence.
    chunk_order = []
    for el in elements:
        if el["chunk"] not in chunk_order:
            chunk_order.append(el["chunk"])
    # Drop chunks that only contain a heading (e.g. the parent section 7).
    chunk_order = [c for c in chunk_order
                   if any(el["kind"] == "heading" for el in chunks[c])
                   and any(el["kind"] != "heading" for el in chunks[c])]

    # Group entries by chunk.
    entries_by_chunk: dict[str, list[dict]] = defaultdict(list)
    for e in entries:
        if entry_excluded(e, ex):
            continue
        chunk = chunk_for_entry(e, state)
        entries_by_chunk[chunk].append(e)

    # If split, write one file per chunk plus an index; otherwise one file.
    written = []
    if part.get("hci_split"):
        # Chunk display titles from the first entry in each chunk.
        chunk_titles = {}
        for chunk in chunk_order:
            if chunk == "intro":
                chunk_titles[chunk] = "Introduction"
            else:
                first = next((e for e in entries_by_chunk.get(chunk, [])), None)
                chunk_titles[chunk] = first["title"] if first else chunk
        idx_name = part_filename(part)
        idx_path = out_dir / idx_name
        idx = [part_front_matter(part),
               f"# Volume {part['vol']}, Part {part['letter']}: {part['title']}",
               "",
               "This part is split by chapter for easier navigation. "
               "Each chapter is a separate Markdown file.",
               "",
               "## Chapters",
               ""]
        for chunk in chunk_order:
            if chunk in ("intro",) and not chunks[chunk]:
                continue
            fname = chunk_filename(part, chunk, chunk_titles[chunk])
            idx.append(f"- [{chunk_titles[chunk]}]({fname})")
            base_depth = 0
            if chunk != "intro" and entries_by_chunk.get(chunk):
                base_depth = entries_by_chunk[chunk][0]["depth"]
            written.append(write_chunk(out_dir, fname, part, chunk, chunk_titles[chunk],
                                       chunks[chunk], entries_by_chunk.get(chunk, []),
                                       ex, base_depth=base_depth))
        idx_path.write_text("\n".join(idx) + "\n", encoding="utf-8")
        written.append(str(idx_path))
    else:
        fname = part_filename(part)
        path = out_dir / fname
        base_depth = 0
        path.write_text(render_document(part, part["title"], elements,
                                        entries, ex, base_depth=base_depth),
                        encoding="utf-8")
        written.append(str(path))

    return {"part": part, "entries": entries, "excluded": ex,
            "missing": state["missing"], "files": written}


def part_front_matter(part: dict) -> str:
    return "\n".join([
        "---",
        f'title: "Volume {part["vol"]}, Part {part["letter"]}: {part["title"]}"',
        f"volume: {part['vol']}",
        f'part: "{part["letter"]}"',
        f'source: "{SOURCE_NAME}"',
        f'spec_version: "{SPEC_VERSION}"',
        f'version_date: "{SPEC_DATE}"',
        "scope: Bluetooth Classic (BR/EDR) and Bluetooth Low Energy (LE)",
        "---",
        "",
    ])


def render_document(part: dict, title: str, elements: list[dict],
                    entries: list[dict], ex: set[str],
                    base_depth: int = 0) -> str:
    out = [part_front_matter(part),
           f"# Volume {part['vol']}, Part {part['letter']}: {title}",
           ""]
    out.extend([
           f"<!-- Bluetooth Core Specification v{SPEC_VERSION}. "
           "See ../README.md for scope and conversion notes. -->",
           "",
           "## Contents",
           ""])
    slugs = compute_slugs(elements)
    toc = []
    for e in entries:
        if entry_excluded(e, ex):
            continue
        anchor = slugs.get(id(e))
        if not anchor:
            continue
        depth = max(0, e["depth"] - base_depth)
        toc.append("  " * depth + f"- [{e['title']}](#{anchor})")
    out.append("\n".join(toc))
    out.extend(["", "---", ""])
    out.extend(render_elements(elements))
    return "\n".join(out) + "\n"


def write_chunk(out_dir: Path, fname: str, part: dict, chunk: str,
                title: str, elements: list[dict], entries: list[dict],
                ex: set[str], base_depth: int) -> str:
    path = out_dir / fname
    for el in elements:
        if el["kind"] == "heading":
            el["level"] = max(2, el["level"] - base_depth)
    out = [part_front_matter(part),
           f"# Volume {part['vol']}, Part {part['letter']}: {part['title']}",
           "",
           "## Contents",
           ""]
    slugs = compute_slugs(elements)
    toc = []
    for e in entries:
        anchor = slugs.get(id(e))
        if not anchor:
            continue
        depth = max(0, e["depth"] - base_depth)
        toc.append("  " * depth + f"- [{e['title']}](#{anchor})")
    out.append("\n".join(toc))
    out.extend(["", "---", ""])
    out.extend(render_elements(elements))
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return str(path)


def render_elements(elements: list[dict]) -> list[str]:
    out = []
    prev_kind = None
    for el in elements:
        k = el["kind"]
        if k == "heading":
            if out and out[-1] != "":
                out.append("")
            out.append("#" * el["level"] + " " + el["text"])
            out.append("")
        elif k == "para":
            out.append(el["text"])
            out.append("")
        elif k == "list":
            if (out and out[-1] == "" and len(out) >= 2
                    and out[-2].startswith("- ")):
                out.pop()
            out.append("- " + el["text"])
            out.append("")
        elif k == "caption":
            out.append("*" + el["text"] + "*")
            out.append("")
        elif k == "notice":
            out.append("> **Amendment notice:** " + el["text"])
            out.append("")
        elif k == "footnote":
            txt = re.sub(r"^(\d+)\.\s*", r"**\1.** ", el["text"])
            out.append("> " + txt)
            out.append("")
        elif k == "label":
            out.append(el["text"])
            out.append("")
        elif k == "pre":
            out.append("```text")
            out.append(el["text"])
            out.append("```")
            out.append("")
        elif k == "table":
            out.append(el["text"])
            out.append("")
        prev_kind = k
    # Collapse >2 blank lines.
    cleaned = []
    blanks = 0
    for line in out:
        if line == "":
            blanks += 1
            if blanks <= 1:
                cleaned.append(line)
        else:
            blanks = 0
            cleaned.append(line)
    return cleaned


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def render_index(parts: list[dict]) -> str:
    lines = [
        f"# Bluetooth Core Specification v{SPEC_VERSION} — Markdown",
        "",
        f"Converted from [`_pdfs/{SOURCE_NAME}`](../_pdfs/{SOURCE_NAME}) "
        f"(Version Date: {SPEC_DATE}) with "
        f"[`../../scripts/spec/convert_core.py`](../../scripts/spec/convert_core.py).",
        "",
        "## Volumes and parts",
        "",
    ]
    current = None
    for part in parts:
        if part["vol"] != current:
            current = part["vol"]
            if lines and lines[-1] != "":
                lines.append("")
            lines.extend([f"### Volume {current}", ""])
        lines.append(f"- [Part {part['letter']}: {part['title']}]"
                     f"({part_filename(part)})")
    lines.append("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", action="append", default=[], help="part key, e.g. 1A")
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()

    parts = load_parts()
    OUT.mkdir(parents=True, exist_ok=True)
    selected = parts
    if args.part:
        selected = [p for p in parts if p["key"] in args.part]

    reports = []
    with pdfplumber.open(str(PDF)) as pdf:
        for part in selected:
            print(f"converting {part['key']} {part['title']} ...", flush=True)
            rep = convert_part(pdf, part, OUT)
            reports.append(rep)
            print(f"  entries={len(rep['entries'])} excluded={len(rep['excluded'])} "
                  f"missing={len(rep['missing'])} files={len(rep['files'])}", flush=True)
            for m in rep["missing"][:5]:
                print(f"    missing heading p{m['page']}: {m['title']}", flush=True)

    if not args.part:
        (OUT / "index.md").write_text(render_index(parts), encoding="utf-8")
    update_report(reports, parts)


def update_report(reports: list[dict], parts: list[dict]) -> None:
    """Merge this run's report entries into the existing conversion report.

    A scoped run (``--part 2B``) must not erase the result for parts that were
    not regenerated.
    """
    report_path = OUT / "_conversion-report.json"
    existing: list[dict] = []
    if report_path.exists():
        try:
            loaded = json.loads(report_path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                existing = [e for e in loaded if isinstance(e, dict) and e.get("key")]
        except (OSError, json.JSONDecodeError):
            existing = []

    valid = {p["key"] for p in parts}
    by_key = {e["key"]: e for e in existing if e["key"] in valid}
    for r in reports:
        part = r["part"]
        by_key[part["key"]] = {
            "key": part["key"],
            "title": part["title"],
            "entries": len(r["entries"]),
            "excluded": sorted(r["excluded"]),
            "missing": r["missing"],
            "files": r["files"],
        }

    order = {p["key"]: i for i, p in enumerate(parts)}
    merged = sorted(by_key.values(),
                    key=lambda e: (order.get(e["key"], len(parts)), e["key"]))
    report_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
