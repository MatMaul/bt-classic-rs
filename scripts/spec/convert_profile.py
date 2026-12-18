#!/usr/bin/env python3
"""Convert a Bluetooth profile/protocol specification PDF to Markdown.

This is the profile-specification counterpart to ``convert_core.py``.  It
reuses that tool's layout-aware extraction and rendering helpers
(pdfplumber-based) but drives them for a single, self-contained document:

  * detects the PDF-page to printed-page offset and the running
    headers/footers (modern and legacy Bluetooth layouts);
  * detects the title, version, and date from the cover;
  * writes one Markdown file per top-level chapter/appendix plus an
    ``index.md`` directly to the profile directory (no ``md/`` folder).

Usage::

    # A2DP with defaults (spec/_pdfs/A2DP_v1.4.1.pdf -> spec/a2dp/)
    python3 scripts/spec/convert_profile.py

    # another profile
    python3 scripts/spec/convert_profile.py --pdf spec/_pdfs/HFP_v1.10.pdf \
        --out spec/hfp

    # or use the unified dispatcher (preferred)
    python3 scripts/spec/convert.py hfp
"""
from __future__ import annotations

import argparse
import importlib.util
import re
from collections import Counter, defaultdict
from pathlib import Path

import pdfplumber

TOOLS = Path(__file__).resolve().parent           # bt-classic-rs/scripts/spec
ROOT = TOOLS.parent.parent                          # bt-classic-rs
SPEC = ROOT / "spec"
if not SPEC.is_dir():
    SPEC = ROOT.parent / "spec"
CORE_TOOL = TOOLS / "convert_core.py"
DEFAULT_PROFILE = SPEC / "a2dp"


def _load_core():
    """Import the shared core converter as a module (without running main)."""
    spec = importlib.util.spec_from_file_location("core_convert", CORE_TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cv = _load_core()

DEFAULT_PDF = SPEC / "_pdfs" / "A2DP_v1.4.1.pdf"

PAGE_NO_RE = re.compile(r"\bPage\s+(\d+)\s+of\s+\d+\b", re.I)
TEMPLATE_JUNK_RE = re.compile(
    r"DOCUMENTTYPE|TypeUnitOrDepartmentHere|TypeYourNameHere|TypeDateHere",
    re.I,
)


# ---------------------------------------------------------------------------
# Document analysis
# ---------------------------------------------------------------------------

def detect_offset(pdf) -> int:
    """Return ``pdf_page - printed_page`` from a ``Page N of M`` header."""
    for pn, page in enumerate(pdf.pages, 1):
        for line in cv.page_lines(page):
            m = PAGE_NO_RE.search(line["text"])
            if m:
                return pn - int(m.group(1))
    return 0


def make_header_footer_filter(pdf):
    """Build a header/footer predicate for this document.

    Modern profile specs put a running title at the top and a
    ``Bluetooth SIG Proprietary Page N of M`` footer at the bottom; legacy
    specs put ``BLUETOOTH SPECIFICATION Page N of M`` plus the document title
    at the top.  Lines that repeat in the top/bottom bands are treated as
    running headers/footers.
    """
    counts: Counter[str] = Counter()
    n = len(pdf.pages)
    for page in pdf.pages:
        seen: set[str] = set()
        for line in cv.page_lines(page):
            if line["top"] < 65 or line["top"] > 730:
                key = cv.norm(re.sub(r"\d+", "#", line["text"]))
                if key and key not in seen:
                    seen.add(key)
                    counts[key] += 1
    repeated = {k for k, c in counts.items() if c >= max(3, int(0.3 * n))}

    def is_header_footer(line: dict) -> bool:
        if line["top"] < 45 or line["top"] > 780:
            return True
        text = line["text"]
        if "Bluetooth SIG Proprietary" in text:
            return True
        if PAGE_NO_RE.search(text):
            return True
        if ("BLUETOOTH SPECIFICATION" in text
                or "BLUETOOTH CORE SPECIFICATION" in text):
            return True
        if TEMPLATE_JUNK_RE.search(text):
            return True
        key = cv.norm(re.sub(r"\d+", "#", text))
        return key in repeated

    return is_header_footer


STOP_WORDS = {"a", "an", "and", "as", "at", "by", "for", "from", "in",
              "of", "on", "or", "the", "to", "with", "via", "vs"}

ACRONYMS = {
    "AAC", "ATRAC", "AV", "AVCTP", "AVDTP", "AVRCP", "BIP", "BNEP", "GAP",
    "GAVDP", "GOEP", "HF", "HFP", "HID", "HSP", "IRDA", "L2CAP", "LC3",
    "MAP", "MPEG", "MTU", "OBEX", "PAN", "PBAP", "PDU", "RFCOMM", "SBC",
    "SDP", "SNK", "SPP", "SRC", "TG", "TS", "UART", "USB", "UUID",
}


def _smart_title(text: str) -> str:
    """Title-case text while keeping acronyms and mixed-case words."""
    out = []
    for part in re.split(r"(\s+|/)", text):
        if not part.strip() or part == "/":
            out.append(part)
            continue
        has_upper = any(c.isupper() for c in part)
        has_lower = any(c.islower() for c in part)
        if any(c.isdigit() for c in part):
            out.append(part)                      # e.g. TS 07.10, A2DP
        elif has_upper and has_lower:
            out.append(part)                      # already mixed case (IrDA)
        elif has_upper and not has_lower:
            if part in ACRONYMS or (len(part) <= 3
                                    and part.lower() not in STOP_WORDS):
                out.append(part)                  # acronym (RFCOMM, TS, AV)
            elif part.lower() in STOP_WORDS:
                out.append(part.lower())
            else:
                out.append(part[:1].upper() + part[1:].lower())
        else:
            out.append(part[:1].upper() + part[1:].lower())
    return "".join(out)


def _title_from_cover(pdf) -> str | None:
    lines = cv.page_lines(pdf.pages[0])
    # Modern covers use a very large title.
    big = [l["text"].strip() for l in lines
           if l["size"] >= 24 and l["text"].strip()]
    if big:
        title = " ".join(big)
        page_text = (pdf.pages[0].extract_text() or "").lower()
        if "profile specification" in page_text and "profile" not in title.lower():
            title += " Profile"
        return title

    # Legacy covers put the title in the largest font on page 1 (usually 18pt).
    large = [l for l in lines if l["size"] >= 16 and l["text"].strip()]
    if large:
        max_size = max(l["size"] for l in large)
        title_lines = [l["text"].strip() for l in large
                       if abs(l["size"] - max_size) < 0.6]
        title_lines = [t for t in title_lines
                       if not re.search(r"BLUETOOTH|DATE|REVISION|DOCUMENT|"
                                        r"APPROVED|PREPARED", t, re.I)]
        if title_lines:
            return _smart_title(" ".join(title_lines))

    # Last resort: uppercase title lines, excluding boilerplate.
    candidates = []
    for line in lines:
        text = line["text"].strip()
        if len(text) < 3:
            continue
        letters = [c for c in text if c.isalpha()]
        if not letters:
            continue
        if sum(c.isupper() for c in letters) / len(letters) < 0.8:
            continue
        if re.search(r"BLUETOOTH|DATE|REVISION|DOCUMENT|APPROVED|PREPARED|"
                     r"E-?MAIL|ABSTRACT|N\.?B\.?", text, re.I):
            continue
        candidates.append(text)
    if candidates:
        return _smart_title(" ".join(candidates))
    return None


def detect_metadata(pdf) -> tuple[str | None, str | None, str | None]:
    """Best-effort title/version/date from the cover pages."""
    cover = "\n".join((pdf.pages[i].extract_text() or "")
                      for i in range(min(3, len(pdf.pages))))
    title = _title_from_cover(pdf)

    cover1 = pdf.pages[0].extract_text() or ""
    version = None
    m = re.search(r"(?:Version|Revision):\s*v?([0-9][0-9A-Za-z._-]*)",
                  cover, re.I)
    if m:
        version = m.group(1)
    else:
        m = (re.search(r"Adopted\s+v?(\d+(?:\.\d+)*)", cover1, re.I)
             or re.search(r"Revision\s+v?(\d+(?:\.\d+)*)", cover1, re.I)
             or re.search(r"\bv(\d+(?:\.\d+)*)(?:r\d+)?\b", cover1, re.I))
        if m:
            raw = m.group(1)
            # Legacy revisions encode "1.3" as "V13".
            version = raw if "." in raw else (
                f"{raw[0]}.{raw[1:]}" if len(raw) >= 2 else raw)
        else:
            m = re.search(r"Bluetooth SIG\s+Version\s+(\d+(?:\.\d+)*)",
                          cover, re.I)
            if m:
                version = m.group(1)

    date = None
    m = (re.search(r"(?:Version|Revision) Date:\s*(\d{4}-\d{2}-\d{2})",
                   cover, re.I)
         or re.search(r"(\d{4}-\d{2}-\d{2})", cover))
    if m:
        date = m.group(1)
    else:
        m = re.search(
            r"\b(January|February|March|April|May|June|July|August|"
            r"September|October|November|December)\s+(\d{1,2}),\s*(\d{4})\b",
            cover, re.I)
        if m:
            months = {name: i for i, name in enumerate(
                ["january", "february", "march", "april", "may", "june",
                 "july", "august", "september", "october", "november",
                 "december"], 1)}
            date = (f"{m.group(3)}-{months[m.group(1).lower()]:02d}-"
                    f"{int(m.group(2)):02d}")

    return title, version, date


# ---------------------------------------------------------------------------
# TOC parsing
# ---------------------------------------------------------------------------

def find_toc_start(pdf) -> int | None:
    """Page containing the ``Contents`` heading, if present."""
    for pn in range(1, min(len(pdf.pages), 40) + 1):
        for line in cv.body_lines(pdf.pages[pn - 1]):
            text = line["text"].strip().lower()
            if text in {"contents", "table of contents"}:
                return pn
    return None


APPENDIX_HEAD_RE = re.compile(r"^Appendix\s+[A-Z]\b", re.I)
NUMBER_PREFIX_RE = re.compile(r"^\s*(\d+(?:\.\d+)*|[A-Z](?:\.\d+)*)\b")


def _leading_number(text: str) -> str | None:
    m = NUMBER_PREFIX_RE.match(text)
    return m.group(1) if m else None


def _classify_toc_title(title: str) -> tuple[str | None, str]:
    """Split a TOC title into ``(number, name)``; number is None if absent."""
    nm = cv.NUM_RE.match(title)
    if (nm and nm.group(1) and any(c.isdigit() for c in nm.group(1))
            and nm.group(2).strip()):
        number = nm.group(1)
        name = re.sub(r"(\w)- (\w)", r"\1-\2", nm.group(2).strip())
        return number, name
    return None, title.strip()


def _collect_toc_rows(pdf, start: int, offset: int) -> list[dict]:
    """Collect ``{title, page, x0}`` rows from the Contents pages."""
    rows: list[dict] = []
    min_page: int | None = None
    pending: dict | None = None
    pn = start
    while pn <= len(pdf.pages):
        # Stop before the first page referenced by the TOC.
        if min_page is not None and (pn - offset) >= min_page:
            break
        page_rows: list[dict] = []
        for line in cv.body_lines(pdf.pages[pn - 1]):
            text = line["text"].strip()
            # TOC entries use dot leaders. A line without them may be the
            # first part of a wrapped title that continues on the next line.
            if not re.search(r"\.{2,}", text):
                if pending is not None and line["x0"] > pending["x0"]:
                    pending["title"] += " " + text
                elif NUMBER_PREFIX_RE.match(text) and len(text) > 4:
                    pending = {"title": text, "x0": line["x0"]}
                continue
            # Some PDFs split a page number into spaced digits ("3 8" = 38).
            text = re.sub(r"(?<=[.\s])(\d(?:\s+\d)+)\s*$",
                          lambda m: m.group(1).replace(" ", ""), text)
            split = cv.split_trailing_page(text, max_page=len(pdf.pages))
            if not split:
                continue
            title, page_no = split
            title = title.strip().rstrip(" .")
            if pending is not None and line["x0"] > pending["x0"]:
                title = pending["title"].strip() + " " + title
            pending = None
            if not title or page_no < 1 or page_no + offset > len(pdf.pages):
                continue
            page_rows.append({"title": title, "page": page_no,
                              "x0": line["x0"]})
        if page_rows:
            rows.extend(page_rows)
            page_min = min(r["page"] for r in page_rows)
            min_page = page_min if min_page is None else min(min_page, page_min)
        elif rows:
            break
        pn += 1
    return rows


def _build_toc_entries(rows: list[dict]) -> list[dict]:
    """Turn raw TOC rows into entries, inferring missing numbers.

    Most entries carry their section number. Some PDFs (notably AVRCP) draw
    level-2 numbers as images, so those TOC lines only contain the title. For
    those we infer the depth from the next numbered entry and the number from
    the current chapter's subsection sequence.
    """
    entries: list[dict] = []
    chapter_num: str | None = None
    sub_counter = 0

    depths = []
    for row in rows:
        number, _ = _classify_toc_title(row["title"])
        depths.append(number.count(".") if number else None)

    for i, row in enumerate(rows):
        number, name = _classify_toc_title(row["title"])
        if number is not None:
            depth = number.count(".")
            if depth == 0:
                chapter_num = number
                sub_counter = 0
            elif depth == 1:
                try:
                    sub_counter = int(number.rsplit(".", 1)[-1])
                except ValueError:
                    sub_counter += 1
            entries.append({
                "number": number, "title": f"{number} {name}", "name": name,
                "depth": depth, "page": row["page"], "x0": row["x0"],
            })
            continue

        if APPENDIX_HEAD_RE.match(row["title"]):
            entries.append({
                "number": None, "title": row["title"], "name": row["title"],
                "depth": 0, "page": row["page"], "x0": row["x0"],
            })
            continue

        next_depth = next((d for d in depths[i + 1:] if d is not None), None)
        depth = next_depth - 1 if next_depth is not None and next_depth >= 2 else 1
        entry = {
            "number": None, "title": name, "name": name,
            "depth": depth, "page": row["page"], "x0": row["x0"],
            "inferred": True,
        }
        if depth == 1 and chapter_num is not None:
            sub_counter += 1
            entry["number"] = f"{chapter_num}.{sub_counter}"
            entry["display_title"] = f"{entry['number']} {name}"
        entries.append(entry)

    return entries


def parse_toc(pdf, offset: int) -> tuple[list[dict], int]:
    """Return the TOC entries and the first content PDF page."""
    start = find_toc_start(pdf)
    if start is None:
        raise RuntimeError("could not find a Contents page")
    rows = _collect_toc_rows(pdf, start, offset)
    if not rows:
        raise RuntimeError("no TOC entries found")
    entries = _build_toc_entries(rows)
    first_printed = min(e["page"] for e in entries)
    return entries, first_printed + offset


def repair_toc_pages(pdf, entries: list[dict], body_start: int,
                     content_end: int, offset: int) -> int:
    """Re-align TOC page numbers with the actual heading pages.

    Some specifications (e.g. GOEP) ship a stale TOC whose page numbers drift
    from the body. Match each entry's heading sequentially and update its
    page number when found. Entries whose heading is genuinely absent keep
    their original page and are reported as unmatched later.
    """
    cache: dict[int, list[dict]] = {}

    def lines_for(pn: int) -> list[dict]:
        if pn not in cache:
            cache[pn] = cv.body_lines(pdf.pages[pn - 1])
        return cache[pn]

    cursor = body_start
    changed = 0
    for entry in entries:
        entry_num = _leading_number(entry.get("title", ""))
        found = None
        for pn in range(max(cursor, body_start), content_end + 1):
            lines = lines_for(pn)
            idx, _ = cv.find_heading(lines, set(), entry, 12, fuzzy=True)
            if idx is None:
                continue
            # Guard against fuzzy matches on a different section: if both
            # sides carry a number, they must agree (e.g. 4.6.1 vs 5.4.2).
            line_num = _leading_number(lines[idx]["text"])
            if entry_num and line_num and entry_num != line_num:
                continue
            found = pn
            break
        if found is not None:
            printed = found - offset
            if printed != entry["page"]:
                entry["page"] = printed
                changed += 1
            cursor = found
    return changed


# ---------------------------------------------------------------------------
# Chunking (one file per top-level chapter / appendix)
# ---------------------------------------------------------------------------

def chunk_key(entry: dict) -> str:
    number = entry.get("number")
    if number:
        return number.split(".")[0]          # "1".."8", "B", "C"
    m = re.match(r"Appendix\s+([A-Z])", entry.get("title", ""))
    return m.group(1) if m else "front"


def chapter_title(chunk: str, entries: list[dict]) -> str:
    top = next((e for e in entries if e.get("depth") == 0),
               entries[0] if entries else None)
    return top["title"] if top else chunk


def chapter_filename(chunk: str, title: str) -> str:
    if chunk.isdigit():
        name = re.sub(r"^\d+\s+", "", title)
        return f"{int(chunk):02d}-{cv.slug(name, 80)}.md"
    if len(chunk) == 1 and chunk.isalpha():
        name = re.sub(r"^Appendix\s+[A-Z]\s*[.:]?\s*", "", title, flags=re.I)
        return f"appendix-{chunk.lower()}-{cv.slug(name, 70)}.md"
    return f"{cv.slug(chunk)}-{cv.slug(title, 70)}.md"


def assign_chunks(elements: list[dict], top_level_ids: set[int]) -> None:
    """Re-tag elements by top-level chapter, in document order."""
    current = "front"
    for el in elements:
        entry = el.get("entry")
        if (el["kind"] == "heading" and entry is not None
                and id(entry) in top_level_ids):
            current = chunk_key(entry)
        el["chunk"] = current


NUM_LIST_RE = re.compile(r"^\d+[.)]\s")

# "List of figures/tables" sections are not useful in the Markdown output:
# figures are not extracted, and tables have no stable anchors.
SKIP_CHAPTER_RE = re.compile(
    r"^(?:\d+\.?\s+)?List of (?:Figures?|Tables?)"
    r"(?:\s+and\s+(?:Figures?|Tables?))?$",
    re.I,
)


def fix_numbered_lists(elements: list[dict]) -> None:
    """Render numbered list items as ordered Markdown rather than ``- 1.``."""
    for el in elements:
        if el["kind"] == "list" and NUM_LIST_RE.match(el["text"]):
            el["kind"] = "para"


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def render_page_range(pdf, entries: list[dict], body_start: int,
                      content_end: int, offset: int) -> tuple[list[dict], dict]:
    by_page: dict[int, list[dict]] = defaultdict(list)
    for e in entries:
        by_page[e["page"]].append(e)

    state = {
        "current_entry": None,
        "current_excluded": False,
        "current_chunk": "front",
        "missing": [],
        "hci_split": False,
    }
    elements: list[dict] = []
    for pdf_page in range(body_start, content_end + 1):
        printed = pdf_page - offset
        elements.extend(cv.render_page(pdf.pages[pdf_page - 1], printed,
                                       by_page.get(printed, []), set(), state,
                                       collect_footnotes=False))

    last_printed = content_end - offset
    if state.get("pending_list"):
        elements.append({"kind": "list", "text": state.pop("pending_list"),
                         "chunk": state["current_chunk"], "page": last_printed})
    if state.get("pending_para"):
        elements.append({"kind": "para", "text": state.pop("pending_para"),
                         "chunk": state["current_chunk"], "page": last_printed})
    if state.get("pending_table"):
        held = state.pop("pending_table")
        md = cv.table_md(held["table"]["grid"])
        if md:
            elements.append({"kind": "table", "text": md,
                             "chunk": held["chunk"], "page": held["page"]})
    return elements, state


def front_matter(doc_title: str, chapter: str, source: str,
                 version: str, date: str) -> str:
    return "\n".join([
        "---",
        f'title: "{doc_title} — {chapter}"',
        f'source: "{source}"',
        f'spec_version: "{version}"',
        f'version_date: "{date}"',
        f'chapter: "{chapter}"',
        "---",
        "",
    ])


def render_chapter(doc_title: str, chapter: str, elements: list[dict],
                   entries: list[dict], top_level: list[dict],
                   source: str, version: str, date: str) -> str:
    top_ids = {id(e) for e in top_level}
    # Drop the chapter heading; it becomes the file's H1.
    kept = [el for el in elements
            if not (el["kind"] == "heading" and el.get("entry") is not None
                    and id(el["entry"]) in top_ids)]
    # Sub-sections shift up one level now that the chapter is the H1.
    for el in kept:
        if el["kind"] == "heading" and el.get("entry") is not None:
            el["level"] = min(el["entry"].get("depth", 0) + 1, 6)

    slugs = cv.compute_slugs(kept)
    h1_slug = cv.github_slug(chapter)

    out = [front_matter(doc_title, chapter, source, version, date),
           f"# {chapter}",
           "",
           "## Contents",
           ""]
    toc = [f"- [{chapter}](#{h1_slug})"]
    for e in entries:
        if id(e) in top_ids:
            continue
        anchor = slugs.get(id(e))
        if not anchor:
            continue
        indent = "  " * max(0, e["depth"] - 1)
        label = e.get("display_title", e["title"])
        toc.append(f"{indent}- [{label}](#{anchor})")
    out.append("\n".join(toc))
    out.extend(["", "---", ""])
    out.extend(cv.render_elements(kept))
    return "\n".join(out) + "\n"


def render_index(doc_title: str, source: str, version: str, date: str,
                 chapters: list[tuple[str, str]]) -> str:
    lines = [
        f"# {doc_title} v{version} — Markdown",
        "",
        f"Converted from [`_pdfs/{source}`](../_pdfs/{source}) "
        f"(Version Date: {date}) with "
        f"[`../../scripts/spec/convert_profile.py`](../../scripts/spec/convert_profile.py).",
        "",
        "## Chapters",
        "",
    ]
    for title, fname in chapters:
        lines.append(f"- [{title}]({fname})")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Reference lists
# ---------------------------------------------------------------------------

REF_ENTRY_RE = re.compile(r"^\[\d+\]")


def chunk_page_range(chunk: str, order: list[str],
                     entries_by_chunk: dict[str, list[dict]],
                     content_end: int) -> tuple[int, int]:
    start = min(e["page"] for e in entries_by_chunk[chunk])
    i = order.index(chunk)
    if i + 1 < len(order):
        end = min(e["page"] for e in entries_by_chunk[order[i + 1]]) - 1
    else:
        end = content_end
    return start, max(start, end)


def rebuild_references(pdf, heads: list[dict], start_page: int, end_page: int,
                       chunk: str) -> list[dict]:
    """Group hanging-indent ``[n]`` reference entries into paragraphs.

    The generic paragraph reflow treats the indent of continuation lines as a
    paragraph boundary, which fragments reference lists.  Rebuild them from
    the source lines so each entry is a single paragraph.
    """
    lines: list[dict] = []
    for pn in range(start_page, end_page + 1):
        lines.extend(cv.body_lines(pdf.pages[pn - 1]))

    refs: list[str] = []
    cur: str | None = None
    for line in lines:
        text = line["text"].strip()
        if re.fullmatch(r"\d+\s+References", text):
            continue
        if REF_ENTRY_RE.match(text):
            if cur:
                refs.append(cur)
            cur = text
        elif cur is not None:
            cur = cur.rstrip() + " " + text.lstrip()
    if cur:
        refs.append(cur)

    out = list(heads)
    for ref in refs:
        out.append({"kind": "para", "text": ref, "chunk": chunk,
                    "page": start_page})
    return out


# ---------------------------------------------------------------------------
# Conversion driver
# ---------------------------------------------------------------------------

def convert(pdf_path: Path, out_dir: Path, title: str | None = None,
            version: str | None = None, date: str | None = None) -> list[str]:
    out_dir.mkdir(parents=True, exist_ok=True)

    with pdfplumber.open(str(pdf_path)) as pdf:
        offset = detect_offset(pdf)
        cv.is_header_footer = make_header_footer_filter(pdf)

        entries, body_start = parse_toc(pdf, offset)
        content_end = len(pdf.pages)
        repaired = repair_toc_pages(pdf, entries, body_start, content_end, offset)
        det_title, det_version, det_date = detect_metadata(pdf)
        title = title or det_title or pdf_path.stem
        version = version or det_version or ""
        date = date or det_date or ""

        print(f"{pdf_path.name}: offset={offset} entries={len(entries)} "
              f"body=p{body_start}..p{content_end} repaired={repaired}", flush=True)
        print(f"title={title!r} version={version!r} date={date!r}", flush=True)

        elements, state = render_page_range(pdf, entries, body_start,
                                            content_end, offset)

        top_level = [e for e in entries if e.get("depth") == 0]
        assign_chunks(elements, {id(e) for e in top_level})
        fix_numbered_lists(elements)

        # Order chunks by first TOC appearance.
        order: list[str] = []
        for e in entries:
            key = chunk_key(e)
            if key not in order:
                order.append(key)

        entries_by_chunk: dict[str, list[dict]] = defaultdict(list)
        for e in entries:
            entries_by_chunk[chunk_key(e)].append(e)
        elements_by_chunk: dict[str, list[dict]] = defaultdict(list)
        for el in elements:
            elements_by_chunk[el["chunk"]].append(el)

        # Reference lists need dedicated reflow (see rebuild_references).
        for chunk in order:
            ents = entries_by_chunk.get(chunk, [])
            if not ents or not elements_by_chunk.get(chunk):
                continue
            if re.match(r"^\d+\s+References$", chapter_title(chunk, ents)):
                start, end = chunk_page_range(chunk, order, entries_by_chunk,
                                              content_end - offset)
                heads = [el for el in elements_by_chunk[chunk]
                         if el["kind"] == "heading"]
                elements_by_chunk[chunk] = rebuild_references(
                    pdf, heads, start + offset, end + offset, chunk)

    chapters: list[tuple[str, str]] = []
    written: list[str] = []
    source_name = pdf_path.name
    for chunk in order:
        ents = entries_by_chunk.get(chunk, [])
        els = elements_by_chunk.get(chunk, [])
        if not els:
            continue
        chapter = chapter_title(chunk, ents)
        if SKIP_CHAPTER_RE.match(chapter):
            continue
        fname = chapter_filename(chunk, chapter)
        top_here = [e for e in ents if e.get("depth") == 0]
        # Unnumbered front matter has no depth-0 entry; treat its first entry
        # as the chapter title so it is not duplicated as an H2.
        if not top_here and chunk == "front" and ents:
            top_here = [ents[0]]
        text = render_chapter(title, chapter, els, ents, top_here,
                              source_name, version, date)
        (out_dir / fname).write_text(text, encoding="utf-8")
        chapters.append((chapter, fname))
        written.append(fname)

    index = render_index(title, source_name, version, date, chapters)
    (out_dir / "index.md").write_text(index, encoding="utf-8")
    written.append("index.md")

    print(f"wrote {len(written)} files to {out_dir}", flush=True)
    if state.get("missing"):
        print(f"unmatched headings: {len(state['missing'])}", flush=True)
        for m in state["missing"][:20]:
            print(f"  p{m['page']}: {m['title']}", flush=True)
    return written


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Convert a Bluetooth profile specification PDF to Markdown.")
    ap.add_argument("--pdf", type=Path, default=DEFAULT_PDF,
                    help="source PDF (default: spec/_pdfs/A2DP_v1.4.1.pdf)")
    ap.add_argument("--out", type=Path, default=DEFAULT_PROFILE,
                    help="output directory (default: spec/a2dp)")
    ap.add_argument("--title", default=None)
    ap.add_argument("--version", default=None)
    ap.add_argument("--date", default=None)
    args = ap.parse_args()

    written = convert(args.pdf, args.out, args.title, args.version, args.date)
    for f in written:
        print("  " + f)


if __name__ == "__main__":
    main()
