# Bluetooth Specification → Markdown conversion tools

Tools that convert the Bluetooth SIG PDF specifications in
[`../../spec/_pdfs/`](../../spec/_pdfs) into Markdown. Generated Markdown lives
next to the specification it belongs to (for example `../../spec/core/`,
`../../spec/a2dp/`, `../../spec/hfp/`), not in this tools directory.

| Script | Purpose |
| --- | --- |
| [`download_specs.py`](../download_specs.py) | Download the specification PDFs from bluetooth.com into `spec/_pdfs` |
| [`convert_spec.py`](../convert_spec.py) | Convert every PDF in `spec/_pdfs` (wrapper) |
| [`convert.py`](convert.py) | Unified entry point: `convert.py a2dp`, `convert.py hfp`, `convert.py core --all` |
| [`convert_core.py`](convert_core.py) | Bluetooth Core Specification converter |
| [`convert_profile.py`](convert_profile.py) | Profile/protocol converter (A2DP by default) |

Both converters use [`pdfplumber`](https://github.com/jsvine/pdfplumber) for
layout-aware text, heading, and table extraction. `convert_profile.py` imports
the shared extraction/rendering helpers from `convert_core.py`.

## Requirements

```sh
python3 -m pip install -r scripts/spec/requirements.txt
```

## Downloading the PDFs

`spec/_pdfs/` is not checked in, so fetch the source PDFs first:

```sh
# every specification in the downloader's SPECS manifest
python3 scripts/download_specs.py

# a subset, or just show the known target keys
python3 scripts/download_specs.py --only a2dp --only hfp
python3 scripts/download_specs.py --list
```

The downloader reads each specification's detail page, follows the SIG's
download-confirmation hop, and names the file from the server's
`Content-Disposition` header (for example `A2DP_v1.4.1.pdf`), which is the
naming the converters expect. The version of each spec is pinned by the detail
page URL in `SPECS`; update that entry when the stack adopts a newer version.
Use `--dry-run` to resolve links without downloading, `--dest` to choose another
directory, and `--force` to re-download existing files.

## Quick start

Run from the `bt-classic-rs` directory (or use full paths):

```sh
# every PDF in spec/_pdfs (core converted with --all)
python3 scripts/convert_spec.py

# profiles: finds spec/_pdfs/<PROFILE>*.pdf and writes to spec/<profile>/
python3 scripts/spec/convert.py a2dp
python3 scripts/spec/convert.py hfp
python3 scripts/spec/convert.py spp

# core: all parts
python3 scripts/spec/convert.py core --all

# core: a single part
python3 scripts/spec/convert.py core --part 2B
```

The profile title, version, and version date are detected from the cover.
Override them with `--title`, `--version`, and `--date`, and choose explicit
paths with `--pdf` and `--out`:

```sh
python3 scripts/spec/convert.py avdtp \
    --pdf spec/_pdfs/AVDTP_SPEC_V13.pdf --out spec/avdtp \
    --title "Audio/Video Distribution Transport Protocol Specification"
```

You can also call `convert_profile.py` directly (same options).

## What the profile converter handles

- **Two cover formats** — modern covers (`Version: v1.4.1`, `Version Date:`)
  and legacy document-table covers (`Adopted V13`, `Date / Year-Month-Day`).
  Metadata is auto-detected.
- **Page numbering** — the PDF-page/printed-page offset is detected from the
  running `Page N of M` header, so specs whose covers shift the numbering work.
- **Headers/footers** — modern running titles and footers, and legacy
  `BLUETOOTH SPECIFICATION Page N of M` headers, are detected and removed.
  Repeated top/bottom-band lines are treated as running headers/footers.
- **TOC** — dot-leader entries, wrapped headings, and `Appendix X` numbering.
- **Image-rendered numbers** — when a PDF draws section numbers as images
  (for example AVRCP), the converter infers them from the TOC hierarchy.
- **Output layout** — one file per top-level chapter/appendix plus `index.md`,
  written directly to the profile root (no `md/` subfolder). Reference lists
  are reflowed into clean `[n]` paragraphs and numbered lists become ordered
  Markdown. "List of figures"/"List of tables" chapters are skipped because
  figures are not extracted.

## Approach

1. **TOC extraction** — the `Contents` pages are parsed, including dot-leader
   page references and `Appendix X` headings.
2. **Heading matching** — headings are matched against the TOC by normalized
   title and bold/heading font, following the section-number depth. Wrapped
   headings are joined automatically.
3. **Paragraph reflow** — PDF line breaks are joined across pages and lists.
4. **Tables** — ruled tables are found with explicit line strategies, and the
   grid is rebuilt from the drawn rules so that merged cells keep their span.
   A merged cell puts its text in the top-left slot it covers and leaves the
   covered slots empty, which is how the table reads on the page. Tables that
   continue onto the next page are joined into one table, and the header rows
   the specification repeats on the continuation page are dropped.
5. **Captions** — `Figure`/`Table` captions are kept and rendered in italics.

## Known limitations

- **Figures are not extracted.** Captions remain in the text, but diagrams
  (protocol stacks, packet layouts, signaling flows, message sequence charts)
  are vector graphics and stay in the PDF.
- **Merged table cells are flattened.** Markdown has no row or column spans, so
  a cell that spans several rows shows its text once and leaves the rows it
  covers blank. Tables that are not ruled (borders drawn as background fills)
  may be missed.
- **Equations and subscripts are approximate.** Text extraction can lose
  superscript/subscript positioning or split a formula across lines.
- **Some PDFs render numbers as images.** A few legacy PDFs (for example AVRCP)
  draw level-2 section numbers as small images. The profile converter infers
  those numbers from the TOC hierarchy; headings whose titles are absent from
  the TOC can still be missed.

The source specifications are copyright Bluetooth SIG, Inc. The Markdown is a
local derived reference; comply with the Bluetooth SIG specification license
when using or redistributing it.
