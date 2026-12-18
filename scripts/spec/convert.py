#!/usr/bin/env python3
"""Unified Bluetooth specification -> Markdown converter.

Finds the source PDF under ``spec/_pdfs`` and dispatches to the core or
profile converter.

Examples::

    python3 scripts/spec/convert.py a2dp          # -> spec/a2dp/
    python3 scripts/spec/convert.py hfp           # -> spec/hfp/
    python3 scripts/spec/convert.py spp           # -> spec/spp/
    python3 scripts/spec/convert.py core --all    # -> spec/core/

For profiles the title, version, and date are detected from the cover; pass
``--title``/``--version``/``--date`` to override, or ``--pdf``/``--out`` to
choose explicit paths.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent.parent
SPEC = ROOT / "spec"
if not SPEC.is_dir():
    SPEC = ROOT.parent / "spec"
PDFS = SPEC / "_pdfs"


def find_pdf(profile: str) -> Path:
    patterns = [f"{profile.upper()}*.pdf", f"{profile}*.pdf"]
    for pattern in patterns:
        matches = sorted(PDFS.glob(pattern), key=lambda p: p.name.lower())
        if matches:
            return matches[0]
    raise SystemExit(f"no PDF in {PDFS} matches profile {profile!r}")


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Convert a Bluetooth specification PDF to Markdown.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("target",
                    help="'core' or a profile name (a2dp, hfp, spp, avdtp, ...)")
    ap.add_argument("--pdf", type=Path, help="explicit source PDF")
    ap.add_argument("--out", type=Path, help="explicit output directory")
    ap.add_argument("--title", help="override detected title")
    ap.add_argument("--version", help="override detected version")
    ap.add_argument("--date", help="override detected version date")
    ap.add_argument("--all", action="store_true",
                    help="core only: convert every emitted part + amendment")
    ap.add_argument("--part", action="append", default=[],
                    help="core only: part key, e.g. 2B (repeatable)")
    args = ap.parse_args()

    if args.target == "core":
        cmd = [sys.executable, str(TOOLS / "convert_core.py")]
        if args.all:
            cmd.append("--all")
        for part in args.part:
            cmd += ["--part", part]
        subprocess.run(cmd, check=True)
        return

    pdf = args.pdf or find_pdf(args.target)
    out = args.out or (SPEC / args.target)
    out.mkdir(parents=True, exist_ok=True)

    cmd = [sys.executable, str(TOOLS / "convert_profile.py"),
           "--pdf", str(pdf), "--out", str(out)]
    for flag, value in (("--title", args.title), ("--version", args.version),
                        ("--date", args.date)):
        if value:
            cmd += [flag, value]
    subprocess.run(cmd, check=True)


if __name__ == "__main__":
    main()
