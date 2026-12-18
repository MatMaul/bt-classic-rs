#!/usr/bin/env python3
"""Convert every PDF in ``spec/_pdfs`` to Markdown.

Iterates over the PDFs, derives the target name from each file name, and runs
``scripts/spec/convert.py`` for it. The core specification is converted with
``--all``; every other PDF is treated as a profile/protocol specification and
written to ``spec/<target>/``.

Examples::

    python3 scripts/convert_spec.py              # convert every PDF
    python3 scripts/convert_spec.py --dry-run    # show commands only
    python3 scripts/convert_spec.py --only a2dp --only hfp
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent          # bt-classic-rs/scripts
ROOT = HERE.parent                              # bt-classic-rs
SPEC = ROOT / "spec"
if not SPEC.is_dir():
    SPEC = ROOT.parent / "spec"
PDFS = SPEC / "_pdfs"
CONVERT = HERE / "spec" / "convert.py"


def target_for(pdf: Path) -> str:
    """Derive the output folder name from a specification PDF file name."""
    return pdf.name.split("_", 1)[0].lower()


def build_cmd(pdf: Path, target: str) -> list[str]:
    if target == "core":
        return [sys.executable, str(CONVERT), "core", "--all"]
    return [sys.executable, str(CONVERT), target,
            "--pdf", str(pdf), "--out", str(SPEC / target)]


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Convert every Bluetooth specification PDF in spec/_pdfs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--only", action="append", default=[], metavar="TARGET",
                    help="convert only this target (repeatable)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the commands without running them")
    args = ap.parse_args()

    pdfs = sorted(PDFS.glob("*.pdf"), key=lambda p: p.name.lower())
    if not pdfs:
        raise SystemExit(f"no PDFs found in {PDFS}")

    jobs = [(pdf, target_for(pdf)) for pdf in pdfs]
    if args.only:
        jobs = [(pdf, target) for pdf, target in jobs if target in args.only]
        if not jobs:
            raise SystemExit(f"no PDFs match --only {args.only!r}")

    failed: list[str] = []
    for pdf, target in jobs:
        cmd = build_cmd(pdf, target)
        print(f"==> {pdf.name} -> spec/{target}/", flush=True)
        if args.dry_run:
            print("    " + " ".join(cmd), flush=True)
            continue
        try:
            subprocess.run(cmd, check=True)
        except subprocess.CalledProcessError as exc:
            failed.append(pdf.name)
            print(f"    failed (exit {exc.returncode})", file=sys.stderr,
                  flush=True)

    if failed:
        print(f"\n{len(failed)} conversion(s) failed: " + ", ".join(failed),
              file=sys.stderr)
        return 1
    if not args.dry_run:
        print(f"\nconverted {len(jobs)} specification(s).", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
