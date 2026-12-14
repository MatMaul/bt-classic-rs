#!/usr/bin/env python3
"""Check local Markdown links and documentation reachability.

The check has two parts:

1. Every local Markdown link in the repository resolves to an existing path.
2. Every project Markdown file is reachable from ``AGENTS.md`` by following
   local Markdown links.

Run from the repository root:

    python3 scripts/check-docs.py

External URLs (``http:``, ``https:``, ``mailto:``, ``tel:``), anchors, and links
inside fenced code blocks are ignored. Hidden directories, ``target``,
``node_modules``, and ``conformance`` are excluded because they contain
generated output, vendored peer sources, or local-only working notes.
"""

from __future__ import annotations

import re
import sys
from collections import deque
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
ROOT_DOC = ROOT / "AGENTS.md"
SKIP_DIRS = {"target", "node_modules", "conformance", "scripts"}
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
FENCE_RE = re.compile(r"^\s*(```|~~~)")


def is_project_markdown(path: Path) -> bool:
    """Return whether ``path`` is a project-owned Markdown document."""
    rel = path.relative_to(ROOT)
    if any(part in SKIP_DIRS for part in rel.parts):
        return False
    return not any(part.startswith(".") for part in rel.parts)


def strip_fenced_code(text: str) -> str:
    """Remove fenced code blocks so examples are not treated as links."""
    kept = []
    in_fence = False
    for line in text.splitlines():
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if not in_fence:
            kept.append(line)
    return "\n".join(kept)


def local_link_target(source: Path, raw: str) -> Path | None:
    """Resolve a Markdown link to a local path, or return None if it is external."""
    target = raw.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1]
    target = target.split("#", 1)[0].strip()
    if not target:
        return None
    if target.startswith(("http://", "https://", "mailto:", "tel:")):
        return None
    return (source.parent / unquote(target)).resolve()


def markdown_links(source: Path) -> set[Path]:
    """Return the Markdown targets that point at local ``.md`` files."""
    links = set()
    text = strip_fenced_code(source.read_text(encoding="utf-8"))
    for match in LINK_RE.finditer(text):
        target = local_link_target(source, match.group(1))
        if target is not None and target.suffix == ".md":
            links.add(target)
    return links


def main() -> int:
    if not ROOT_DOC.is_file():
        print(f"error: {ROOT_DOC} not found", file=sys.stderr)
        return 1

    documents = sorted(
        path.resolve()
        for path in ROOT.rglob("*.md")
        if is_project_markdown(path)
    )
    document_set = set(documents)
    errors: list[str] = []

    # 1. Every local link resolves.
    for source in documents:
        for match in LINK_RE.finditer(
            strip_fenced_code(source.read_text(encoding="utf-8"))
        ):
            raw = match.group(1)
            target = local_link_target(source, raw)
            if target is not None and not target.exists():
                errors.append(
                    f"{source.relative_to(ROOT)}: broken link target: {raw}"
                )

    # 2. Every project Markdown file is reachable from AGENTS.md.
    depth = {ROOT_DOC.resolve(): 0}
    queue = deque([ROOT_DOC.resolve()])
    while queue:
        source = queue.popleft()
        for target in markdown_links(source):
            if target in document_set and target not in depth:
                depth[target] = depth[source] + 1
                queue.append(target)

    for path in sorted(document_set - depth.keys()):
        errors.append(
            f"{path.relative_to(ROOT)}: not reachable from AGENTS.md"
        )

    if errors:
        print("Documentation check failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1

    max_depth = max(depth.values(), default=0)
    print(
        f"Documentation check passed: {len(documents)} files, "
        f"all reachable from AGENTS.md (max depth {max_depth})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
