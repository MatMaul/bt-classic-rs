#!/usr/bin/env python3
"""Download the Bluetooth specification PDFs into ``spec/_pdfs``.

Each entry in :data:`SPECS` points at the Bluetooth SIG specification detail
page. The script resolves the actual PDF link from that page and downloads it,
taking the file name from the server's ``Content-Disposition`` header. The
resulting names match what the converters in ``scripts/spec/`` expect (for
example ``A2DP_v1.4.1.pdf`` -> ``spec/a2dp/`` and ``Core_v6.3.pdf`` ->
``spec/core/``).

The Bluetooth SIG serves most specs from ``files.bluetooth.com`` behind a short
download-confirmation page, so the download follows its meta refresh before
fetching the PDF. A few profile specs are only available through the legacy
``bluetooth.org`` DocMan handler and are fetched directly.

The source specifications are copyright Bluetooth SIG, Inc. They are fetched
into a git-ignored local directory for reference only; comply with the
Bluetooth SIG specification license when using or redistributing them.

Examples::

    python3 scripts/download_specs.py              # every spec in SPECS
    python3 scripts/download_specs.py --only a2dp  # one (or more) specs
    python3 scripts/download_specs.py --list       # show the target keys
    python3 scripts/download_specs.py --dry-run    # resolve links only
"""
from __future__ import annotations

import argparse
import html
import re
import sys
from http.client import HTTPMessage
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import unquote
from urllib.request import HTTPCookieProcessor, Request, build_opener

HERE = Path(__file__).resolve().parent      # bt-classic-rs/scripts
ROOT = HERE.parent                          # bt-classic-rs
# The specification tree sits inside the crate checkout; in the umbrella
# layout (bt-classic-rs/ next to spec/) it is one level up.
SPEC = ROOT / "spec"
if not SPEC.is_dir():
    SPEC = ROOT.parent / "spec"
PDFS = SPEC / "_pdfs"

# Target key -> Bluetooth SIG specification detail page. The version of each
# URL selects the version of the downloaded PDF; move an entry when the stack
# adopts a newer specification.
SPECS: dict[str, str] = {
    "core": "https://www.bluetooth.com/specifications/specs/core-specification-6-3/",
    "a2dp": "https://www.bluetooth.com/specifications/specs/advanced-audio-distribution-profile/",
    "avdtp": "https://www.bluetooth.com/specifications/specs/a-v-distribution-transport-protocol-1-3/",
    "avrcp": "https://www.bluetooth.com/specifications/specs/a-v-remote-control-profile1-6-3/",
    "hfp": "https://www.bluetooth.com/specifications/specs/hands-free-profile-1-10/",
    "hsp": "https://www.bluetooth.com/specifications/specs/headset-profile-1-2/",
    "spp": "https://www.bluetooth.com/specifications/specs/serial-port-profile-1-2/",
    "rfcomm": "https://www.bluetooth.com/specifications/specs/rfcomm-1-2/",
    "goep": "https://www.bluetooth.com/specifications/specs/generic-object-exchange-profile-2-1-1/",
    "pbap": "https://www.bluetooth.com/specifications/specs/phone-book-access-profile-1-2-3/",
    "map": "https://www.bluetooth.com/specifications/specs/message-access-profile-1-4-4/",
    "hid": "https://www.bluetooth.com/specifications/specs/human-interface-device-profile1-1-2ed2/",
    "pan": "https://www.bluetooth.com/specifications/specs/personal-area-networking-profile-1-0/",
    "bnep": "https://www.bluetooth.com/specifications/specs/bluetooth-network-encapsulation-protocol-1-0/",
    "bip": "https://www.bluetooth.com/specifications/specs/basic-imaging-profile-1-2-1/",
    "opp": "https://www.bluetooth.com/specifications/specs/object-push-profile-1-2-1/",
    "gavdp": "https://www.bluetooth.com/specifications/specs/generic-a-v-distribution-profile-1-3/",
    "vdp": "https://www.bluetooth.com/specifications/specs/video-distribution-profile-1-1/",
}

# The SIG file host sits behind Cloudflare, which rejects browser-like and
# Python user agents from non-browser TLS clients but accepts a curl token.
USER_AGENT = "curl/8.7.1"

HREF_RE = re.compile(r'href="([^"]+)"', re.IGNORECASE)
# Main specification files are served from ``files.bluetooth.com`` with a
# ``<name>_v<version>`` slug; ICS/TS/IXIT/TCRL downloads do not match this.
FILES_MAIN_RE = re.compile(
    r"https://files\.bluetooth\.com/download/[a-z0-9._-]*_v[0-9][^/\"']*/",
    re.IGNORECASE,
)
DOCMAN_RE = re.compile(
    r"https://www\.bluetooth\.org/[Dd]oc[Mm]an/handlers/[Dd]ownload[Dd]oc\.ashx\?doc_id=\d+",
)
# The confirmation page redirects to the real file with a meta refresh.
META_REFRESH_RE = re.compile(
    r'http-equiv=["\']?refresh["\']?[^>]*content=["\'][^"\']*url=([^"\']+)',
    re.IGNORECASE,
)
# Fallback for confirmation pages whose attribute order differs.
CONFIRM_URL_RE = re.compile(
    r'url=(https://files\.bluetooth\.com/download/[^"\'<>\s]+)',
    re.IGNORECASE,
)
FILENAME_STAR_RE = re.compile(r"filename\*\s*=\s*([^;]+)", re.IGNORECASE)
FILENAME_RE = re.compile(r'filename\s*=\s*"?([^";]+)"?', re.IGNORECASE)


def fetch(opener, url: str, timeout: float) -> tuple[bytes, HTTPMessage, str]:
    """Fetch ``url`` and return ``(body, headers, final_url)``."""
    request = Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    with opener.open(request, timeout=timeout) as response:
        return response.read(), response.headers, response.geturl()


def is_pdf(headers: HTTPMessage, body: bytes) -> bool:
    content_type = (headers.get("Content-Type") or "").lower()
    return body.startswith(b"%PDF") or "pdf" in content_type


def resolve_link(page_html: str) -> tuple[str, str] | None:
    """Return ``(url, kind)`` for the specification PDF on a detail page."""
    hrefs = [html.unescape(h) for h in HREF_RE.findall(page_html)]
    for href in hrefs:
        if FILES_MAIN_RE.search(href):
            return href, "files"
    for href in hrefs:
        if DOCMAN_RE.search(href):
            return href, "docman"
    return None


def download_bytes(opener, url: str, kind: str, timeout: float) -> tuple[bytes, HTTPMessage, str]:
    """Download a PDF, following the confirmation page when required."""
    body, headers, final = fetch(opener, url, timeout)
    if is_pdf(headers, body):
        return body, headers, final
    if kind != "files":
        raise RuntimeError(f"expected a PDF from {final}, got {headers.get('Content-Type')!r}")

    text = body.decode("utf-8", "replace")
    match = META_REFRESH_RE.search(text) or CONFIRM_URL_RE.search(text)
    if not match:
        raise RuntimeError("could not find the download confirmation link")
    body, headers, final = fetch(opener, html.unescape(match.group(1).strip()), timeout)
    if not is_pdf(headers, body):
        raise RuntimeError(f"expected a PDF from {final}, got {headers.get('Content-Type')!r}")
    return body, headers, final


def pdf_name(headers: HTTPMessage, final_url: str) -> str:
    """Derive a safe file name from ``Content-Disposition`` or the URL."""
    disposition = headers.get("Content-Disposition") or ""
    name = ""
    star = FILENAME_STAR_RE.search(disposition)
    if star:
        value = star.group(1).strip().strip('"')
        if "''" in value:
            value = value.split("''", 1)[1]
        name = unquote(value)
    else:
        plain = FILENAME_RE.search(disposition)
        if plain:
            name = unquote(plain.group(1).strip())

    if not name:
        name = unquote(final_url.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1])
        if not name.lower().endswith(".pdf"):
            name += ".pdf"

    name = name.replace("/", "_").replace("\\", "_")
    name = "".join(c for c in name if c.isprintable()).strip()
    return name or "spec.pdf"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Download Bluetooth specification PDFs into spec/_pdfs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--only", action="append", default=[], metavar="TARGET",
                        help="download only this target (repeatable)")
    parser.add_argument("--dest", type=Path, default=PDFS,
                        help=f"output directory (default: {PDFS})")
    parser.add_argument("--list", action="store_true",
                        help="list the known target keys and exit")
    parser.add_argument("--dry-run", action="store_true",
                        help="resolve and print the links without downloading")
    parser.add_argument("--force", action="store_true",
                        help="re-download PDFs that already exist")
    parser.add_argument("--timeout", type=float, default=60.0,
                        help="per-request timeout in seconds (default: 60)")
    args = parser.parse_args()

    if args.list:
        for key, url in SPECS.items():
            print(f"{key:8} {url}")
        return 0

    jobs = list(SPECS.items())
    if args.only:
        unknown = [key for key in args.only if key not in SPECS]
        if unknown:
            raise SystemExit(f"unknown target(s): {', '.join(unknown)} "
                             f"(try --list)")
        jobs = [(key, url) for key, url in jobs if key in args.only]

    dest: Path = args.dest
    if not args.dry_run:
        dest.mkdir(parents=True, exist_ok=True)
    opener = build_opener(HTTPCookieProcessor(CookieJar()))
    failed: list[tuple[str, str]] = []

    for key, page_url in jobs:
        print(f"==> {key}: {page_url}", flush=True)
        try:
            page, _, _ = fetch(opener, page_url, args.timeout)
        except (HTTPError, URLError, OSError) as exc:
            failed.append((key, f"detail page: {exc}"))
            print(f"    failed to fetch detail page: {exc}", file=sys.stderr,
                  flush=True)
            continue

        link = resolve_link(page.decode("utf-8", "replace"))
        if link is None:
            failed.append((key, "no specification PDF link found"))
            print("    no specification PDF link found", file=sys.stderr,
                  flush=True)
            continue
        url, kind = link
        print(f"    {kind}: {url}", flush=True)
        if args.dry_run:
            continue

        try:
            body, headers, final = download_bytes(opener, url, kind, args.timeout)
        except (HTTPError, URLError, OSError, RuntimeError) as exc:
            failed.append((key, str(exc)))
            print(f"    download failed: {exc}", file=sys.stderr, flush=True)
            continue

        target = dest / pdf_name(headers, final)
        if target.exists() and not args.force:
            print(f"    exists, skipping: {target}", flush=True)
            continue
        target.write_bytes(body)
        print(f"    -> {target} ({len(body)} bytes)", flush=True)

    if failed:
        print(f"\n{len(failed)} download(s) failed:", file=sys.stderr)
        for key, error in failed:
            print(f"  - {key}: {error}", file=sys.stderr)
        return 1
    if not args.dry_run:
        print(f"\ndownloaded {len(jobs)} specification(s) into {dest}.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
