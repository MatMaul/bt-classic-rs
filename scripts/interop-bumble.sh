#!/usr/bin/env sh

# Run the live A2DP interoperability tests against Bumble.
#
# This creates a uv-managed virtual environment, installs the pinned Bumble
# commit from `bt-classic-tests/interop/requirements.txt`, and runs the ignored
# `interop_bumble` tests. No root, hardware, or /dev/vhci is required.
#
# Environment:
#   PYTHON         Python interpreter or version for the venv (default: uv's choice)
#   INTEROP_VENV   Virtual environment path (default: <repo>/.interop-venv)
#
# Any extra arguments are forwarded to `cargo test` after the test harness
# arguments, for example: `scripts/interop-bumble.sh our_source_streams_to_a_bumble_sink`.

set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
REQUIREMENTS="$ROOT/bt-classic-tests/interop/requirements.txt"
VENV="${INTEROP_VENV:-$ROOT/.interop-venv}"

if ! command -v uv >/dev/null 2>&1; then
    echo "error: uv is required: https://docs.astral.sh/uv/getting-started/installation/" >&2
    exit 1
fi

if [ -n "${PYTHON:-}" ]; then
    uv venv --python "$PYTHON" "$VENV"
else
    uv venv "$VENV"
fi

uv pip install --python "$VENV/bin/python" -r "$REQUIREMENTS"

BT_INTEROP_PYTHON="$VENV/bin/python" \
BT_INTEROP_PEER="$ROOT/bt-classic-tests/interop/bumble_peer.py" \
    cargo test -p bt-classic-tests --test interop_bumble -- --ignored --test-threads=1 "$@"
