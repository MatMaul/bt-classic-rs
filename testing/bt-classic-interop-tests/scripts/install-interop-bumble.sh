#!/usr/bin/env sh

# Install the Bumble environment used by the live A2DP interoperability tests.
#
# This creates a uv-managed virtual environment and installs the pinned Bumble
# commit from `testing/bt-classic-interop-tests/interop/requirements.txt`. It does not run the
# tests. To run them against this environment:
#
#   BT_INTEROP_PYTHON=testing/bt-classic-interop-tests/interop/.interop-venv/bin/python \
#   BT_INTEROP_PEER=testing/bt-classic-interop-tests/interop/bumble_peer.py \
#       cargo test -p bt-classic-interop-tests --test interop_bumble -- --ignored --test-threads=1
#
# Adjust the venv path if `INTEROP_VENV` is set.
#
# No root, hardware, or /dev/vhci is required.
#
# Environment:
#   PYTHON         Python interpreter or version for the venv (default: uv's choice)
#   INTEROP_VENV   Virtual environment path
#                  (default: testing/bt-classic-interop-tests/interop/.interop-venv)

set -eu

TESTS_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
INTEROP="$TESTS_DIR/interop"
REQUIREMENTS="$INTEROP/requirements.txt"
VENV="${INTEROP_VENV:-$INTEROP/.interop-venv}"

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

echo "Bumble installed in $VENV"
