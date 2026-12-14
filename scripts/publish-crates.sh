#!/usr/bin/env bash
# Publish the bt-classic-rs library crates to crates.io in dependency order.
#
# Prerequisites:
#   cargo login                 # paste a token from https://crates.io/settings/tokens
#   clean git working tree      # `cargo publish` refuses uncommitted changes
#
# Usage:
#   scripts/publish-crates.sh
#   scripts/publish-crates.sh --dry-run    # see the note below
#   scripts/publish-crates.sh --no-verify  # skip the post-package build check
#
# Note on `--dry-run`: a dry run of a dependent crate still resolves its
# `bt-classic-*` dependencies from crates.io, so it only passes for crates whose
# siblings are already published. Use it to preflight `bt-core`,
# `bt-classic-core`, and `bt-classic-sbc`, or after the earlier crates of a
# release are live.
#
# The script is resumable: versions that already exist on crates.io are skipped,
# so a partial release can be finished by running it again.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Topological order: every crate appears after the bt-classic crates it depends
# on. `bt-classic-embassy` also pulls in the external `bt-hci` crates.
crates=(
  bt-core
  bt-classic-core
  bt-classic-sbc
  bt-classic-rfcomm
  bt-classic-a2dp
  bt-classic-obex
  bt-classic-spp
  bt-classic-hfp
  bt-classic-hsp
  bt-classic-avrcp
  bt-classic-pbap
  bt-classic-map
  bt-classic-hid
  bt-classic-pan
  bt-classic-stack
  bt-classic-embassy
  bt-classic
)

dry_run=0
no_verify=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) dry_run=1 ;;
    --no-verify) no_verify=1 ;;
    -h | --help)
      awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

crate_version() {
  python3 - "$1" <<'PY'
import json
import subprocess
import sys

name = sys.argv[1]
metadata = json.loads(
    subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"]
    )
)
print(next(p["version"] for p in metadata["packages"] if p["name"] == name))
PY
}

crate_exists() {
  curl -fsS -A "bt-classic-rs-publish" \
    "https://crates.io/api/v1/crates/$1/$2" >/dev/null 2>&1
}

wait_for_crate() {
  local name=$1 version=$2
  local attempt
  for attempt in $(seq 1 60); do
    if crate_exists "$name" "$version"; then
      echo "    $name $version is live on crates.io"
      return 0
    fi
    sleep 5
  done
  echo "error: $name $version did not appear on crates.io within 5 minutes" >&2
  return 1
}

publish_crate() {
  local crate=$1 version=$2
  local -a args=(publish -p "$crate" --locked)
  ((no_verify)) && args+=(--no-verify)
  ((dry_run)) && args+=(--dry-run)

  echo "==> publishing $crate $version"
  if ((dry_run)); then
    cargo "${args[@]}"
    return
  fi

  local attempt
  for attempt in $(seq 1 5); do
    if cargo "${args[@]}"; then
      return 0
    fi
    if crate_exists "$crate" "$version"; then
      # The upload succeeded but the response was lost; treat it as done.
      return 0
    fi
    echo "    publish failed (attempt $attempt/5); retrying in 15s" >&2
    sleep 15
  done
  return 1
}

export CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow
for crate in "${crates[@]}"; do
  version=$(crate_version "$crate")
  if crate_exists "$crate" "$version"; then
    echo "==> skipping $crate $version (already on crates.io)"
    continue
  fi
  publish_crate "$crate" "$version"
  if ((!dry_run)); then
    wait_for_crate "$crate" "$version"
  fi
done

echo "done"
