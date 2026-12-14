# Releasing

The library crates are published to crates.io. `examples-embassy-linux`,
`examples-embassy-esp32`, and the crates under `testing/` set `publish = false`
and are never uploaded.

## Before the first publish

- Every library crate carries the same metadata: `description`, `license`,
  `keywords`, `categories`, `readme`, `repository`, and `documentation`. Keep it
  that way when adding a crate.
- Each `bt-classic-*` dependency uses both `path` and `version`. The `path` is
  for local builds; the `version` is what crates.io resolves once the sibling
  crate is published. Bump both together.
- Every publishable crate keeps a copy of the root `LICENSE` in its own
  directory, so the license text ships in each `.crate` tarball. Keep the per-
  crate copies identical to the root file (`cargo package --list` should show
  `LICENSE`).
- Update `Cargo.lock` after changing a version, then run the checks in
  [`TESTING.md`](TESTING.md) before releasing.

## Publishing

Publishing is ordered: crates.io resolves each sibling from the registry, not
from the workspace, so a crate can only be published after all its
`bt-classic-*` dependencies are live.

```sh
cargo login            # token from https://crates.io/settings/tokens
scripts/publish-crates.sh
```

The script publishes `bt-core` first, then `bt-classic-core`, waits for the
version to appear on crates.io, then continues in dependency order: the low-level
codecs and RFCOMM, the profile crates, `bt-classic-stack`, `bt-classic-embassy`,
and finally the `bt-classic` entry-point facade. It is resumable: versions
already on crates.io are skipped.
`--dry-run` preflights the packaging and build steps, but only passes once a
crate's siblings are published; `--no-verify` skips the build check for speed.

A first release can be preflighted with:

```sh
cargo publish -p bt-core --dry-run
cargo publish -p bt-classic-core --dry-run
cargo publish -p bt-classic-sbc --dry-run
```

## After publishing

- docs.rs builds every crate on upload; a failed build is reported on the
  crate's docs.rs page.
- The published version cannot be replaced, only yanked. Bump the version for
  any fix.
- Add the new crates to the list in the top-level [`README.md`](../README.md)
  if a release adds one.
