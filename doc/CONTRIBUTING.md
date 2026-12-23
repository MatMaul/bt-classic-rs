# Contributing

This document collects the working rules for changing the codebase. The
non-negotiable invariants are in [`AGENTS.md`](../AGENTS.md); the build and test
commands are in [Testing](TESTING.md).

## Style and implementation notes

- Prefer small, focused changes that preserve the existing public API.
- Keep error handling explicit; return `Error::Malformed`, `WouldBlock`,
  `NoResources`, or the relevant protocol error instead of panicking.
- Prefer lenient receive parsing and strict transmit/local validation (D20):
  ignore reserved/RFA bits where the specification allows it, skip malformed or
  truncated optional records, preserve unknown/reserved values for inspection,
  and keep bounds checks and the no-panic guarantee. Do not tighten peer parsing
  without checking the reference stacks and the conformance audit reports.
- Use `heapless` collections and const-generic capacities. Do not introduce
  `alloc` in a library crate without an explicit feature.
- Derive formatting and conversion traits with `derive_more` instead of writing
  `impl` blocks: `Debug` (with `#[debug("...")]`), `Display` (with
  `#[display("...")]`), `From` (with `#[from(skip)]` when a variant's type is
  ambiguous or the conversion is hand-mapped), and `core::error::Error` (with
  `#[error(ignore)]` for payloads that are not errors). Use
  `default-features = false` and the fully qualified `derive_more::Debug` form
  so the `std` derive is not shadowed. Keep the format string next to the type
  and preserve redaction as an attribute, for example
  `#[debug("{:?}", "***")]` for a passkey. A manual impl remains only for
  computed or conditional output (such as the OBEX `Bytes` UTF-8-or-bytes
  branch) and for conversions that map one input onto several variants (such as
  `DiscoveryError`).
- Use fixed-size buffers for PDUs and parser state. Document overflow behavior.
- For new HCI commands, add:
  - a `Command` variant and opcode constant,
  - encoding and unit tests,
  - a golden vector in `bt-classic-test-vectors`,
  - the corresponding `Host` command context if it is asynchronous.
- For new HCI events, add:
  - an `HciEvent` variant and parser branch,
  - event-code and event-mask coverage,
  - a golden vector,
  - stack handling or a deliberate ignore path.
- For new profile crates, follow the A2DP facade pattern:
  - `bt_classic_core::L2capAction` values for SDP/L2CAP operations, plus a
    profile-specific action enum only for extra operations (as HFP/HSP do for
    SCO),
  - borrowed `Event` values,
  - a `handle_core_event(now, &event)` entry point for core events,
  - `handle_timeout`/`next_deadline`,
  - no direct access to core internals.
- Keep profile SDP records in the profile crate and use disjoint record-handle
  ranges per profile.
- Put the application-facing profile adapters in the profile crates:
  `handle_core_event(now, &event)` consumes a borrowed core event, and `L2capAction::apply` (or a
  profile action's `apply`) applies an action to `DefaultHost` using the core's
  bounded `PendingActions` retry bundle. Profile crates also own their PSM
  policies and registration helpers
  (`SessionConfig::psm_policy`, `AvrcpConfig::*_psm_policy`,
  `ObexConfig::psm_policy`, and the facade `register_psm(s)` methods).
- The simulated and live harnesses keep their `CoreRecord`-based normalization
  and capture-aware retry queues in `testing/bt-classic-tests/src/support`,
  because they record and replay events. The live suite depends on that
  library, so do not duplicate the match arms in
  `bt-classic-interop-tests`.
- Add tests at the lowest layer that can catch the regression, then add a
  simulated end-to-end test.
- Do not add milestone labels (`M1`, `M7.2`, etc.) to source comments or test
  headers. Describe the behavior instead. Milestone numbers belong in
  `PLAN.md`, not in code or tests.

## Documentation

### Rustdoc versus `doc/`

Use rustdoc for material that a reader needs while looking at the API:

- Crate-level `//!` docs: what the crate is, its layers, the sans-IO contract,
  feature flags, MSRV, and a minimal example.
- Item and module docs: what a type or method does, its invariants, failure
  modes, and wire-format rules that belong to that module.
- Short "See also" sections that point at the long-form document, as the
  library crates do today.

Use `doc/` for material that spans crates or is read as prose:

- Protocol and architecture design, cross-crate behavior, and rationale.
- Troubleshooting and known pitfalls, especially those discovered during
  interoperability.
- Testing, CI, peer setup, and peer quirks.
- Status, roadmap, and contributor policy.

Guidelines:

- Keep one canonical copy. Do not paste a `doc/` section into `lib.rs`; write a
  short rustdoc summary and point at the document instead.
- Treat rustdoc as the source of truth for signatures, generics, type aliases,
  and enum variants. `doc/API.md` is a conceptual map: describe the roles,
  cross-crate patterns, and links to docs.rs or the topical document, but do
  not reproduce the type surface there.
- Keep feature flags, crate roles, and status in one canonical place per
  audience: each crate's `README.md`/`Cargo.toml` for its own feature matrix,
  the `bt-classic` and `bt-classic-stack` READMEs for facade and role
  features, and `doc/STATUS.md`/`PLAN.md` for status and roadmap. Link rather
  than duplicate, so a feature or milestone change updates one file.
- A rule tightly coupled to one module's wire format may live in that module's
  rustdoc (for example RFCOMM FCS coverage or HID report-ID detection). A rule
  that explains how to integrate or debug the stack belongs in `doc/`.
- Links from rustdoc to `doc/` are plain code paths such as
  `` `doc/profiles/A2DP.md` ``. Relative Markdown links do not resolve on
  docs.rs; use an absolute repository URL only if the crate metadata provides
  one.
- When preparing a crate for publishing, add a short per-crate `README.md`
  (description, features, links to `doc/` and docs.rs) and set the Cargo
  `readme`, `documentation`, and `[package.metadata.docs.rs]` fields; inherit
  `repository` with `repository.workspace = true`. The publishable library
  crates already do this; test-only and example crates stay `publish = false`
  and do not need one.
- Shared package metadata lives in the root `Cargo.toml`: members inherit
  `version`, `edition`, `rust-version`, `license`, and `repository` from
  `[workspace.package]` through `<field>.workspace = true`. Crate-specific
  fields (`description`, `keywords`, `categories`, `readme`, `documentation`)
  stay in each manifest.
- Dependency requirements are declared once under `[workspace.dependencies]`,
  including the shared external dependencies (`defmt`, `derive_more`,
  `heapless`, `log`). Members inherit the version and list only the features
  they use. Shared lints live under `[workspace.lints]`; members opt in with
  `[lints] workspace = true`.
- Bump `[workspace.package].version` and the internal `bt-classic-*` version
  requirements together when cutting a release, then run
  `scripts/publish-crates.sh`.

### Repository documents

- Keep `PLAN.md` forward-looking: scope changes, roadmap, milestones, and open
  decisions.
- Keep `doc/DECISIONS.md` for the rationale behind constraints that a future
  change must not remove accidentally.
- Keep `README.md` an entry point: overview, crate list, quick start, features,
  and links.
- Keep `AGENTS.md` the agent working sheet: invariants and pointers to the
  topical documents.
- Put detailed design, protocol notes, pitfalls, testing, and interop material
  under `doc/`. See the index at [`doc/README.md`](README.md).
- When a milestone lands, update `PLAN.md`, `doc/STATUS.md`, the affected
  topical document, and `README.md` if the crate list or public usage changed.
- When a known pitfall is discovered, add it to the topical document where a
  future reader will look for it (core layer, profile, interop, examples,
  logging, or memory). Add it to module rustdoc as well only when the rule is
  specific to that module's public API or wire format.
- Run `python3 scripts/check-docs.py` after adding or moving a document. CI
  fails on a broken local link or a project Markdown file that is not reachable
  from `AGENTS.md`.
