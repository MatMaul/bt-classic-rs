# AGENTS.md

Working notes for future agents on `bt-classic-rs`.

The detailed design, protocol, testing, interop, and pitfall material now lives
under [`doc/`](doc/README.md). Read:

- [`doc/ARCHITECTURE.md`](doc/ARCHITECTURE.md) for scope, design principles,
  crate layout, the sans-IO contract, and the adapter.
- [`doc/ENTRY_POINTS.md`](doc/ENTRY_POINTS.md) for choosing between the core,
  a standalone profile crate, the `bt-classic` facade, and `bt-classic-stack`.
- [`doc/DECISIONS.md`](doc/DECISIONS.md) for why non-obvious constraints exist.
- [`doc/API.md`](doc/API.md) for a conceptual map of the public API; each
  crate's docs.rs rustdoc is the source of truth for signatures.
- [`doc/CODE_MAP.md`](doc/CODE_MAP.md) for where things live.
- [`doc/STATUS.md`](doc/STATUS.md) for the implemented baseline and milestone
  history.
- [`doc/CONTRIBUTING.md`](doc/CONTRIBUTING.md) for style and implementation
  rules.
- [`doc/TESTING.md`](doc/TESTING.md) for test layers, CI, and commands.
- [`doc/INTEROP.md`](doc/INTEROP.md) for live peers and their quirks.
- [`doc/EXAMPLES.md`](doc/EXAMPLES.md), [`doc/LOGGING.md`](doc/LOGGING.md), and
  [`doc/MEMORY.md`](doc/MEMORY.md) for the example, logging, and footprint.
- [`PLAN.md`](PLAN.md) for the roadmap and milestones.

### Topic routing

| Topic | Document |
|---|---|
| HCI, flow control, SCO/eSCO | [doc/HCI.md](doc/HCI.md) |
| L2CAP and ERTM | [doc/L2CAP.md](doc/L2CAP.md) |
| GAP, pairing, security, EIR | [doc/GAP.md](doc/GAP.md) |
| SDP, records, composition | [doc/SDP.md](doc/SDP.md) |
| A2DP, AVDTP, RTP, SBC/mSBC | [doc/profiles/A2DP.md](doc/profiles/A2DP.md) |
| RFCOMM | [doc/profiles/RFCOMM.md](doc/profiles/RFCOMM.md) |
| SPP | [doc/profiles/SPP.md](doc/profiles/SPP.md) |
| HSP and HFP | [doc/profiles/HFP.md](doc/profiles/HFP.md) |
| AVCTP and AVRCP | [doc/profiles/AVRCP.md](doc/profiles/AVRCP.md) |
| OBEX and BIP | [doc/profiles/OBEX.md](doc/profiles/OBEX.md) |
| PBAP | [doc/profiles/PBAP.md](doc/profiles/PBAP.md) |
| MAP | [doc/profiles/MAP.md](doc/profiles/MAP.md) |
| HID | [doc/profiles/HID.md](doc/profiles/HID.md) |
| PAN and BNEP | [doc/profiles/PAN.md](doc/profiles/PAN.md) |
| Golden vectors | [testing/bt-classic-test-vectors/README.md](testing/bt-classic-test-vectors/README.md) |
| Zephyr peer application | [testing/bt-classic-interop-tests/interop/zephyr/README.md](testing/bt-classic-interop-tests/interop/zephyr/README.md) |

## What this repository is

A Cargo workspace implementing a `no_std`, allocation-free-by-default, sans-IO
Bluetooth Classic (BR/EDR) host stack, plus profile crates.

Library crates:

- [`bt-core`](bt-core/README.md) — the transport-agnostic sans-IO substrate:
  bounded wire cursors and collections, time/error types, logging plumbing, HCI
  value types and constants, UUID values, and the EIR/advertising
  length-type-value codec.
- [`bt-classic-core`](bt-classic-core/README.md) — HCI, GAP, L2CAP (basic + ERTM + streaming), SCO/eSCO, and SDP. It
depends on `bt-core`; profile crates that use shared primitives depend on both.
- [`bt-classic-sbc`](bt-classic-sbc/README.md) — the SBC codec, AVDTP SBC capability negotiation, and mSBC.
- [`bt-classic-a2dp`](bt-classic-a2dp/README.md) — AVDTP, RTP, SDP records, and the A2DP facades.
- [`bt-classic-rfcomm`](bt-classic-rfcomm/README.md) — TS 07.10 framing, MCC, multiplexer/DLC state machines,
  credits, timers, and RFCOMM SDP helpers.
- [`bt-classic-spp`](bt-classic-spp/README.md) — the Serial Port Profile facade, SPP SDP records, and
  client-side serial-port discovery.
- [`bt-classic-hfp`](bt-classic-hfp/README.md) — HFP facades, the session-less `HfpCore`, the AT engine,
  the SLC, codec negotiation, SDP records, and PCM rings over SCO/eSCO.
- [`bt-classic-hsp`](bt-classic-hsp/README.md) — HSP 1.2 facades, the session-less `HspCore`, the AT
  engine, ring/volume handling, SDP records, and PCM over SCO.
- [`bt-classic-avrcp`](bt-classic-avrcp/README.md) — AVCTP, AV/C, AVRCP through 1.6, facades, cover art, and
  SDP records.
- [`bt-classic-obex`](bt-classic-obex/README.md) — a transport-neutral OBEX/GOEP core,
  thin L2CAP and RFCOMM adapters, BIP Image Pull, and bearer-aware SDP records.
- [`bt-classic-pbap`](bt-classic-pbap/README.md) — PBAP client/server facades over OBEX/L2CAP
  or shared RFCOMM, per-bearer L2CAP-only and RFCOMM-only server aliases, the
  application-parameter codec, folder/vCard helpers, and PCE/PSE SDP records
  including RFCOMM and dual-bearer variants.
- [`bt-classic-map`](bt-classic-map/README.md) — MAP MAS/MNS client/server facades over
  OBEX/L2CAP or shared RFCOMM, per-bearer L2CAP-only and RFCOMM-only server
  aliases, the application-parameter codec, mailbox/listing helpers, event
  reports, and MAS/MNS SDP records including RFCOMM and dual-bearer variants.
- [`bt-classic-hid`](bt-classic-hid/README.md) — HIDP host/device facades, boot/report protocols, a bounded
  descriptor walker, and HID SDP records.
- [`bt-classic-pan`](bt-classic-pan/README.md) — the BNEP codec, NAP/GN/PANU roles,
  the setup handshake, Ethernet frame transport, filters, and PAN SDP records.
- [`bt-classic`](bt-classic/README.md) — the documented entry point and
  re-export facade: `core` (always), each profile crate behind a feature, and
  the composed stack as `stack`.
- [`bt-classic-stack`](bt-classic-stack/README.md) — the composed stack: one
  shared RFCOMM session, a configurable set of A2DP source, AVRCP target, HFP
  and HSP Audio Gateway, SPP, and OBEX server facades, owner routing, and
  aggregated deadlines.
- [`bt-classic-embassy`](bt-classic-embassy/README.md) — async and blocking `bt-hci` adapters.

Example crates: `examples-embassy-linux` and `examples-embassy-esp32` (both
unpublished; the ESP32 example is a standalone `esp`-toolchain workspace).

Test-only crates: `bt-classic-tests`,
[`bt-classic-interop-tests`](testing/bt-classic-interop-tests/README.md), and
[`bt-classic-test-vectors`](testing/bt-classic-test-vectors/README.md).

## Non-negotiable invariants

- Library crates are `#![no_std]`, deny `unsafe_code`, and do not allocate by
  default. The opt-in `alloc` feature swaps `bt_core::collections` to
  heap-backed `alloc` containers; the default build allocates nothing.
- The stack is sans-IO: no I/O, no blocking, no clock reads, no async, no
  callbacks into application code.
- The caller supplies `Instant`; deadlines are wrap-safe.
- Every queue, table, buffer, and parser has a compile-time bound.
- Untrusted input must never panic.
- Secret material (`LinkKey`, `PinCode`, OOB data, passkeys) stays redacted in
  `Debug`/`defmt`.
- `bt-classic-core` depends on `bt-core`, and never the reverse. `bt-core` is
  transport-agnostic and does not depend on a profile crate or `bt-hci`.
- Profile crates depend on `bt-classic-core` (and, where they use shared
  primitives, on `bt-core`); the core never depends on a
  profile. `bt-classic-obex` depends on `bt-classic-rfcomm` only for its RFCOMM
  adapter; the OBEX protocol core stays transport-neutral.
- `bt-classic-stack` may depend on the profile crates; the core and profile
  crates never depend on it, and it never depends on `bt-classic`. It owns
  exactly one `RfcommSession` per ACL link and does not let a profile create its
  own multiplexer. `bt-classic` is a facade: it re-exports the other crates and
  contains no composition behavior.
- Actions returned by `poll_*` must be delivered before polling again. OBEX
  facades that emit RFCOMM sends must call `send_complete` so a `WouldBlock`
  retry keeps the same packet.
- Do not add milestone labels (`M1`, `M7.2`, etc.) to source comments or test
  headers. Describe the behavior instead. Milestone numbers belong in
  `PLAN.md`, not in code or tests.
- Interop peers are comparison targets, not alternative profile
  implementations. Do not add a missing Bluetooth profile or protocol feature
  to a peer driver or to the Rust harness; skip that peer's test instead and
  document the gap in the peer's module documentation and the interop coverage
  matrix. Controller, transport, and media-fixture shims are allowed only to
  make the virtual link usable. If a peer needs an existing behavior exposed,
  prefer a minimal upstream or configuration change over reimplementing the
  profile.

## Working rules

- Prefer small, focused changes when possible.
- For now the API is not stable at all so feel free to break it, we want clean design with no compatibility layer.
- Add tests at the lowest layer that can catch the regression, then add a
  simulated end-to-end test.
- Run the live interop suites with the default test-thread count. Do not pass
  `--test-threads=1` by default, because the extra parallelism shortens
  iteration. If a failure looks timing- or pacing-related, rerun the affected
  suite or test with `--test-threads=1` to rule out CPU contention.
- Keep profile SDP records in the profile crate and use disjoint record-handle
  ranges per profile.
- Derive `Debug`, `Display`, `From`, and `core::error::Error` with
  `derive_more` (`default-features = false`) instead of writing `impl` blocks.
  Keep redaction as a field or variant attribute (`#[debug("...")]`,
  `#[error(ignore)]`), not as a hand-written impl. Write a manual impl only for
  computed or conditional output, or for conversions that map one input onto
  several variants.
- Keep the core and profiles free of transport, executor, and application
  policy.
- Be lenient on receive and strict on transmit/local configuration (D20):
  tolerate harmless peer nonconformance within bounds (reserved/RFA bits,
  malformed or truncated optional records, unknown/reserved values) and preserve
  values for inspection; do not tighten peer parsing without checking the
  reference stacks and conformance audit reports.
- When a known pitfall is discovered, add it to the topical document where a
  future reader will look for it.
- Run `python3 scripts/check-docs.py` after adding or moving documentation.
- When a milestone lands, update `PLAN.md`, `doc/STATUS.md`, the affected
  topical document, and `README.md` if the crate list or public usage changed.
