# `bt-classic-rs` — Implementation Plan

**Status:** The core, A2DP, SBC/mSBC, RFCOMM, SPP, HSP, HFP, AVCTP/AVRCP
through 1.6, transport-neutral OBEX with L2CAP and RFCOMM adapters, BIP cover
art, HID, PBAP over both L2CAP and RFCOMM, MAP (MAS and MNS) over both
bearers, PAN/BNEP, live MAP MAS interoperability against both Zephyr roles, the
`bt-hci` adapter, and live profile interoperability layers are implemented. The
next track is interoperability and conformance completion. Current state and milestone
history are in [`doc/STATUS.md`](doc/STATUS.md); the design is in
[`doc/ARCHITECTURE.md`](doc/ARCHITECTURE.md).

**Target:** BR/EDR ("Bluetooth Classic") host stack, no LE.

**Primary crate:** `bt-classic-core`

**Profile crates:** `bt-classic-a2dp`, `bt-classic-rfcomm`, `bt-classic-spp`,
`bt-classic-hfp` (HFP), `bt-classic-hsp` (HSP), `bt-classic-obex` (OBEX/GOEP + BIP),
`bt-classic-avrcp`, `bt-classic-hid` (HIDP host/device),
`bt-classic-pan` (PAN/BNEP NAP/GN/PANU),
`bt-classic-pbap` (PBAP over OBEX/L2CAP or RFCOMM), and `bt-classic-map`
(MAP MAS/MNS over OBEX/L2CAP or RFCOMM).

**Adapter:** `bt-classic-embassy`, built on `bt-hci` with async and blocking
runners.

See [`doc/README.md`](doc/README.md) for the documentation index.

## Current state and roadmap

### Roadmap

| Milestone | Area | Status |
|---|---|---|
| M1 | Core SCO/eSCO synchronous transport | Implemented |
| M2 | Profile infrastructure: SDP composition, UUIDs, EIR, harness | Implemented |
| M3 | RFCOMM | Implemented |
| M4 | HSP 1.2 | Implemented (simulated and live interop) |
| M5 | HFP (CVSD and mSBC) | Implemented (simulated and live interop) |
| M6 | AVCTP, AVRCP 1.6, and cover art (OBEX/BIP) | Implemented (simulated and live interop, including BTstack browsing and BTstack/Zephyr cover art) |
| M7 | HID profile (HIDP host/device) | Implemented (simulated and live interop against BTstack) |
| M8 | Interoperability and conformance completion | Planned |
| M9 | Hardening and release readiness | Planned |
| M10 | `bt-classic-embassy` adapter | Implemented |
| M11 | Post-core extensions and remaining classic profiles | Planned |

M6 and M7 are independent of SCO and RFCOMM. M6.1 implements the AVCTP/AVRCP
control and browsing path with live interop against Bumble and BTstack,
including BTstack browsing. M6.2 wires the `bt-classic-obex` OBEX/GOEP and BIP
Image Pull transport through the AVRCP facades and adds live cover-art interop
against BTstack's cover-art client and both Zephyr cover-art roles. M10 drives
the core and profiles unchanged over `bt-hci` transports from both an embassy
async runner and a blocking step loop.

### Standing conventions and deviations

- The core is `no_std`, allocation-free by default, sans-IO, and denies
  `unsafe_code`. Profile crates follow the same rules.
- One `Host` represents one BR/EDR controller. The application owns the HCI
  transport, the clock, link keys, PCM capture/playback, and application policy.
- The core keeps at most one HCI command in flight. L2CAP keeps one SDU buffered
  per channel and direction.
- The SDP server registry is static (`ServiceSet` over `ServiceRecord`s). A
  `Service` derives the advertised L2CAP PSMs and RFCOMM channels from its
  record, and the composed stack validates its bearer plan against the same
  set. The `sdp_services!` macro composes profile services into one static
  registry, and local EIR advertisement is implemented. Full dynamic
  registration remains a post-core extension (M11). Profiles must work with
  static services until then.
- L2CAP basic mode is sufficient for SDP, RFCOMM, and OBEX/BIP. AVCTP uses L2CAP
  basic mode. ERTM is available for A2DP media and for applications that request
  it.
- AVRCP 1.6 cover art is not an AVCTP extension: it uses BIP Image Pull over
  OBEX/GOEP on a separate L2CAP channel discovered through SDP.
- Secret material (`LinkKey`, `PinCode`, OOB data, passkeys) is redacted in
  `Debug`/`defmt`.
- Milestone numbers describe planned work only. Completed per-milestone history
  is in [`doc/STATUS.md`](doc/STATUS.md); the feature-to-file map is in
  [`doc/CODE_MAP.md`](doc/CODE_MAP.md).
- The mSBC codec, H2 framing, sequence tracking, and concealment live in
  `bt-classic-sbc`. HFP owns codec negotiation, SCO/eSCO routing, and PCM
  pacing.

## Milestones

Each milestone should be a reviewable PR (or a small series) with tests and
docs. Completed milestones are summarized in [`doc/STATUS.md`](doc/STATUS.md).

### M8 — Interoperability and conformance completion

**Status:** Planned.

- Complete the remaining A2DP interoperability work: hermetic transcript
  replay, optional BlueZ peer, and AVDTP/SBC/RTP fuzzing. The pinned Bumble,
  BTstack, and Zephyr suites already run in CI.
- Extend the rootless Zephyr peer (`native_sim/native/64` plus `BT_USERCHAN`
  over a Unix HCI endpoint) from A2DP stream/lifecycle coverage to the reverse
  SDP path, source lifecycle, encryption variants, and RFCOMM/HFP/AVRCP/HID/OBEX/MAP
  as those land. RFCOMM, HFP, AVRCP, and MAP are now covered. The design and
  remaining phases are in
  [`testing/bt-classic-interop-tests/interop/zephyr/README.md`](testing/bt-classic-interop-tests/interop/zephyr/README.md).
- Add AVRCP interop scenarios to the BTstack, Bumble, and Zephyr harnesses.
  RFCOMM and HFP scenarios are now covered against every peer; HSP and SPP are
  covered against BTstack.
- Add AVRCP 1.6 cover-art interop: use BTstack's cover-art client against our
  target and Zephyr's BIP Image Pull responder for our controller.
- Add SCO data support to the live HCI harness.
- Add golden vectors for all new protocols and cross-check against independent
  dissectors where applicable.
- Document known peer quirks and configuration knobs. See
  [`doc/INTEROP.md`](doc/INTEROP.md).

**Done when:** the supported profiles pass live interoperability in both
directions with at least one independent peer, the hermetic suite covers the same
protocol paths, and the rootless Zephyr peer covers A2DP in both directions.

### M9 — Hardening and release readiness

**Status:** Planned.

- Fuzz/property tests for every parser: HCI, ACL/SCO, L2CAP, SDP, AVDTP,
  SBC/mSBC, RTP, RFCOMM, AT, AVCTP, AVRCP, OBEX, and BIP.
- `no_std` cross-build CI for all library crates.
- Memory budget documentation and size tests. See
  [`doc/MEMORY.md`](doc/MEMORY.md).
- Rustdoc examples, architecture notes, and usage examples for A2DP, HFP/HSP,
  and AVRCP 1.6 cover art.
- Address clippy/docs warnings.
- Optional benchmarks for RFCOMM throughput, SBC/mSBC, and SCO pacing.

**Done when:** no panics on fuzzed inputs, `no_std` CI is green for all library
crates, and memory/feature matrices are documented.

### M11 — Post-core extensions and remaining classic profiles

**Status:** Planned.

- Dynamic SDP record registration.
- Fixed-channel registration for ATT/SMP.
- A2DP multi-stream/bidirectional audio and runtime role changes.
- Remaining classic profiles: OPP, FTP, SYNC, DUN, SAP, and Device ID/PnP.
  PAN/BNEP is implemented in `bt-classic-pan`, MAP in `bt-classic-map`, and
  OBEX has a transport-neutral core plus L2CAP and RFCOMM adapters, so OPP, FTP,
  and SYNC can be added without another OBEX session implementation.
- Optional A2DP codecs beyond SBC (AAC, aptX, LDAC).

## Suggested next steps

1. M8: complete the remaining A2DP interop work, extend the Zephyr peer, and add
   the remaining live scenarios.
2. M9: harden, fuzz, cross-build, and document memory/size.
3. M11: post-core extensions and remaining classic profiles.

Recommended dependency order for the remaining profile work: M8 and M9 in
parallel once the profile stack is functional, then M11.
