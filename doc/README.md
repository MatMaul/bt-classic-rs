# Documentation

Entry points:

- [`README.md`](../README.md) — project overview, crate list, quick start, and
  features.
- [`ENTRY_POINTS.md`](ENTRY_POINTS.md) — choosing between the core, a standalone
  profile crate, the `bt-classic` facade, and the composed `bt-classic-stack`.
- [`PLAN.md`](../PLAN.md) — scope changes, roadmap, milestones, and open
  decisions.
- [`AGENTS.md`](../AGENTS.md) — working invariants and a map to these documents.

## Design and architecture

- [Architecture](ARCHITECTURE.md) — scope, design principles, crate layout,
  sans-IO contract, core state, application integration, and the
  `bt-hci`/embassy adapter.
- [Decisions](DECISIONS.md) — why non-obvious constraints exist and what not to
  change casually.
- [API](API.md) — a conceptual map of the core `Host`, the shared lifecycle
  and action types, and the profile facade surfaces. Signatures live in the
  per-crate docs.rs rustdoc.
- [Code map](CODE_MAP.md) — where each implementation lives.
- [Memory](MEMORY.md) — measured footprints and capacity tuning.
- [Status](STATUS.md) — what is implemented and the milestone history.
- [Contributing](CONTRIBUTING.md) — working rules and documentation policy.

## Protocol layers

- [HCI and synchronous audio](HCI.md) — HCI boundary, initialization, command
  scheduling, ACL/SCO flow control, and SCO/eSCO.
- [L2CAP](L2CAP.md) — signaling, configuration, fragmentation, PSM registry,
  security, and ERTM.
- [GAP](GAP.md) — local configuration, discovery, connections, link
  information, security, and local EIR.
- [SDP](SDP.md) — data elements, PDUs, server/client, continuation, and record
  composition.

## Profiles

- [A2DP](profiles/A2DP.md) — AVDTP, RTP, SBC/mSBC, and the source/sink facades.
- [RFCOMM](profiles/RFCOMM.md) — TS 07.10 multiplexer, DLCs, and credits.
- [SPP](profiles/SPP.md) — the serial-port facade, SPP records, and discovery.
- [HSP and HFP](profiles/HFP.md) — Headset/Audio Gateway and Hands-Free/Audio
  Gateway, AT engines, and PCM.
- [AVCTP and AVRCP](profiles/AVRCP.md) — control/browsing channels, AV/C, and
  cover art.
- [OBEX and BIP](profiles/OBEX.md) — OBEX/GOEP sessions and BIP Image Pull.
- [PBAP](profiles/PBAP.md) — Phonebook Access client/server, application
  parameters, folders, vCards, and records.
- [MAP](profiles/MAP.md) — Message Access client/server, MAS/MNS notification,
  application parameters, folders, listings, bMessages, and records.
- [HID](profiles/HID.md) — HIDP host/device, boot/report protocols, and records.
- [PAN](profiles/PAN.md) — BNEP, NAP/GN/PANU roles, setup handshake, filters,
  and records.

## Testing and operation

- [Testing](TESTING.md) — test layers, CI matrix, and commands.
- [Releasing](RELEASING.md) — crates.io publishing order, script, and follow-up.
- [Interoperability](INTEROP.md) — live peers, leniency against buggy peers,
  coverage, and peer quirks.
- [Examples](EXAMPLES.md) — the `audio_source`, `composed_source`, and
  `hid_host` applications.
- [Logging](LOGGING.md) — opt-in logging, `BT_LOG`, and record conventions.

## Reading order

For a new contributor: [Architecture](ARCHITECTURE.md), [Decisions](DECISIONS.md),
[API](API.md), then the layer document for the area being changed, then
[Testing](TESTING.md) and [Contributing](CONTRIBUTING.md).

For debugging a live device: [Examples](EXAMPLES.md), [Interoperability](INTEROP.md),
[Logging](LOGGING.md), and the relevant profile document.
