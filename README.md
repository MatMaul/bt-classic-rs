# bt-classic-rs

[![CI](https://github.com/MatMaul/bt-classic-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/MatMaul/bt-classic-rs/actions/workflows/ci.yml)

A `no_std`, allocation-free-by-default, sans-IO host protocol core for Bluetooth
Classic (BR/EDR). Applications should normally start with
[`bt-classic`](bt-classic/), the documented entry point: it always re-exports
the core and re-exports each profile crate and the composed stack behind
features. See [`doc/ENTRY_POINTS.md`](doc/ENTRY_POINTS.md) to choose between a
standalone profile crate and the composed stack.

The stack is lenient on receive and strict on transmit/local configuration:
harmless peer or controller nonconformance is tolerated within the fixed bounds,
while outbound encoders and local configuration remain conformant. See
[`doc/DECISIONS.md`](doc/DECISIONS.md) D20.

The workspace contains the following crates, plus a standalone ESP32
example workspace:

- [`bt-core`](bt-core/) — the transport-agnostic sans-IO substrate: bounded wire
  cursors and collections, time/error types, logging plumbing, HCI value types
  and constants, UUID values, and the EIR/advertising length-type-value codec.
- [`bt-classic-core`](bt-classic-core/) — the BR/EDR protocol core: HCI, GAP, L2CAP
  (basic + ERTM + streaming), SCO/eSCO, and SDP. It depends on `bt-core`; profile
  crates that use shared primitives depend on both.
- [`bt-classic-a2dp`](bt-classic-a2dp/) — the sans-IO A2DP profile crate:
  AVDTP signaling and stream endpoints, RTP framing, Audio Source/Sink SDP
  records, and the SBC `A2dpSource`/`A2dpSink` facades.
- [`bt-classic-sbc`](bt-classic-sbc/) — a standalone fixed-point, allocation-free
  SBC encoder/decoder with AVDTP capability negotiation and a bitpool policy.
  It also implements mSBC for HFP wideband speech, including the fixed 15-block
  configuration, H2 packet framing, sequence tracking, and concealment.
- [`bt-classic-rfcomm`](bt-classic-rfcomm/) — the sans-IO RFCOMM (TS 07.10)
  multiplexer: frame and MCC coding, DLC state machines, parameter and port
  negotiation, modem status, credit-based flow control, timers, and RFCOMM SDP
  server-channel helpers.
- [`bt-classic-spp`](bt-classic-spp/) — the sans-IO Serial Port Profile:
  `Spp` client/server facades over RFCOMM, SPP Serial Port SDP records,
  client-side server-channel discovery, bounded byte-stream data transfer,
  write-readiness reporting and link-security gating.
- [`bt-classic-hfp`](bt-classic-hfp/) — the sans-IO HFP profile:
  `HfpHandsFree`/`HfpAudioGateway` facades, the session-less `HfpCore`, the
  bounded AT command engine, the HFP SLC state machine, feature/indicator
  negotiation, call control, CVSD and mSBC codec negotiation, HFP SDP records,
  link security gating, and 8 kHz/16 kHz PCM rings over SCO/eSCO audio.
- [`bt-classic-hsp`](bt-classic-hsp/) — the sans-IO HSP 1.2 profile:
  `HspHeadset`/`HspAudioGateway` facades, the session-less `HspCore`, the
  bounded AT command engine, ring/volume handling, HSP SDP records, link
  security gating, and an 8 kHz 8-bit PCM ring over SCO audio.
- [`bt-classic-avrcp`](bt-classic-avrcp/) — the sans-IO AVCTP and AVRCP
  controller/target profiles: transaction labels, fragmentation and
  reassembly, the AV/C codec, control and browsing PDUs through AVRCP 1.6,
  absolute volume, notifications, automatic target responses, an optional
  AVRCP 1.6 cover-art OBEX/BIP Image Pull facade, and controller/target SDP
  records. The facades are generic over their buffer capacities.
- [`bt-classic-obex`](bt-classic-obex/) — a transport-neutral sans-IO
  OBEX/GOEP core with thin L2CAP and RFCOMM adapters, plus the BIP Image Pull
  client/server used by AVRCP 1.6 cover art: header and packet codecs,
  CONNECT/DISCONNECT/GET/PUT/ABORT/SETPATH, single-response mode, chunked
  object transfer, bearer-aware SDP, image-properties parsing, and BIP/Imaging
  Responder records.
- [`bt-classic-hid`](bt-classic-hid/) — the sans-IO HID Profile (HIDP)
  host/device crate: the HIDP message codec, boot and report protocols,
  input/output/feature reports, GET/SET report, protocol, and idle requests,
  bounded multi-device host tracking, a report-descriptor walker, and HID
  Device SDP records.
- [`bt-classic-pan`](bt-classic-pan/) — the sans-IO Personal Area Networking
  profile: the BNEP codec over L2CAP PSM `0x000F`, the `Pan` NAP/GN/PANU
  facade, the setup connection handshake, Ethernet frame transport,
  network-type and multicast filters, and PAN SDP records.
- [`bt-classic`](bt-classic/) — the documented entry point and re-export facade:
  `core` is always available, each profile crate is a feature-gated module
  (`a2dp`, `avrcp`, `hfp`, `hsp`, `spp`, `pbap`, `map`, `hid`, `pan`), the composed
  stack is the feature-gated `stack` module, and `prelude` carries the common
  core types. It contains no composition logic. The profile features are
  role-neutral; the role each composed profile builds is selected with
  `bt-classic-stack`'s role features.
- [`bt-classic-stack`](bt-classic-stack/) — the composed stack: one shared
  RFCOMM multiplexer, one role each for A2DP, AVRCP, HFP, and HSP, SPP, plus the
  opt-in PBAP PSE and MAP MAS/MNS servers, one owner ID per profile, core-event
  routing, action application, and
  aggregated deadlines.
- [`bt-classic-pbap`](bt-classic-pbap/) — the sans-IO Phonebook Access Profile:
  `PbapClient` and per-bearer `PbapL2capServer`/`PbapRfcommServer`/dual
  `PbapServer` facades over OBEX, PCE/PSE SDP records including RFCOMM and
  dual-bearer variants, bearer selection, the PBAP application-parameter codec,
  folder helpers, a bounded vCard-listing parser,
  PullPhoneBook/PullvCardListing/PullvCardEntry, size queries, number lookup,
  and SETPATH navigation.
- [`bt-classic-map`](bt-classic-map/) — the sans-IO Message Access Profile:
  `MapClient`/`MapServer` MAS facades over OBEX on L2CAP or RFCOMM,
  `MapNotificationClient`/`MapNotificationServer` MNS facades, per-bearer
  L2CAP-only and RFCOMM-only server aliases, MAS/MNS SDP records including
  RFCOMM and dual-bearer variants, bearer selection, the MAP application-
  parameter codec, mailbox folder helpers, bounded message/folder listing and
  event-report parsers, bMessage access, message download/upload, status
  updates, notification registration and filtering, conversation listings,
  owner status, and SETPATH navigation.
- [`bt-classic-embassy`](bt-classic-embassy/) — async and blocking `bt-hci`
  adapters for the core and profiles. The async `Runner` selects between
  controller input, core/profile deadlines, and outbound writes; the
  `BlockingRunner` provides a non-blocking `step` loop.
- [`examples-embassy-linux`](examples/examples-embassy-linux/) — a merged
  `audio_source` application (A2DP source, AVRCP target, and HFP/HSP Audio
  Gateways over one ACL link) over `bt-hci-linux`, plus a composed
  `composed_source` example driven through `bt_classic::stack` and a standalone
  `hid_host` example driven by `bt-classic-core` + `bt-classic-hid`. This crate
  is not published.
- [`examples-embassy-esp32`](examples/examples-embassy-esp32/) — an ESP32
  Bluetooth Classic audio source over `esp-hal`/`esp-radio`, driven through the
  embassy runner. It is its own `esp`-toolchain workspace and is not published.
- [`bt-classic-tests`](testing/bt-classic-tests/) — simulated integration tests,
  the shared transport-independent harness support library used by the live
  suite, and the scripted fake HCI controller. This crate is not published.
- [`bt-classic-interop-tests`](testing/bt-classic-interop-tests/) — live
  Bumble/BTstack/Zephyr interoperability tests, peer drivers, and harness
  support. It depends on `bt-classic-tests` for profile action application and
  core-event normalization. This crate is not published.
- [`bt-classic-test-vectors`](testing/bt-classic-test-vectors/) — the embedded,
  provenance-tracked golden-vector corpus used by the tests. This crate is not
  published and is never a normal dependency of the core or profile crate.

## AI Disclaimer

This has been almost fully vibe-coded using DeepSeek V4.1 Flash.

Current costs is less than 100 euros of tokens at API rate
(mostly offpeak hours), and about 50 hours of senior engineer work.

MIT or Apache-2.0 licences were chosen because, let's be honest, I didn't write
the code, a LLM did.

## Documentation

Start at [`doc/README.md`](doc/README.md). The main entry points are:

- [`doc/ENTRY_POINTS.md`](doc/ENTRY_POINTS.md) — choosing between the core, a
  standalone profile crate, the `bt-classic` facade, and the composed stack.
- [`doc/ARCHITECTURE.md`](doc/ARCHITECTURE.md) — scope, design principles, crate
  layout, the sans-IO contract, and the adapter.
- [`doc/API.md`](doc/API.md) — a conceptual map of the public API. Each
  crate's docs.rs rustdoc is the source of truth for signatures.
- [`doc/STATUS.md`](doc/STATUS.md) — what is implemented and the milestone
  history.
- [`PLAN.md`](PLAN.md) — the roadmap and planned milestones.
- [`AGENTS.md`](AGENTS.md) — working invariants for agents.

## Sans-IO contract

The core never performs I/O, never blocks, and never reads a clock. The caller
owns the HCI transport, the time source, and the application loop. Ingress is
controller input plus `Instant`; egress is typed HCI commands, ACL/SCO packets,
borrowed events, and a single `next_deadline()` value. Actions returned by
`poll_*` must be delivered before polling again, and events should be drained
promptly.

[`doc/ARCHITECTURE.md`](doc/ARCHITECTURE.md) defines the full contract and the
borrow and backpressure rules; the sketch below shows the loop, and
[`doc/HCI.md`](doc/HCI.md) covers command scheduling and flow control in detail.

## Minimal usage sketch

```rust,ignore
use bt_classic_core::{
    DefaultHost, Event, HostConfig, hci,
};

let mut now = clock.now();
let mut host = DefaultHost::new(HostConfig::default());
host.init(now);

loop {
    // 1. Deliver everything the host wants to send.
    while let Some(command) = host.poll_command() {
        let mut packet = [0u8; 259];
        let len = command.encode(&mut packet).expect("command buffer too small");
        controller.send_command(&packet[..len]);
    }

    let mut acl = [0u8; 1024];
    while let Some(tx) = host.poll_acl(&mut acl) {
        controller.send_acl(tx.handle, tx.pb, tx.data);
    }

    let mut sco = [0u8; 64];
    while let Some(tx) = host.poll_sco(&mut sco) {
        controller.send_sco(tx.header, tx.data);
    }

    // 2. Deliver application events.
    while let Some(event) = host.poll_event() {
        match event {
            Event::Ready { bd_addr, acl_mtu } => {
                // The controller is initialized.
            }
            _ => {}
        }
    }

    // 3. Wait for controller input or the next deadline, whichever is first.
    let input = controller.next_input(host.next_deadline());
    now = clock.now();
    match input {
        Input::Event { code, params } => {
            host.handle_hci_event(now, code, params).unwrap();
        }
        Input::Acl { handle, pb, data } => {
            host.handle_acl_data(now, handle, pb, data).unwrap();
        }
        Input::Sco { header, data } => {
            host.handle_sco_data(now, header, data).unwrap();
        }
        // Also when no timer is due: requests without a `now` parameter take
        // their deadlines from the last time the host was given.
        Input::Timeout | Input::None => host.handle_timeout(now),
    }
}
```

The sketch omits the controller, clock, and application definitions: the core has
no dependency on any transport crate, async runtime, or HCI library.

## Features

Every library crate is `no_std`, allocation-free by default, and denies
`unsafe_code`. The shared features (each crate documents which apply) are:

- `alloc` — back the bounded collections (`bt_core::collections`) with
  heap containers. The capacity bound `N` and the fallible API are unchanged,
  so protocol behaviour, overflow handling, and failure modes are identical to
  the default build for a given `N`. Requires a global allocator in the final
  binary; the library crates remain `no_std`. With `alloc`, `DefaultHost` also
  uses larger table capacities (16 connections, 64 L2CAP channels, 128 events
  instead of 4/8/16). See [Footprint](doc/MEMORY.md).
- `log` — render log records through the `log` crate (see
  [Logging](doc/LOGGING.md)).
- `defmt` — derive `defmt::Format` for logging-friendly value types and render
  log records through `defmt`. Secret material (`LinkKey`, `PinCode`) stays
  redacted. With neither `log` nor `defmt` the level macros type-check their
  arguments but emit no code in release builds; log arguments must be
  side-effect-free because backend builds evaluate them.
- `raw-acl` (`bt-classic-core` only) — expose the low-level raw ACL send path.
  It stages up to two fragments inline, so leave it off for firmware that only
  sends L2CAP data.

The facade and stack features are documented where they live:

- [`bt-classic`](bt-classic/README.md#features) — `stack` plus the `a2dp`,
  `avrcp`, `hfp`, `hsp`, `spp`, `pbap`, `map`, `hid`, and `pan` module
  re-exports. Profile features are role-neutral.
- [`bt-classic-stack`](bt-classic-stack/README.md#features) —
  `a2dp-source`/`a2dp-sink`, `avrcp-target`/`avrcp-controller`,
  `hfp-ag`/`hfp-hf`, `hsp-ag`/`hsp-hs`, `spp`, `pbap-server`, and `map-server`.
  A composed application depends on both crates.
- Each profile crate's `README.md` and docs.rs page list only its own features.

## Status

The core, A2DP, SBC/mSBC, RFCOMM, SPP, HSP, HFP, AVCTP/AVRCP through 1.6,
transport-neutral OBEX/BIP cover art, HID, PBAP and MAP over L2CAP and RFCOMM,
PAN/BNEP, the composed `ComposedStack`, the `bt-hci` adapter, and live profile
interoperability are implemented.

A2DP Source has been tested on an Intel laptop, a Raspberry Pico 2W and an ESP32.
HFP and HSP Audio Gateway are mostly working too, but they are still not well
tested.

The rest of the profiles are not yet tested on hardware, but each has been
checked against other implementations through the interop harness.

See [`doc/STATUS.md`](doc/STATUS.md) for the detailed baseline and milestone
history, and [`PLAN.md`](PLAN.md) for the roadmap.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo build -p examples-embassy-linux --examples
```

The full command list, focused suites, `no_std` cross-builds, and CI matrix are
in [`doc/TESTING.md`](doc/TESTING.md).

The `examples-embassy-linux` example runs against a Linux HCI device through
`bt-hci-linux`. It always advertises A2DP Audio Source, the AVRCP Target, and
HFP/HSP Audio Gateways, and `--profile a2dp|hfp|hsp` selects the side it
actively drives. See [`doc/EXAMPLES.md`](doc/EXAMPLES.md) for the profile
selection, security setup, and the USB-controller SCO caveat.

Live interoperability tests are ignored by default and live in the
`bt-classic-interop-tests` crate. See [`doc/INTEROP.md`](doc/INTEROP.md) and
[`testing/bt-classic-interop-tests/README.md`](testing/bt-classic-interop-tests/README.md)
for peer coverage, setup, and the exact `cargo test` invocations.
