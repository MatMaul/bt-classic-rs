# bt-classic-rs

A `no_std`, allocation-free-by-default, sans-IO host protocol core for Bluetooth
Classic (BR/EDR).

The workspace currently contains five crates:

- [`bt-classic-core`](bt-classic-core/) — the protocol core.
- [`bt-classic-a2dp`](bt-classic-a2dp/) — the sans-IO A2DP profile crate:
  AVDTP signaling and stream endpoints, RTP framing, Audio Source/Sink SDP
  records, and the SBC `A2dpSource`/`A2dpSink` facades.
- [`bt-classic-sbc`](bt-classic-sbc/) — a standalone fixed-point, allocation-free
  SBC encoder/decoder with AVDTP capability negotiation and a bitpool policy.
- [`bt-classic-tests`](bt-classic-tests/) — integration tests and the scripted fake
  HCI controller. This crate is not published.
- [`bt-classic-test-vectors`](bt-classic-test-vectors/) — the embedded,
  provenance-tracked golden-vector corpus used by the tests. This crate is not
  published and is never a normal dependency of the core or profile crate.

## Sans-IO contract

The core never performs I/O, never blocks, and never reads a clock. The caller
owns the HCI transport, the time source, and the application loop.

The core consumes:

- HCI events: `(event_code: u8, params: &[u8])`
- HCI ACL data: `(handle: ConnHandle, pb: PbFlag, data: &[u8])`
- Time: `Instant`
- Application requests through `Stack` methods

The core produces:

- HCI commands: typed `hci::Command` values, encodable to HCI packet bytes
- HCI ACL fragments: `AclTx`, borrowing a caller-supplied output buffer
- Application events: `Event<'_>`
- Timer state: `next_deadline() -> Option<Instant>`

Actions returned by `poll_command` and `poll_acl` must be delivered to the
controller before polling again. The caller should drain events promptly.

## Minimal usage sketch

```rust,ignore
use bt_classic_core::{
    DefaultStack, Event, Instant, StackConfig, hci,
};

let now = Instant::from_micros(0);
let mut stack = DefaultStack::new(StackConfig::default());
stack.init(now);

loop {
    // 1. Deliver everything the stack wants to send.
    while let Some(command) = stack.poll_command() {
        let mut packet = [0u8; 259];
        let len = command.encode(&mut packet).expect("command buffer too small");
        controller.send_command(&packet[..len]);
    }

    let mut acl = [0u8; 1024];
    while let Some(tx) = stack.poll_acl(&mut acl) {
        controller.send_acl(tx.handle, tx.pb, tx.data);
    }

    // 2. Deliver application events.
    while let Some(event) = stack.poll_event() {
        match event {
            Event::Ready { bd_addr, acl_mtu } => {
                // The controller is initialized.
            }
            _ => {}
        }
    }

    // 3. Wait for controller input or the next deadline, whichever is first.
    match controller.next_input(stack.next_deadline()) {
        Input::Event { code, params } => {
            stack.handle_hci_event(now, code, params).unwrap();
        }
        Input::Acl { handle, pb, data } => {
            stack.handle_acl_data(now, handle, pb, data).unwrap();
        }
        Input::Timeout => stack.handle_timeout(now),
        Input::None => {}
    }
}
```

The sketch omits the controller and application definitions: the core has no
dependency on any transport crate, async runtime, or HCI library.

## Features

- `default = []`
- `defmt` — derive `defmt::Format` for logging-friendly value types. Secret
  material (`LinkKey`, `PinCode`) is redacted.
- `std` — reserved for host-side test/tooling conveniences. The protocol code
  never requires it.

The core builds for targets without `std` and denies `unsafe_code`.

## Status

Implemented milestones:

- **M0 — Workspace and skeleton**: workspace split, crate layout, feature flags,
  CI, formatting/lint configuration, common error/time/address types, module
  skeletons.
- **M1 — HCI codec and Stack core**: HCI command encoding, event parsing, ACL
  header/PB helpers, command scheduling and correlation, command timeout, ACL
  credit tracking, bounded event queue, and a scripted fake HCI controller used
  by the tests.
- **M2 — GAP connectivity and discovery**: local configuration requests,
  inquiry and EIR parsing, bounded device cache, remote names, outbound and
  inbound connection management, post-connection feature/version discovery,
  and role tracking.
- **M3 — L2CAP basic mode**: signaling codec and transactions, bounded channel
  table and PSM registry, symmetric configuration, ACL segmentation and
  reassembly, echo/information requests, application data events, TX
  backpressure, and timeouts.
- **M4 — GAP security**: per-connection security state, link-key request/reply
  and notification, Secure Simple Pairing (IO capability, numeric comparison,
  passkey, OOB, completion), legacy PIN pairing, authentication/encryption
  commands and events, per-PSM security requirements, and redacted secrets.
- **M5 — SDP**: data elements and UUIDs, all request/response PDUs, a static
  server with continuation, and a client transaction FSM over simulated L2CAP.
- **M6.1 — HCI and ACL golden vectors**: an independent JSONL corpus covering
  every HCI command and event in the implemented subset, plus ACL headers,
  PB/BC values, lengths, malformed packets, and trailing-byte cases.
- **M6.2 — EIR golden vectors**: flags, names, TX power, Class of Device,
  16/32/128-bit UUID lists, service/manufacturer data, unknown records, and
  malformed length chains.
- **M6.3 — L2CAP signaling golden vectors**: connection, configuration,
  disconnection, echo, information, and command-reject PDUs, including ERTM
  configuration options and malformed inputs.
- **M6.4 — SDP golden vectors**: data-element encodings, request/response PDUs,
  and static-server responses.
- **M7.1 — L2CAP ERTM negotiation**: `L2capMode`, bounded `ErtmParams`,
  Retransmission and Flow Control (0x04), FCS (0x05), and Extended Flow
  Specification (0x06) option codecs, per-channel Basic/ERTM negotiation with
  policy enforcement, extended-feature advertisement, and negotiated
  mode/parameter accessors.
- **M7.2 — ERTM frame codec**: I-frames and supervisory frames, the extended
  control field, SAR segmentation and MPS-boundary reassembly, and 16-bit FCS
  generation and verification.
- **M7.3 — ERTM reliability**: transmit and receive sequence state, window-driven
  retransmission with go-back-N and selective reject, duplicate discard,
  RR/RNR generation, retransmission and monitor timers, maximum-transmit
  enforcement, flush recovery with a reported lost range, and observability
  counters.
- **M7.4 — Multiple channels per PSM**: any number of simultaneous channels to
  one PSM on a connection with per-channel mode, parameters, windows, timers,
  and teardown; deferred Disconnection Requests behind outstanding signaling;
  spec-correct CID fields for asymmetric allocation; deterministic channel-table
  exhaustion; and per-channel cleanup on link loss.
- **M8 — AVDTP signaling and stream endpoints**: the `bt-classic-a2dp` crate with
  the AVDTP signaling codec (single/start/continue/end, transaction labels, and
  all signal identifiers), service-capability and SEP-information codecs,
  bounded local/remote endpoint tables with automatic SEID allocation,
  discovery and capability caching, the per-SEP configure/open/start/suspend/
  close/abort lifecycle, ERTM media-channel creation and association, signaling
  fragmentation/reassembly, response timeouts, security gating, inbound and
  outbound role support, and golden-vector plus two-stack tests.
- **M9 — SBC codec**: the standalone `bt-classic-sbc` crate with fixed-point
  encoding and decoding for every mandatory A2DP configuration, CRC
  verification, AVDTP SBC capability parsing/encoding/intersection, deterministic
  configuration selection, a documented bitpool policy, FFmpeg-generated golden
  vectors, comprehensive codec tests, and an optional FFmpeg interoperability
  harness.
- **M10 — A2DP source and sink (SBC)**: RTP v2 header and A2DP media-payload
  framing, Audio Source and Audio Sink SDP records with record validation,
  SDP discovery and capability negotiation, the sans-IO `A2dpSource` and
  `A2dpSink` facades with bounded PCM rings, SBC encode/decode, pacing, RTP
  sequence/timestamp validation (wrap, loss, reorder, duplicates), a
  configurable jitter window, security gating, deterministic events, and
  simulated source-to-sink PCM streaming plus golden `rtp.jsonl` and
  `a2dp_sdp.jsonl` vectors.

See `PLAN.md` for the full architecture and milestone list.

## Development

```sh
cargo test --workspace --all-features
cargo test -p bt-classic-test-vectors
cargo test -p bt-classic-tests --test golden_hci --test golden_eir
cargo test -p bt-classic-tests --test golden_avdtp --test stack_avdtp --test golden_sbc
cargo test -p bt-classic-tests --test golden_a2dp --test stack_a2dp
cargo test -p bt-classic-sbc --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo build -p bt-classic-core --target riscv32imac-unknown-none-elf --no-default-features
```

Live interoperability tests are ignored by default. See
[`bt-classic-tests/interop/README.md`](bt-classic-tests/interop/README.md) for
the Bumble and BlueKitchen BTstack peers, their install/build scripts, and the
exact `cargo test` invocations.
