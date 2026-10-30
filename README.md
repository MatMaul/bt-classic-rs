# bt-classic-rs

A `no_std`, allocation-free-by-default, sans-IO host protocol core for Bluetooth
Classic (BR/EDR).

The workspace currently contains thirteen crates:

- [`bt-classic-core`](bt-classic-core/) — the protocol core.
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
- [`bt-classic-hfp`](bt-classic-hfp/) — the sans-IO HSP 1.2 and HFP profiles:
  `HspHeadset`/`HspAudioGateway` and `HfpHandsFree`/`HfpAudioGateway`
  facades, the bounded AT command engines, the HFP SLC state machine,
  feature/indicator negotiation, call control, CVSD and mSBC codec negotiation,
  HSP/HFP SDP records, link security gating, and 8 kHz/16 kHz PCM rings over
  SCO/eSCO audio.
- [`bt-classic-avrcp`](bt-classic-avrcp/) — the sans-IO AVCTP and AVRCP
  controller/target profiles: transaction labels, fragmentation and
  reassembly, the AV/C codec, control and browsing PDUs through AVRCP 1.6,
  absolute volume, notifications, automatic target responses, AVRCP 1.6 cover
  art over an embedded OBEX/BIP Image Pull transport, and controller/target
  SDP records.
- [`bt-classic-obex`](bt-classic-obex/) — the sans-IO OBEX/GOEP session and
  BIP Image Pull client/server used by AVRCP 1.6 cover art: header and packet
  codecs, CONNECT/DISCONNECT/GET/PUT/ABORT/SETPATH, single-response mode,
  chunked object transfer, image-properties parsing, and BIP/Imaging
  Responder SDP records.
- [`bt-classic-hid`](bt-classic-hid/) — the sans-IO HID Profile (HIDP)
  host/device crate: the HIDP message codec, boot and report protocols,
  input/output/feature reports, GET/SET report, protocol, and idle requests,
  bounded multi-device host tracking, a report-descriptor walker, and HID
  Device SDP records.
- [`bt-classic-embassy`](bt-classic-embassy/) — async and blocking `bt-hci`
  adapters for the core and profiles. The async `Runner` selects between
  controller input, core/profile deadlines, and outbound writes; the
  `BlockingRunner` provides a non-blocking `step` loop.
- [`examples-embassy`](examples-embassy/) — A2DP source, HFP Audio Gateway, and
  HSP Audio Gateway applications over `bt-hci-linux` that demonstrate driving
  the profiles through the embassy runner. This crate is not published.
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

See [`PLAN.md`](PLAN.md) for the architecture and roadmap, and
[`AGENTS.md`](AGENTS.md) for the working notes and current implementation state.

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

The core exchanges SCO/eSCO data as HCI synchronous packets:
`handle_sco_data(now, handle, packet_status, data)` on ingress and
`poll_sco(out)` on egress. `ScoTx` is data-only because synchronous packets
have no packet-boundary flag. SCO credits come from `Read Buffer Size` and are
returned through `Number Of Completed Packets`.

Actions returned by `poll_command`, `poll_acl`, and `poll_sco` must be delivered
to the controller before polling again. The caller should drain events promptly.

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

    let mut sco = [0u8; 64];
    while let Some(tx) = stack.poll_sco(&mut sco) {
        controller.send_sco(tx.handle, tx.data);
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
        Input::Sco {
            handle,
            packet_status,
            data,
        } => {
            stack
                .handle_sco_data(now, handle, packet_status, data)
                .unwrap();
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
- `alloc` — back the bounded collections (`bt_classic_core::collections`) with
  `alloc::vec::Vec`, `alloc::collections::VecDeque`, and `alloc::string::String`.
  Storage is allocated lazily on the heap, so an idle object carries pointers
  instead of inline buffers. The capacity bound `N` and the fallible API are
  unchanged, so protocol behaviour, overflow handling, and failure modes are
  identical to the default build for a given `N`. `DefaultStack` also uses
  larger table capacities in this build (16 connections, 64 L2CAP channels, 128
  events instead of 4/8/16); those tables grow on demand, so the `Stack` object
  is the same size for any `N` and memory is only charged for live slots. The
  ACL, L2CAP, and SCO payload bounds are unchanged. Requires a global allocator
  in the final binary; the library crates remain `no_std`. See
  [Footprint](#footprint).
- `defmt` — derive `defmt::Format` for logging-friendly value types. Secret
  material (`LinkKey`, `PinCode`) is redacted.
- `log` — compile in log records (see [Logging](#logging)). With `std` they
  render through the `log` crate; with `defmt` through `defmt`; with neither
  the macros expand to nothing.
- `std` — host-side conveniences; also selects the `log` crate as the logging
  backend. It does not imply `alloc`; enable both when a host build should use
  heap-backed collections. The protocol code never requires either.

The core builds for targets without `std` and denies `unsafe_code`.

## Footprint

The default build stores every collection inline, so a type's size is a
complete worst-case RAM budget: `size_of::<App>()` is what the application
reserves. The numbers below are `size_of` measurements on x86_64. A 32-bit
MCU is typically 5–10% smaller (halved `usize` lengths and deque indices);
nothing here is a pointer that grows on 32-bit.

Enable the heap-backed build on each crate you use:

```toml
bt-classic-core = { version = "0.0.1", features = ["alloc"] }
bt-classic-a2dp = { version = "0.0.1", features = ["alloc"] }
```

Each profile crate forwards `alloc` to its dependencies, and the default build
keeps every buffer inline.

### Core (`DefaultStack` = 37,312 B, 36.4 KiB)

| Component | Bytes | Notes |
|---|---:|---|
| `L2capState<4, 8, 672>` | 16,184 | 8 channels × 1,704 + 4 connections × 568 + PSM table |
| `SdpState<4, 8, 672>` | 7,888 | 4 clients × 1,080 + server transactions + TX scratch |
| `GapState<4>` | 6,376 | 16 cached devices × 344 + connection/pending tables |
| `ScoState<4, 64>` | 2,480 | 4 links × 424 |
| `AclTxState<1024>` | 2,120 | 2 queued ACL messages × 1,048 |
| Command queue | ~1,088 | 4 × 272 (every slot sized for `WriteLocalName`) |
| `StackConfig` | 632 | local name (248) + EIR (242) + policy |
| Event queue | 408 | 16 × 24 |
| HCI state, timers, padding | ~136 | |

Per-unit costs:

| Unit | Bytes | Composition |
|---|---:|---|
| One L2CAP channel (672 MTU) | 1,704 | RX 680 + TX 680 + ERTM state |
| One L2CAP connection | 568 | 64-B signaling RX + 4 × 64-B TX + reassembly |
| One SDP client | 1,080 | 672-B response buffer + request context |
| One SDP transaction | 352 | 12-UUID pattern (248) + 16 ranges (72) |
| One cached device | 344 | 64-B name (72) + 240-B EIR (248) |
| One SCO link | 424 | 2 × 64 TX + 64 RX + 64 delivered |
| One queued ACL message | 1,048 | 1,024 payload + header |

### Profiles (default capacities)

| Type | Bytes | Dominant cost |
|---|---:|---|
| `A2dpSource` | 23,384 | PCM ring 16,408 + SBC encoder 2,432 + AVDTP 2,824 |
| `A2dpSink` | 21,928 | PCM ring 16,408 + SBC decoder 1,632 + AVDTP 2,824 |
| `RfcommSession` | 14,424 | 8 × 1,024-B DLC TX + 1,024 RX backlog + 2,048 action scratch |
| `HfpHandsFree` / `HfpAudioGateway` | 16,400 | RFCOMM + 2,048-B PCM ring + SBC 4,064 + AT TX 512 |
| `HspHeadset` / `HspAudioGateway` | 8,528 | RFCOMM + 1,024-B PCM ring + AT TX 128 |
| `AudioGateway` (combined) | 20,320 | shared RFCOMM + HFP engine + HSP engine |
| `AvrcpController` / `AvrcpTarget` | 16,968 | embedded BIP 6,816 + metadata 2 × 512 + out queues |
| `ObexSession` | 6,808 | 8 × 512-B event bodies + 2 × 512-B out packets |
| `BipClient` / `BipServer` | 6,816 | wraps `ObexSession` |
| `HidHost` | 5,976 | 4 devices × (256-B descriptor + 256-B report) |
| `HidDevice` | 4,120 | descriptor + report + out queue |
| SBC `Encoder` / `Decoder` | 2,432 / 1,632 | codec state |
| `PendingActions` | 3,664 | deferred L2CAP/SCO/SDP operations |
| `SecurityManager` | 472 | |
| Embassy `Buffers` | ~2,376 | RX 1,028 + command 259 + ACL 1,024 + SCO 64 |

### Estimated totals

Core and adapter state is `DefaultStack` + `Buffers` + `PendingActions` +
`SecurityManager` = **43,824 B (42.8 KiB)**.

| Configuration | Default | With `alloc` (object) |
|---|---:|---:|
| Core only (stack + HCI buffers) | 38.8 KiB | 3.4 KiB |
| Core + profile adapters | 42.8 KiB | 4.1 KiB |
| A2DP source | 65.6 KiB | 9.2 KiB |
| A2DP source + AVRCP target | 82.2 KiB | 14.6 KiB |
| Combined A2DP + AVRCP target + HFP/HSP Audio Gateway | 102.0 KiB | 29.8 KiB |

With `alloc`, the core's connection, channel, SCO, SDP-client, and device-cache
tables are growable vectors. The `Stack` object is 1,136 B regardless of the
configured `N`, and a slot is allocated the first time it is used. Live memory
is therefore proportional to the connections, channels, and queued events in
use, up to the configured caps. The caps are still enforced: growth past `N`
reports `NoResources`.

| `Stack` | Bounded build | `alloc` object |
|---|---:|---:|
| `<4, 8, 1024, 672, 16, 64>` | 37,312 | 1,136 |
| `<16, 64, 1024, 672, 128, 64>` (alloc default) | 183,648 | 1,136 |
| `<32, 128, 1024, 672, 256, 64>` | 356,320 | 1,136 |

The profile facades still keep some fixed arrays inline, notably the HFP PCM
ring and the SBC codec state, which is why `HfpHandsFree` stays around 12.9 KiB
with `alloc`.

### Tuning

The capacities are const generics and facade parameters, so a smaller build is
usually a matter of picking smaller values:

| Variant | Bytes |
|---|---:|
| `Stack<1, 4, 256, 256, 8, 64>` | 16,072 (vs 37,312) |
| `A2dpSource<1024, 672>` | 9,048 (vs 23,384) |
| `A2dpSink<1024>` | 7,592 (vs 21,928) |
| `HfpHandsFree<256, 60, 8>` | 13,008 (vs 16,400) |
| `HidHost<2, 128, 128, 8, 8, 2>` | 2,720 (vs 5,976) |
| `ObexSession<256, 256, 8, 4, 2>` | 2,648 (vs 6,808) |

With `alloc`, the `Stack` row is 1,136 B for every capacity combination: the
capacities act as caps on demand-grown heap tables, so they cost nothing until
the slots are used. The profile rows still include their fixed arrays.

The A2DP ring is the largest single buffer: 8,192 interleaved `i16` samples
costs 16,408 B and covers about 93 ms of 44.1 kHz stereo audio. Drop it to
1,024 samples for ~12 ms if the application feeds the encoder promptly.

The default-build figures are statics (`.bss`), not stack. Constructing a
facade as a local inside an async task puts it on that task's stack; use a
`StaticCell` or a global. They exclude application state, the executor, and the
allocator's own metadata. With `alloc`, the object sizes above stay resident
while table storage moves to the heap and is counted separately.

## Logging

Logging is opt-in and compile-time gated, so a release build without it contains
no log code at all. Enable `log` on the crates you want to instrument, then
pick a backend:

- `std` — render records through the `log` crate (hosts, tests, and the embassy
  examples).
- `defmt` together with `log` — render through `defmt`; the binary must also
  install a global defmt logger. When both backends are enabled, `log` wins.

With `log` enabled and neither backend selected, the macros expand to nothing,
so the build carries no logging cost.

Packet bytes are dumped once, at the HCI boundary: every command, event, ACL
fragment, and synchronous packet is rendered there. Higher layers log
*decisions* instead of re-rendering the same bytes: why a state machine took a
branch, negotiations and fallbacks, deferred operations and timers, rejections
and drops, and lifecycle transitions. Each record is a single bounded line with
a level, the layer, and decoded fields:

```text
hci rx acl handle=0x0042 first 0201040001104000
l2cap: channel opened cid=0x0041 auto_accept=false
hfp: codec selected codec=0x02
avdtp: command deferred another signaling transaction is in flight
rfcomm: frame rejected bad frame check sequence
```

Records carry one of five levels: `ERROR` (an invariant was violated), `WARN`
(malformed input, drop, rejection, timeout, retry, security block), `INFO`
(link/channel/session/stream up or down, codec selected), `DEBUG` (state-machine
decision, negotiation, deferral), and `TRACE` (byte-level detail, in practice
the HCI packets). The backend receives the level, so a `log` or `defmt` logger
can filter or format by severity; the bundled host loggers print the rendered
line.

Call sites use the level macros from `bt_classic_core::log`, imported directly
like the `log` crate's macros:

```rust
use bt_classic_core::{debug, info, warn};

info!("l2cap", "channel opened", u16("cid", cid), bool("auto_accept", auto_accept));
warn!("rfcomm", "frame rejected", text("bad frame check sequence"));
debug!("hfp", "slc step", |line| {
    line.bool("three_way", true);
    line.text("after AT+CMER");
});
```

Each level macro takes the layer and message followed by either a compact list
of `Line` field calls (`text`, `bool`, `dec`, `u8`, `u16`, `u32`, `hex`) or a
closure for conditional bodies. A call with no fields is just
`info!("runner", "initializing stack")`. Secrets are redacted at the call
sites: an HCI event carrying a link key or passkey, or an HCI command replying
with a link key, PIN, passkey, or OOB data, logs `<redacted>` instead of its
parameters.

The examples and both test harnesses install a `log` logger when `BT_LOG` is
set. `BT_LOG` takes a global level plus optional per-module overrides, where a
module name matches the record's layer as a prefix:

```sh
BT_LOG=trace                                  # every record
BT_LOG=info,l2cap=debug                       # info everywhere, debug for L2CAP
BT_LOG=off,hci=trace,rfcomm=warn              # only those two modules
BT_LOG=avdtp cargo run -p examples-embassy --example audio_source --features log -- 0
BT_LOG=l2cap cargo test -p bt-classic-tests --features log -- --nocapture
```

Levels are `error`, `warn`, `info`, `debug`, `trace`, and `off`; `all` and `1`
mean `trace`. A bare module name enables every level for that module. HCI packet
records are ordinary `trace!` records with the `hci` target, so they are
selected like any other module.

## Status

Implemented:

- **Core** — HCI command/event codec, initialization and command scheduling,
  ACL flow control, GAP discovery/connection/security, local EIR advertisement,
  L2CAP basic mode and ERTM (including multiple channels per PSM), SCO/eSCO
  synchronous audio, and an SDP server/client with continuation, profile UUID
  constants, and static multi-profile record composition.
- **A2DP** — AVDTP signaling and stream endpoints, RTP framing, Audio
  Source/Sink SDP records, SBC source/sink facades, bounded PCM rings,
  pacing, delay reporting, and RTP loss/reorder validation.
- **SBC** — fixed-point, allocation-free encoder/decoder, AVDTP capability
  negotiation, a bitpool policy, and mSBC (H2 framing, sequence tracking, and
  packet-loss concealment) for HFP wideband speech.
- **RFCOMM** — TS 07.10 frame and MCC coding, multiplexer and DLC state
  machines, PN/RPN/RLS/MSC/FCON/FCOFF/TEST/NSC handling, credit-based flow
  control, bounded per-DLC buffers, retry timers, and RFCOMM SDP server-channel
  helpers.
- **HSP** — HSP 1.2 Headset/Audio Gateway facades, SDP discovery, the bounded
  `AT+CKPD`/`AT+VGS`/`AT+VGM`/`RING` engine, security gating, 8 kHz PCM rings,
  SCO setup/teardown, and HSP SDP record macros.
- **HFP** — Hands-Free unit/Audio Gateway facades, the SLC state machine,
  feature and indicator negotiation, call control, volume, CVSD and mSBC codec
  negotiation with `bt-classic-sbc` H2 framing/concealment, security gating,
  bounded 8-bit/16-bit PCM rings, SCO/eSCO routing, and HFP SDP record macros.
- **AVRCP** — AVCTP over L2CAP PSMs `0x0017` and `0x001B`, the AV/C codec,
  control and browsing PDUs through AVRCP 1.6, controller/target facades,
  automatic target responses and a controller fallback to the well-known
  control PSM when SDP discovery fails, AVRCP 1.6 cover art over OBEX/BIP Image
  Pull, and SDP records.
- **OBEX/BIP** — OBEX/GOEP sessions, CONNECT/DISCONNECT/GET/PUT/ABORT/SETPATH,
  the BIP Image Pull client/server, image properties, chunked transfers,
  single-response mode, and BIP Imaging Responder SDP records. The AVRCP
  facades embed the transport for cover art.
- **HID** — HIDP host/device facades over the control and interrupt channels,
  boot and report protocols, input/output/feature reports, GET/SET report,
  protocol, and idle handling, virtual-cable unplug, reconnect-initiate,
  bounded multi-device host tracking, and HID Device SDP records.
- **Adapter** — `bt-classic-embassy` drives the core and profiles unchanged
  over `bt-hci` transports from an embassy async runner and a blocking step
  loop, with fixed buffers, core/profile deadline selection, and busy-write
  backpressure. The separate `examples-embassy` crate covers one `audio_source`
  application that serves A2DP/AVRCP and an HFP/HSP Audio Gateway, selecting the
  profile from the CLI or from what the peer engages.
- **Testing** — fake HCI controller, two-stack simulation (including an
  A2DP-to-HFP profile switch in both directions on one ACL link), an
  independent golden-vector corpus, and live A2DP, RFCOMM, HFP, AVRCP, HID, and
  AVRCP cover-art interoperability against Bumble, BTstack, and Zephyr. The live
  profile switch also covers the full reverse, where the peer is the A2DP source
  and Audio Gateway and our side is the sink and Hands-Free unit. HSP and
  HID
  run against BTstack, the only peers with native implementations; HSP also
  exchanges PCM over the raw SCO HCI path. AVRCP cover art runs against Zephyr
  and BTstack; AVRCP browsing is covered live against BTstack over ERTM.

Planned:

- Dynamic SDP record registration (static multi-profile composition is
  implemented).

Still outside the roadmap after those land:

- SPP (a thin serial-port facade over RFCOMM), PAN/BNEP, and DUN.
- OBEX profiles such as OPP, FTP, PBAP, MAP, and SYNC. The generic OBEX
  layer is implemented for AVRCP cover art, but their profile facades are not.
- SAP (SIM Access Profile) and Device ID/PnP records.
- Optional A2DP codecs beyond SBC (AAC, aptX, LDAC).
- GATT over BR/EDR (ATT fixed-channel support).

See [`PLAN.md`](PLAN.md) for the full architecture and roadmap.

## Development

```sh
cargo fmt --all -- --check
cargo test --workspace --all-features
cargo test -p bt-classic-test-vectors
cargo test -p bt-classic-tests --test golden_hci --test golden_eir
cargo test -p bt-classic-tests --test profile_infrastructure
cargo test -p bt-classic-tests --test stack_obex
cargo test -p bt-classic-hid
cargo test -p bt-classic-tests --test stack_hid
cargo test -p bt-classic-tests --test stack_sco
cargo test -p bt-classic-tests --test golden_rfcomm --test stack_rfcomm
cargo test -p bt-classic-tests --test stack_hsp
cargo test -p bt-classic-tests --test stack_profile_switch
cargo test -p bt-classic-tests --test golden_avdtp --test stack_avdtp --test golden_sbc
cargo test -p bt-classic-tests --test golden_a2dp --test stack_a2dp
cargo test -p bt-classic-embassy
cargo build -p examples-embassy --examples
cargo test -p bt-classic-sbc --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo build -p bt-classic-core --target riscv32imac-unknown-none-elf --no-default-features
cargo build -p bt-classic-rfcomm --target riscv32imac-unknown-none-elf --no-default-features
cargo build -p bt-classic-hfp --target riscv32imac-unknown-none-elf --no-default-features
cargo build -p bt-classic-obex --target riscv32imac-unknown-none-elf --no-default-features
cargo build -p bt-classic-hid --target riscv32imac-unknown-none-elf --no-default-features
cargo build -p bt-classic-embassy --target riscv32imac-unknown-none-elf --no-default-features
```

The `examples-embassy` example runs against a Linux HCI device through
`bt-hci-linux`. `audio_source` always serves A2DP Audio Source and the AVRCP
Target, and advertises them together with the HFP Audio Gateway (RFCOMM channel
3) and HSP Audio Gateway (RFCOMM channel 4). `--a2dp`/`auto` runs (the default)
also page the supplied peer or start an inquiry, because an A2DP source is the
client; `--hfp`/`--hsp` runs are passive Audio Gateways that wait for the
headset to page us. Serving A2DP in every mode matters: a headset probes the
advertised source and hangs up when no stream follows, before it opens the HFP
SLC. When the A2DP stream starts, the example asks the Audio Gateway to open the
HFP SLC (it discovers the headset's Hands-Free record and opens RFCOMM from our
side), because some headsets never initiate it; `--hsp` opens the Headset record
instead. The example plays the A2DP tone for a short preview, then simulates
an incoming call: it suspends the stream and rings the headset repeatedly until
it is answered (the same preview delay after the SLC if no A2DP stream ever
starts). The Audio Gateway advertises HFP 1.6
with wideband speech and selects mSBC when the headset supports codec
negotiation, so the call audio runs over eSCO at 16 kHz; it falls back to CVSD
otherwise. In-band ring tone is not advertised, so the headset rings itself.
Answering the call on the headset starts the call audio, and a failed SCO/eSCO
setup is retried.
`--profile a2dp|hfp|hsp` (or `--a2dp`, `--hfp`, `--hsp`) selects the profile the
example actively drives: an A2DP sink gets a 440 Hz streamed tone, an HFP
Hands-Free unit gets the SLC and the call, and an HSP headset gets `RING` and
SCO audio. Call audio is a 660 Hz tone that keeps playing while the call is
active, so the switch from the A2DP stream to the call is audible. It sets a
5.12 s link supervision timeout (`--supervision-timeout <seconds>`, `0`
disables it) so the controller tears down a vanished peer.
The example uses Just Works SSP and `BT_AUDIO_PIN` (default `0000`) for legacy
pairing. Put the peer in pairing mode; it cannot reuse a BlueZ-stored link key.
When the controller generates a link key the example prints it, and
`--link-key <32 hex digits>` feeds it back on a later run so the link is
authenticated without pairing again.
See the example header for the exact `cargo run` invocations.

Live interoperability tests are ignored by default and live in the
`bt-classic-interop-tests` crate. See
[`testing/bt-classic-interop-tests/README.md`](testing/bt-classic-interop-tests/README.md)
for the Bumble and BlueKitchen BTstack peers, their install/build scripts, and
the exact `cargo test` invocations.
