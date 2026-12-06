# bt-classic-stack

A `no_std`, allocation-free-by-default composed facade for Bluetooth Classic
profiles. It owns one shared RFCOMM multiplexer and a configurable set of
profile facades, and exposes one integration point for event routing, action
polling, timer aggregation, PSM registration, and listening.

The profile crates stay independent and sans-IO. This crate composes them:

- `bt-classic-a2dp` — A2DP Audio Source
- `bt-classic-avrcp` — AVRCP Target
- `bt-classic-hfp` — HFP and HSP Audio Gateway engines
- `bt-classic-spp` — SPP serial port

## Why

RFCOMM has one multiplexer per ACL link on PSM `0x0003`. HFP, HSP, SPP, PBAP, and
MAP all share it. Instantiating one `RfcommSession` per profile would open the
same multiplexer twice and route DLCs to the wrong engine. `BluetoothStack`
owns exactly one session, routes inbound DLCs by server channel and later
traffic by DLCI, and keeps the profile facades session-less.

It also removes the per-application glue:

- register every enabled profile's PSMs and assign one `OwnerId` each;
- deliver channel-scoped core events only to the owning facade;
- poll every facade's actions, apply them with the correct owner, and retry
  deferred (`WouldBlock`) operations through one `PendingActions` bundle;
- aggregate the session and profile deadlines.

## Usage

```rust,ignore
use bt_classic_core::pcm::{PcmBuffers, PcmRing};
use bt_classic_stack::{BluetoothStack, Config, Media};

let media = Media::new()
    .with_a2dp(PcmRing::new(&mut A2DP_PCM))
    .with_audio_gateway(
        PcmBuffers::new(&mut HFP_TX, &mut HFP_RX),
        PcmBuffers::new(&mut HSP_TX, &mut HSP_RX),
    );

let mut stack = BluetoothStack::new(Config::default(), media)?;

// After `Event::Ready`:
stack.register(&mut core)?;
stack.listen(now)?;

// For every routed core event:
stack.handle_event(now, routed);

// Every service pass:
stack.service(now, &mut core)?;

// Application-level events and controls:
while let Some(event) = stack.a2dp().and_then(|source| source.poll_event()) { /* ... */ }
while let Some(event) = stack.audio_gateway().and_then(|ag| ag.poll_event()) { /* ... */ }
if let Some(mut spp) = stack.spp() {
    while let Some(event) = spp.poll_event() { /* ... */ }
}
```

The stack uses the default capacities of the profile crates; there is no
const-generic surface to spell out. The shared RFCOMM session uses
`bt_classic_rfcomm::DefaultRfcommSession` (8 DLCs, 1024-byte TX/RX, 16 events).

## Features

| Feature | Enables |
|---|---|
| `a2dp` | A2DP Audio Source |
| `avrcp` | AVRCP Target |
| `hfp` | HFP and HSP Audio Gateway engines |
| `hsp` | Also enable HSP at listen time (implies `hfp`) |
| `spp` | SPP serial port |
| `alloc` | Heap-backed collections in the profile crates |
| `defmt` | `defmt::Format` for log-friendly values |
| `log` | Render log records through `log` |

The default set enables every implemented profile. Disable features to build a
minimal stack.

## Scope and limitations

- One `BluetoothStack` represents one controller and one active ACL link,
  matching the single-session model of the profile crates.
- The umbrella implements the A2DP **source**, AVRCP **target**, and HFP/HSP
  **Audio Gateway** roles. Sink, controller, and Hands-Free roles are available
  through the profile crates directly.
- OBEX profiles (PBAP, MAP), HID, and PAN are not composed yet. Their facades
  can be driven alongside this stack, but they are not given the shared session
  automatically.
- `Config::rfcomm` configures the one shared session. The profile crates' own
  RFCOMM configurations are ignored in the composed path; the umbrella forces
  `auto_accept = false` to route DLCs itself.
- `hsp` implies `hfp`; there is no HSP-only build because both engines share the
  gateway type.

See [`doc/ARCHITECTURE.md`](../doc/ARCHITECTURE.md) for the composition model and
[`doc/API.md`](../doc/API.md) for the type surface.
