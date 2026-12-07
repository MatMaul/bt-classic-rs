# bt-classic-stack

The composed stack for Bluetooth Classic applications: one shared RFCOMM
multiplexer, a configurable set of profile facades, and one integration point
for event routing, action polling, timer aggregation, PSM registration, and
listening. The crate is `no_std`, allocation-free by default, and denies
`unsafe_code`.

This is the implementation crate. The documented entry point is
[`bt-classic`](../bt-classic/), which re-exports the core, each profile crate,
and this crate as its `stack` module. Depend on `bt-classic` unless you
specifically want the composed stack without the facade.

The profile crates stay independent and sans-IO. This crate composes them:

- `bt-classic-a2dp` — A2DP Audio Source
- `bt-classic-avrcp` — AVRCP Target
- `bt-classic-hfp` — HFP and HSP Audio Gateway engines
- `bt-classic-spp` — SPP serial port
- `bt-classic-pbap` — PBAP Phonebook Server (PSE), optional
- `bt-classic-map` — MAP MAS and MNS servers, optional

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
use bt_classic_stack::{AgConfig, BluetoothStack, Config, Media};

let media = Media::new()
    .with_a2dp(PcmRing::new(&mut A2DP_PCM))
    .with_audio_gateway(
        PcmBuffers::new(&mut HFP_TX, &mut HFP_RX),
        PcmBuffers::new(&mut HSP_TX, &mut HSP_RX),
    );

let mut config = Config::default();
// Optional: select the Audio Gateway roles enabled by `listen`.
config.audio_gateway = Some(AgConfig::new(3, 4).with_roles(true, false));
// Optional, with the `pbap` feature: run the PBAP server.
// config.obex_server = Some(ObexServerConfig::Pbap(PbapConfig::DEFAULT));

let mut stack = BluetoothStack::new(config, media)?;

// After `Event::Ready`:
stack.register(&mut core)?;
stack.listen(now)?;
// Or select one Audio Gateway role at runtime instead of using `listen`:
// stack.listen_for(now, bt_classic_hfp::AudioProfile::Hsp)?;

// For every routed core event:
stack.handle_event(now, routed);

// Every service pass:
stack.service(now, &mut core)?;

// Teardown the one shared RFCOMM multiplexer (affects HFP/HSP and SPP):
// stack.disconnect_rfcomm(now)?;

// Application-level events and controls:
while let Some(event) = stack.a2dp().and_then(|source| source.poll_event()) { /* ... */ }
while let Some(event) = stack.audio_gateway().and_then(|ag| ag.poll_event()) { /* ... */ }
if let Some(mut spp) = stack.spp() {
    while let Some(event) = spp.poll_event() { /* ... */ }
}
```

The const parameters default to the profile crates' capacities. Use
`DefaultBluetoothStack<'a>` (or just `BluetoothStack<'a>`) for the common case,
and spell out smaller values on a constrained target, for example
`BluetoothStack<'a, 4, 512, 512, 8, 60, 8, 8>`.

## Features

| Feature | Enables |
|---|---|
| `a2dp` | A2DP Audio Source |
| `avrcp` | AVRCP Target |
| `hfp` | HFP and HSP Audio Gateway engines |
| `hsp` | Also enable HSP at listen time (implies `hfp`) |
| `spp` | SPP serial port |
| `pbap` | PBAP Phonebook Server (PSE), opt-in |
| `map` | MAP MAS and MNS servers, opt-in |
| `alloc` | Heap-backed collections in the profile crates |
| `defmt` | `defmt::Format` for log-friendly values |
| `log` | Render log records through `log` |

The default set enables the audio and serial profiles. `pbap` and `map` are
opt-in because they add the OBEX server state machines. PBAP PSE and MAP MAS
both use the OBEX L2CAP PSM `0x1001`, so a stack runs one of them at a time;
MAP MNS uses its own PSM and can coexist with PBAP.

## Scope and limitations

- One `BluetoothStack` represents one controller and one active ACL link,
  matching the single-session model of the profile crates.
- The stack implements the A2DP **source**, AVRCP **target**, HFP/HSP
  **Audio Gateway**, SPP, and (opt-in) PBAP **PSE**, MAP **MAS**, and MAP **MNS**
  roles. Sink, controller, Hands-Free, PBAP client, and MAP client roles are
  available through the profile crates directly.
- PBAP PSE and MAP MAS both use the OBEX L2CAP PSM `0x1001`, so `Config`
  exposes a single `ObexServerConfig` choice instead of two independent fields.
  MAP MNS uses PSM `0x1003` and can run alongside PBAP.
- HID and PAN are not composed. Their facades use L2CAP/SDP only and can be
  driven alongside this stack with the core's owner routing. Shared-session
  profiles can pair `bt_classic_rfcomm::RfcommMux` with
  `bt_classic_obex::drive_obex_for`.
- `Config::rfcomm` configures the one shared session. The profile crates' own
  RFCOMM configurations are ignored in the composed path; the stack forces
  `auto_accept = false` to route DLCs itself.
- `hsp` implies `hfp`; there is no HSP-only build because both engines share the
  gateway core. Either role can be disabled at runtime through `AgConfig` role
  flags or selected with `BluetoothStack::listen_for`.
- `BluetoothStack::disconnect_rfcomm` tears down the one shared multiplexer and
  therefore every RFCOMM profile (HFP/HSP SLCs, SPP, PBAP, and MAP); A2DP and
  AVRCP use independent L2CAP channels and are unaffected.

Profile crates expose single-profile facades and session-less cores;
combinations of profiles that share one multiplexer live in this crate.

See [`doc/ENTRY_POINTS.md`](../doc/ENTRY_POINTS.md) for choosing between the
standalone profile crates, the `bt-classic` facade, and this stack;
[`doc/ARCHITECTURE.md`](../doc/ARCHITECTURE.md) for the composition model; and
[`doc/API.md`](../doc/API.md) for the type surface.
