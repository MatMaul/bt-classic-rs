# bt-classic-stack

The composed stack for Bluetooth Classic applications: one shared RFCOMM
multiplexer, a configurable set of profile facades, and one integration point
for event routing, action polling, timer aggregation, PSM registration, and
listening. The crate is `no_std`, allocation-free by default, and denies
`unsafe_code`.

This is the implementation crate and the place where the role of each composed
profile is selected. [`bt-classic`](../bt-classic/) re-exports the core, each
profile crate, and this crate as its `stack` module; a composed application
normally depends on both: `bt-classic` for the import surface and this crate for
its role features.

The profile crates stay independent and sans-IO. This crate composes them. Its
role features select which side is compiled, and `Config` selects the active
role among the compiled variants:

- `bt-classic-a2dp` — A2DP Audio Source or Sink
- `bt-classic-avrcp` — AVRCP Target or Controller
- `bt-classic-hfp` — HFP Audio Gateway or Hands-Free unit
- `bt-classic-hsp` — HSP Audio Gateway or Headset
- `bt-classic-spp` — SPP serial port
- `bt-classic-pbap` — PBAP Phonebook Server (PSE), optional
- `bt-classic-map` — MAP MAS and MNS servers, optional

## Why

RFCOMM has one multiplexer per ACL link on PSM `0x0003`. HFP, HSP, SPP, PBAP, and
MAP all share it. Instantiating one `RfcommSession` per profile would open the
same multiplexer twice and route DLCs to the wrong engine. `ComposedStack`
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
use bt_classic_stack::{ComposedStack, Config, Media};

let media = Media::new()
    .with_a2dp(PcmRing::new(&mut A2DP_PCM))
    .with_hfp(PcmBuffers::new(&mut HFP_TX, &mut HFP_RX))
    .with_hsp(PcmBuffers::new(&mut HSP_TX, &mut HSP_RX));

let mut config = Config::default();
// Optional: leave a profile out of the composed stack.
// config.hsp = None;
// Optional, with the `pbap-server` feature: run the PBAP server.
// config.obex_server = Some(ObexServerConfig::Pbap(PbapConfig::DEFAULT));

let mut stack = ComposedStack::new(config, media)?;

// After `Event::Ready`:
stack.register(&mut core)?;
stack.listen(now)?;
// Profile-specific access:
while let Some(event) = stack.hfp().and_then(|hfp| hfp.poll_event()) { /* ... */ }
while let Some(event) = stack.hsp().and_then(|hsp| hsp.poll_event()) { /* ... */ }

// For every routed core event:
stack.handle_event(now, routed)?;

// Every service pass:
stack.service(now, &mut core)?;

// Teardown the one shared RFCOMM multiplexer (affects HFP/HSP and SPP):
// stack.disconnect_rfcomm(now)?;

// Application-level events and controls:
while let Some(event) = stack.a2dp_source().and_then(|source| source.poll_event()) { /* ... */ }
while let Some(event) = stack.hfp().and_then(|hfp| hfp.poll_event()) { /* ... */ }
while let Some(event) = stack.hsp().and_then(|hsp| hsp.poll_event()) { /* ... */ }
if let Some(mut spp) = stack.spp() {
    while let Some(event) = spp.poll_event() { /* ... */ }
}
```

The const parameters default to the profile crates' capacities. Use
`DefaultComposedStack<'a>` (or just `ComposedStack<'a>`) for the common case,
and spell out smaller values on a constrained target, for example
`ComposedStack<'a, 4, 512, 512, 8, 60, 8, 8>`.

## Features

| Feature | Role composed |
|---|---|
| `a2dp-source` | A2DP Audio Source |
| `a2dp-sink` | A2DP Audio Sink |
| `avrcp-target` | AVRCP Target |
| `avrcp-controller` | AVRCP Controller |
| `hfp-ag` | HFP Audio Gateway (`bt-classic-hfp`) |
| `hfp-hf` | HFP Hands-Free unit (`bt-classic-hfp`) |
| `hsp-ag` | HSP Audio Gateway (`bt-classic-hsp`) |
| `hsp-hs` | HSP Headset (`bt-classic-hsp`) |
| `spp` | SPP serial port |
| `pbap-server` | PBAP Phonebook Server (PSE), opt-in |
| `map-server` | MAP MAS and MNS servers, opt-in |
| `alloc` | Heap-backed collections in the profile crates |
| `defmt` | `defmt::Format` for log-friendly values |
| `log` | Render log records through `log` |

Enable the role features for the device you are building. Both directions of a
profile may be compiled, but `Config` selects exactly one role per profile; the
defaults select the source-side role when both are available. The default
feature set is `a2dp-source`, `avrcp-target`, `hfp-ag`, `hsp-ag`, and `spp`.
A sink or headset build should disable the defaults and enable the sink roles:

```toml
bt-classic-stack = { version = "0.0", default-features = false, features = [
    "a2dp-sink", "avrcp-controller", "hfp-hf", "hsp-hs",
] }
```

`pbap-server` and `map-server` are opt-in because they add the OBEX server state
machines. PBAP PSE and MAP MAS both use the OBEX L2CAP PSM `0x1001`, so a stack
runs one of them at a time; MAP MNS uses its own PSM and can coexist with PBAP.

## Scope and limitations

- One `ComposedStack` represents one controller and one active ACL link,
  matching the single-session model of the profile crates.
- The stack composes either direction of A2DP, AVRCP, HFP, and HSP, plus SPP and
  the opt-in PBAP PSE, MAP MAS, and MAP MNS servers. PBAP client and MAP client
  roles are not composed; use the profile crates directly for those.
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
- HFP and HSP are separate crates and separate features. Either can be enabled
  without the other; `Config::hfp` and `Config::hsp` select the role and whether
  each profile is constructed. HFP and HSP share one SCO link, which the stack
  arbitrates between the two cores.
- `ComposedStack::disconnect_rfcomm` tears down the one shared multiplexer and
  therefore every RFCOMM profile (HFP/HSP SLCs, SPP, PBAP, and MAP); A2DP and
  AVRCP use independent L2CAP channels and are unaffected.

Profile crates expose single-profile facades and session-less cores;
combinations of profiles that share one multiplexer live in this crate.

See [`doc/ENTRY_POINTS.md`](../doc/ENTRY_POINTS.md) for choosing between the
standalone profile crates, the `bt-classic` facade, and this stack;
[`doc/ARCHITECTURE.md`](../doc/ARCHITECTURE.md) for the composition model; and
[`doc/API.md`](../doc/API.md) for a conceptual API map. Exact signatures are in
the [crate rustdoc](https://docs.rs/bt-classic-stack/latest/bt_classic_stack/).
