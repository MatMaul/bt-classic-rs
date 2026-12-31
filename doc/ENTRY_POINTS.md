# Entry points

`bt-classic-rs` ships a core, standalone profile crates, and a composed stack.
They are layered so an application pays only for what it uses:

```text
bt-core
└── bt-classic-core
    ├── bt-classic-a2dp, bt-classic-avrcp, bt-classic-hfp, bt-classic-hsp,
    │   bt-classic-hid, …
    ├── bt-classic-rfcomm
    └── bt-classic-stack
        └── the shared-session profiles it composes

bt-classic                    (facade; no composition logic)
├── core        = bt-classic-core          (always)
├── a2dp, …     = the profile crates       (feature-gated)
├── stack       = bt-classic-stack         (feature-gated)
└── prelude     = common core types only
```

`bt-classic` is the documented entry point. It contains no protocol or
composition behavior; every implementation lives in `bt-core`,
`bt-classic-core`, a profile crate, or `bt-classic-stack`.

## Decision table

| What you are building | Depend on / enable | What you drive |
|---|---|---|
| A raw BR/EDR host | `bt-classic` (no features) | `bt_classic::core::DefaultHost` |
| One L2CAP/SDP profile (HID, PAN) | `bt-classic` with `hid` or `pan` | the profile facade + `core::DefaultHost` |
| One RFCOMM profile (SPP, HFP, HSP) | `bt-classic` with the profile feature | the profile facade + `core::DefaultHost` |
| Several profiles sharing one RFCOMM multiplexer | `bt-classic` with `stack` + profile features, plus role features on `bt-classic-stack` | `bt_classic::stack::ComposedStack` |
| A phone / audio gateway (source side) | `bt-classic` with `stack,a2dp,avrcp,hfp,hsp`; `bt-classic-stack` with `a2dp-source,avrcp-target,hfp-ag,hsp-ag` | `bt_classic::stack::ComposedStack` |
| Headphones without a microphone | `bt-classic` with `stack,a2dp,avrcp`; `bt-classic-stack` with `a2dp-sink,avrcp-controller` | `bt_classic::stack::ComposedStack` |
| A headset (sink + microphone) | `bt-classic` with `stack,a2dp,avrcp,hfp,hsp`; `bt-classic-stack` with `a2dp-sink,avrcp-controller,hfp-hf,hsp-hs` | `bt_classic::stack::ComposedStack` |
| OBEX servers (PBAP PSE, MAP MAS/MNS) | `bt-classic` with `stack,pbap,map`; `bt-classic-stack` with `pbap-server,map-server` | `bt_classic::stack::ComposedStack` |
| The composed stack without the facade | `bt-classic-stack` | `bt_classic_stack::ComposedStack` |
| A protocol layer directly | `bt-classic-core`, `bt-classic-rfcomm`, … | that crate's types |

Notes:

- The profile modules are independent. Enabling one does not pull in the others,
  and enabling `hid` or `pan` does not pull in RFCOMM or the composed stack.
- `bt-classic` features are role-neutral module features. `stack` only enables
  the `bt-classic-stack` re-export; it compiles no profiles by itself.
- Role selection lives on `bt-classic-stack`: `a2dp-source`/`a2dp-sink`,
  `avrcp-target`/`avrcp-controller`, `hfp-ag`/`hfp-hf`, `hsp-ag`/`hsp-hs`,
  `pbap-server`/`map-server`. A composed application depends on both crates.
- `hfp-ag`/`hfp-hf` and `hsp-ag`/`hsp-hs` are separate features over separate
  crates. No HFP role pulls in HSP or vice versa.
- `alloc`, `log`, and `defmt` forward to every enabled crate.

## Minimal HID example

HID is an L2CAP/SDP profile with no RFCOMM dependency. A HID-only application
enables just `hid` and drives the facade alongside the core:

```toml
[dependencies]
bt-classic = { version = "0.0", features = ["hid"] }
```

```rust,ignore
use bt_classic::core::{
    DefaultHost, Event, Instant, OwnerId, PendingActions, Registrar, HostConfig, drive,
};
use bt_classic::hid::{DefaultHidHost, HidHostConfig};

let mut core = DefaultHost::new(HostConfig::default());
let mut hid = DefaultHidHost::new(HidHostConfig::default())?;
let mut pending = PendingActions::new();

// After `Event::Ready`:
Registrar::register(&hid, &mut core, OwnerId::UNOWNED)?;

// For each core event:
hid.handle_core_event(now, &event)?;
// For every link to a HID device, once it is up:
hid.connect(now, handle)?;
// Each service pass:
drive(&mut hid, &mut core, now, &mut pending)?;

// Application events and controls:
while let Some(event) = hid.poll_event() { /* ... */ }
// hid.get_report(now, handle, report_type, report_id)?;
// hid.set_report(now, handle, report_type, report_id, data)?;
```

The full runnable example is
`examples/examples-embassy-linux/hid_host.rs`; it depends on `bt-classic-core`
and `bt-classic-hid` directly and never constructs the composed stack.

## Minimal composed-stack example

Several RFCOMM profiles must share one multiplexer. Enable `stack` and the
profile modules on `bt-classic`, then select the role each profile builds on
`bt-classic-stack`:

```toml
[dependencies]
bt-classic = { version = "0.0", features = [
    "stack", "a2dp", "avrcp", "hfp", "hsp", "spp",
] }
bt-classic-stack = { version = "0.0", default-features = false, features = [
    "a2dp-source", "avrcp-target", "hfp-ag", "hsp-ag", "spp",
] }
```

```rust,ignore
use bt_classic::core::pcm::{PcmBuffers, PcmRing};
use bt_classic::stack::{ComposedStack, Config, Media};

let mut config = Config::default();
config.spp = Some(bt_classic::spp::SppConfig::server(5));

let media = Media::new()
    .with_a2dp(PcmRing::new(&mut A2DP_PCM))
    .with_hfp(PcmBuffers::new(&mut HFP_TX, &mut HFP_RX))
    .with_hsp(PcmBuffers::new(&mut HSP_TX, &mut HSP_RX));

let mut stack = ComposedStack::new(config, media)?;

// After `Event::Ready`:
stack.register(&mut core)?;
stack.listen(now)?;

// For each routed core event, and each service pass:
stack.handle_event(now, routed);
stack.service(now, &mut core)?;

// Typed accessors expose the profile facades:
while let Some(event) = stack.a2dp_source().and_then(|source| source.poll_event()) { /* ... */ }
```

The composed stack owns one RFCOMM multiplexer per ACL link. `Config::rfcomm`
tunes that session; the profile crates' own RFCOMM configurations are ignored on
this path. `ComposedStack::disconnect_rfcomm` tears down the whole shared
session, so it affects every RFCOMM profile at once.

See [`ARCHITECTURE.md`](ARCHITECTURE.md#multi-profile-composition) for the
composition contract, [`API.md`](API.md#composed-stack-bt-classic-stack) for a
conceptual map of the composed-stack API (exact signatures are in the crate
rustdoc), and [`EXAMPLES.md`](EXAMPLES.md) for the Linux applications.
