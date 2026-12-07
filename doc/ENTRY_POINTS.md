# Entry points

`bt-classic-rs` ships a core, standalone profile crates, and a composed stack.
They are layered so an application pays only for what it uses:

```text
bt-classic-core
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
composition behavior; every implementation lives in `bt-classic-core`, a
profile crate, or `bt-classic-stack`.

## Decision table

| What you are building | Depend on / enable | What you drive |
|---|---|---|
| A raw BR/EDR host | `bt-classic` (no features) | `bt_classic::core::DefaultStack` |
| One L2CAP/SDP profile (HID, PAN) | `bt-classic` with `hid` or `pan` | the profile facade + `core::DefaultStack` |
| One RFCOMM profile (SPP, HFP, HSP) | `bt-classic` with the profile feature | the profile facade + `core::DefaultStack` |
| Several profiles sharing one RFCOMM multiplexer | `bt-classic` with `stack` + profile features | `bt_classic::stack::BluetoothStack` |
| An audio source / gateway | `bt-classic` with `stack,audio-gateway` | `bt_classic::stack::BluetoothStack` |
| OBEX servers (PBAP PSE, MAP MAS/MNS) | `bt-classic` with `stack,obex-server` | `bt_classic::stack::BluetoothStack` |
| The composed stack without the facade | `bt-classic-stack` | `bt_classic_stack::BluetoothStack` |
| A protocol layer directly | `bt-classic-core`, `bt-classic-rfcomm`, … | that crate's types |

Notes:

- The profile modules are independent. Enabling one does not pull in the others,
  and enabling `hid` or `pan` does not pull in RFCOMM or the composed stack.
- `stack` alone enables `bt-classic-stack` with no profiles compiled. Add the
  profile features you want and they are forwarded to the stack
  (`bt-classic-stack?/a2dp`, and so on).
- `hfp` and `hsp` are separate crates and separate features. Enabling `hsp` no
  longer pulls in HFP (or vice versa).
- The presets are convenience bundles: `audio-gateway = ["a2dp", "avrcp",
  "hfp", "hsp"]` and `obex-server = ["pbap", "map"]`.
- `alloc`, `log`, and `defmt` forward to every enabled crate.

## Minimal HID example

HID is an L2CAP/SDP profile with no RFCOMM dependency. A HID-only application
enables just `hid` and drives the facade alongside the core:

```toml
[dependencies]
bt-classic = { version = "0.0.4", features = ["hid"] }
```

```rust,ignore
use bt_classic::core::{
    DefaultStack, Event, Instant, OwnerId, PendingActions, Registrar, StackConfig, drive,
};
use bt_classic::hid::{DefaultHidHost, HidHostConfig};

let mut core = DefaultStack::new(StackConfig::default());
let mut hid = DefaultHidHost::new(HidHostConfig::default())?;
let mut pending = PendingActions::new();

// After `Event::Ready`:
Registrar::register(&hid, &mut core, OwnerId::UNOWNED)?;

// For each core event:
hid.handle_core_event(now, &event)?;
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
profiles; the facade routes each profile feature into `bt-classic-stack`:

```toml
[dependencies]
bt-classic = { version = "0.0.4", features = ["stack", "audio-gateway", "spp"] }
```

```rust,ignore
use bt_classic::core::pcm::{PcmBuffers, PcmRing};
use bt_classic::stack::{BluetoothStack, Config, Media};

let mut config = Config::default();
config.spp = Some(bt_classic::spp::SppConfig::server(5));

let media = Media::new()
    .with_a2dp(PcmRing::new(&mut A2DP_PCM))
    .with_hfp(PcmBuffers::new(&mut HFP_TX, &mut HFP_RX))
    .with_hsp(PcmBuffers::new(&mut HSP_TX, &mut HSP_RX));

let mut stack = BluetoothStack::new(config, media)?;

// After `Event::Ready`:
stack.register(&mut core)?;
stack.listen(now)?;

// For each routed core event, and each service pass:
stack.handle_event(now, routed);
stack.service(now, &mut core)?;

// Typed accessors expose the profile facades:
while let Some(event) = stack.a2dp().and_then(|source| source.poll_event()) { /* ... */ }
```

The composed stack owns one RFCOMM multiplexer per ACL link. `Config::rfcomm`
tunes that session; the profile crates' own RFCOMM configurations are ignored on
this path. `BluetoothStack::disconnect_rfcomm` tears down the whole shared
session, so it affects every RFCOMM profile at once.

See [`ARCHITECTURE.md`](ARCHITECTURE.md#multi-profile-composition) for the
composition contract, [`API.md`](API.md#composed-stack-bt-classic-stack) for the
type surface, and [`EXAMPLES.md`](EXAMPLES.md) for the Linux applications.
