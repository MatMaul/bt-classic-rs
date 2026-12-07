# bt-classic

The documented entry point for Bluetooth Classic applications. This crate is a
thin, `no_std`, allocation-free-by-default facade: it re-exports the workspace
crates and contains no protocol or composition logic of its own.

```text
bt-classic
├── core             always available (bt-classic-core)
├── a2dp, avrcp, …   feature-gated profile crates
├── stack            feature-gated composed stack (bt-classic-stack)
└── prelude          common core types only
```

## Choosing an entry point

| You are building… | Enable | Drive |
|---|---|---|
| A raw BR/EDR host | (nothing) | `bt_classic::core::DefaultStack` |
| One L2CAP/SDP profile, such as HID or PAN | `hid` / `pan` | the profile facade + `core::DefaultStack` |
| One RFCOMM profile, such as SPP | `spp` | the profile facade + `core::DefaultStack` |
| Several profiles sharing one RFCOMM multiplexer | `stack` + profile features | `bt_classic::stack::BluetoothStack` |
| An audio source/gateway | `stack,audio-gateway` | `bt_classic::stack::BluetoothStack` |
| OBEX servers (PBAP PSE, MAP MAS/MNS) | `stack,obex-server` | `bt_classic::stack::BluetoothStack` |

See [`doc/ENTRY_POINTS.md`](../doc/ENTRY_POINTS.md) for the full guide.

## Minimal HID example

HID is an L2CAP/SDP profile of its own. It does not use the composed stack, so
a HID-only build enables just the `hid` module (the facade leaves
`bt-classic-rfcomm` out of the dependency graph):

```rust,ignore
use bt_classic::core::{DefaultStack, Event, Instant, OwnerId, Registrar, StackConfig};
use bt_classic::hid::{DefaultHidHost, HidHostConfig};

let mut core = DefaultStack::new(StackConfig::default());
let mut hid = DefaultHidHost::new(HidHostConfig::default())?;
let mut pending = bt_classic::core::PendingActions::default();

// After `Event::Ready`, register the HID PSMs and assign their owner.
Registrar::register(&hid, &mut core, OwnerId::UNOWNED)?;

// Feed every core event into the profile facade.
hid.handle_core_event(now, &event)?;
// Apply the actions the facade queued.
bt_classic::core::drive(&mut hid, &mut core, now, &mut pending)?;

// The application reads reports and issues requests through the facade.
while let Some(event) = hid.poll_event() { /* ... */ }
```

## Minimal composed-stack example

Several profiles that share one RFCOMM multiplexer are composed by
`bt-classic-stack`. Enable `stack` plus the profiles you want:

```toml
bt-classic = { version = "0.0.4", features = ["stack", "audio-gateway"] }
```

```rust,ignore
use bt_classic::core::pcm::{PcmBuffers, PcmRing};
use bt_classic::stack::{AgConfig, BluetoothStack, Config, Media};

let mut config = Config::default();
config.audio_gateway = Some(AgConfig::new(3, 4));
let media = Media::new()
    .with_a2dp(PcmRing::new(&mut A2DP_PCM))
    .with_audio_gateway(
        PcmBuffers::new(&mut HFP_TX, &mut HFP_RX),
        PcmBuffers::new(&mut HSP_TX, &mut HSP_RX),
    );

let mut stack = BluetoothStack::new(config, media)?;

// After `Event::Ready`: register and listen.
stack.register(&mut core)?;
stack.listen(now)?;

// Route each core event; service once per pass.
stack.handle_event(now, routed);
stack.service(now, &mut core)?;
```

## Features

| Feature | Enables |
|---|---|
| `stack` | `bt-classic-stack`, re-exported as `stack` |
| `a2dp` | `bt-classic-a2dp`, re-exported as `a2dp` |
| `avrcp` | `bt-classic-avrcp`, re-exported as `avrcp` |
| `hfp` | `bt-classic-hfp`, re-exported as `hfp` |
| `hsp` | HSP support (implies `hfp`) |
| `spp` | `bt-classic-spp`, re-exported as `spp` |
| `pbap` | `bt-classic-pbap`, re-exported as `pbap` |
| `map` | `bt-classic-map`, re-exported as `map` |
| `hid` | `bt-classic-hid`, re-exported as `hid` |
| `pan` | `bt-classic-pan`, re-exported as `pan` |
| `audio-gateway` | preset: `a2dp`, `avrcp`, `hfp`, `hsp` |
| `obex-server` | preset: `pbap`, `map` |
| `alloc` | heap-backed collections in the enabled crates |
| `log` | render log records through `log` |
| `defmt` | `defmt::Format` and `defmt` log records |

Each profile feature also forwards to the composed stack when `stack` is
enabled (`bt-classic-stack?/a2dp`, and so on). `default = []`: a HID-only build
does not pull in RFCOMM or the composed stack.

See [`doc/ENTRY_POINTS.md`](../doc/ENTRY_POINTS.md),
[`doc/ARCHITECTURE.md`](../doc/ARCHITECTURE.md), and
[`doc/API.md`](../doc/API.md).
