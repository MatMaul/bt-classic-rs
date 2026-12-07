# bt-classic-hfp

Sans-IO HSP 1.2 and HFP profiles for Bluetooth Classic, built on RFCOMM and
SCO/eSCO.

The crate provides `HspHeadset`/`HspAudioGateway` and
`HfpHandsFree`/`HfpAudioGateway` single-profile facades, bounded AT engines, the
HFP SLC state machine, feature/indicator and codec negotiation, call control,
HSP/HFP SDP records, link security gating, and 8 kHz/16 kHz PCM rings. The
session-less `GatewayCore` combines the two Audio Gateway engines over a
caller-owned RFCOMM session; `bt-classic-hfp` itself never depends on the
umbrella that composes it.

Profile crates expose single-profile facades and session-less cores.
Combinations of profiles that share one RFCOMM multiplexer live in
`bt-classic-stack`.

PCM storage is caller-provided. Each facade borrows a `PcmBuffers` pair, so the
application chooses a static, a `StaticCell`, or DMA-capable memory, and the
slice length is the ring capacity:

```rust,ignore
let mut hfp_tx = [0i16; DEFAULT_PCM_SAMPLES];
let mut hfp_rx = [0i16; DEFAULT_PCM_SAMPLES];
let hands_free = HfpHandsFree::new(
    HfpConfig::hands_free(),
    PcmBuffers::new(&mut hfp_tx, &mut hfp_rx),
)?;
```

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-hfp>
- HSP/HFP design, SDP records, PCM formats, and pitfalls:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/HFP.md>
- SCO/eSCO details:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/HCI.md>

## License

Licensed under either of MIT or Apache-2.0, at your option.
