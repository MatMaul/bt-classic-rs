# bt-classic-hsp

Sans-IO HSP 1.2 profile for Bluetooth Classic, built on RFCOMM and SCO.

The crate provides `HspHeadset`/`HspAudioGateway` single-profile facades, the
session-less `HspCore`, a bounded AT engine, the HSP state machine, volume and
ring handling, HSP SDP records, link security gating, and an 8 kHz 8-bit PCM
ring.

HFP lives in its own crate, [`bt-classic-hfp`](../bt-classic-hfp/). Both crates
are independent; `bt-classic-stack` composes them when an application wants both
profiles over one RFCOMM multiplexer.

PCM storage is caller-provided. Each facade borrows a `PcmBuffers` pair, so the
application chooses a static, a `StaticCell`, or DMA-capable memory, and the
slice length is the ring capacity:

```rust,ignore
let mut hsp_tx = [0u8; DEFAULT_PCM_SAMPLES];
let mut hsp_rx = [0u8; DEFAULT_PCM_SAMPLES];
let headset = HspHeadset::new(
    HspConfig::headset(),
    PcmBuffers::new(&mut hsp_tx, &mut hsp_rx),
)?;
```

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-hsp>
- HSP/HFP design, SDP records, PCM formats, and pitfalls:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/HFP.md>
- SCO/eSCO details:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/HCI.md>

## License

Licensed under either of MIT or Apache-2.0, at your option.
