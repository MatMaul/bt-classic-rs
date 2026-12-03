# bt-classic-a2dp

Sans-IO A2DP profile on top of `bt-classic-core`: AVDTP signaling, RTP framing,
SBC source/sink facades, SDP records, and caller-provided PCM rings.

`A2dpSource::new` and `A2dpSink::new` take a
`bt_classic_core::pcm::PcmRing` wrapping an application slice, so decoded PCM
can land directly in DMA-capable memory and the slice length is the ring
capacity:

```rust,ignore
let mut pcm = [0i16; DEFAULT_PCM_SAMPLES];
let sink = A2dpSink::new(config, PcmRing::new(&mut pcm))?;
```

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-a2dp>
- A2DP, AVDTP, RTP, SBC, and mSBC:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/A2DP.md>
- Architecture and sans-IO contract:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/ARCHITECTURE.md>

## License

This software is released into the public domain under the Unlicense. See the repository LICENSE file for details.
