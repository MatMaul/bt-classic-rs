# bt-classic-a2dp

Sans-IO A2DP profile on top of `bt-classic-core`: AVDTP signaling, RTP framing,
SBC source/sink facades, bounded PCM rings, and Audio Source/Sink SDP records.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.87.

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

Licensed under either of MIT or Apache-2.0, at your option.
