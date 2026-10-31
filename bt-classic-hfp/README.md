# bt-classic-hfp

Sans-IO HSP 1.2 and HFP profiles for Bluetooth Classic, built on RFCOMM and
SCO/eSCO.

The crate provides `HspHeadset`/`HspAudioGateway` and
`HfpHandsFree`/`HfpAudioGateway` facades, bounded AT engines, the HFP SLC state
machine, feature/indicator and codec negotiation, call control, HSP/HFP SDP
records, link security gating, and 8 kHz/16 kHz PCM rings. The combined
`AudioGateway` serves both profiles over one RFCOMM session.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.87.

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
