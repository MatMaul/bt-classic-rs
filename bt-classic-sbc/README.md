# bt-classic-sbc

Fixed-point, allocation-free SBC encoder/decoder with AVDTP capability
negotiation and mSBC for HFP wideband speech.

The crate is independent of the rest of the Bluetooth stack and can be used
standalone. It provides typed SBC configuration, capability intersection, a
bitpool policy, the A2DP mandatory configurations, and mSBC H2 framing,
sequence tracking, and packet-loss concealment.

`no_std`, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-sbc>
- SBC/AVDTP and mSBC usage:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/A2DP.md>
  and
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/HFP.md>

## License

This software is released into the public domain under the Unlicense. See the repository LICENSE file for details.
