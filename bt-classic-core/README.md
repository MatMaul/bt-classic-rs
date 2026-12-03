# bt-classic-core

Sans-IO Bluetooth Classic (BR/EDR) host protocol core.

The crate owns the HCI, GAP, L2CAP (basic + ERTM), SCO/eSCO, and SDP state, plus
the shared bounded PCM ring storage used by the audio profiles. It never
performs I/O, never blocks, and never reads a clock; the application supplies
the HCI transport, `Instant`, link keys, and application policy.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections (storage only; capacity and errors
  are unchanged).
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-core>
- Architecture and sans-IO contract:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/ARCHITECTURE.md>
- Protocol layers:
  [HCI](https://github.com/MatMaul/bt-classic-rs/blob/main/doc/HCI.md),
  [L2CAP](https://github.com/MatMaul/bt-classic-rs/blob/main/doc/L2CAP.md),
  [GAP](https://github.com/MatMaul/bt-classic-rs/blob/main/doc/GAP.md),
  [SDP](https://github.com/MatMaul/bt-classic-rs/blob/main/doc/SDP.md)
- Memory footprint:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/MEMORY.md>
- Decisions and constraints:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/DECISIONS.md>

## License

This software is released into the public domain under the Unlicense. See the repository LICENSE file for details.
