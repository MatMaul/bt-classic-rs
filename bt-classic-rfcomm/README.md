# bt-classic-rfcomm

Sans-IO RFCOMM (TS 07.10) multiplexer and DLCs for Bluetooth Classic.

The crate provides frame and MCC coding, multiplexer and DLC state machines,
credit-based flow control, bounded per-DLC buffers, retry timers, and RFCOMM SDP
server-channel helpers over L2CAP PSM `0x0003`.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-rfcomm>
- RFCOMM framing, DLCs, credits, and pitfalls:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/RFCOMM.md>
- Architecture and sans-IO contract:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/ARCHITECTURE.md>

## License

This software is released into the public domain under the Unlicense. See the repository LICENSE file for details.
