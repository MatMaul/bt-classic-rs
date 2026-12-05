# bt-classic-spp

Untested. Sans-IO Serial Port Profile (SPP) for Bluetooth Classic.

The crate provides an `Spp` serial-port facade over `bt-classic-rfcomm`, the
SPP SDP record (`0x1101`), client-side SDP discovery of a peer's RFCOMM server
channel, byte-stream data transfer, write-readiness reporting, link-security
gating, and live BTstack interoperability.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-spp>
- SPP design, SDP records, and pitfalls:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/SPP.md>
- Architecture and sans-IO contract:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/ARCHITECTURE.md>

## License

This software is released into the public domain under the Unlicense. See the repository LICENSE file for details.
