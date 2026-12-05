# bt-classic-pan

Untested. Sans-IO Personal Area Networking (PAN/BNEP) for Bluetooth Classic.

The crate provides the `Pan` facade, the Bluetooth Network Encapsulation
Protocol (BNEP) codec, NAP/GN/PANU service records, client-side SDP discovery,
the setup connection handshake, Ethernet frame transport, and network-type and
multicast filters.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-pan>
- BNEP design, PAN roles, SDP records, filters, and pitfalls:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/PAN.md>
- Architecture and sans-IO contract:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/ARCHITECTURE.md>

## License

This software is released into the public domain under the Unlicense. See the repository LICENSE file for details.
