# bt-classic-spp

Untested on real hardware for now.

Sans-IO Serial Port Profile (SPP) for Bluetooth Classic.

The crate provides an `Spp` serial-port facade over `bt-classic-rfcomm`, the
SPP SDP record (`0x1101`), client-side SDP discovery of a peer's RFCOMM server
channel, byte-stream data transfer, write-readiness reporting, link-security
gating, and live BTstack interoperability.

`SppCore` is the session-less form for applications that share one RFCOMM
multiplexer with other profiles. `SppView::new(core, &mut session)` pairs it
with the caller's session so connect, listen, accept, send, and close can be
called without threading the session through every argument.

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

Licensed under either of MIT or Apache-2.0, at your option.
