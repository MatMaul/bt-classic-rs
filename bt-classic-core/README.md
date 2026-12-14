# bt-classic-core

Sans-IO Bluetooth Classic (BR/EDR) host protocol core.

The crate owns the HCI, GAP, L2CAP (basic + ERTM + streaming), SCO/eSCO, and SDP state, plus
the shared bounded PCM ring storage used by the audio profiles. It never
performs I/O, never blocks, and never reads a clock; the application supplies
the HCI transport, `Instant`, link keys, and application policy.

It depends on [`bt-core`](../bt-core/README.md), which holds the
transport-agnostic substrate (wire cursors, bounded collections, time and error
types, logging plumbing, HCI value types, UUID values, and the EIR codec).
Consumers that name those primitives import them from `bt-core`; this crate
only re-exports its own BR/EDR protocol types.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections (storage only; capacity and errors
  are unchanged). Enables `bt-core/alloc`.
- `log` — render log records through the `log` crate. Enables `bt-core/log`.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.
  Enables `bt-core/defmt`.
- `raw-acl` — expose the low-level raw ACL send path. It stages up to two
  fragments inline, so leave it off for firmware that only sends L2CAP data.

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

Licensed under either of MIT or Apache-2.0, at your option.
