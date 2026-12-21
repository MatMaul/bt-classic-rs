# bt-core

Transport-agnostic, sans-IO substrate shared by Bluetooth host cores.

This crate holds the pieces every host core needs but that are not specific to a
transport or profile: bounded wire cursors and collections, time and error types,
logging plumbing, HCI value types and constants, UUID values, and the
length-type-value codec used by EIR and LE advertising data.

It never performs I/O, never blocks, and never reads a clock. The BR/EDR core in
[`bt-classic-core`](../bt-classic-core/README.md) depends on it and re-exports
the items its public API used to expose.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed storage for the same bounded collection API (the
  method surface, logical capacity, and errors are unchanged).
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

With neither `log` nor `defmt`, the level macros still type-check and
borrow-check their arguments, but the expansion sits behind a statically false
branch that release builds eliminate. Log argument expressions must be
side-effect-free because a backend build evaluates them.

## Documentation

- API reference: <https://docs.rs/bt-core>
- Architecture and sans-IO contract:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/ARCHITECTURE.md>
- Decisions and constraints:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/DECISIONS.md>

## License

Licensed under either of MIT or Apache-2.0, at your option.
