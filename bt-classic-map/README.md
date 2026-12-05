# bt-classic-map

Untested. Sans-IO Message Access Profile (MAP) client and server for Bluetooth Classic.

The crate provides `MapClient` (MCE) and `MapServer` (MSE) MAS facades over the
transport-neutral `bt-classic-obex` core, with L2CAP and shared-RFCOMM bearer
adapters. It includes client-side MAS discovery, MAS/MNS L2CAP, RFCOMM, and
dual-bearer SDP records, bearer selection, the MAP application-parameter codec,
standard mailbox folder helpers, bounded message and folder listing parsers, a
bMessage accessor, event-report parsing, folder navigation, folder and message
listing queries, message downloads and uploads, message status updates,
notification registration and filtering, conversation listings, owner status,
and the MNS notification client/server used for event reports.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-map>
- MAP design, folder layout, application parameters, SDP records, notification
  flow, and pitfalls:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/MAP.md>
- Architecture and sans-IO contract:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/ARCHITECTURE.md>

## License

This software is released into the public domain under the Unlicense. See the
repository LICENSE file for details.
