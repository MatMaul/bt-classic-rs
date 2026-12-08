# bt-classic-pbap

Untested on real hardware for now.

Sans-IO Phonebook Access Profile (PBAP) client and server for Bluetooth Classic.

The crate provides `PbapClient` and `PbapServer` facades over the
transport-neutral `bt-classic-obex` core, with L2CAP and shared-RFCOMM bearer
transports. Servers choose their bearer at construction: `PbapL2capServer`,
`PbapRfcommServer`, or the dual-bearer `PbapServer`. Every server variant owns
exactly one OBEX session; the dual variant shares it across both transports.
It includes client-side PSE discovery, L2CAP/RFCOMM/dual-bearer PSE/PCE SDP
records, bearer selection, the PBAP application-parameter codec, phonebook and
folder helpers, a bounded vCard-listing XML parser, PullPhoneBook,
PullvCardListing, PullvCardEntry, size queries, number lookup, SETPATH
navigation, and ABORT.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-pbap>
- PBAP design, folder layout, application parameters, SDP records, and pitfalls:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/PBAP.md>
- Architecture and sans-IO contract:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/ARCHITECTURE.md>

## License

Licensed under either of MIT or Apache-2.0, at your option.
