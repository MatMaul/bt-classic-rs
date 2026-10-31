# bt-classic-avrcp

Sans-IO AVCTP and AVRCP controller/target profiles for Bluetooth Classic.

The crate provides AVCTP framing and transactions, the AV/C codec, control and
browsing PDUs through AVRCP 1.6, absolute volume, notifications, automatic target
responses, AVRCP 1.6 cover art over an embedded OBEX/BIP Image Pull transport,
and controller/target SDP records.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.85.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-avrcp>
- AVCTP, AV/C, AVRCP, browsing, and cover art:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/AVRCP.md>
- OBEX/BIP cover-art transport:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/OBEX.md>

## License

Licensed under either of MIT or Apache-2.0, at your option.
