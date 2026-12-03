# bt-classic-avrcp

Sans-IO AVCTP and AVRCP controller/target profiles for Bluetooth Classic.

The crate provides AVCTP framing and transactions, the AV/C codec, control and
browsing PDUs through AVRCP 1.6, absolute volume, notifications, automatic target
responses, an optional AVRCP 1.6 cover-art OBEX/BIP Image Pull facade, and
controller/target SDP records.

The AVCTP facades and the cover-art facade are generic over their buffer
capacities. `DefaultBufferProfile`/`SmallBufferProfile` and their cover-art
counterparts name common sets; an application that never creates an
`AvrcpCoverArt` pays nothing for cover art.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-avrcp>
- AVCTP, AV/C, AVRCP, browsing, and the cover-art facade:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/AVRCP.md>
- OBEX/BIP cover-art transport:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/OBEX.md>

## License

This software is released into the public domain under the Unlicense. See the repository LICENSE file for details.
