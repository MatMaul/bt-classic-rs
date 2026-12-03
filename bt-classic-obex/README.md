# bt-classic-obex

Sans-IO OBEX/GOEP sessions and BIP Image Pull for Bluetooth Classic.

The crate provides OBEX header and packet codecs, an `ObexSession` over L2CAP
with SDP discovery or a known PSM, CONNECT/DISCONNECT/GET/PUT/ABORT/SETPATH,
generic `get_with`/`respond_with` headers (including `ApplicationParameters`),
Single Response Mode, bounded body streaming, BIP Image Pull client/server
helpers, image-properties parsing, and BIP Imaging Responder SDP records.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-obex>
- OBEX/GOEP, BIP Image Pull, headers, SRM, and cover art:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/OBEX.md>
- Architecture and sans-IO contract:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/ARCHITECTURE.md>

## License

Licensed under either of MIT or Apache-2.0, at your option.
