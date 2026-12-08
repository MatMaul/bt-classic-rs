# bt-classic-obex

Sans-IO OBEX/GOEP core with L2CAP and RFCOMM adapters, plus BIP Image Pull for
Bluetooth Classic.

The crate provides OBEX header and packet codecs; a pure, transport-neutral
`ObexSession` with CONNECT/DISCONNECT/GET/PUT/ABORT/SETPATH, generic
`get_with`/`respond_with` headers (including `ApplicationParameters`), Single
Response Mode, and bounded body streaming; a thin `ObexL2capTransport` with
PSM/MTU/security policy; a thin `ObexRfcommTransport` that reassembles the
RFCOMM byte stream and emits actions for a shared `RfcommSession`; and
bearer-aware SDP helpers. `ObexBearer` is the server-side bearer surface shared
by profile facades, with `ObexL2capTransport`, `ObexRfcommTransport`, and the
first-connection-wins `DualBearer` implementations. BIP Image Pull
client/server helpers, image-properties parsing, and BIP Imaging Responder
records use the L2CAP transport. `drive_obex` / `drive_obex_for` apply both
halves of an OBEX facade's action queue to a core stack and a shared RFCOMM
session.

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
