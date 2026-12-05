# bt-classic-hid

Untested. Sans-IO HID Profile (HIDP) host and device for Bluetooth Classic.

The crate provides `HidHost` and `HidDevice` facades, the HIDP message codec,
boot and report protocols, input/output/feature reports, GET/SET report,
protocol and idle requests, virtual-cable unplug, reconnect-initiate, bounded
multi-device host tracking, a bounded report-descriptor walker, and HID Device
SDP records.

`no_std` by default, allocation-free, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.
- `defmt` — derive `defmt::Format` and render log records through `defmt`.

## Documentation

- API reference: <https://docs.rs/bt-classic-hid>
- HIDP host/device design, report IDs, SDP records, and pitfalls:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/profiles/HID.md>
- Architecture and sans-IO contract:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/ARCHITECTURE.md>

## License

This software is released into the public domain under the Unlicense. See the repository LICENSE file for details.
