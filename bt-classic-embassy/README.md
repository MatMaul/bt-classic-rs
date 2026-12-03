# bt-classic-embassy

Async and blocking `bt-hci` adapters for the `bt-classic` sans-IO Bluetooth
Classic core and profiles.

The async `Runner` selects between controller input, the earliest core/profile
deadline, and outbound writes. The blocking `BlockingRunner` mirrors it with a
non-blocking `step` loop and retains a packet that the transport reports as
busy. Applications implement `Application` to forward core events into profile
facades and apply the resulting actions. `Actions::drive` applies a profile's
`L2capAction` queue; `Actions::drive_obex` also applies OBEX RFCOMM actions to a
shared `RfcommSession`.

`no_std`, allocation-free by default, and `unsafe`-free. MSRV: 1.95.

## Features

- `default = []`
- `alloc` — heap-backed bounded collections.
- `log` — render log records through the `log` crate.

## Documentation

- API reference: <https://docs.rs/bt-classic-embassy>
- Adapter design:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/ARCHITECTURE.md>
- Test commands:
  <https://github.com/MatMaul/bt-classic-rs/blob/main/doc/TESTING.md>

## License

This software is released into the public domain under the Unlicense. See the repository LICENSE file for details.
