# BTstack interoperability peer

This is the test-only [BlueKitchen BTstack](https://github.com/bluekitchen/btstack)
peer used by `testing/bt-classic-interop-tests/tests/interop_btstack.rs`. It is
test infrastructure, not a product example.

The peer is a comparison target, not an alternative implementation of the
profiles under test. See [the interop harness README](../../README.md) for the
harness invariant.

## Build

From the repository root:

```sh
testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh
```

The script clones the pinned BTstack revision into `.btstack-src/` and writes
`.btstack-build/btstack_peer`. `BTSTACK_REPO`, `BTSTACK_COMMIT`,
`BTSTACK_BUILD`, `CC`, and `CFLAGS` override the defaults. The build needs no
root, hardware, or `/dev/vhci`.

## Run

The Rust suite spawns `btstack_peer.py`, which creates a PTY, starts the peer on
it, and bridges the peer to two Bumble virtual controllers. The peer itself is
invoked as:

```sh
btstack_peer --uart PATH --role ROLE --rust-address ADDRESS --result PATH \
    [--ready PATH] [--start PATH] [--scenario NAME] [--encrypt] [--wideband] \
    [--packets N] [--duration SECONDS] [--pan-destination nap|gn] \
    [--ertm-mtu N] [--ertm-fcs 0|1]
```

`--uart` is the H4 transport, normally the PTY slave created by the supervisor.
`--result` receives the `key=value` result file. The peer writes `--ready` once
BTstack reaches `HCI_STATE_WORKING`, and waits for `--start` before paging the
Rust device when that option is present.

## Output contract

The result file contains `role`, `scenario`, the common `configured`,
`streaming`, `encrypted`, `delay_*`, and `events` fields, followed by the
profile-specific fields described in the sections below and an optional
`error=` line. Event names are recorded in order in the comma-separated
`events=` field.

## Roles and scenarios

The role and scenario names, parsing, `--help` output, and result writer all
read the same `static const` tables in `peer_result.c`. The role list is the
`--help` order:

| Role | Profile |
|---|---|
| `sink` | A2DP sink |
| `source` | A2DP source |
| `ertm` | raw L2CAP ERTM echo server on PSM `0x1001` |
| `rfcomm-server` / `rfcomm-client` | RFCOMM multiplexer server / client |
| `spp-server` / `spp-client` | SPP server / client on RFCOMM channel 3 |
| `hsp-ag` / `hsp-hs` | HSP Audio Gateway / Headset |
| `hfp-ag` / `hfp-hf` | HFP Audio Gateway / Hands-Free unit |
| `a2dp-hf` | A2DP sink and HFP Hands-Free unit on one ACL link |
| `a2dp-ag` | A2DP sink and HFP Audio Gateway on one ACL link |
| `a2dp-source-ag` | A2DP source and HFP Audio Gateway on one ACL link |
| `avrcp-target` / `avrcp-controller` | AVRCP target / controller |
| `hid-device` / `hid-host` | HID device / host |
| `pbap-client` | PBAP Phonebook Access Client against the Rust PSE |
| `panu` / `nap` / `gn` | PAN user / Network Access Point / Group Network |

The scenarios are:

`stream`, `lifecycle`, `source-lifecycle`, `acceptor`, `signaling`,
`source-reconfigure`, `source-abort`, `multi-endpoint`, `rfcomm-exchange`,
`spp-session`, `hsp-session`, `hfp-session`, `avrcp-session`,
`avrcp-cover-art`, `hid-session`, `pan-session`, and `pbap-session`.

`--pan-destination nap|gn` selects the destination UUID a `panu` sends in its
BNEP setup request. A `nap` or `gn` peer registers its BNEP service and SDP
record and waits for the Rust PAN user.

## Source layout

| File | Contents |
|---|---|
| `btstack_peer.c` | CLI, HCI startup, A2DP source/sink, raw ERTM, RFCOMM/SPP, HSP, HFP, PAN/BNEP, and the profile dispatch. |
| `peer.h` | Role/scenario enums, shared config and result fields, and the profile init/start/report API. Scoped to the BTstack peer only. |
| `peer_result.h` / `peer_result.c` | `static const` role/scenario tables, parsing and name lookup, `add_event`, `set_error`, `write_result`, `finish`, and `schedule_finish`. |
| `peer_hid.c` | HID device/host setup, handlers, reports, and deadline check. |
| `peer_pbap.c` | PBAP client state machine, report, and deadline check. |
| `peer_avrcp.c` | AVRCP target/controller, browsing, and AVRCP 1.6 cover art. |
| `btstack_config.h` | Minimal classic-only BTstack configuration. |

The moved profiles only expose init/start/report/deadline entry points through
`peer.h`; their BTstack state stays private to each translation unit. Shared
state (role, scenario, peer address, the ERTM configuration, and the A2DP/HFP
result fields read by `write_result`) is declared once in `peer.h`.

## Cross-peer invariants

The BTstack and Zephyr peers deliberately keep the same test fixtures even
though their stacks and runtimes differ:

- RFCOMM/SPP, HSP, and HFP use RFCOMM server channel 3.
- The raw ERTM and AVRCP cover-art PSMs are `0x1001`.
- Cover art uses handle `1234567`, a 400-octet image, and the same image
  properties / image / linked-thumbnail request sequence.
- Deterministic payloads (RFCOMM bytes, HSP PCM, PBAP contacts, MAP messages)
  match the Rust test fixtures.

These are fixtures shared by the test suites, not a shared C framework: BTstack
writes a `key=value` file while Zephyr prints `RESULT` lines.
