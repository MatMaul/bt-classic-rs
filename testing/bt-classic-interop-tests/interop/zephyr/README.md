# Zephyr interoperability peer

This is the out-of-tree Zephyr application used by
`testing/bt-classic-interop-tests/tests/interop_zephyr.rs`. It is test infrastructure, not a
product example.

This peer is a comparison target, not an alternative implementation of the
profiles under test. See [the interop harness README](../../README.md) for the
harness invariant.

## Build

From the repository root:

```sh
testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh
```

The script:

1. creates `.zephyr-venv/` under `testing/bt-classic-interop-tests/interop/`
   and installs `west` plus Zephyr's Python requirements;
2. shallow-clones the pinned release tag into `.zephyr-src/` alongside it,
   verifies the commit, and runs `west update` for only the projects the peer
   needs (`libsbc`, `mbedtls`, and `tf-psa-crypto`);
3. builds the application for `native_sim/native/64` with the host toolchain;
4. writes `.zephyr-build/zephyr/zephyr.exe` alongside them.

The peer needs no vendor HAL, so the full manifest is deliberately not checked
out: cloning every Zephyr module costs several gigabytes and dominates a cold
CI run. `ZEPHYR_PROJECTS` overrides the project list if the peer starts using
another module.

`ZEPHYR_TAG`, `ZEPHYR_COMMIT`, `ZEPHYR_WORKSPACE`, `ZEPHYR_BUILD`,
`ZEPHYR_VENV`, `ZEPHYR_PROJECTS`, and `ZEPHYR_TOOLCHAIN` override the
defaults. Set `ZEPHYR_TAG` alongside `ZEPHYR_COMMIT` when overriding the pin.
The workspace, build directory, and venv are git-ignored.

## Source layout

| Path | Contents |
|---|---|
| `src/main.c` | Environment parsing, A2DP, HFP, RFCOMM, connection/security callbacks, and startup. |
| `src/peer.h` | Role/scenario enums, shared result fields, and the profile init/start/report API. Scoped to the Zephyr peer only. |
| `src/peer_result.h` / `src/peer_result.c` | `static const` role/scenario tables, parsing and name lookup, `record_event`, `print_error`, and `report_results`. |
| `src/map.c` | MAP MAS/MNS session, SDP discovery, report, and deadline state. |
| `src/hid.c` | HID host/device session and the HID Device SDP record. |
| `src/pbap.c` | PBAP PCE/PSE session, SDP discovery, phonebook fixtures, and report state. |
| `src/avrcp.c` | AVRCP control plane, browsing, and 1.6 cover art over BIP. |
| `CMakeLists.txt` | Lists the application translation units explicitly. |
| `prj.conf` | Zephyr Kconfig for the classic host, A2DP, HFP, MAP, HID, PBAP, AVRCP, and BIP. |

The profile translation units expose only init/start/report entry points through
`src/peer.h`; their Zephyr callback tables and session state stay private. The
role and scenario names, environment parsing, and `READY` output all read the
same `static const` tables in `src/peer_result.c`.

## Run

The Rust test suite spawns `zephyr_peer.py`, which supplies the environment and
runs:

```sh
zephyr.exe --bt-dev=<unix-socket> --rt
```

`--rt` keeps the simulator's timers on wall-clock time. The application reads
its configuration from environment variables:

| Variable | Meaning |
|---|---|
| `BT_ZEPHYR_ROLE` | `sink`, `source`, `rfcomm-server`, `rfcomm-client`, `hfp-ag`, `hfp-hf`, `avrcp-target`, `avrcp-controller`, `map-mse`, `map-mce`, `hid-device`, `hid-host`, `pbap-client`, or `pbap-server` |
| `BT_ZEPHYR_SCENARIO` | `stream`, `lifecycle`, `direct-connect`, `acceptor`, `signaling`, `source-lifecycle`, `source-reconfigure`, `source-abort`, `multi-endpoint`, `rfcomm-exchange`, `hfp-session`, `avrcp-session`, `avrcp-cover-art`, `map-session`, `hid-session`, or `pbap-session` |
| `BT_ZEPHYR_RUST_ADDRESS` | Rust-side controller address |
| `BT_ZEPHYR_PEER_ADDRESS` | expected local controller address |
| `BT_ZEPHYR_PACKETS` | target RTP packet count |
| `BT_ZEPHYR_DURATION` | scenario deadline in seconds |
| `BT_ZEPHYR_ENCRYPT` | `1` to keep SSP advertised and auto-confirm pairing |

## Output contract

The application prints line-oriented progress on stdout:

```text
READY address=F5:F4:F3:F2:F1:F0 role=sink scenario=stream
EVENT configured
EVENT start
RESULT rtp_packets=60
RESULT valid=true
RESULT done=true
ERROR <message>
```

`zephyr_peer.py` parses `READY`, `EVENT`, `RESULT`, and `ERROR` lines, ignores
unrelated Zephyr log output, and writes the standard `key=value` result file.
The application never exits on its own; it prints `RESULT done=true` and the
supervisor terminates it.

## Scenarios

- `sink` + `stream`: accept discovery, configuration, and media, then report
  RTP/SBC counters, RTP header fields, and delay-report status.
- `sink` + `lifecycle`: record `start`, `suspend`, and `close` while the Rust
  source drives the stream lifecycle.
- `source` + `stream`: page the Rust host, discover and configure its sink, and
  stream deterministic SBC frames.
- `source` + `direct-connect`: skip SDP and open AVDTP on the ACL link.
- `source` + `acceptor`: stay passive and let the Rust sink drive discovery and
  configuration.
- `source` + `source-lifecycle`, `source-reconfigure`, `source-abort`: drive the
  corresponding AVDTP transitions after streaming starts.
- `source` + `multi-endpoint`: register an incompatible MPEG-2/4 source before
  the SBC source, then stay passive for the Rust sink.
- `sink` + `multi-endpoint`: register an incompatible MPEG-2/4 sink before the
  SBC sink.
- `sink` + `signaling`: stay passive for raw AVDTP transactions and rejection
  tests.
- `rfcomm-server` / `rfcomm-client`: exercise the RFCOMM multiplexer and DLC in
  both roles with a deterministic echo payload.
- `hfp-ag` / `hfp-hf`: exercise Zephyr's built-in HFP Audio Gateway and
  Hands-Free implementations. The Audio Gateway role defers its simulated
  incoming call until after Zephyr's SLC callback returns and disables in-band
  ringing so the call and SCO setup stay deterministic. The host does not carry
  SCO payload packets in this configuration, so the peer reports the audio link
  without PCM telemetry.
- `map-mse` / `map-mce` with `map-session`: exercise Zephyr's MAP MAS server
  and client roles. The MSE publishes a MAS record and answers folder/message
  listings, bMessage downloads, status, notification registration, upload, and
  inbox updates. The MCE discovers the Rust MAS record and drives the same
  sequence. Both use L2CAP and require an encrypted link because Zephyr's GOEP
  server requires `BT_SECURITY_L2`. The MCE sends SRM on GET requests and the
  required Name/application-parameter headers.
- `hid-device` / `hid-host` with `hid-session`: exercise Zephyr's HID Device and
  HID Host. Both roles page the Rust host after it is ready. The device
  publishes a compact keyboard record with Report ID 1, sends an input report,
  and answers SET_REPORT/GET_REPORT; the host connects to our device, sends
  SET_REPORT, reads GET_REPORT, and records the device's input report. Zephyr's
  HID L2CAP servers require `BT_SECURITY_L2`, so both roles encrypt first.
- `pbap-server` / `pbap-client` with `pbap-session`: exercise Zephyr's PBAP
  PSE and PCE. The PSE publishes its record and answers size, phonebook,
  SETPATH, listing, and vCard requests from one deterministic database; the
  PCE discovers the Rust PSE record over SDP and drives the same sequence.
  GOEP requires `BT_SECURITY_L2` and GOEP v2 requires SRM headers on GETs, so
  both roles encrypt and negotiate single-response mode.
- `avrcp-target` / `avrcp-controller` with `avrcp-session`: exercise Zephyr's
  AVRCP control plane and browsing channel. The target answers unit/subunit
  information, capabilities, play status, metadata, passthrough, absolute
  volume, registered notifications, `SetBrowsedPlayer`, and
  `GetTotalNumberOfItems`. The controller drives the same sequence, registers
  the volume notification, and uses `bt_avrcp_disconnect` to close browsing
  before control. Both channels require an encrypted link and use ERTM for
  browsing, with a 339-octet receive MTU.
- `avrcp-target` / `avrcp-controller` with `avrcp-cover-art`: exercise
  Zephyr's AVRCP 1.6 cover-art roles over BIP Image Pull. The target registers
  `bt_avrcp_cover_art_tg_cb_register` and answers image-properties, image, and
  linked-thumbnail requests. The controller discovers our target's cover-art
  PSM, opens the OBEX channel in ERTM, and fetches the same three objects; it
  queues each follow-up request on the system work queue because Zephyr's BIP
  client clears its response callback only after the response handler returns.

## Security

Zephyr's AVDTP L2CAP server requires `BT_SECURITY_L2`, so every A2DP scenario
authenticates and encrypts the ACL first. The Rust tests start the peer with
`Peer::spawn_encrypted`. For plain scenarios the supervisor removes SSP from
both virtual controllers so other peers are not forced to pair; Zephyr still
requires security, which is why its A2DP tests always secure the link.

Zephyr's AVRCP and BIP L2CAP servers also require `BT_SECURITY_L2`, so the
control and cover-art scenarios pair and encrypt before AVRCP starts. The
control plane's browsing channel uses ERTM and a 339-octet receive MTU;
Zephyr rejects a peer that advertises a larger MTU. BIP selects GOEP, which
opens the OBEX channel in Enhanced Retransmission Mode. The peer image also
enables `CONFIG_BT_L2CAP_FCS`; without it Zephyr rejects our FCS option and the
OBEX channel never opens.

Zephyr's HID and GOEP (PBAP) transports also require `BT_SECURITY_L2`, so the
HID and PBAP roles use the encrypted Rust entry points and the supervisor keeps
SSP enabled. GOEP v2 additionally requires the SRM header on GET requests and
on successful responses; the PBAP peer and our PCE negotiate it explicitly.

## Custom SBC source endpoint

The SBC source endpoint is a custom `BT_A2DP_SBC_SOURCE_EP` with delay
reporting enabled. The default source endpoint disables it, so without this the
Zephyr-source scenarios could not exercise our sink's `report_delay` path; the
Zephyr-sink scenarios exercise the opposite direction.

## Known limitation

The `source` + `multi-endpoint`, `acceptor`, and `signaling` scenarios are
passive: the Zephyr process starts immediately and waits for the Rust side to
page it. The Rust `sink` drives SDP/AVDTP discovery and Open/Start.

The Reconfigure-rejection suite test is not run against Zephyr: Zephyr rejects
the invalid Reconfigure, but its host crashes when the AVDTP signaling channel
is disconnected while the stream is still Open. The SetConfiguration rejection
path is covered against Zephyr, and BTstack covers Reconfigure rejection.

The `recv` callback receives the media buffer after Zephyr removed the 12-byte
RTP header. The app pushes it back transiently to report payload type, SSRC,
packet size, and frame counts; this depends on the header staying contiguous in
the net_buf headroom in the pinned Zephyr revision.
