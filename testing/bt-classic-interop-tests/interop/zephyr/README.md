# Zephyr interoperability peer

This is the out-of-tree Zephyr application used by
`testing/bt-classic-interop-tests/tests/interop_zephyr.rs`. It is test infrastructure, not a
product example.

## Build

From the repository root:

```sh
testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh
```

The script:

1. creates `.zephyr-venv/` under `testing/bt-classic-interop-tests/interop/`
   and installs `west` plus Zephyr's Python requirements;
2. checks out the pinned revision into `.zephyr-src/` alongside it and runs
   `west update`;
3. applies the patches in `patches/` to the ignored workspace;
4. builds the application for `native_sim/native/64` with the host toolchain;
5. writes `.zephyr-build/zephyr/zephyr.exe` alongside them.

`ZEPHYR_COMMIT`, `ZEPHYR_WORKSPACE`, `ZEPHYR_BUILD`, `ZEPHYR_VENV`, and
`ZEPHYR_TOOLCHAIN` override the defaults. The workspace, build directory, and
venv are git-ignored.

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
| `BT_ZEPHYR_ROLE` | `sink`, `source`, `rfcomm-server`, `rfcomm-client`, `hsp-ag`, `hsp-hs`, `hfp-ag`, `hfp-hf`, `avrcp-target`, or `avrcp-controller` |
| `BT_ZEPHYR_SCENARIO` | `stream`, `lifecycle`, `direct-connect`, `acceptor`, `signaling`, `inject`, `source-lifecycle`, `source-reconfigure`, `source-abort`, `multi-endpoint`, `rfcomm-exchange`, `hsp-session`, `hfp-session`, or `avrcp-cover-art` |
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
- `source` + `inject`: stay passive, then send a deterministic 60-packet script
  with malformed SBC payloads, a forward sequence jump, and two reordered
  packets.
- `sink` + `multi-endpoint`: register an incompatible MPEG-2/4 sink before the
  SBC sink.
- `sink` + `signaling`: stay passive for raw AVDTP transactions and rejection
  tests.
- `rfcomm-server` / `rfcomm-client`: exercise the RFCOMM multiplexer and DLC in
  both roles with a deterministic echo payload.
- `hsp-ag` / `hsp-hs`: exercise the Headset Profile in both roles. Zephyr has no
  HSP profile, so the application implements the AT state machine over
  Zephyr's RFCOMM and SDP layers and uses the host's internal SCO channel API
  to create or accept the audio link. The host does not carry SCO payload
  packets in this configuration, so the peer reports the audio link without
  PCM telemetry.
- `hfp-ag` / `hfp-hf`: exercise Zephyr's built-in HFP Audio Gateway and
  Hands-Free implementations. The Audio Gateway role defers its simulated
  incoming call until after Zephyr's SLC callback returns and disables in-band
  ringing so the call and SCO setup stay deterministic. The host does not carry
  SCO payload packets in this configuration, so the peer reports the audio link
  without PCM telemetry.
- `avrcp-target` / `avrcp-controller` with `avrcp-cover-art`: exercise
  Zephyr's AVRCP 1.6 cover-art roles over BIP Image Pull. The target registers
  `bt_avrcp_cover_art_tg_cb_register` and answers image-properties, image, and
  linked-thumbnail requests. The controller discovers our target's cover-art
  PSM, opens the OBEX channel in ERTM, and fetches the same three objects; it
  queues each follow-up request on the system work queue because Zephyr's BIP
  client clears its response callback only after the response handler returns.

## Internal SCO API

The HSP roles include `sco_internal.h` from the pinned Zephyr host. The build
adds `${ZEPHYR_BASE}/subsys/bluetooth/host/classic` to the include path. This is
the same internal API the in-tree HFP profiles use to create and accept SCO
links; re-check it when moving the Zephyr pin.

## Security

Zephyr's AVDTP L2CAP server requires `BT_SECURITY_L2`, so every A2DP scenario
authenticates and encrypts the ACL first. The Rust tests start the peer with
`Peer::spawn_encrypted`. For plain scenarios the supervisor removes SSP from
both virtual controllers so other peers are not forced to pair; Zephyr still
requires security, which is why its A2DP tests always secure the link.

Zephyr's AVRCP and BIP L2CAP servers also require `BT_SECURITY_L2`, so the
cover-art scenarios pair and encrypt before AVRCP starts. BIP selects GOEP,
which opens the OBEX channel in Enhanced Retransmission Mode. The peer image
also enables `CONFIG_BT_L2CAP_FCS`; without it Zephyr rejects our FCS option and
the OBEX channel never opens.

## Pinned-upstream patches

`patches/` contains two workarounds for the pinned Zephyr 4.4.2 checkout:

- `0001-br-sig-pool-user-data.patch`: size `br_sig_pool` from
  `sizeof(struct closure)`. The hard-coded 8 bytes are too small for two
  pointers on a 64-bit build, so outgoing BR/EDR signaling packets are rejected
  and L2CAP discovery never completes.
- `0002-userchan-frame-size.patch`: size the userchan read frame from
  `CONFIG_BT_BUF_ACL_RX_SIZE`. The 512-byte constant truncates A2DP media
  packets.

The build script applies each patch only once and fails clearly if the patch no
longer applies. Re-check both when moving the Zephyr pin, and remove them once
the fixes are upstream.

## Known limitation

The `source` + `multi-endpoint`, `inject`, `acceptor`, and `signaling` scenarios
are passive: the Zephyr process starts immediately and waits for the Rust side
to page it. The Rust `sink` drives SDP/AVDTP discovery and Open/Start.

The Reconfigure-rejection suite test is not run against Zephyr: Zephyr rejects
the invalid Reconfigure, but its host crashes when the AVDTP signaling channel
is disconnected while the stream is still Open. The SetConfiguration rejection
path is covered against Zephyr, and BTstack covers Reconfigure rejection.

The `recv` callback receives the media buffer after Zephyr removed the 12-byte
RTP header. The app pushes it back transiently to report payload type, SSRC,
packet size, and frame counts; this depends on the header staying contiguous in
the net_buf headroom in the pinned Zephyr revision.
