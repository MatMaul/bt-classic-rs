# Live interoperability peers

These tests put an independent Bluetooth stack on the other side of the HCI
transport from `bt-classic-core`. They are `#[ignore]`d by default because they
need external toolchains and only run on Unix.

## Bumble

`bumble_peer.py` is a pure-Python A2DP source/sink. Install it with:

```sh
bt-classic-tests/scripts/install-interop-bumble.sh
```

Run the Bumble suite from the repository root:

```sh
BT_INTEROP_PYTHON="$PWD/.interop-venv/bin/python" \
BT_INTEROP_PEER=bt-classic-tests/interop/bumble_peer.py \
    cargo test -p bt-classic-tests --test interop_bumble -- --ignored --test-threads=1
```

## BTstack

`btstack_peer.c` is a classic-only A2DP source/sink and raw L2CAP ERTM server
built on BlueKitchen BTstack. `btstack_peer.py` runs it behind a PTY and bridges
its H4 transport to a Bumble virtual BR/EDR controller. Bumble supplies only the
controller/link emulation here; SDP, AVDTP, RTP, SBC, and ERTM on the peer side
are BTstack.

Build the peer with:

```sh
bt-classic-tests/scripts/build-interop-btstack.sh
```

The script clones the pinned BTstack commit into `.btstack-src/` and writes
`.btstack-build/btstack_peer`. The default `.btstack-src/` and
`.btstack-build/` directories are git-ignored. Run the suite from the repository
root:

```sh
    BT_INTEROP_PYTHON="$PWD/.interop-venv/bin/python" \
    BT_INTEROP_PEER=$PWD/bt-classic-tests/interop/btstack_peer.py \
        cargo test -p bt-classic-tests --test interop_btstack -- --ignored --test-threads=1
```

`BT_INTEROP_BTSTACK_BINARY` overrides the peer binary path. The BTstack suite
reuses the Bumble virtual controllers, so install Bumble as well.

Scenarios:

- `stream`: stream until the requested number of RTP packets.
- `lifecycle`: record Start/Suspend/Close from our source.
- `source-lifecycle`: the BTstack source suspends, resumes, and closes the
  stream against our sink.
- `source-reconfigure`: the BTstack source suspends, reconfigures the sampling
  frequency, resumes, and then disconnects.
- `source-abort`: the BTstack source aborts the stream mid-flight.
- `acceptor`: wait for our sink to discover, configure, and start the stream.
  This is the reverse-direction test: our sink drives SDP and AVDTP while the
  BTstack source accepts. The fixed-width 16-bit AVDTP PSM in our SDP record is
  what makes BTstack's SDP client accept the record; there is currently no
  BTstack-initiated peer scenario in the suite.
- `multi-endpoint`: expose an incompatible AAC endpoint before the SBC endpoint
  in either role, so our source and sink must discover past it.
- `signaling`: a sink that accepts AVDTP transactions but expects no media. Our
  side drives `GetAllCapabilities`, `GetConfiguration`, `Reconfigure`, and
  `Abort` directly against BTstack's endpoint state machine.
- `inject`: a passive source that sends a deterministic RTP/SBC script after
  our sink starts the stream. The script mixes valid packets with reordered
  packets, forward sequence/timestamp gaps, and malformed RTP headers, payload
  types, SBC sync words, a fragmented SBC payload, a zero frame count, and
  reserved payload-header bits. It lets the suite check the sink's `late`,
  `reordered`, `lost`, `malformed`, and `overruns` counters and its
  `RtpLoss`, `PcmOverrun`, and `PcmUnderrun` events against a live peer.

`--role ertm` runs a raw L2CAP Enhanced Retransmission Mode server instead of
an A2DP profile. It registers a private PSM, accepts our outbound ERTM channel,
echoes every SDU it receives, and sends a deterministic SDU sequence of its
own. The ERTM tests use it because BTstack's A2DP media channel is basic-mode
L2CAP, so A2DP alone cannot exercise ERTM between the two stacks. The role
reports `sdus_sent`, `bytes_sent`, `sdus_received`, `bytes_received`, and
`valid` in its result file.

Known Abort finding: BTstack sends an Abort Accept response even though the
AVDTP specification describes Abort as unacknowledged. Our `Session` has
already torn the stream down by then and treats the extra response as a
benign `BadState` protocol event, so the live test confirms the teardown on
both sides without requiring BTstack to change.

Known GetConfiguration finding: BTstack returns only the configured capability
bytes in a GetConfiguration Accept, with no SEIDs. That matches AVDTP 1.3 and
Bumble; the live test pins the response shape so a regression cannot silently
restore the older two-SEID body.

## Zephyr

`zephyr_peer.py` runs Zephyr's BR/EDR host on the `native_sim/native/64` board
as a normal Linux process. It connects to the harness over an HCI H4 Unix
socket, so no root, kernel module, `/dev/vhci`, emulator, or hardware is
required. Bumble still supplies both virtual controllers: one is served to the
Rust stack and the other to Zephyr over `--bt-dev=<socket>`.

Build the pinned Zephyr app with:

```sh
bt-classic-tests/scripts/build-interop-zephyr.sh
```

The script creates `.zephyr-venv/`, checks out a pinned Zephyr revision into
`.zephyr-src/`, applies the two harness patches in
`bt-classic-tests/interop/zephyr/patches/`, builds with the host toolchain into
`.zephyr-build/`, and writes `.zephyr-build/zephyr/zephyr.exe`. The default
directories are git-ignored. If the workspace is already at the wrong revision,
the script fails with the exact commands needed to re-pin it.

Run the suite from the repository root:

```sh
BT_INTEROP_PYTHON="$PWD/.interop-venv/bin/python" \
BT_INTEROP_PEER=bt-classic-tests/interop/zephyr_peer.py \
    cargo test -p bt-classic-tests --test interop_zephyr -- --ignored --test-threads=1
```

`BT_INTEROP_ZEPHYR_BINARY` overrides the built `zephyr.exe`. If the peer is
built as separate source/sink images, use
`BT_INTEROP_ZEPHYR_SOURCE_BINARY` and `BT_INTEROP_ZEPHYR_SINK_BINARY`.

Implemented scenarios:

- `stream`: our source streams to Zephyr's sink, and Zephyr's source streams to
  our sink.
- `lifecycle`: our source starts, suspends, resumes, and closes against
  Zephyr's sink.
- `direct-connect`: Zephyr's source opens AVDTP without an SDP query.

The peer runs Zephyr with `--rt` so its timers track wall-clock time. The
application selects its role, scenario, addresses, packet target, and deadline
through environment variables set by the supervisor.

Zephyr-specific notes:

- Zephyr's AVDTP L2CAP server requires `BT_SECURITY_L2`, so every Zephyr A2DP
  scenario authenticates and encrypts the link first. The tests start the peer
  with `Peer::spawn_encrypted`; plain `Peer::spawn` would leave Zephyr waiting
  for security.
- The reverse direction currently uses `direct-connect`: Zephyr's SDP client
  sends a Service Search Attribute request that our SDP server rejects. Remove
  the workaround once the server accepts that request.
- The two patches in `interop/zephyr/patches/` work around 64-bit `native_sim`
  issues in the pinned Zephyr 4.4.2: `br_sig_pool` reserves too little net_buf
  user data for two pointers, and the userchan read frame is capped at 512
  bytes. Re-check them when moving the pin.

## Encryption

The Rust tests can authenticate and encrypt the link before A2DP starts by
spawning the peer with `Peer::spawn_encrypted` (passed through as `--encrypt`).
Bumble's virtual controller implements only LE encryption, so both peer scripts
emulate the BR/EDR `Set Connection Encryption` command and mirror the resulting
encryption change to the independent host. In this mode the BTstack peer
auto-accepts SSP; Bumble's own host already accepts it through its default
pairing delegate.

## Environment

- `BT_INTEROP_PYTHON` — Python interpreter with Bumble installed.
- `BT_INTEROP_PEER` — Python driver script (`bumble_peer.py`,
  `btstack_peer.py`, or `zephyr_peer.py`).
- `BT_INTEROP_BTSTACK_BINARY` — optional BTstack peer binary override.
- `BT_INTEROP_ZEPHYR_BINARY` — optional Zephyr `zephyr.exe` override.
- `BT_INTEROP_ZEPHYR_SOURCE_BINARY` / `BT_INTEROP_ZEPHYR_SINK_BINARY` —
  optional per-role Zephyr image overrides.
- `BTSTACK_LOGLEVEL` — Python/Bumble log level for the BTstack driver.
- `ZEPHYR_LOGLEVEL` — Zephyr app log level for the Zephyr driver.
- `BUMBLE_LOGLEVEL` — Python/Bumble log level for the Bumble driver.
