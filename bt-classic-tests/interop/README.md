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
- `acceptor`: wait for our sink to discover, configure, and start the stream.
  This is the reverse-direction test: our sink drives SDP and AVDTP while the
  BTstack source accepts. The fixed-width 16-bit AVDTP PSM in our SDP record is
  what makes BTstack's SDP client accept the record; there is currently no
  BTstack-initiated peer scenario in the suite.

`--role ertm` runs a raw L2CAP Enhanced Retransmission Mode server instead of
an A2DP profile. It registers a private PSM, accepts our outbound ERTM channel,
echoes every SDU it receives, and sends a deterministic SDU sequence of its
own. The ERTM tests use it because BTstack's A2DP media channel is basic-mode
L2CAP, so A2DP alone cannot exercise ERTM between the two stacks. The role
reports `sdus_sent`, `bytes_sent`, `sdus_received`, `bytes_received`, and
`valid` in its result file.

Known ERTM finding: BTstack tests bit 3 (`0x08`) of the L2CAP
extended-features mask for ERTM support, while the specification assigns ERTM
to bit 0 (`0x01`). `bt-classic-core` advertises both bits (plus FCS at bit 2)
and accepts the Extended Flow Specification option implied by bit 3, so
BTstack accepts our mandatory-ERTM channel.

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
- `BT_INTEROP_PEER` — Python driver script (`bumble_peer.py` or
  `btstack_peer.py`).
- `BT_INTEROP_BTSTACK_BINARY` — optional BTstack peer binary override.
- `BTSTACK_LOGLEVEL` — Python/Bumble log level for the BTstack driver.
- `BUMBLE_LOGLEVEL` — Python/Bumble log level for the Bumble driver.
