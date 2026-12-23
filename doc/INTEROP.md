# Live interoperability

Live interoperability tests are `#[ignore]`d and live in
`testing/bt-classic-interop-tests`. They exercise the Rust stack against
independent BR/EDR implementations over a virtual HCI link.

The peer setup, install/build scripts, and exact invocations are in
[`testing/bt-classic-interop-tests/README.md`](../testing/bt-classic-interop-tests/README.md).
The peer drivers are in `testing/bt-classic-interop-tests/interop/`. The
forward-looking interop test plan is in
[`testing/bt-classic-interop-tests/PLAN.md`](../testing/bt-classic-interop-tests/PLAN.md).

Peers are comparison targets, not alternative profile implementations. Do not
add a missing Bluetooth profile or protocol feature to a peer driver or to the
Rust harness; skip that peer's test and document the gap instead. Controller,
transport, and media-fixture shims are allowed only to make the virtual link
usable.

## Leniency against buggy peers

The stack deliberately tolerates harmless peer and controller nonconformance
where the fixed-size parsers and state machines remain safe. Receivers ignore
reserved/RFA bits where the specification requires it, skip malformed or
truncated optional records, preserve reserved/unknown values for inspection, and
tolerate missing optional fields; outbound encoders and local configuration stay
strict. Examples include AVDTP ignoring RFA bits and tolerating duplicate/empty
capability lists and empty Discover responses, EIR skipping truncated/unknown
records and short manufacturer data, HCI preserving reserved handles/flags and
status values for inspection while rejecting them on transmit, and SDP treating
a missing/malformed A2DP profile version as unknown.

This is not a license to accept unbounded input or corrupt state: real outgoing
wire bugs, dropped data/events, missing responses, and unvalidated local
configuration remain defects. See [Decisions](DECISIONS.md) D20 and the
conformance audit reports for per-finding dispositions.

## Peer coverage

| Peer | A2DP | RFCOMM | SPP | HFP | HSP | AVRCP | AVRCP browsing | Cover art | HID | PBAP | MAP | PAN |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Bumble | yes | yes | no | yes | no | yes | no | no | no | no | no | no |
| BTstack | yes | yes | yes | yes | yes | yes | yes (ERTM) | yes (client) | yes | yes (client, L2CAP) | no | yes (both directions, NAP/GN/PANU) |
| Zephyr | yes | yes | no | yes | no | yes | yes (ERTM) | yes (both roles) | yes (both roles) | yes (both roles, L2CAP + RFCOMM) | yes (both roles, L2CAP + RFCOMM; live MNS) | no |
| BlueZ | optional | — | — | — | — | — | — | — | — | — | — | — |

Bumble has no BIP/OBEX implementation, so it does not run cover-art tests.
BTstack has a cover-art client but no BIP Image Pull responder. Zephyr has both
cover-art roles. BTstack is the only peer with native HSP and SPP
implementations. Zephyr v4.5 implements both HID roles and both PBAP roles
behind `CONFIG_BT_HID_*` and `CONFIG_BT_PBAP_*`: its HID host/device and PBAP
PCE/PSE drive the matching Rust facades, and the BTstack HID host/device and
PBAP client cover the same profiles on an unencrypted link. Zephyr v4.5 also
implements both MAP roles: its MSE MAS
server serves our MAS client, and its MCE MAS client drives our MAS server over
the L2CAP and RFCOMM bearers. Both live directions cover folder navigation,
folder and message listings, bMessage download/upload, message status,
notification registration, inbox update, and teardown. Zephyr's MSE also sends
an MNS event report to our MNS server over RFCOMM, so the notification path has
live coverage in one direction. Bumble and BTstack have no MAP implementation,
so they do not run the MAP scenarios. The in-process suite additionally covers
both MAS bearers, both roles, and the reverse MNS direction. The BTstack PBAP
client discovers our PSE record, opens OBEX over L2CAP in ERTM, and pulls the
phonebook size, a phonebook, a vCard listing, and a vCard. BTstack has no PBAP
server, so our client's live PSE path is exercised against Zephyr instead; the
in-process two-stack suite also covers it. The live BTstack PBAP path is
L2CAP only; Zephyr runs PBAP over both L2CAP and RFCOMM in both directions.
Bumble and Zephyr expose RFCOMM but no SPP profile, so their suites use the
shared RFCOMM scenarios instead. Bumble's controller covers `Host::remote_name`
and the device cache for GAP. BTstack implements BNEP and PAN natively, so our
PAN user connects to a BTstack NAP or GN and our NAP or GN accepts a BTstack
PAN user. Both directions exchange general, source-only, destination-only, and
fully compressed frames, exercise both filter directions, and tear the link
down. BTstack's `bnep_*` API is driven directly over the virtual controller,
without the TAP interface used by its `panu_demo`. No other pinned peer exposes
a native PAN role. ACL-MTU fragmentation remains in-process because the shared
live host reassembles L2CAP SDUs into a 672-octet buffer and the virtual
controller does not fragment HCI ACL packets. The in-process two-stack suite
covers PAN discovery, roles, the setup handshake, frame exchange, filters, and
compressed frames.

The live suite also covers a combined A2DP-to-HFP profile switch in both
directions on one ACL link:

- `a2dp-hf` / `a2dp-ag`: our side or the peer is the Audio Gateway; the A2DP
  source suspends its stream, the HFP SLC opens, PCM flows where the peer
  supports it, and A2DP resumes on the same link.
- `a2dp-source-ag`: the full reverse. The peer is the A2DP source and Audio
  Gateway; our side listens as an A2DP sink and opens the SLC as a Hands-Free
  unit. Resume happens only after our Hands-Free unit closes the SLC.

## Running

CI runs the pinned Bumble, BTstack, and Zephyr suites in dedicated jobs on
pushes and pull requests; see [Testing](TESTING.md) for the setup and caching.

Locally, the Zephyr peer needs its own west workspace, venv, and build:

```sh
testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh
BT_INTEROP_PYTHON="$PWD/testing/bt-classic-interop-tests/interop/.interop-venv/bin/python" \
BT_INTEROP_PEER="$PWD/testing/bt-classic-interop-tests/interop/zephyr_peer.py" \
    cargo test -p bt-classic-interop-tests --test interop_zephyr -- --ignored
```

The Zephyr peer application, its configuration, and its pinned revision are
documented in
[`interop/zephyr/README.md`](../testing/bt-classic-interop-tests/interop/zephyr/README.md).
The build script creates a shallow west workspace and checks out only the
projects the `native_sim` peer needs (`libsbc`, `mbedtls`, and `tf-psa-crypto`);
cloning the full manifest adds several gigabytes for vendor HALs the peer never
builds.

The Bumble and BTstack invocations are in the interop README. The harness
isolates every peer, so local runs should omit `--test-threads=1` by default to
iterate faster. CI runs the suites serially for stability. Rerun a failing
local suite or test with `--test-threads=1` only when the failure looks timing-
or pacing-related, to rule out CPU contention.

## Harness behavior

- **Interop transport variability:** `--acl-mtu` limits the ACL payload both
  controllers advertise, so the hosts fragment naturally and credit accounting
  stays valid. Do not split outbound fragments inside the harness: `poll_acl`
  consumes one controller credit per returned fragment, and writing several H4
  packets for one return desynchronizes `NumberOfCompletedPackets`. Inbound
  splitting is safe if it is ever needed.
- The scheduled drop/duplicate/corruption/disconnect faults and the raw
  `inject_incoming_acl`/`inject_hci_event` helpers remain in
  `support/interop.rs` for ad-hoc peer checks, but the full fault matrix is
  asserted in-process in `testing/bt-classic-tests`
  (`stack_ertm_reliability.rs`, `stack_a2dp.rs`, and `stack_rfcomm.rs`). The
  live suite keeps only the cross-implementation canaries: ERTM
  loss/retransmission, peer MTU/FCS configuration, and the Bumble-only small
  peer L2CAP MTU.
- A hard transport disconnect is not an HCI event, so a sans-IO stack keeps its
  last state; link loss is covered in-process with a real `Disconnection
  Complete` event.
- **Peer shutdown errors:** a peer that exits while data is queued makes the
  Unix socket report `ECONNRESET` instead of EOF. `HciLink::service` treats
  reset/aborted/broken transports as a closed link, so lifecycle drains end
  cleanly.
- **Managed security needs an idle pass:** `HciLink::service` drives
  `SecurityManager` before the read loop. Running it only after a successful
  read stalls encrypted tests on a quiet link, because a 2 ms socket timeout
  exits the loop before the Authentication Requested / Set Connection
  Encryption commands are queued.

## Peer quirks

### Zephyr

- **Zephyr security:** Zephyr's AVDTP L2CAP server requires `BT_SECURITY_L2`,
  so every Zephyr A2DP test authenticates and encrypts before A2DP. Start the
  peer with `Peer::spawn_encrypted` and answer SSP on the Rust side.
- **Zephyr SDP:** Zephyr's SDP client uses a 64-byte L2CAP receive MTU. The SDP
  server must split a Service Search Attribute response across continuation
  chunks at attribute boundaries and advertise the total outer sequence length
  in the first chunk. Whole-record responses remain the default when a record
  fits. Do not require Zephyr to skip SDP.
- **Zephyr Reconfigure teardown:** Zephyr's host crashes if the AVDTP signaling
  channel is disconnected while a stream is still Open. The Reconfigure
  rejection test is therefore BTstack-only; keep the SetConfiguration
  rejection coverage against Zephyr.
- **Zephyr RTP telemetry:** Zephyr's A2DP `recv` callback strips the RTP header.
  The peer app briefly pushes it back from the net_buf headroom to report the
  payload type, SSRC, and packet size. Re-check that assumption when moving the
  Zephyr pin.
- **Zephyr AVRCP control:** Zephyr's AVCTP control and browsing servers require
  `BT_SECURITY_L2`, and its browsing channel uses ERTM with
  `CONFIG_BT_AVRCP_BROWSING_L2CAP_MTU` (339). It rejects a peer that advertises
  a larger receive MTU, so the live harness pins the browsing MTU to 339 in both
  directions. Zephyr also validates UNIT_INFO and SUBUNIT_INFO strictly: the
  command must use the unit subunit type with the subunit id ignored and carry
  the five-octet operand block. Call `bt_avrcp_disconnect` to close a browsing
  session; it tears down browsing before control, while a separate browsing
  disconnect leaves the control-channel path returning `-EALREADY`.
- **Zephyr cover art:** BIP selects GOEP, which opens the OBEX channel in ERTM,
  and Zephyr's AVRCP and BIP L2CAP servers require `BT_SECURITY_L2`. Its host
  also needs `CONFIG_BT_L2CAP_FCS` to accept our FCS option. Queue each
  follow-up BIP `GET` from a work item: Zephyr's BIP client clears its response
  callback only after the response handler returns, so sending from inside the
  handler fails with `Previous operation is not completed`.
- **Zephyr HFP AG:** its `connected` callback runs before
  `notify_ongoing_calls`, which resets the internal call-setup indicator. The
  test peer defers `bt_hfp_ag_remote_incoming` to a work item and disables
  in-band ringing so the call and SCO setup stay deterministic.
- **Zephyr 64-bit native_sim:** the pinned Zephyr v4.5.0 includes the two
  upstream fixes the harness previously carried as patches: `br_sig_pool` sizes
  its net_buf user data from `CONFIG_BT_CONN_TX_USER_DATA_SIZE`, and the userchan
  read frame is sized from `BT_BUF_RX_SIZE`. Re-check harness workarounds when
  moving the pin.
- **Zephyr console parsing:** the app emits `READY`/`EVENT`/`RESULT`/`ERROR`
  lines. Keep those prefixes stable; `zephyr_peer.py` turns them into the
  standard result file and tolerates unrelated log output.
- **Zephyr child lifetime:** `zephyr.exe` runs as a child of `zephyr_peer.py`.
  Keep the `die_with_parent` pre-exec hook: the Rust harness may kill the
  supervisor without unwinding, and an orphaned `native_sim` process spins at
  full CPU on the abandoned H4 socket.

### Bumble

- **Bumble small L2CAP MTU:** the RFCOMM harness keeps a Bumble-only canary for
  a peer with a small L2CAP receive MTU.
- **HSP interop controller buffers:** Bumble reports zero synchronous buffers
  by default, which makes the core believe it can never submit an SCO packet.
  The shared `ClassicController` therefore advertises 60-byte buffers and
  handles both legacy SCO and enhanced eSCO setup/accept commands.

### BTstack

- **BTstack encryption after authentication:** BTstack sends its own
  `Set Connection Encryption` as soon as authentication completes. An explicit
  Rust `encrypt` call can therefore overlap a peer-initiated procedure and
  return `WouldBlock`. `SecurityManager` retries `WouldBlock`.
- **BTstack browsing:** BTstack's browsing service requires ERTM and an
  authenticated/encrypted link (it registers the PSM at security level 2). Set
  `AvrcpConfig::browsing_params` to
  `L2capChannelParams::enhanced_retransmission` and secure the ACL link before
  starting AVRCP. Keep the PSM policy's accepted modes in sync.
- **BTstack A2DP Delay Reporting:** BTstack selects the stream configuration as
  soon as it parses the Media Codec capability and records Delay Reporting only
  when that capability is parsed later. Advertise Delay Reporting before the
  Media Codec category (as `encode_sbc_capabilities` does); otherwise BTstack's
  `SetConfiguration` omits it and `report_delay` fails with
  `DelayNotNegotiated`.
- **BTstack HSP PCM:** the BTstack peer defines `ENABLE_SCO_OVER_HCI` and
  registers `hci_register_sco_packet_handler`, then fills SCO packets with
  `hci_send_sco_packet_buffer`. HSP sets up a legacy SCO link without an L2CAP
  security gate, so BTstack does not query remote features automatically; call
  `hci_remote_features_query` on ACL connection complete or
  `hci_get_sco_packet_length_for_connection` returns 3 (zero payload).
- **BTstack HID:** BTstack's HID device uses Report ID 1 and its host is
  driven via `HID_SUBEVENT_*`. BTstack restores
  `HID_HOST_CONNECTION_ESTABLISHED` only after the SET_REPORT_RESPONSE callback
  returns, so issue the follow-up GET_REPORT from a short timer rather than
  from inside that event. The BTstack HID device also sends an input report
  immediately on channel open, before SDP discovery, which is why the host
  drops pre-discovery data.
- **Zephyr HID and PBAP:** Zephyr's HID L2CAP servers and GOEP transport require
  `BT_SECURITY_L2`, so both profiles start the peer with `--encrypt` and secure
  the link before the channels open. Zephyr's SDP server has a 200-byte data
  MTU; the HID device record must stay small because the Rust host requests the
  whole optional HID attribute range. GOEP v2 requires SRM on GET requests and
  on successful responses, so the PBAP peer adds SRM and our PCE negotiates it.
- **BTstack SPP:** BTstack exposes an SPP server record helper and a generic SDP
  RFCOMM-channel query rather than a dedicated SPP client API. The peer
  publishes `spp_create_sdp_record` in the server role; in the client role it
  queries `BLUETOOTH_SERVICE_CLASS_SERIAL_PORT` and then calls
  `rfcomm_create_channel_with_initial_credits` on the reported channel.
- **BTstack PAN/BNEP:** BTstack's `bnep_register_service` registers the L2CAP
  PSM and one role service per UUID; the role's SDP record must be registered
  separately with `pan_create_*_sdp_record`. `bnep_init` copies the current GAP
  security level when the BNEP service is registered, so the peer keeps the
  harness-wide `LEVEL_0`; a production NAP would normally require encryption.
  A PAN user connects directly with `bnep_connect` (no SDP). BTstack resolves
  compressed headers against the local and remote BD_ADDRs (as Linux/BlueZ
  does): an omitted destination is the local BD_ADDR and an omitted source is
  the remote BD_ADDR, not an address remembered from the previous frame. The
  Rust facade therefore forwards `Event::Ready` and `Event::Connected`; the PAN
  regression test pins that behavior. `bnep_send` caps a frame at
  `l2cap_max_mtu()` (`HCI_ACL_PAYLOAD_SIZE - 4`) and the virtual controller does
  not fragment host ACL packets, so the live PAN frame sizes stay within the
  shared host's 672-octet L2CAP receive buffer; ACL-MTU fragmentation remains an
  in-process test. BTstack emits `BNEP_EVENT_CHANNEL_CLOSED` before calling
  `l2cap_disconnect`, so the peer waits briefly before exiting to let the
  teardown response reach the Rust side.
- **Zephyr MAP transport:** Zephyr's GOEP L2CAP server requires an encrypted
  link and Enhanced Retransmission Mode. The harness starts the peer with
  `--encrypt`, secures Rust-initiated links, and configures the MAP L2CAP
  channels for ERTM. Zephyr also requires the `Name` header on message-listing
  and message GET requests (an empty name is valid), the `Attachment` and
  `Charset` parameters for message GET, the `Charset` parameter for message
  push, and SRM on L2CAP GET requests.
- **BTstack PBAP MOPL:** BTstack's PBAP client opens OBEX over L2CAP in ERTM and
  advertises an OBEX maximum packet length equal to the negotiated bearer MTU,
  which is small in this harness (220 octets in the current run). Keep the
  interop listing fixture under that limit; a real PSE must stream larger
  listings as continuations instead of forcing one response. BTstack also
  returns to the root and sends one SETPATH per folder element, so a
  `telecom/pb` walk produces five requests.
- **HFP mSBC interop:** live peers need an explicit wideband mode
  (`PeerOptions::wideband`, passed as `--wideband`). BTstack needs
  `ENABLE_HFP_WIDE_BAND_SPEECH` and a clean rebuild when
  `btstack/btstack_config.h` changes; its peer disables the in-band ring tone
  because BTstack otherwise opens a CVSD SCO link before the call is answered.
  Zephyr needs `CONFIG_BT_HFP_*_CODEC_NEG`/`_CODEC_MSBC`, an AG `.codec`
  callback, and HFP 1.6 or newer in the SDP record so its HF keeps the
  wideband features. BTstack and Zephyr use the legacy setup command for
  transparent-codec links; `peer_common.py` maps a transparent voice setting
  onto an LMP eSCO request.
- **BTstack HFP PCM:** `--hfp-audio` makes the peer exchange SCO payloads. CVSD
  uses the HSP byte sequence; mSBC uses BTstack's native encoder/decoder and the
  shared 960-sample `i16` fixture `((i % 32) - 16) * 1000`. Bumble's controller
  reports zero eSCO packet lengths, so the peer falls back to a 60-byte payload
  and issues `Write Synchronous Flow Control Enable` itself before sending.
- **Zephyr RFCOMM OBEX:** Zephyr's GOEP RFCOMM DLC refuses an N1 below 255 and
  requires `BT_SECURITY_L2`, so the PBAP/MAP RFCOMM tests negotiate a 667-octet
  frame and secure the link. Zephyr's client reads the RFCOMM channel from the
  primary or additional protocol descriptor list. Its internal PBAP PSE record
  keeps a zero GOEP L2CAP PSM in RFCOMM-only mode, which our
  `BearerPreference::RfcommOnly` ignores; the MAP peer omits the PSM from its
  RFCOMM-only record. The live MNS direction is Zephyr MSE to our MNS RFCOMM
  server.
- **Bumble remote name:** Bumble's controller tracks `Write Local Name` and
  answers `LMP_NAME_REQ` from `Device.name`. The harness adds a configurable
  response delay and acknowledges `Remote Name Request Cancel`, which Bumble
  has no packet class for; this keeps the cancellation test deterministic.
- **HFP interop PCM:** Bumble and BTstack exchange PCM. Zephyr asserts the SLC,
  call, and audio-link control plane in this harness.
