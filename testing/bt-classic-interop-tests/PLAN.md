# Interoperability test plan

This is the forward-looking plan for the live interoperability suite under
`testing/bt-classic-interop-tests`. The current coverage matrix, peer setup, and
peer quirks are in [`README.md`](README.md) and
[`doc/INTEROP.md`](../../doc/INTEROP.md). The repository roadmap is in
[`PLAN.md`](../../PLAN.md); this document covers only live interop tests.

## Ground rules

- Live peers are comparison targets, not alternative profile implementations.
  A test is only added when the peer implements the profile or protocol
  natively. Do not implement missing Bluetooth behavior in a peer driver or in
  the Rust harness to make a test pass.
- Controller, transport, and media-fixture shims are allowed. They exist only
  to make the virtual link usable: HCI command emulation, H4/PTY bridging, SCO
  routing, SDP records required by the peer application, and deterministic
  media sequences.
- Prefer a minimal upstream or configuration change in the peer over a local
  reimplementation.
- Every new test should run in one of the existing Bumble, BTstack, or Zephyr
  CI jobs. A test that needs a privileged or environment-specific peer belongs
  in an explicitly optional job.
- When a test lands, update the coverage matrix in [`README.md`](README.md) and
  [`doc/INTEROP.md`](../../doc/INTEROP.md), and record any new peer quirk in the
  peer's section of [`doc/INTEROP.md`](../../doc/INTEROP.md).
- Reference behavior is in [`doc/TESTING.md`](../../doc/TESTING.md) and
  [`doc/STATUS.md`](../../doc/STATUS.md).

## Already covered

The following are already exercised live. They are listed here so they are not
re-proposed as gaps, and they supersede older statements in
[`PLAN.md`](../../PLAN.md) and [`doc/STATUS.md`](../../doc/STATUS.md).

- A2DP and AVDTP across Bumble, BTstack, and Zephyr: streaming, lifecycle,
  suspend/resume/close, reconfigure, abort, direct connect,
  incompatible-endpoint discovery, RTP header knobs, and maximum media packet
  size. SetConfiguration rejection runs against all three; Reconfigure
  rejection runs against BTstack; raw AVDTP transactions run against BTstack
  and Zephyr.
- Zephyr A2DP source lifecycle, reconfigure/abort, encrypted variants, and the
  reverse SDP path where Zephyr pages us and discovers our sink.
- RFCOMM multiplexer and DLC roles against Bumble, BTstack, and Zephyr.
- HFP Hands-Free and Audio Gateway roles against all three peers on CVSD, and
  mSBC negotiation against all three. Bumble and BTstack also exchange CVSD and
  mSBC PCM; BTstack gates SCO payloads behind `--hfp-audio`.
- HSP against BTstack, including PCM over the raw SCO HCI path.
- SPP against BTstack.
- AVRCP control against Bumble, BTstack, and Zephyr; AVRCP browsing against
  BTstack and Zephyr; cover art against BTstack's client and Zephyr's target and
  controller.
- HID host and device roles against BTstack and Zephyr, including Zephyr's
  encrypted server paths.
- PBAP: BTstack's client against our PSE over L2CAP, and Zephyr's client and
  server in both directions over encrypted L2CAP ERTM and RFCOMM.
- MAP: Zephyr's MSE and MCE against our MAS client and server over L2CAP and
  RFCOMM, plus a live MNS event report from Zephyr's MSE to our MNS server.
- Raw L2CAP ERTM against BTstack, including retransmission, small peer MTU, and
  FCS negotiation.
- GAP remote name discovery against Bumble, including the device cache across a
  disconnect and a cancelled request followed by a successful retry.
- PAN/BNEP against BTstack in both directions: our PAN user connects to a
  BTstack NAP or GN, and our NAP or GN accepts a BTstack PAN user. The sessions
  cover the setup handshake, general and all three compressed headers, both
  filter directions, a larger frame, and teardown. ACL-MTU fragmentation stays
  in-process because the shared live host's L2CAP reassembly buffer is 672
  octets and the virtual controller does not fragment HCI ACL packets.

## Priority summary

| Priority | Workstream | Peer | Why it matters | Effort | Status |
|---|---|---|---|---|---|
| P1 | Live PAN/BNEP | BTstack | The only implemented profile with no live coverage | Medium | covered |
| P1 | HFP PCM, CVSD and mSBC | BTstack | HFP PCM was Bumble-only; mSBC was negotiation-only | Low to medium | covered |
| P2 | AVRCP control and browsing | Zephyr | Zephyr implements both but the suite only runs cover art | Medium | covered |
| P2 | PBAP and MAP over RFCOMM | Zephyr | Live OBEX/RFCOMM adapters were untested | Medium | covered |
| P2 | SSP variants and bonding/reconnect | BTstack, Bumble | Security is only Just Works and re-pairs every time | Low to medium | open |
| P3 | Multi-profile coexistence | BTstack, Zephyr | Only one combined live profile case exists | Medium to high | open |
| P3 | OBEX continuation | BTstack, Zephyr | Fixtures fit one packet; continuations are in-process only | Low to medium | open |
| P3 | HID feature coverage | BTstack, Zephyr | Only input and SET/GET report are exercised | Low | open |
| P3 | SDP composition | BTstack, Zephyr | Static `ServiceSet` composition is only implicitly tested | Low to medium | open |
| P3 | RFCOMM credits and multi-DLC | BTstack | One DLC and one payload shape are exercised | Medium | open |
| P3 | A2DP SBC configuration matrix | All | Most tests pin a single codec configuration | Low to medium | open |
| P3 | Negative and lifecycle interop | All | Peer-specific teardown and reconnect paths are thin | Low | open |
| P4 | Remote name discovery | Bumble | Easy GAP coverage; there was no live test | Low | covered |
| P4 | Optional BlueZ peer | BlueZ | Real-world host coverage, but privileged and optional | High | open |

## P1 — close the largest live gaps

### 1. PAN/BNEP against BTstack

**Status:** implemented. `our_panu_connects_to_a_btstack_nap`,
`our_panu_connects_to_a_btstack_gn`, `our_nap_accepts_a_btstack_panu`, and
`our_gn_accepts_a_btstack_panu` run in the BTstack suite. The peer roles are
`--role panu`, `--role nap`, and `--role gn`, with `--pan-destination nap|gn`
selecting the PANU destination.

**Goal:** Exercise NAP, GN, and PANU against an independent BNEP
implementation in both directions.

**Why:** `bt-classic-pan` implements the BNEP codec, both roles, the setup
handshake, filters, and compressed frames, but PAN has no live coverage.
BTstack implements BNEP and PAN natively through `src/classic/bnep.c` and
`src/classic/pan.c`, and the peer build already compiles every
`src/classic/*.c` source.

**Peer work:** Add `--role panu`, `--role nap`, and `--role gn` to
[`interop/btstack/btstack_peer.c`](interop/btstack/btstack_peer.c).

- Register the matching PAN SDP record with `pan_create_panu_sdp_record`,
  `pan_create_nap_sdp_record`, or `pan_create_gn_sdp_record`.
- Register the BNEP service with `bnep_register_service`, connect with
  `bnep_connect`, and exchange deterministic Ethernet frames with `bnep_send`
  and the BNEP packet handler.
- The TAP/`btstack_network` layer used by BTstack's `panu_demo` example is not
  required. BNEP itself is independent of the host network interface, so this
  adds no root or kernel-module requirement.
- Report role, frame counts, filter observations, and payload validity in the
  result file.

**Rust/harness work:** Drive the `bt-classic-pan` facade in the matching role.
Cover the setup handshake, bidirectional frame exchange, network-type and
multicast filter requests, compressed frames, and teardown.

**Acceptance criteria:**

- Our NAP or GN accepts a BTstack PANU and exchanges frames in both directions.
- Our PANU connects to a BTstack NAP or GN and exchanges frames in both
  directions.
- Filters are applied to outbound frames and compressed frames recover the
  addresses correctly.
- The peer reports the expected role and frame counts.

**Risks and quirks to document:** BTstack uses a 1691-octet BNEP MTU while the
virtual controller advertises 1021-octet ACL payloads. The shared live host
reassembles L2CAP SDUs into a 672-octet buffer, and the virtual controller does
not fragment HCI ACL packets, so the live PAN session uses 64-octet frames plus
one 640-octet payload and leaves ACL-MTU fragmentation to the in-process suite.
BTstack resolves compressed headers against the local and remote BD_ADDRs, as
Linux/BlueZ does; the facade learns them from `Event::Ready` and
`Event::Connected`. Document BTstack's per-UUID `bnep_register_service` and the
separate SDP record registration.

### 2. HFP PCM against BTstack

**Status:** implemented. `our_hands_free_connects_to_a_btstack_audio_gateway`,
`our_audio_gateway_accepts_a_btstack_hands_free`, and the two mSBC variants
exercise CVSD and mSBC SCO payloads against BTstack with `--hfp-audio`.

**Goal:** Exchange real CVSD and mSBC audio with BTstack instead of only
asserting the call and audio-link control plane.

**Why:** Bumble is the only peer that exchanges PCM today, and mSBC across every
peer is negotiation-only. BTstack already routes SCO payloads over HCI for HSP
(`ENABLE_SCO_OVER_HCI` in
[`interop/btstack/btstack_config.h`](interop/btstack/btstack_config.h)) and ships
an mSBC encoder, decoder, and H2 framing in `hfp_msbc.c` and `btstack_sbc`.

**Peer work:** Add an HFP SCO packet handler in `hfp_protocol_setup`, following
the existing HSP handler in
[`interop/btstack/btstack_peer.c`](interop/btstack/btstack_peer.c).

- For CVSD, exchange a deterministic PCM byte sequence in both directions.
- For mSBC, use `hfp_msbc_encode_audio_frame` and
  `hfp_msbc_read_from_stream` for transmit, and
  `btstack_sbc_decoder_init`/`btstack_sbc_decoder_process_data` with
  `SBC_MODE_mSBC` for receive.
- Gate the audio payload exchange behind a peer option, for example
  `--hfp-audio`, so the existing negotiation-only assertions remain available.
- Report PCM sample counts and a payload-valid flag.

**Rust/harness work:** Extend the HFP interop capabilities so BTstack declares
`audio_data: true`. Assert PCM ring statistics and decoded sample patterns for
both CVSD and mSBC. Keep the existing mSBC negotiation assertions.

**Acceptance criteria:**

- CVSD PCM flows in both directions against BTstack and matches the
  deterministic fixture.
- mSBC PCM flows in both directions, the H2 framing is accepted, and the
  decoded sample sequence matches the independent BTstack encoder.
- The existing HFP control-plane and negotiation tests still pass.

**Risks and quirks to document:** BTstack's in-band ring tone must stay
disabled, otherwise it opens a CVSD SCO link before answer and blocks mSBC.
Document the mSBC 16-bit PCM fixture and any BTstack H2 framing behavior.

## P2 — broaden existing peers

### 3. Zephyr AVRCP control and browsing

**Status:** implemented. `our_controller_drives_a_zephyr_avrcp_target` and
`our_target_serves_a_zephyr_avrcp_controller` run in the Zephyr suite. Zephyr's
`--role avrcp-target` and `--role avrcp-controller` now answer or drive the full
control plane and the browsing channel under `--scenario avrcp-session`. The
shared browsing sequence is `SetBrowsedPlayer` followed by
`GetTotalNumberOfItems` in both directions, matching the BTstack browsing
coverage.

**Goal:** Run the AVRCP control-plane and browsing tests against Zephyr, not
only cover art.

**Why:** Zephyr v4.5 implements AVRCP 1.6 and enables
`CONFIG_BT_AVRCP_BROWSING=y`, but
[`interop/zephyr/src/avrcp.c`](interop/zephyr/src/avrcp.c) only registers the
cover-art callbacks. The coverage matrix therefore reports no Zephyr control or
browsing support even though the stack provides it.

**Peer work:** Implement the `bt_avrcp_ct_cb` and `bt_avrcp_tg_cb` control
callbacks: unit and subunit information, capabilities, play status,
passthrough, absolute volume, registered notifications, element attributes, and
the browsing operations (`SetBrowsedPlayer`, `GetTotalNumberOfItems`,
`GetFolderItems`, `GetItemAttributes`, and `PlayItem`).

**Rust/harness work:** Instantiate the existing `support/avrcp.rs` control tests
with the Zephyr backend, and add browsing tests if Zephyr's browsing role
supports the same sequence. Keep the encrypted-link requirement for Zephyr's
AVRCP and BIP L2CAP servers.

**Acceptance criteria:**

- Our Controller drives Zephyr's Target and our Target serves Zephyr's
  Controller, including metadata, volume, and notifications.
- Browsing works in both directions where Zephyr exposes it.
- The existing Zephyr cover-art tests are unchanged.

**Risks and quirks to document:** Zephyr's callback signatures and required
response fields; AVRCP/BIP L2CAP security level; the browsing PSM and ERTM
requirements. Zephyr validates the UNIT_INFO and SUBUNIT_INFO commands
strictly: the unit subunit type and the five-octet operand block are required.
Its browsing channel MTU is `CONFIG_BT_AVRCP_BROWSING_L2CAP_MTU` (339) and it
rejects a peer that advertises a larger receive MTU, so the live harness pins
the browsing MTU to 339 in both directions. `bt_avrcp_disconnect` closes the
browsing channel before the control channel; call it directly instead of
disconnecting browsing separately.

### 4. PBAP and MAP over RFCOMM with Zephyr

**Status:** implemented. Zephyr runs PBAP and MAP over both bearers in both
directions, and Zephyr's MSE sends a live MNS event report to our MNS server.

**Goal:** Run live PBAP and MAP over RFCOMM against Zephyr, and add a live MAP
MNS notification test.

**Why:** `bt-classic-pbap` and `bt-classic-map` support both OBEX bearers, but
the live suite is L2CAP-only. Zephyr's PBAP PCE/PSE and MAP MCE/MSE expose
RFCOMM connect and register entry points, and the peer application already
builds SDP records with an RFCOMM channel. The RFCOMM OBEX adapter, bearer
selection, credit handling, and GOEP v1 framing are currently in-process only.
Zephyr also exposes MNS client and server APIs, while our live MAP coverage is
MAS-only.

**Peer work:** Add a `--transport l2cap|rfcomm` option to the Zephyr MAP and
PBAP roles.

- PBAP PSE: register `bt_pbap_pse_rfcomm_register` and accept the RFCOMM
  transport in `pse_rfcomm_connected`.
- PBAP PCE: discover the RFCOMM channel from the PSE record and call
  `bt_pbap_pce_rfcomm_connect`.
- MAP MSE: register `bt_map_mse_mas_rfcomm_register`.
- MAP MCE: discover the RFCOMM channel and call `bt_map_mce_mas_rfcomm_connect`.
- Add MNS registration and an event-report step for the MAP roles.

**Rust/harness work:** Parameterize the PBAP and MAP harnesses by bearer. Use
the RFCOMM-only server facades and the shared `RfcommSession` where the dual
server is not needed. Add a MAP MNS harness that registers for notifications
and verifies the event report.

**Acceptance criteria:**

- PBAP PCE and PSE complete the size, phonebook, folder, listing, and vCard
  sequence over RFCOMM in both directions.
- MAP MCE and MSE complete folder navigation, listings, message download and
  upload, status, notification registration, and inbox update over RFCOMM in
  both directions.
- A live MNS event report reaches our client.
- Bearer selection prefers the configured bearer and rejects the wrong one.

**Risks and quirks to document:** Zephyr's GOEP RFCOMM MTU and credit behavior;
the RFCOMM channel advertised in the SDP record; MAP's application-parameter
requirements; whether Zephyr's MNS server requires encryption.

### 5. SSP variants and bonding/reconnect

**Goal:** Exercise passkey entry, numeric comparison, and link-key reuse
against a live peer.

**Why:** The encrypted interop tests currently use Just Works and always pair
from scratch. `bt-classic-core` already exposes `SecurityPolicy::passkey`
(`PasskeyPolicy`), `SecurityPolicy::user_confirmation`
(`UserConfirmationPolicy`), `HostConfig::security.io_capability`,
`SecurityManager::store_link_key`, and `LinkKeyNotification`, but the live suite
does not drive them.

**Peer work:** Add peer options for IO capability and passkey behavior.

- BTstack exposes IO capability and SSP configuration through its GAP API.
- Bumble's controller already implements the SSP responder and link-key
  request/reply path.
- Report the pairing method, passkey display/entry path, and whether a link key
  was requested or generated.

**Rust/harness work:** Add a harness that captures `LinkKeyNotification`, stores
the key, disconnects, reconnects, seeds `SecurityManager::store_link_key`, and
verifies that encryption succeeds without a second pairing. Add variants for
numeric comparison, our passkey entry, peer passkey notification, and
authentication without encryption.

**Acceptance criteria:**

- Numeric comparison and passkey entry complete authentication.
- A wrong passkey or rejected confirmation fails cleanly and the link is
  disconnected or left unauthenticated.
- A stored link key is reused on reconnect and no new pairing event is
  reported.
- Authentication-only links work for profiles that do not require encryption.

**Risks and quirks to document:** Bumble does not implement legacy PIN pairing,
so keep legacy pairing out of scope. BTstack's peer-initiated encryption can
overlap an explicit Rust request; keep the existing `WouldBlock` retry.

## P3 — harden the edges

### 6. Multi-profile coexistence on one ACL link

**Goal:** Run several profiles simultaneously on one ACL link, not just
A2DP+HFP.

**Why:** The composed stack, shared RFCOMM multiplexer, owner-tagged event
routing, and aggregated deadlines are central design features, but live
coverage has only one combined case.

**Peer work:** Add specific combined roles, or a generic role list, to the
BTstack or Zephyr peer. Good candidates:

- Zephyr: A2DP sink or source, AVRCP, HFP, and PBAP on one link.
- BTstack: HFP, SPP, AVRCP, and HID on one link.

**Rust/harness work:** Use `ComposedStack` with the corresponding feature set,
interleave profile traffic, and verify that closing one profile does not
disturb the others or the shared RFCOMM session.

**Acceptance criteria:**

- Every component profile completes its normal sequence on the shared link.
- Closing one profile leaves the others operational.
- Final teardown releases every L2CAP channel, DLC, and SCO link.

**Risks and quirks to document:** PBAP and MAP share the OBEX L2CAP PSM, so a
single composed server selects one of them; MAP MNS has its own PSM. Encryption
requirements differ per profile, so secure the link before starting profiles
that need it.

### 7. OBEX continuation

**Goal:** Exercise multi-packet OBEX request and response bodies against a live
peer.

**Why:** The current PBAP fixtures are small enough to fit one packet, and the
documentation notes that a real PSE streams larger listings with continuation.
Our PBAP and MAP client and server continuation paths are only covered
in-process.

**Peer work:** Add a large PBAP phonebook or vCard listing, or a large MAP
message body, that exceeds the negotiated OBEX maximum packet length. Report
the number of `Continue` and `EndBody` packets observed.

**Rust/harness work:** Verify both directions reassemble the full body, reject
truncated sequences, and handle an ABORT mid-transfer.

**Acceptance criteria:**

- Multi-packet transfers complete with byte-identical content.
- The receiver rejects a missing final packet or a bad continuation sequence.
- ABORT tears the transfer down without corrupting the next request.

**Risks and quirks to document:** BTstack advertises a small OBEX maximum
packet length on the L2CAP bearer; use it to force continuations naturally.
Zephyr's GOEP v2 SRM behavior interacts with continuation.

### 8. HID feature coverage

**Goal:** Cover HIDP transactions beyond input reports and SET/GET_REPORT.

**Why:** Both BTstack and Zephyr expose protocol, output-report, feature-report,
and virtual-cable-unplug APIs, and our facade implements them, but the live
suite only exercises the report path.

**Peer work:** Add a scenario that performs SET_PROTOCOL and GET_PROTOCOL,
SET_IDLE and GET_IDLE where the peer supports it, sends an output report,
reads or writes a feature report, and triggers a virtual cable unplug.

**Rust/harness work:** Assert protocol and idle state changes, handshake
results, report delivery to the application, and teardown after unplug.

**Acceptance criteria:**

- Protocol and idle changes are observed on both sides.
- Output and feature reports are delivered with the expected report IDs.
- A virtual cable unplug closes both HID channels and is reported to the
  application.

**Risks and quirks to document:** Zephyr may not expose GET_IDLE; skip it there
rather than emulating it. BTstack's input report can arrive before our SDP
discovery, so keep the pre-discovery drop behavior.

### 9. SDP composition

**Goal:** Have a peer enumerate the composed service registry and exercise
attribute ranges and continuation.

**Why:** `ServiceSet`, `Service`, and `sdp_services!` are central to the static
registry design, but live tests only query one service at a time.

**Peer work:** Add a peer SDP client mode that searches the public browse group
or a set of UUIDs and requests selected attribute ranges. Reuse the existing SDP
client APIs where possible; if a peer's high-level API cannot express a search,
use the raw SDP transaction harness rather than adding a new profile.

**Rust/harness work:** Compose several services with `sdp_services!`, verify
that each record is returned, and force a continuation split with a large
attribute such as a HID report descriptor.

**Acceptance criteria:**

- Every composed service is discoverable by the peer.
- Attribute-range requests return only the requested attributes.
- A large record is split at attribute boundaries and reassembled correctly.
- Record handles match the profile ranges.

**Risks and quirks to document:** Zephyr's 64-byte SDP client MTU and 200-byte
SDP server data MTU; BTstack's expectation that the AVDTP PSM is encoded as a
16-bit integer.

### 10. RFCOMM credits and multi-DLC

**Goal:** Exercise credit-based flow control and DLCI multiplexing against an
independent RFCOMM implementation.

**Why:** Live RFCOMM tests use one DLC, a fixed 512-byte payload, and the
default credit window. Credit starvation, credit replenishment, and two
simultaneous DLCs are only covered in-process.

**Peer work:** Add `--credits N` to the BTstack RFCOMM roles and a mode that
opens or accepts two server channels. Report credit grants, partial writes, and
per-DLC byte counts.

**Rust/harness work:** Send more data than the initial credit window, verify
`WriteReady`/partial-write behavior, and run two DLCs concurrently. Where the
peer exposes them, exercise FCON/FCOFF, RPN, RLS, and MSC.

**Acceptance criteria:**

- No bytes are lost or duplicated when credits run out.
- Both DLCs make progress independently.
- Credit grants are applied to the correct DLC.
- Control commands are acknowledged and reported by the peer.

**Risks and quirks to document:** BTstack's initial-credit API and its
per-packet parsing assumptions. Keep payloads within the peer's MTU.

### 11. A2DP SBC configuration matrix

**Goal:** Vary SBC negotiation across sampling frequency, channel mode,
subbands, blocks, and bitpool instead of pinning one configuration.

**Why:** The suite mostly uses one configuration per peer, plus a Bumble
narrowband case. A configuration matrix catches negotiation and codec
assumptions that a single fixture cannot.

**Peer work:** Expose the peer's supported SBC configurations where its API
allows it. Keep the matrix within each peer's advertised capabilities.

**Rust/harness work:** Parameterize the source and sink configurations and
assert that negotiation selects a supported configuration and that media
decodes with the expected sample count and channel count.

**Acceptance criteria:**

- Each supported configuration negotiates and streams.
- Unsupported configurations are rejected rather than silently accepted.
- Delay reporting and RTP header behavior remain correct across the matrix.

**Risks and quirks to document:** Zephyr's encoder bitpool choice at 229 kbps;
BTstack's Delay Reporting capability ordering; Bumble's narrowband sink.

### 12. Negative and lifecycle interop

**Goal:** Cover peer-initiated teardown, rejection, and reconnect.

**Why:** Live peer teardown differs from the in-process fake controller. A peer
that exits while data is queued reports `ECONNRESET`, and profile state after a
reconnect is not exercised live.

**Peer work:** Add scenarios where the peer disconnects during A2DP streaming,
an OBEX transfer, an RFCOMM exchange, or an HFP call, or rejects a profile
connection. Add a reconnect step after a clean disconnect.

**Rust/harness work:** Assert clean teardown, no leaked channels or handles,
and that a second connection can start the same profile successfully.

**Acceptance criteria:**

- Every profile reports a disconnect and returns to an idle state.
- No L2CAP channel, RFCOMM DLC, or SCO link remains after teardown.
- Reconnect and profile restart succeed without reinitializing the host.

**Risks and quirks to document:** The harness treats a hard transport reset as
a closed link. Keep the distinction between a peer process exit and an HCI
`Disconnection Complete` event explicit in the test.

## P4 — optional coverage

### 13. Remote name discovery

**Status:** implemented. Bumble's controller answers `LMP_NAME_REQ` from the
peer's configured local name; the tests cover the event, the device cache
across a disconnect, and a cancelled request followed by a successful retry.

**Goal:** Exercise `Host::remote_name` against a live peer.

**Why:** `bt-classic-core` implements remote name requests and the device
cache, and Bumble's controller implements the LMP name responder, but there is
no live test.

**Peer work:** Add `Write Local Name` handling to the classic controller shim so
the peer host's configured name is what the controller returns. This is a
controller shim, not profile logic.

**Rust/harness work:** Page or connect to the peer, call `Host::remote_name`,
and assert the `RemoteName` event and cached name.

**Acceptance criteria:**

- The requested name matches the peer host's local name.
- A failed or cancelled request reports the expected event.
- The device cache retains the name across a disconnect.

**Risks and quirks to document:** Bumble's controller currently does not track
`Write Local Name`; add that before asserting a specific name.

### 14. Optional BlueZ peer

**Goal:** Add real-world Linux host coverage as an optional job.

**Why:** BlueZ is the reference host on Linux, but it is not part of the
default peer set.

**Feasibility:** Bumble exposes a `vhci` transport, so a BlueZ host can run over
the virtual controller. This requires `/dev/vhci` and `CAP_NET_ADMIN`, and an
A2DP media endpoint (PipeWire, PulseAudio, or bluez-alsa) to move actual audio.
Run it as a separate, non-blocking job or a self-hosted job.

**Scope recommendation:** Start with SDP, RFCOMM, SPP, AVRCP control, and HID
where BlueZ is headless. Leave A2DP media out until a stable media endpoint
setup exists.

**Acceptance criteria:**

- The optional job documents its kernel, privilege, and media dependencies.
- At least one profile completes in both directions.
- The job does not block the default pull-request workflow.

**Risks and quirks to document:** `/dev/vhci` availability on hosted runners,
privilege requirements, BlueZ daemon configuration, and media endpoint setup.

## Deliberately not planned

- **Broad hermetic transcript replay.** The two-stack fake-controller suite
  already provides deterministic bidirectional replay, and the golden-vector
  corpus covers wire formats. Replaying a captured one-sided HCI trace would
  need address, key, and clock sanitization and would check only one direction.
  Keep captured traces as targeted bug reproducers, not as a second coverage
  suite.
- **AVDTP/SBC/RTP fuzzing in the interop suite.** Fuzzing is conformance and
  hardening work; it belongs in the repository-wide M9 parser work, not the live
  peer suite.
- **Inquiry and EIR through a controller shim.** Bumble's virtual controller
  does not implement the inquiry procedure. Emulating it would mostly test the
  shim, not an independent host. Remote name discovery is the useful GAP test.
- **Reimplementing a missing profile or protocol in a peer driver.** If a peer
  lacks a feature, record the gap in the coverage matrix and skip the test.
- **PAN through a kernel TAP interface.** Use BTstack's native BNEP API instead
  of requiring root and a host network interface.

## Sequencing and exit criteria

1. Land the low-risk P1 work first: HFP CVSD PCM, then mSBC PCM, then PAN/BNEP.
2. Add the P2 breadth work: Zephyr AVRCP control and browsing, PBAP and MAP over
   RFCOMM (including MNS), and SSP variants with bonding/reconnect.
3. Work through P3 in any order, updating the coverage matrix after each test.
4. Keep P4 optional and non-blocking.

The interop plan is complete for a release when:

- every P1 and P2 workstream has live coverage in both directions, or a
  documented peer limitation explains why one direction is absent;
- every P3 workstream is either covered or explicitly deferred with a rationale
  in this document;
- the coverage matrix in [`README.md`](README.md) and
  [`doc/INTEROP.md`](../../doc/INTEROP.md) matches the generated tests;
- the CI peer jobs are green.
