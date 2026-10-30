# AGENTS.md

Working notes for future agents on `bt-classic-rs`.

## What this repository is

A Cargo workspace implementing a `no_std`, allocation-free-by-default, sans-IO
Bluetooth Classic (BR/EDR) host stack, plus profile crates.

Library crates:

- `bt-classic-core` — HCI, GAP, L2CAP (basic + ERTM), and SDP.
- `bt-classic-sbc` — fixed-point SBC codec, AVDTP SBC capability negotiation,
  and mSBC wideband speech (H2 framing, sequence tracking, concealment).
- `bt-classic-a2dp` — AVDTP, RTP, Audio Source/Sink SDP records, and the
  `A2dpSource`/`A2dpSink` facades.
- `bt-classic-rfcomm` — TS 07.10 frame and MCC coding, the multiplexer and DLC
  state machines, credit-based flow control, timers, and RFCOMM SDP helpers.
- `bt-classic-hfp` — HSP 1.2 and HFP Hands-Free unit/Audio Gateway facades,
  bounded AT engines, the SLC state machine, CVSD and mSBC codec negotiation,
  HSP/HFP SDP records, and PCM rings over SCO/eSCO audio.
- `bt-classic-avrcp` — AVCTP framing and transactions, the AV/C codec, AVRCP
  control and browsing PDUs through 1.5, `AvrcpController`/`AvrcpTarget`
  facades, and AVRCP SDP records.
- `bt-classic-obex` — OBEX/GOEP sessions, header and packet codecs, SRM/SRMP,
  BIP Image Pull client/server helpers, image-properties parsing, and BIP
  Imaging Responder SDP records.
- `bt-classic-hid` — HIDP host/device facades over the control and interrupt
  L2CAP channels, the HIDP message codec, boot and report protocols, report
  and control transactions, a bounded report-descriptor walker, and HID Device
  SDP records.
- `bt-classic-embassy` — async and blocking `bt-hci` adapters: the
  `ControllerToHostPacket`/`PacketToController` translation layer, the async
  `Runner` with `select` on controller input and core/profile deadlines, and the
  non-blocking `BlockingRunner`.

Example crate (not published):

- `examples-embassy` — A combined `audio_source` example serving A2DP/AVRCP and
  an HFP/HSP Audio Gateway over `bt-hci-linux`, with its own profile glue. It
  must not depend on the test harness in `testing/`.

Test-only crates:

- `bt-classic-tests` — simulated integration tests, the transport-independent
  harness support library shared with the live suite, fake HCI controller, and
  golden-vector harness support.
- `bt-classic-interop-tests` — live Bumble/BTstack/Zephyr interoperability
  tests, peer drivers, and harness support. It depends on the `bt-classic-tests`
  support library for action application and core-event normalization.
- `bt-classic-test-vectors` — embedded JSONL golden-vector corpus.

Read `PLAN.md` for the architecture and roadmap. This file is the quick
orientation and working-rule sheet.

## Non-negotiable invariants

- Library crates are `#![no_std]`, deny `unsafe_code`, and do not allocate by
  default. The opt-in `alloc` feature swaps `bt_classic_core::collections` to
  heap-backed `alloc` containers; the default build allocates nothing.
- The stack is sans-IO: no I/O, no blocking, no clock reads, no async, no
  callbacks into application code.
- The caller supplies `Instant`; deadines are wrap-safe.
- Every queue, table, buffer, and parser has a compile-time bound.
- Untrusted input must never panic.
- Secret material (`LinkKey`, `PinCode`, OOB data, passkeys) stays redacted in
  `Debug`/`defmt`.
- Profile crates depend on `bt-classic-core`; the core never depends on a
  profile.
- Actions returned by `poll_*` must be delivered before polling again.
- Do not add milestone labels (`M1`, `M7.2`, etc.) to source comments or test
  headers. Describe the behavior instead. Milestone numbers belong in
  `PLAN.md`, not in code or tests.
- Interop peers are comparison targets, not alternative profile
  implementations. Do not add a missing Bluetooth profile or protocol feature
  to a peer driver or to the Rust harness; skip that peer's test instead and
  document the gap in the peer's module documentation and the interop coverage
  matrix. Controller, transport, and media-fixture shims are allowed only to
  make the virtual link usable. If a peer needs an existing behavior exposed,
  prefer a minimal upstream or configuration change over reimplementing the
  profile.

## Current state

Implemented:

- HCI command encoding and event parsing for the BR/EDR subset used by GAP,
  L2CAP, SDP, and A2DP.
- Initialization, command scheduling/correlation/timeouts, ACL credits, and
  bounded event queues.
- GAP discovery, names, ACL connections, link information, roles, SSP/legacy
  pairing, authentication, and encryption.
- Per-link link supervision timeouts (`Write Link Supervision Timeout`)
  through `StackConfig::link_supervision_timeout` for every new ACL link and
  `Stack::set_link_supervision_timeout` for an established one. The local role
  requested when auto-accepting an inbound ACL link is configurable through
  `StackConfig::accept_role`.
- Local EIR construction and advertisement (`Write Extended Inquiry Response`),
  including `EirAdvertisement`, `StackConfig::eir`, and `Stack::set_eir`.
- L2CAP basic mode and ERTM, including multi-channel-per-PSM support, FCS,
  retransmission/reliability, and per-channel cleanup. Mode configuration
  follows a peer's ERTM request and settles on Basic when the peer requires it.
- SCO/eSCO synchronous audio: setup, accept/reject, enhanced eSCO parameters,
  voice settings, bounded per-link TX/RX buffers, and SCO packet credits.
- SDP server/client with static records and continuation.
- Profile SDP UUID constants (HSP, HFP, AVRCP, AVCTP, AVDTP, RFCOMM, OBEX, BIP,
  and AVRCP cover art), const record constructors, the `sdp_records!`
  composition macro, and documented per-profile record-handle ranges.
- A2DP/AVDTP/SBC/RTP source and sink, delay reporting, and live Bumble/BTstack/Zephyr
  interoperability. The Zephyr peer covers streams and source-driven lifecycle
  in both directions, plus multi-endpoint discovery, RTP header status,
  rejections, and raw AVDTP transactions. Sink media impairment, jitter, and
  PCM ring behaviour are asserted in-process by `bt-classic-tests`.

- RFCOMM: TS 07.10 frame/FCS coding, multiplexer startup, DLC setup and
  teardown, PN/RPN/RLS/MSC/FCON/FCOFF/TEST/NSC commands, credit-based flow
  control, per-DLC bounded TX buffers, retry timers, inbound acceptance, and
  RFCOMM SDP server-channel helpers. Live interoperability covers both
  multiplexer roles against Bumble, BTstack, and Zephyr.
- mSBC for HFP wideband speech: the fixed 15-block configuration, raw `AD`
  frames, H2 packet framing, sequence-gap reporting, and packet-loss
  concealment, verified against FFmpeg in both directions.
- HSP 1.2: `HspHeadset`/`HspAudioGateway` facades, SDP discovery of the Audio
  Gateway's RFCOMM channel, the bounded `AT+CKPD`/`AT+VGS`/`AT+VGM`/`RING`
  engine, link security gating, 8 kHz PCM rings, and SCO setup/teardown with
  underrun/overrun reporting. An Audio Gateway can also initiate the SLC
  (discover the peer's Headset record and open RFCOMM), and a Headset can listen
  for it. HSP SDP records are built with
  `hsp_headset_record!`, `hsp_audio_gateway_record!`, or `hsp_records!`. Live
  HSP interoperability covers both roles against BTstack, the only peer with a
  native HSP implementation, and exchanges PCM over the raw SCO HCI path.
- HFP: `HfpHandsFree`/`HfpAudioGateway` facades, SDP discovery of the Audio
  Gateway, the SLC state machine (`AT+BRSF`, `AT+CIND=?`/`?`, `AT+CMER`,
  `AT+CHLD=?`, `AT+CLIP`, `AT+CCWA`, `AT+NREC`, `AT+CMEE`), indicator and call
  state tracking, call control (`ATA`, `AT+CHUP`, `ATD`, `AT+BLDN`, `AT+CHLD`),
  volume control, CVSD and mSBC codec negotiation (`AT+BAC`/`AT+BCC`/`AT+BCS`),
  and bounded 8-bit/16-bit PCM rings over SCO/eSCO. An Audio Gateway can also
  initiate the SLC: it discovers the peer's Hands-Free record and opens the
  RFCOMM DLC on its server channel, and a Hands-Free unit can listen for such a
  connection. HFP SDP records are built
  with `hfp_hands_free_record!`, `hfp_audio_gateway_record!`, or `hfp_records!`.
  Simulated two-stack tests cover SLC setup, indicators, call lifecycle, both
  codecs, underrun/overrun, security gating, and teardown. Live HFP
  interoperability covers both roles against Bumble, BTstack, and Zephyr on
  CVSD and on mSBC negotiation-only sessions; Bumble also exchanges CVSD PCM
  over the virtual SCO link. A simulated A2DP-to-HFP profile-switch test
  (`stack_profile_switch.rs`) streams A2DP, suspends it, opens the HFP SLC,
  exchanges PCM both ways, and resumes A2DP on the same ACL link. It runs with
  either our side or the peer as the Audio Gateway. Bumble, BTstack, and Zephyr
  cover both directions live; Bumble exchanges CVSD PCM both ways, while
  BTstack and Zephyr assert the mSBC negotiation and audio link. The live suite
  also covers the full reverse (`a2dp-source-ag`): the peer is the A2DP source
  and Audio Gateway, our side is an A2DP sink and Hands-Free unit, the peer
  pages us and suspends its stream for the call, and it resumes only after the
  SLC closes.
- OBEX/GOEP and BIP Image Pull: the `bt-classic-obex` crate provides the OBEX
  header and packet codecs, `ObexSession` over L2CAP with SDP discovery or a
  known PSM, CONNECT/DISCONNECT/GET/PUT/ABORT/SETPATH, SRM/SRMP negotiation,
  bounded body streaming, BIP Image Pull `BipClient`/`BipServer` helpers,
  image-properties parsing, and BIP Imaging Responder SDP records. Simulated
  two-stack tests cover SDP discovery, direct-PSM connect, image properties,
  SRM and non-SRM chunked images, thumbnails, malformed input, security
  gating, and teardown. The AVRCP facades embed the BIP client/server and
  expose the cover-art actions/events.
- `bt-classic-embassy` adapter: the async `Runner` selects between
  `bt-hci` controller input, the earliest core/profile deadline, and outbound
  writes; the blocking `BlockingRunner` mirrors it with a non-blocking `step`
  loop and retains a packet that the transport reports as busy. Applications
  implement `Application` to forward core events into profile facades and apply
  their actions from `service`. The core and profiles do not depend on `bt-hci`
  or `embassy`.
- `examples-embassy` applications: the merged `audio_source` example runs an
  inquiry, pairs/encrypts the link, streams A2DP, serves the AVRCP target, and
  serves an HFP/HSP Audio Gateway over one ACL link. It advertises all four
  services, selects the profile with `--profile auto|a2dp|hfp|hsp`, and sets a
  link supervision timeout. The applications use the profile crates'
  `Input::from_event` adapters, the shared `bt_classic_core::L2capAction::apply`
  helper, and the core's `PendingActions` retry queues, so they do not depend on
  the harness support in `testing/`.
- Application adapters: the A2DP, AVRCP, RFCOMM, HFP, HSP, OBEX, and HID
  crates expose `Input::from_event`, plus profile-local PSM policy and
  registration helpers. SDP and L2CAP operations are the core's shared
  `bt_classic_core::L2capAction`, which owns the `apply` helper; profiles with
  extra operations (HFP/HSP SCO) add their own enum around it. `bt-classic-core`
  also provides the bounded `PendingActions` bundle (`PendingL2cap`, `PendingSco`,
  and `PendingSdp`) for operations returning `WouldBlock`.
- Combined HFP/HSP Audio Gateway: `bt_classic_hfp::AudioGateway` owns one
  `RfcommSession` per link plus an HFP engine and an HSP engine, registers a
  distinct server channel for each, and routes inbound DLCIs by server channel.
  It exposes `AudioGatewayInput` (`from_event` and direct construction for the
  harnesses), `AudioGatewayEvent`, and `AudioGatewayAction`; HFP and HSP still
  have their standalone facades. Simulated two-stack tests cover an HFP
  Hands-Free unit and an HSP headset reaching their engines through one shared
  session.
- AVRCP (M6.1): AVCTP over L2CAP PSMs `0x0017` and `0x001B` with transaction
  labels, single/start/continue/end packets, fragmentation, reassembly, and
  transaction timeouts; the AV/C ctype/address/opcode codec; capabilities,
  player application settings, element attributes, play status, register
  notification, absolute volume, addressed player, and the AVRCP 1.4 browsing
  PDUs; `AvrcpController`/`AvrcpTarget` facades; and controller/target SDP
  records through AVRCP 1.5. A controller falls back to the well-known control
  PSM when SDP discovery fails. Simulated two-stack tests cover discovery, both
  channels, control commands, notifications, absolute volume, metadata,
  browsing, timeouts, malformed input, and teardown. Live AVRCP control-channel
  interop covers both roles against Bumble and BTstack. BTstack also covers
  live browsing in both directions over an encrypted ACL link and an ERTM
  browsing channel; Bumble has no browsing implementation.
- AVRCP 1.6 cover art (M6.2): the AVRCP facades embed the `bt-classic-obex`
  BIP Image Pull client/server on a separate OBEX L2CAP channel. The target
  returns its `DefaultCoverArt` image handle through `GetElementAttributes`,
  the controller discovers the BIP Imaging Responder over SDP, and both roles
  stream image properties, images, and linked thumbnails in bounded chunks
  without putting image bytes in AVCTP messages. Simulated two-stack tests
  cover the handle, SRM and GET-continuation transfers, chunking, independent
  teardown, and the feature/version bits. Live interop covers our controller
  against Zephyr's BIP responder, and our target against BTstack's cover-art
  client and Zephyr's cover-art controller. BTstack has a cover-art client but
  no BIP responder; Zephyr has both roles. Bumble has no BIP/OBEX
  implementation, so it does not run cover-art tests. Our target
  advertises the cover-art PSM in the AVRCP record's additional protocol
  descriptor list. Zephyr's AVRCP/BIP servers require `BT_SECURITY_L2`, GOEP
  selects ERTM for OBEX, and Zephyr needs `CONFIG_BT_L2CAP_FCS` to accept our FCS
  option.
- HID (M7): `bt-classic-hid` provides `HidHost` and `HidDevice` facades, the
  HIDP message codec (HANDSHAKE, HID_CONTROL, HID_GET/SET_REPORT,
  HID_GET/SET_PROTOCOL, HID_GET/SET_IDLE, HID_DATA), boot and report
  protocols, input/output/feature reports, virtual-cable unplug,
  reconnect-initiate, bounded multi-device host tracking, and HID Device SDP
  records through `hid_device_record!` (plus boot keyboard/mouse records).
  Simulated two-stack tests cover discovery, both channels, reports, protocol
  and idle changes, report IDs, malformed messages, security gating, and
  teardown. Live HID interop covers both roles against BTstack, the only peer
  with a native HID implementation.
- Opt-in heap storage: `bt_classic_core::collections` re-exports `heapless` in
  the default build and switches to lazily heap-backed bounded wrappers over
  `alloc::vec::Vec`, `alloc::collections::VecDeque`, and `alloc::string::String`
  with the `alloc` feature. Capacity `N` stays a hard bound, so protocol limits,
  overflow handling, and failure modes are unchanged; only the storage location
  differs. Every library crate forwards `alloc`. The `alloc` build's
  `DefaultStack` also uses larger table capacities (16 connections, 64 L2CAP
  channels, 128 events) while keeping the ACL/L2CAP/SCO payload bounds. The
  connection, channel, SCO, SDP-client, and device-cache tables are growable
  vectors, so their `Stack` object size is independent of `N` and slots are
  allocated as they are first used; the event, pending, DLC, and profile queues
  behave the same way. `README.md` records the measured inline and heap-backed
  footprints.
- Opt-in logging: `bt-classic-core::log` renders bounded single-line records
  and provides the `error!`, `warn!`, `info!`, `debug!`, and `trace!` macros.
  Packet byte dumps are emitted once, at the HCI boundary; the core and every
  profile log layer decisions instead. The records compile behind `log`; `std`
  renders them through the host `log` crate and `defmt` through defmt, and
  without either backend the macros expand to nothing. The examples and both
  test harnesses install a `log` logger gated by `BT_LOG`, which takes a global
  level plus per-module overrides. HCI records redact link keys, PINs, passkeys,
  and OOB data.

Not implemented yet:

- Dynamic SDP record registration (static multi-profile composition is
  implemented).
- Remaining classic profiles: SPP, PAN/BNEP, OPP/FTP/PBAP/MAP/SYNC, DUN, SAP, and Device ID/PnP.

Next work: M8 (interoperability and conformance completion).

## Where things live

Core:

- `bt-classic-core/src/stack.rs` — `Stack`, ingress/egress, scheduler, queues,
  connection state, and application events.
- `bt-classic-core/src/hci/` — `cmd.rs` typed commands, `event.rs` parsing,
  `acl.rs` ACL headers, `codes.rs` opcodes/event codes/status.
- `bt-classic-core/src/gap/` — local config, EIR parsing and the
  `EirAdvertisement` builder, security, connection state.
- `bt-classic-core/src/l2cap/` — public types, signaling, ERTM codec, and
  reliability state.
- `bt-classic-core/src/sco.rs` — SCO/eSCO public types, the bounded link
  table, TX/RX buffers, and packet-credit state.
- `bt-classic-core/src/security.rs` — `SecurityManager`, the bounded
  application-facing link-security state machine that answers pairing prompts
  and drives authentication/encryption.
- `bt-classic-core/src/action.rs` — `L2capAction`, the shared SDP/L2CAP action
  type and its `apply` helper, used by every profile facade.
- `bt-classic-core/src/pending.rs` — `PendingActions` and its `PendingL2cap`,
  `PendingSco`, and `PendingSdp` queues: bounded retries for L2CAP
  connects/sends/disconnects, SCO sends, and SDP connects/disconnects.
- `bt-classic-core/src/sdp/` — elements, PDUs, server, client, UUIDs, the
  `sdp_records!` database composition macro, and record-handle ranges.
- `bt-classic-core/src/collections.rs` — the bounded collection facade:
  `heapless` re-exports by default, and lazily heap-backed `alloc` wrappers
  under the `alloc` feature. Capacity `N` and the fallible API are identical
  in both builds.
- `bt-classic-core/src/log.rs` — the opt-in logging module: the `Level` type,
  the bounded [`Line`] renderer, the `log_at!` expansion behind the level
  macros, `event_name`, and the target-aware `emit` used by the `log` backend.
- `bt-classic-core/src/log_noop.rs` — the same level macros expanding to
  nothing when logging is off or no backend is selected, so library call sites
  stay unconditional.

Profiles:

- `bt-classic-a2dp/src/profile.rs` — `A2dpInput::from_event` and the shared
  `bt_classic_core::L2capAction::apply` for applications that drive a
  `DefaultStack`.
- `bt-classic-a2dp/src/avdtp/` — AVDTP signaling and stream state, including
  `SessionConfig::psm_policy`.
- `bt-classic-a2dp/src/source.rs`, `sink.rs` — profile facades and their
  `register_psm` helpers.
- `bt-classic-a2dp/src/rtp.rs`, `sdp.rs` — RTP and SDP records.
- `bt-classic-rfcomm/src/frame.rs` — TS 07.10 address/control/length/credit/
  FCS coding.
- `bt-classic-rfcomm/src/mcc.rs` — PN, RPN, RLS, MSC, FCON/FCOFF, TEST, and NSC.
- `bt-classic-rfcomm/src/session.rs` — multiplexer and DLC state machines,
  credits, timers, and bounded buffers.
- `bt-classic-rfcomm/src/sdp.rs` — server-channel allocation and RFCOMM
  `ProtocolDescriptorList` helpers.
- `bt-classic-hfp/src/hsp/` — HSP facades (`headset.rs`, `audio_gateway.rs`),
  the shared state machine (`session.rs`), the AT parser (`at.rs`), SDP records
  and discovery (`sdp.rs`), and the bounded byte ring (`queue.rs`).
- `bt-classic-hfp/src/hfp/` — HFP facades (`hands_free.rs`,
  `audio_gateway.rs`), the shared SLC/audio engine (`session.rs`), the bounded
  HFP AT parser and writer (`at.rs`), HFP SDP records and discovery (`sdp.rs`),
  and the 16-bit PCM ring (`pcm.rs`).
- `bt-classic-hfp/src/gateway.rs` — the combined `AudioGateway` facade: one
  shared `RfcommSession`, an HFP engine and an HSP engine, server-channel
  dispatch, profile selection, and the combined input/event/action types.
- `bt-classic-avrcp/src/avctp.rs` — AVCTP transport header, fragmentation,
  reassembly, and transaction labels.
- `bt-classic-avrcp/src/avc.rs` — AV/C ctype, subunit address, opcode, passthrough,
  unit/subunit info, and vendor-dependent frames.
- `bt-classic-avrcp/src/pdu.rs` — AVRCP control and browsing PDU codecs,
  notification values, element attributes, and status codes.
- `bt-classic-avrcp/src/sdp.rs` — AVRCP controller/target SDP records through
  1.5 and controller-side discovery.
- `bt-classic-avrcp/src/session.rs` — the shared control/browsing and
  cover-art engines, transaction and notification tables, automatic target
  responses, the embedded BIP client/server routing, and the controller's
  control-PSM fallback when SDP discovery fails.
- `bt-classic-avrcp/src/profile.rs` — `AvrcpInput::from_event` and the
  control/browsing/cover-art PSM policies; the facade returns
  `bt_classic_core::L2capAction`.
- `bt-classic-avrcp/src/controller.rs`, `target.rs` — profile facades,
  PSM-registration helpers, and the cover-art commands/responses.
- `bt-classic-obex/src/header.rs` — OBEX header identifiers, parsing, writing,
  and bounded values.
- `bt-classic-obex/src/packet.rs` — operations, response codes, and packet
  framing.
- `bt-classic-obex/src/session.rs` — the `ObexSession` L2CAP/SDP state machine,
  SRM/SRMP handling, bounded body streaming, and `register_psm`.
- `bt-classic-obex/src/bip.rs` — BIP Image Pull client/server helpers, image
  handles, object types, and image-properties parsing.
- `bt-classic-obex/src/sdp.rs` — BIP Imaging Responder records and discovery.
- `bt-classic-obex/src/profile.rs` — `ObexInput::from_event` and
  `ObexConfig::psm_policy`; the session returns `bt_classic_core::L2capAction`.
- `bt-classic-hid/src/hidp.rs` — HIDP headers, transactions, report types,
  protocols, handshake statuses, and HID_CONTROL operations.
- `bt-classic-hid/src/descriptor.rs` — the bounded report-descriptor walker,
  report-ID detection, and the standard boot keyboard/mouse descriptors.
- `bt-classic-hid/src/sdp.rs` — `hid_device_record!`, the boot records, HID
  service discovery, and record parsing.
- `bt-classic-hid/src/host.rs` — the multi-device HID host, SDP discovery,
  channel setup, reports, protocol/idle state, and timeouts.
- `bt-classic-hid/src/device.rs` — the HID device, inbound channel handling,
  automatic SET_REPORT/SET_PROTOCOL/SET_IDLE responses, GET_REPORT requests,
  and input reports.
- `bt-classic-hid/src/profile.rs` — `HidInput::from_event`, the shared
  `HidEvent` surface, and the host/device configuration and PSM policies.
- `bt-classic-embassy/src/adapter.rs` — `ControllerToHostPacket` ingress
  (including reserved-handle validation and the synchronous-header
  workaround) and `RawCommand`/`RawAcl`/`RawSync` egress.
- `bt-classic-embassy/src/runner.rs` — `StackAccess`, `Application`, `Buffers`,
  and the async `select`-based `Runner`.
- `bt-classic-embassy/src/blocking.rs` — the non-blocking `BlockingRunner` and
  its busy-write backpressure state.
- `examples-embassy/examples/` — `audio_source` (pairing, A2DP/AVRCP
  streaming, and an HFP/HSP Audio Gateway over one ACL link) over
  `bt-hci-linux`, with shared application glue in `examples/common/`.
- `examples-embassy/examples/common/mod.rs` — shared example setup: the
  `BT_LOG` logger, address and stack helpers, the legacy PIN from the
  environment, and security-notice logging. The security state machine itself
  lives in `bt-classic-core::security`.
- `examples-embassy/examples/audio_source.rs` — the application logic:
  core-event forwarding, profile action application, profile selection, AVRCP
  target service, and audio generation for A2DP, HFP, and HSP.
- `bt-classic-sbc/src/` — SBC codec, AVDTP capability handling, and `msbc.rs`
  for HFP wideband framing and concealment.

Tests:

- `testing/bt-classic-tests/src/support/` — transport-independent harness
  support: deferred L2CAP/SCO queues, profile action application, and owned core
  event records shared by the simulated and live suites.
- `testing/bt-classic-tests/tests/stack_rfcomm.rs` — two-stack RFCOMM multiplexer/DLC
  setup, credit-controlled data exchange, small ACL and peer L2CAP MTUs,
  malformed input, link loss, teardown, and SDP server-channel records.
- `testing/bt-classic-tests/tests/golden_rfcomm.rs` — RFCOMM frame and MCC golden
  vectors.
- `testing/bt-classic-tests/tests/stack_sco.rs` — SCO/eSCO setup, incoming requests,
  packet flow, credits, and teardown.
- `testing/bt-classic-tests/tests/stack_hsp.rs` — two-stack HSP SDP discovery, RFCOMM
  AT exchange, volume, ring/answer, SCO audio, PCM flow, security gating,
  incoming SCO policy, and teardown.
- `testing/bt-classic-tests/tests/stack_audio_gateway.rs` — an HFP Hands-Free
  unit and an HSP headset each reach their engine through the combined
  gateway's one RFCOMM session.
- `testing/bt-classic-tests/tests/stack_hfp.rs` — two-stack HFP SLC establishment,
  feature/indicator exchange, call lifecycle, dialling, CVSD and mSBC audio,
  codec fallback, underrun/overrun, security gating, and teardown.
- `testing/bt-classic-tests/tests/stack_profile_switch.rs` — one link switches
  from A2DP streaming to an HFP call: the A2DP source suspends the AVDTP
  stream, the HFP side opens the SLC, PCM flows in both directions, and A2DP
  resumes without reconnecting. The Audio Gateway can be on either stack.
- `testing/bt-classic-tests/tests/stack_avrcp.rs` — two-stack AVRCP SDP discovery, both
  AVCTP channels, control commands, notifications, absolute volume, metadata,
  browsing, passthrough, timeouts, malformed input, AVRCP 1.6 cover-art
  handles/properties/images/thumbnails, SRM and continuation paths, and
  teardown.
- `testing/bt-classic-tests/tests/stack_obex.rs` — two-stack BIP SDP discovery,
  direct-PSM connect, image properties, SRM and non-SRM chunked images,
  thumbnails, malformed input, security gating, and teardown.
- `testing/bt-classic-tests/tests/stack_hid.rs` — two-stack HID SDP discovery,
  control/interrupt setup, boot keyboard/mouse and report-protocol traffic,
  report IDs, GET/SET report, protocol and idle changes, virtual-cable unplug,
  malformed messages, security gating, and teardown.
- `testing/bt-classic-tests/tests/stack_l2cap_ordering.rs` — deterministic
  delivery-order fuzzing of simultaneous connection, configuration, and
  disconnection; both sides opening the same PSM at once; cross Basic/ERTM mode
  negotiation; a mode switch deferred behind a sibling channel's signaling
  transaction; duplicate Configure Requests; unknown options; and the Extended
  Flow Specification option.
- `testing/bt-classic-tests/tests/profile_event_routing.rs` — the composed-profile
  regression: every facade ignores L2CAP requests, opens, and data for PSMs it
  does not own, plus the accept/reject no-op policy after a channel closes.
- `testing/bt-classic-tests/tests/profile_infrastructure.rs` — EIR builder vectors,
  profile UUID constants, record-handle ranges, and multi-profile SDP
  composition.
- `testing/bt-classic-tests/src/support/hid.rs` — HID action application and
  `CoreRecord` to `HidInput` mapping shared with the live suite.
- `testing/bt-classic-tests/tests/support/fake_controller.rs` — scripted controller.

Live interoperability (`bt-classic-interop-tests`):

- `testing/bt-classic-interop-tests/tests/interop_bumble.rs`,
  `interop_btstack.rs`, and `interop_zephyr.rs` — live peer suites.
- `testing/bt-classic-interop-tests/tests/support/avrcp.rs` — shared live AVRCP harness
  and the peer-independent role tests used by `interop_bumble.rs` and
  `interop_btstack.rs`, including the optional ERTM browsing channel, the
  encrypted-link setup BTstack's browsing service requires, and the Zephyr
  cover-art paths.
- `testing/bt-classic-interop-tests/tests/support/hsp.rs` — shared live HSP harness and
  the two peer-independent role tests used by `interop_btstack.rs`.
- `testing/bt-classic-interop-tests/tests/support/hfp.rs` — shared live HFP harness and
  the two peer-independent role tests used by every peer suite.
- `testing/bt-classic-interop-tests/tests/support/a2dp_hfp.rs` — shared live
  harness for the A2DP-to-HFP profile switch. It drives the combined Bumble,
  BTstack, and Zephyr roles through A2DP streaming, AVDTP suspend, the HFP SLC,
  PCM where the peer supports it, and A2DP resume on the same ACL link. The
  Audio Gateway is our side (`a2dp-hf` peer) or the peer side (`a2dp-ag`).
- `testing/bt-classic-interop-tests/tests/support/a2dp_sink_hfp.rs` — the
  full-reverse harness (`a2dp-source-ag` peer). The peer is the A2DP source and
  Audio Gateway; our side listens as an A2DP sink and opens the SLC as a
  Hands-Free unit. It takes a peer-specific `SinkConfig` because the peer
  source's encoder constrains the negotiated SBC parameters.
- `testing/bt-classic-interop-tests/tests/support/hid.rs` — shared live HID
  harness and the host/device role tests used by `interop_btstack.rs`.
- `testing/bt-classic-interop-tests/tests/support/h4.rs` — H4 framing.
- `testing/bt-classic-interop-tests/tests/support/interop.rs` — live peer spawning,
  the HCI link and its `SecurityManager`-driven link-security setup, the
  transport variability engine (ACL MTU limits, scheduled
  drop/duplicate/corruption/disconnect faults, and raw PDU/event injection), and
  peer-side L2CAP/ERTM configuration knobs.
- `testing/bt-classic-interop-tests/tests/support/a2dp.rs` — shared A2DP setup and
  pumping helpers for the live Bumble, BTstack, and Zephyr suites.
- `testing/bt-classic-interop-tests/tests/support/rfcomm.rs` — shared live RFCOMM
  harness, the two multiplexer-role test bodies used by every peer suite, and
  the Bumble-only small peer L2CAP MTU canary.
- `testing/bt-classic-interop-tests/tests/support/interop_suite.rs` — the
  peer-independent A2DP interop test bodies plus the `Backend` capability
  description and test macro. Each `interop_*.rs` file instantiates only the
  tests its peer supports.
- `testing/bt-classic-interop-tests/interop/` — Bumble, BTstack, and Zephyr peer
  drivers. `peer_common.py` holds the shared Bumble classic-controller
  workarounds; `zephyr/` is the out-of-tree Zephyr application and its
  pinned-upstream patches.

## Commands

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo test -p bt-classic-test-vectors
cargo test -p bt-classic-tests --test golden_rfcomm --test stack_rfcomm
cargo test -p bt-classic-tests --test stack_hsp --test stack_hfp
cargo test -p bt-classic-tests --test stack_profile_switch
cargo test -p bt-classic-tests --test stack_audio_gateway
cargo test -p bt-classic-tests --test stack_avrcp
cargo test -p bt-classic-obex
cargo test -p bt-classic-tests --test stack_obex
cargo test -p bt-classic-hid
cargo test -p bt-classic-tests --test stack_hid
BT_LOG=all cargo test -p bt-classic-tests --features log --test stack_rfcomm -- --nocapture
cargo test -p bt-classic-embassy
cargo build -p examples-embassy --examples
cargo build -p bt-classic-core --target riscv32imac-unknown-none-elf --no-default-features
cargo build -p bt-classic-core --target riscv32imac-unknown-none-elf --no-default-features --features alloc
cargo build -p bt-classic-hfp --target riscv32imac-unknown-none-elf --no-default-features
cargo build -p bt-classic-avrcp --target riscv32imac-unknown-none-elf --no-default-features
cargo build -p bt-classic-obex --target riscv32imac-unknown-none-elf --no-default-features
cargo build -p bt-classic-hid --target riscv32imac-unknown-none-elf --no-default-features
cargo build -p bt-classic-embassy --target riscv32imac-unknown-none-elf --no-default-features
```

Live interoperability is `#[ignore]`d and lives in the
`bt-classic-interop-tests` crate. See
`testing/bt-classic-interop-tests/README.md` for Bumble/BTstack/Zephyr setup and
the exact invocations. The Zephyr peer needs its own west workspace, venv, and
build:

```sh
testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh
BT_INTEROP_PYTHON="$PWD/testing/bt-classic-interop-tests/interop/.interop-venv/bin/python" \
BT_INTEROP_PEER="$PWD/testing/bt-classic-interop-tests/interop/zephyr_peer.py" \
    cargo test -p bt-classic-interop-tests --test interop_zephyr -- --ignored --test-threads=1
```

## Style and implementation notes

- Prefer small, focused changes that preserve the existing public API.
- Keep error handling explicit; return `Error::Malformed`, `WouldBlock`,
  `NoResources`, or the relevant protocol error instead of panicking.
- Use `heapless` collections and const-generic capacities. Do not introduce
  `alloc` in a library crate without an explicit feature.
- Use fixed-size buffers for PDUs and parser state. Document overflow behavior.
- For new HCI commands, add:
  - a `Command` variant and opcode constant,
  - encoding and unit tests,
  - a golden vector in `bt-classic-test-vectors`,
  - the corresponding `Stack` command context if it is asynchronous.
- For new HCI events, add:
  - an `HciEvent` variant and parser branch,
  - event-code and event-mask coverage,
  - a golden vector,
  - stack handling or a deliberate ignore path.
- For new profile crates, follow the A2DP facade pattern:
  - `bt_classic_core::L2capAction` values for SDP/L2CAP operations, plus a
    profile-specific action enum only for extra operations (as HFP/HSP do for
    SCO),
  - borrowed `Event` values,
  - a normalized `Input` enum for core events,
  - `handle_timeout`/`next_deadline`,
  - no direct access to core internals.
- Keep profile SDP records in the profile crate and use disjoint record-handle
  ranges per profile.
- Put the application-facing profile adapters in the profile crates:
  `Input::from_event` maps a borrowed core event, and `L2capAction::apply` (or a
  profile action's `apply`) applies an action to `DefaultStack` using the core's
  bounded `PendingActions` retry bundle. Profile crates also own their PSM
  policies and registration helpers
  (`SessionConfig::psm_policy`, `AvrcpConfig::*_psm_policy`,
  `ObexConfig::psm_policy`, and the facade `register_psm(s)` methods).
- The simulated and live harnesses keep their `CoreRecord`-based normalization
  and capture-aware retry queues in `testing/bt-classic-tests/src/support`,
  because they record and replay events. The live suite depends on that
  library, so do not duplicate the match arms in
  `bt-classic-interop-tests`.
- Add tests at the lowest layer that can catch the regression, then add a
  simulated end-to-end test.

## Known pitfalls

- **SCO buffering:** `SCO_MTU` is a `Stack` const generic that bounds both the
  per-link TX queue and the RX buffer. `poll_sco` does not fragment, so the
  caller's output buffer must hold a complete `max_sco_packet()` payload.
- **SCO flow control:** `Set Controller To Host Flow Control` enables both ACL
  and synchronous completions (`0x03`). Some controllers (Intel parts, for
  example) answer the synchronous bit with `Command Disallowed` (`0x0c`) and
  then never send `NumberOfCompletedPackets` for SCO/eSCO packets. The
  advertised synchronous buffer count would then stop submission after a few
  packets, which looks like a live link with silent audio and `NoResources`
  from the profile action once the per-link TX queue fills. `Stack::poll_sco`
  therefore gates on the controller count only after the controller has reported
  a completion for the link (`ScoLink::credits_reported`); until then the codec
  pacing of the profile facade is the only limit. A `controller does not report
  synchronous completions` warning is logged once when that happens, and
  `synchronous completions in use` when the first completion arrives. Do not
  reintroduce a hard gate on `Stack::outstanding_sco_packets` before `poll_sco`.
- **ACL flow control:** the controller's advertised ACL buffer count from `Read
  Buffer Size` is a credit limit only after `Set Controller To Host Flow
  Control` succeeds, because that is what makes the controller report
  `NumberOfCompletedPackets` and decrement `acl_outstanding`. A controller that
  rejects the command with `Command Disallowed` never reports ACL completions,
  so gating `poll_acl` on the count without tracking success would stall
  transmission after that many fragments. `HciState::acl_flow_control` records
  the successful init stage; do not gate on `acl_total_packets` without it.
- **Host buffer size:** `Host Buffer Size` advertises the configured host
  buffers clamped to the controller's own data packet lengths from `Read Buffer
  Size`, because some controllers reject a host length larger than their own.
  The static stack capacities are the fallback when the controller reports
  nothing.
- **One SCO per ACL:** the SCO table is sized like the ACL connection table and
  each ACL link owns at most one synchronous link. Opening a second one returns
  `WouldBlock`.
- **SCO RX lifetime:** a received packet is moved into the link's `delivered`
  buffer when `Event::ScoData` is produced and is not reused until the next
  `poll_event` call. Do not queue new ingress while an `ScoData` event is alive.
- **SCO command timeouts:** a host command timeout frees the in-flight slot but
  does not restore the controller command credit. A late `Command Status`/`Command Complete`
  restores it; adapters must keep servicing the transport after a timeout.
- **SCO packet types are a bitmask:** HV1, HV2, and HV3 are bits 0, 1, and 2
  (`0x0001`, `0x0002`, `0x0004`); EV3, EV4, and EV5 are bits 3, 4, and 5
  (`0x0008`, `0x0010`, `0x0020`). `ScoParams::cvsd()` asks for HV3 and must use
  `0x0004`. Sending `0x0020` (EV5) in the legacy `Setup Synchronous Connection`
  makes the controller attempt an eSCO link, which peers commonly reject with
  `Connection Failed to be Established` (`0x20`).
- **Transparent eSCO parameters:** `EscoParams::transparent` must describe a
  host-side codec, not linear PCM. The Linux kernel's controller-validated
  block uses transparent input/output coding formats (`0x03`), PCM data format
  `0x02`, and transport unit size `1` over the HCI data path, with coded data
  size `16`. The mSBC default uses the kernel's **T2** setting (13 ms,
  retransmission effort `0x02`) and the T2 packet-type mask (3-EV3, 2-EV5, and
  3-EV5, `0x0380`); the T1 mask (`0x03c8`, 8 ms) is what the kernel tries only
  when the peer lacks 2M eSCO, and it can settle on an EV3 link whose 30-octet
  payload cannot carry a 60-octet mSBC packet, which looks like a working link
  with silent audio.
- **Enhanced vs. legacy synchronous setup:** `HfpConfig::sco_msbc` uses
  `ScoParams::transparent_esco`, i.e. `Enhanced Setup Synchronous Connection`,
  because that is what the kernel sends whenever the controller advertises the
  command (`enhanced_sync_conn_capable`). Only Qualcomm and MediaTek set
  `HCI_QUIRK_BROKEN_ENHANCED_SETUP_SYNC_CONN` and fall back to the legacy
  command; Intel does not. A controller can still reject the enhanced
  parameters with `Invalid HCI Command Parameters` (`0x12`), so the HFP engine
  retries once with `ScoParams::transparent_basic` instead of failing the call.
  Keep that fallback: `ScoLinkType::Sco` plus an eSCO mask is deliberate, the
  controller still reports an eSCO link.
- **Legacy transparent voice setting:** the basic setup command has no coding
  format parameters, so its `Voice_Setting` selects both the input coding
  (bits 1..0) and the air coding (bits 9..8). `0x0003` sets only transparent
  input coding and leaves the air mode at CVSD, so the controller re-encodes
  host-side mSBC frames as narrowband speech: the link comes up and carries
  data, but the peer hears nothing. `VoiceSetting::TRANSPARENT_SCO` is `0x0303`
  for that reason. The enhanced command does not use the voice setting; it
  takes the air mode from its input/output coding formats.
- **eSCO setup is not gated by the ACL role on this hardware:** an Intel
  controller completes `Enhanced Setup Synchronous Connection` while the host
  is the Peripheral. BlueZ's working trace accepts the inbound link as Central
  and is then switched to Peripheral by the headset ~3 s later, and the
  enhanced setup still succeeds, so a failing setup cannot be blamed on the
  ACL role alone. `StackConfig::accept_role` exists to match BlueZ's accept
  request, not to fix a rejection.
- **H4 framing:** synchronous data uses indicator `0x03`, a 2-byte handle, and
  a 1-byte length. Controller-to-host packets prefix the payload with the
  received packet-status octet; host-to-controller packets do not.
- **HFP mSBC payload fidelity:** `wideband_pcm_round_trip_keeps_the_tone`
  (`stack_hfp.rs`) runs a tone through the Audio Gateway's encoder, the H2
  framing, the Hands-Free unit's decoder, and asserts the decoded pitch. Use it
  before blaming the payload when a real headset plays noise: a clean round trip
  means the frames are valid and the headset, the negotiation, or the air mode
  is the difference. The harness drains `Stack::poll_sco` because the per-link
  synchronous queue is two packets deep; without the drain a test can only
  submit two frames.
- **Bose QC35 II refuses legacy SCO:** `Setup Synchronous Connection` with the
  HV3 packet type is rejected with `Connection Failed to be Established`
  (`0x20`), so `audio_source --cvsd` never opens a link with that headset and
  cannot be used to bisect the wideband path against it. The same headset
  accepts a transparent eSCO link through the legacy command (packet-type mask
  `0x0380`, voice setting `0x0303`).
- **Interop transport variability:** the `--acl-mtu` peer option limits the ACL
  payload both controllers advertise, so the hosts fragment naturally and
  credit accounting stays valid. Do not split outbound fragments inside the
  harness: `poll_acl` consumes one controller credit per returned fragment, and
  writing several H4 packets for one return desynchronizes
  `NumberOfCompletedPackets`. Inbound splitting is safe if it is ever needed.
  The scheduled drop/duplicate/corruption/disconnect faults and the raw
  `inject_incoming_acl`/`inject_hci_event` helpers remain in `support/interop.rs`
  for ad-hoc peer checks, but the full fault matrix is asserted in-process in
  `testing/bt-classic-tests` (`stack_ertm_reliability.rs`, `stack_a2dp.rs`, and
  `stack_rfcomm.rs`). The live suite keeps only the cross-implementation
  canaries: ERTM loss/retransmission, peer MTU/FCS configuration, and the
  Bumble-only small peer L2CAP MTU. A hard transport disconnect is not an HCI
  event, so a sans-IO stack keeps its last state; link loss is covered
  in-process with a real `Disconnection Complete` event.
- **ERTM peer MPS:** a peer may segment with a smaller MPS than the one you
  advertised; only the upper bound is enforceable. Validate that Start and
  Continue payloads are at most the local MPS rather than equal to it. Zephyr
  caps its transmit MPS at `CONFIG_BT_L2CAP_MPS` (48 by default), so a peer that
  announced a 672-octet MPS still sends 48-octet I-frames.
- **ERTM peer config MPS:** the MPS in a peer's Configuration Request describes
  the largest I-frame that peer can receive. It does not have to fit our channel
  buffer; our receive limit is adverted separately in our own MPS.
- **ERTM FCS default:** an absent FCS option in Enhanced Retransmission mode
  means the default 16-bit FCS. Zephyr and BTstack omit the option when they use
  that default, so do not read absence as "no FCS". FCS is also channel-wide in
  practice: BTstack activates it when either Configuration Request asks for it
  (`local || remote`) and uses that setting in both directions. Our reliability
  state uses the same union; negotiating each direction independently makes us
  omit the FCS that such a peer still expects. The extended-features mask uses
  the specification bit positions: ERTM is bit 3 and FCS is bit 5 (`0x28`).
- **ERTM zero timeouts:** some peers (CSR-based headsets, for example) leave the
  retransmission and monitor timeout fields zero in their Configure Request.
  `parse_config_options` reads zero as "use the default" instead of rejecting the
  request; rejecting it stalls the configuration procedure.
- **Unacceptable configuration parameters:** a responder that answers
  `Unacceptable Parameters` must keep the channel in the configuration state so
  the requester can retry; the configuration deadline still bounds it. Removing
  the channel makes the peer's retry arrive for an unknown CID, which it answers
  with a Command Reject, and the two hosts ping-pong rejects forever.
- **AVDTP Accept and Reject bodies:** `SetConfiguration`, `Reconfigure`, `Open`,
  `Start`, `Close`, and `Suspend` Accepts carry no body in AVDTP, but some sinks
  echo the ACP SEID anyway; `decode_body` ignores trailing Accept bytes. Some
  peers also omit the leading ACP SEID or service category from a Reject and
  send only the error code, so both one- and two-octet Reject bodies are read as
  the error. Do not make either form a fatal `BadLength`; failing the Accept
  leaves the profile's transaction open and a Start never completes.
- **mSBC:** it uses 15 blocks, 8 subbands, bitpool 26, 16 kHz mono, plus H2
  framing, CRC, and packet-loss concealment. `Blocks::Fifteen` is mSBC-only and
  stays out of `Blocks::ALL`; the codec is reachable through `Config::msbc()`
  or `MsbcEncoder`, and H2 framing plus concealment live in
  `bt-classic-sbc::msbc`. The encoder's odd/even analysis constants carry
  across frames because a 15-block frame toggles parity; do not reset that state
  per frame, and keep an FFmpeg round-trip check to catch it.
- **RFCOMM:** credit-based flow control inserts a credit octet in UIH frames
  when negotiated. Get this and FCS handling right before building HFP.
- **RFCOMM FCS coverage:** UIH frames compute the FCS over the address and
  control octets only; SABM/UA/DM/DISC frames include the first length octet.
  The credit octet and information field are never part of the FCS.
- **RFCOMM DLCI direction:** the multiplexer initiator uses direction bit `0`
  and the responder uses `1`. UIH C/R equals the initiator flag; UA/DM use the
  response C/R. This matches BlueZ and Zephyr; do not derive it from BTstack's
  older `outgoing` naming.
- **RFCOMM framing boundary:** an L2CAP SDU carries one or more complete
  RFCOMM frames. RFCOMM frames are never split across L2CAP SDUs; an incomplete
  trailing frame is malformed.
- **RFCOMM credit control:** PN commands use flow-control value `0xF0` and PN
  responses use `0xE0`. The PN credit field grants the peer its initial TX
  credits; later grants travel in UIH frames with P/F set and a credit octet.
  Keep `RfcommConfig::initial_credits` at or below 7: Bumble masks the PN
  credit octet with `0x07`, so a grant of 8 arrives as zero and the peer cannot
  send. The live harness uses 7.
- **RFCOMM session policy:** register PSM `0x0003` with a manual policy so the
  session sees `L2capChannelRequest` and can accept or reject inbound sessions.
  An `auto_accept` policy also works when at least one server channel is
  registered with `RfcommSession::listen`.
- **RFCOMM early SABM:** a peer may open the DLC with SABM instead of answering
  our PN command. The session answers with a PN response that advertises no
  credits and disables transmit credit accounting until a late PN response
  arrives. Keeping the DLC in credit mode would leave it open with zero transmit
  credits, so every `send` would queue forever.
- **RFCOMM teardown:** `close(dlci)` closes one DLC; `disconnect(now)` closes
  the multiplexer and releases the L2CAP channel. The session emits `Closed`
  with `dlci == 0` for the multiplexer.
- **SDP composition:** `SdpConfig.server` is one `&'static [ServiceRecord]`.
  Combine records from separate profile crates with the `sdp_records!` macro;
  it expands to a `const` block, so it works in both `static` initializers and
  function scope. Keep handles inside each profile's documented range. Dynamic
  registration is not implemented.
- **Local EIR:** the wire format allows at most 240 octets, including the
  length and type octets. `EirAdvertisement` rejects records that do not fit and
  `Write Extended Inquiry Response` zero-pads the payload to 240 octets. The
  initialization stage is optional, so old controllers that reject the command
  still reach `Ready`; SDP remains the authoritative discovery path.
- **`bt-hci` adapter:** `bt-hci` 0.11 requires Rust 1.87 even though the other
  library crates still declare 1.85. `ControllerToHostPacket::Sync` exposes no
  raw header accessor, and both `SyncPacket::handle()` and
  `AclPacket::handle()` assert on reserved handles `0xF00`–`0xFFF`; validate
  the ACL header and serialize the synchronous header before constructing a
  core `ConnHandle`. `RawCommand`, `RawAcl`, and `RawSync` write packet bodies
  only: H4 transports such as `bt-hci-serial` add the packet indicator.
- **`embassy-time` in tests:** the `std` driver's integrated timer queue needs
  `__embassy_time_queue_item_from_waker` from `embassy-executor`. Enable
  `generic-queue-8` in dev/test builds (or use an embassy executor) so ordinary
  `futures` wakers work.
- **Adapter buffers:** the receive buffer must hold four ACL header octets plus
  the controller ACL MTU, and the SCO buffer must hold a complete
  `max_sco_packet` because synchronous packets are never fragmented.
  `poll_acl` and `poll_sco` borrow their buffers until the packet is written.
- **Blocking adapter backpressure:** when `try_write` reports `Busy`, the
  `BlockingRunner` keeps the encoded command or ACL/SCO bytes pending and must
  not poll another outbound packet until they are delivered.
- **AVRCP SDP fallback:** when `AvrcpConfig::control_psm_fallback` is set
  (the default), a controller whose AVRCP SDP discovery fails emits
  `AvrcpEvent::DiscoveryFallback` and opens the well-known control PSM instead
  of failing. The event is informational; do not treat it as terminal.
- **PSM registration requires `Ready`:** `Stack::register_psm` calls
  `require_ready` and returns `Error::NotInitialized` before initialization
  completes. Register PSMs from `Application::service` after the `Event::Ready`
  event, not in `main` before `Runner::run`. The A2DP, HFP, and HSP examples do
  this on their first post-`Ready` service pass.
- **A2DP/AVRCP example ordering:** A2DP and AVRCP share the core's single
  per-link SDP client. `AudioSourceApp` starts AVRCP discovery first, starts
  A2DP after `AvrcpEvent::Connected` (or an AVRCP error), and retries a
  `WouldBlock` A2DP `SdpConnect` after the AVRCP SDP channel closes. Do not
  start both SDP discoveries at once.
- **Application deadlines are one-shot:** `AudioSourceApp` clears `start_at`
  once it fires. An application that keeps returning an already-expired deadline
  would otherwise keep the async `Runner` in its timeout path, where it never
  awaits the transport and so never reads controller events. The runner now
  polls input at a bounded 1 ms rate in that case, which is a safety net, not a
  substitute for clearing the timer.
- **Example link security:** `bt_classic_core::SecurityManager` authenticates
  and encrypts the ACL link after it comes up. The A2DP side waits for it
  before starting the profile; the Audio Gateway listens from the first service
  pass so an early headset RFCOMM request is not rejected. It answers SSP with
  `NoInputNoOutput`, rejects a missing `LinkKeyRequest` with `PIN_OR_KEY_MISSING`
  so the controller falls back to SSP, and uses `BT_AUDIO_PIN` (default `0000`)
  for legacy PIN pairing. The generated link key is kept in memory only for the
  current run; the example prints it and accepts `--link-key <hex>` on a later
  run to answer the `LinkKeyRequest` without pairing again. A peer bonded to
  BlueZ cannot reuse BlueZ's link key; put it in pairing mode (or clear the old
  pairing) before running the example.
- **Example AVRCP role:** the `audio_source` application owns the media
  player, so it advertises the AVRCP **target** (`avrcp_target_record!`) and
  serves inbound AVCTP with `AvrcpTarget`. A headset or speaker is the AVRCP
  controller and opens the control channel to it. Advertising the controller
  side instead (`avrcp_controller_record!`) makes devices that look for a
  target (`0x110C`) get an empty SDP lookup; they may still connect because
  the generic AVRCP UUID (`0x110E`) matches, and then hang up when the channel
  is refused. The target is served in every `--profile` selection because the
  record is always advertised.
- **AG-initiated SLC:** both HFP and HSP let either side open the service-level
  connection. A headset that only probes A2DP and never opens RFCOMM by itself
  is served by `HfpAudioGateway::connect` / `HspAudioGateway::connect` (or the
  combined `AudioGateway::connect_hfp` / `connect_hsp`), which discovers the
  peer's Hands-Free (`0x111E`) or Headset (`0x1108`) record and opens the DLC on
  its RFCOMM server channel. `HfpHandsFree::listen` and `HspHeadset::listen`
  accept an Audio-Gateway-initiated SLC, and the AG's own `listen` still covers
  the headset-initiated direction. Do not page the headset to force the SLC;
  paging leaves it idle on a link it never uses for the profile.
- **Example profile roles:** `audio_source --profile hfp` and
  `audio_source --profile hsp` drive the **Audio Gateway** side and pair with a
  headset in the Hands-Free/Headset role (`auto` serves whatever the device
  engages). A headset publishes the headset-side telephony classes (Handsfree
  `0x111E`, Headset `0x1108`); the Bose QC 35, for example, has no Handsfree
  Audio Gateway (`0x111F`) or Headset Audio Gateway (`0x1112`) record at all, so
  an HF/HS-role example pointed at it gets an empty SDP lookup (`Attribute
  bytes: 2`) and `Error::NotFound`. The gateway publishes its SDP record
  (`hfp_audio_gateway_record!`, `hsp_audio_gateway_record!`) and listens on its
  RFCOMM server channel; the headset opens the service-level connection and,
  for HFP, answers `RING` with `ATA` (HSP uses `AT+CKPD`). Call
  `AudioGateway::listen`/`listen_for` in the first post-`Ready` service pass,
  before the ACL link arrives, or the headset's RFCOMM request can be rejected
  because no server channel is registered yet.
- **Example Audio Gateway link setup:** the `StackConfig` defaults leave the
  controller non-connectable (`scan_enable: ScanEnable::None`), reject inbound
  ACL requests (`auto_accept_connections: false`), and advertise the
  miscellaneous Class of Device `0x000000`. A real headset is the client in
  HFP/HSP: it opens the ACL link and the RFCOMM SLC on its own, and it uses the
  peer Class of Device to decide whether to reconnect for phone audio. The HFP
  and HSP examples therefore set `ScanEnable::Page`,
  `auto_accept_connections = true`, `accept_incoming_sco = true`, and a
  smartphone Class of Device (`0x5a020c`). They are **passive**: a real headset
  is the client in HFP/HSP, so it pages the computer and then opens the RFCOMM
  SLC. Do not page the headset from the Audio Gateway. A headset that is paged
  instead of paging can accept the ACL link and complete pairing, then sit idle
  without opening the SLC, leaving the example stuck on a link it cannot use.
  Only the `--a2dp`/`auto` selections page, because an A2DP source is the client.
  The example serves the A2DP source and the AVRCP target in **every** selection
  because it always advertises them, and a headset that probes A2DP and finds
  no stream hangs up before it opens the HFP SLC. When the A2DP stream starts,
  the example asks the Audio Gateway to open the HFP SLC
  (`AudioGateway::connect_hfp`), or the HSP SLC in `--hsp` mode, because some
  headsets never open RFCOMM themselves. The example plays a short A2DP preview
  before simulating an incoming call; the call timer is anchored to the
  `A2dpEvent::Streaming` event and falls back to the SLC when no stream ever
  starts. Ringing suspends the A2DP stream before the SCO/eSCO setup, the way a
  phone pauses media for a call, repeats `RING` every few seconds while the call
  is unanswered, and retries a failed audio setup a few times. The HFP record
  advertises HFP 1.6 wideband speech, so a capable headset selects mSBC over
  eSCO; the example feeds it 16-bit PCM at 16 kHz and falls back to 8-bit CVSD
  when no codec is negotiated. In-band ring tone is not advertised because the
  example does not stream ring audio, so the headset generates its own ring
  tone. The headset's `ATA` starts the call audio, which
  keeps playing while the call is active. `--cvsd` disables the wideband
  advertisement and the `AT+BAC`/`+BCS` exchange, which is the quickest way to
  tell a transport/audio-path fault from a wideband one: if the call tone is
  audible with `--cvsd` but not without it, the SCO path works and the codec
  switch is what the peer is missing.
  If the headset does not connect, power-cycle it or press its call button. The
  logs to expect on a successful run are `hci rx acl` records for the headset's
  SDP query and RFCOMM connection, then `SLC established`.
- **Combined A2DP/HFP profile switch:** the A2DP source and the HFP Audio
  Gateway share the core's single SDP client, so start the HFP SLC only after
  A2DP discovery has finished. Suspend the AVDTP stream before the call and
  resume it afterwards; the AVDTP signaling and media channels stay open while
  SCO runs. The HFP engine ignores a `ScoConnected` event whose address does
  not match the address passed to `connect`, so a harness that fakes a link
  must use the same peer address for both profiles.
- **Full-reverse profile switch (`a2dp-source-ag`):** the peer owns the A2DP
  source and Audio Gateway, so it pages our sink and must suspend the stream
  rather than release it; resume happens only after our Hands-Free unit closes
  the HFP SLC, not when SCO audio ends. Our sink is passive: register the AVDTP
  PSM, call `listen`, and keep page scanning and inbound connections enabled.
  Do not page the peer or call `sink.connect`. The peer source's encoder
  constrains the negotiated SBC parameters (Zephyr needs 8 subbands and a
  bitpool its 229 kbps encoder can produce), so the harness takes the peer's
  `SinkConfig` instead of the narrow default. Zephyr also requires an encrypted
  link: answer its security prompts before signalling the Rust side ready.
- **Disconnect on a phantom link:** a controller can keep a link alive after the
  headset is switched off (link supervision is opt-in: set
  `StackConfig::link_supervision_timeout` or call
  `Stack::set_link_supervision_timeout`), and a `Disconnect` for such a link can
  come back as `Invalid HCI Command Parameters` instead of `Disconnection
  Complete`. That status does **not** mean the link is gone; Intel controllers
  answer it while the connection still exists and then reject `Create
  Connection` for the address with `Connection Already Exists`, so the stack
  keeps the link and lets the application retry. Only `Unknown Connection
  Identifier` tears the host state down. The page loop is deadline-driven and
  polls `Stack::connect` (which reports an in-flight page as `WouldBlock`), so
  it recovers without a link event.
- **AVCTP header:** the first octet packs the transaction label in bits
  7..4, the packet type in bits 3..2, the command/response bit in bit 1, and
  the invalid-profile-identifier bit in bit 0. Single packets carry the profile
  identifier after that octet; start packets add a one-octet fragment count
  before the identifier; continue and end packets carry neither. Do not model
  the packet type as a separate octet.
- **AVRCP control frames:** a vendor-dependent PDU is
  `ctype, subunit address, 0x00, company 0x001958, PDU ID, reserved, parameter
  length, parameters`. Passthrough uses opcode `0x7C` and a two-octet operand
  list. The AV/C payload is inside AVCTP; do not prepend another AVCTP header.
- **AV/C header:** ctype is the low nibble of the first octet; the high nibble
  is reserved zero. A panel command uses subunit address `0x48` (PANEL, ID 0),
  not `0x4F` (ID 7 is the broadcast/ignore address). In a passthrough operand,
  bit 7 clear means pressed and bit 7 set means released. In a
  RegisterNotification response the parameters repeat the event identifier
  before the value; accept both the full list and a bare value.
- **AV/C unit info:** the response operands are
  `0x07, unit type/id, company id (3), optional unit UID (8)`. BTstack sends
  only the first five octets; accept the short form and leave the UID zeroed.
  SubunitInfo commands carry `0x07, 0xFF, 0xFF`, and the response page is in
  the high nibble of the first operand.
- **AVRCP browsing frames:** browsing PDUs are not AV/C. After the AVCTP profile
  identifier the payload is `PDU ID, parameter length, parameters`; responses
  start the parameters with a status octet. The browsing channel shares the
  transaction-label space with the control channel but has its own L2CAP CID.
- **L2CAP mode negotiation:** `L2capChannelParams::mode` is the preferred mode
  and `accept_modes` (default `L2capModeMask::ALL`) is what the channel may
  settle on. `PsmPolicy::accept_modes` also defaults to both modes, so a service
  follows the peer without extra configuration. After an `Unacceptable
  Parameters` response the channel retries once in its other accepted mode
  (`local_cfg_retried`). A second rejection closes the channel. Narrow
  `accept_modes` to enforce a mode.
- **Mode switch ordering:** when a Configure Request changes the mode, the
  replacement Configure Request must reach the peer before the Configure
  Response. The peer may open the channel as soon as it has the response, and
  a Configure Request on an open channel is a reconfiguration that many peers
  ignore (BTstack) or reject by closing the channel (Bose sinks). Queue the
  replacement request before answering; while our own Configure Request is
  still outstanding, hold the response in `deferred_config_response` and send
  it only after the replacement request is queued.
- **Positive ERTM configuration responses:** a successful Configure Response
  must carry the Retransmission and Flow Control option (capped by the values
  the peer offered) and the FCS option. A bare `Success` leaves the peer
  without our receive window and MPS and is not accepted by all peers.
- **Simultaneous mode negotiation:** both sides may send Configure Requests with
  different modes before either sees the other. If the outbound side followed a
  peer's Basic request (downgrade) while the responder followed the outbound
  side's ERTM request (upgrade), the two sides settle on different modes, each
  waiting for a response that carries the other mode. Keep ERTM when our own
  ERTM request is still outstanding, answer the peer's Basic request with
  `Unacceptable Parameters`, and let the peer follow the ERTM request. The
  rejecting side keeps the channel configurable and retries once, because the
  rejection may be an ordering artifact rather than a real parameter mismatch.
- **Deferred Configure Request responses:** a mode switch can be blocked by the
  channel's own Configure Request *or* by a sibling channel that owns the
  connection's single signaling transaction. In both cases hold the response
  until the signaling channel is free, then send the replacement Configure
  Request before the response. Never reject a mode the channel accepts merely
  because a sibling is configuring. `start_next_configuration` handles the
  sibling case and must surface any `ChannelOpened` effect it produces.
- **Unknown and unacceptable configuration options:** `Unknown Options` and
  `Unacceptable Parameters` both leave the channel in the configuration state so
  the requester can retry. Only structurally malformed options, a `Rejected`
  result, or a failed retry close the channel.
- **Mode switch precedence:** an ERTM Configure Request upgrades a Basic
  channel in either role, but a Basic request only downgrades a connection this
  side initiated (`ChannelDirection::Outbound`) and only when that side has no
  ERTM Configure Request outstanding. A responder keeps its preferred mode and
  answers a mismatched request with `Unacceptable Parameters`. Do not make the
  responder downgrade on a request while the initiator can upgrade, or the two
  sides keep swapping modes on every reconfiguration. Ignoring a Basic request
  while our own ERTM request is in flight is what breaks the crossed-request
  deadlock: otherwise each side follows the other's stale request and they end
  on different modes.
- **Multi-profile event fan-out:** `Input::from_event` maps the whole core event
  stream, so every profile facade in an application sees every
  `L2capChannelRequest`, `L2capChannelOpened`, and `L2capData`. A facade must
  ignore PSMs and CIDs it does not own; do not reject a foreign PSM or
  disconnect a foreign channel, or a composed app tears down another profile's
  channel (an A2DP source used to disconnect the AVRCP control channel this
  way). `L2capAccept`/`L2capReject` also treat `NotFound` as a no-op because a
  peer may close an inbound channel before the action is applied.
- **AVRCP control channel mode:** `AvrcpConfig::control_params` defaults to
  Basic mode but accepts ERTM, so CSR-based sinks (Bose speakers, for example)
  that request ERTM for AVCTP control are followed automatically. Narrow
  `accept_modes` only when a mode has to be enforced. `browsing_params` uses the
  same defaults, which covers BTstack's ERTM browsing channel without an
  explicit override.
- **AVRCP browsing transport:** `AvrcpConfig::browsing_params` selects the L2CAP
  parameters for the browsing channel. The default is basic mode, but BTstack's
  browsing service requires Enhanced Retransmission mode and an
  authenticated/encrypted link (it registers the PSM at security level 2). Set
  `browsing_params` to `L2capChannelParams::enhanced_retransmission` and secure
  the ACL link before starting AVRCP when interoperating with BTstack. Keep the
  PSM policy's accepted modes in sync for an inbound browsing channel.
- **AVRCP notifications:** a registered notification keeps the original
  transaction label. The target sends the initial value with ctype `INTERIM`
  and later changes with `CHANGED_STABLE` on the same label. Do not allocate a
  new transaction for a notification update, and do not clear the controller's
  pending entry after the interim response. Do release both sides once
  `CHANGED_STABLE` is sent or received: the controller must re-register, and a
  target that keeps the completed registration eventually runs out of slots.
  The controller accepts a `CHANGED_STABLE` under a fresh label by matching the
  event identifier to its outstanding registration, which is what Zephyr does.
- **AVRCP RegisterNotification length:** the command is `event (1) + playback
  interval (4)`, but the interval only matters for the playback-position event.
  Some controllers send the event identifier alone; BTstack and Zephyr accept
  that shape, so `Command::parse` does too and defaults the interval to zero.
- **AVRCP GetCapabilities count:** the capability count is advisory. Some
  targets omit it or overstate it, so `parse_capabilities` clamps it to the
  entries actually present instead of rejecting the response.
- **AVRCP malformed responses:** a controller response that cannot be decoded
  must cancel its pending transaction and surface `AvrcpEvent::Error`; letting
  the error propagate leaves the transaction to expire on its deadline and can
  delay every later command.
- **AVRCP target defaults:** `TargetConfig` drives automatic responses for
  element attributes, play status, capabilities, player settings, and empty
  browsing folders. Update it (or call the `notify_*` methods) when the player
  state changes; the facade never owns application media state.
- **AVRCP 1.6 cover art:** it is BIP Image Pull over OBEX/GOEP on a separate
  L2CAP channel discovered through SDP, not an AVCTP PDU. Enable
  `AvrcpConfig::cover_art` and publish a BIP Imaging Responder record (from
  `bt-classic-obex`) alongside the AVRCP 1.6 target record. The target returns
  its `TargetConfig::default_cover_art` handle for `DefaultCoverArt`; the
  controller discovers the BIP service, then sends OBEX `GET` requests for
  image properties, the image, and linked thumbnails. Image bytes never cross
  AVCTP.
- **Cover-art PSM advertisement:** an AVRCP target advertises its cover-art
  OBEX PSM as the second entry in the record's additional protocol descriptor
  list, after the browsing PSM. Use
  `avrcp_target_record_with_cover_art!(features, version, psm)`; BTstack's
  cover-art client and Zephyr's controller discover the PSM there, and a
  standalone BIP record alone is not enough for an AVRCP controller.
- **OBEX CONNECT and Who:** when a CONNECT request carries a `Target` header,
  the CONNECT response must echo the same UUID in `Who`, in addition to the
  `ConnectionId` header. Zephyr's OBEX client rejects a response without it.
- **Zephyr cover art:** BIP selects GOEP, which opens the OBEX channel in ERTM,
  and Zephyr's AVRCP and BIP L2CAP servers require `BT_SECURITY_L2`. Its host
  also needs `CONFIG_BT_L2CAP_FCS` to accept our FCS option. Queue each
  follow-up BIP `GET` from a work item: Zephyr's BIP client clears its response
  callback only after the response handler returns, so sending from inside the
  handler fails with `Previous operation is not completed`.
- **OBEX server teardown:** after answering an OBEX `DISCONNECT`, the server
  closes the L2CAP channel. Signaling PDUs are emitted before queued ACL data,
  so the Disconnection Request can overtake the OBEX response at the peer. Do
  not make the peer's OBEX disconnect callback the only path that tears down a
  higher layer (AVRCP); drive that teardown explicitly as well.
- **Cover-art event routing:** the embedded OBEX session uses the standard OBEX
  PSM `0x1001`, but its SDP discovery and L2CAP channel share the core's SDP
  and L2CAP events with AVCTP. `Engine::handle_core_event` routes SDP events to
  the cover-art session while it is discovering and routes L2CAP data/closes by
  the session's channel ID. Do not start the AVRCP and BIP SDP discoveries at
  the same time, and do not register the OBEX PSM with an `auto_accept` policy
  on the target side or the target will not see `L2capChannelRequest`.
- **Cover-art buffers:** the embedded BIP client/server use 512-octet packets
  and bodies. Advertise and honour `max_packet`, chunk larger objects with
  `respond_cover_art`, and keep SRM state consistent: with SRM active the
  target may stream several responses without a new `GET`, while without SRM
  each `Continue` needs another bare `GET`.
- **OBEX header encoding:** the two high bits of the header identifier select
  UTF-16BE (2-octet length), byte sequence (2-octet length), one-octet value,
  or four-octet value. The constants in `bt-classic-obex::header::id` are the
  complete wire identifiers. Unicode strings include a trailing NUL; `Type`
  is a NUL-terminated byte string.
- **BIP image handles:** AVRCP 1.6 cover-art handles are seven-character ASCII
  strings, not 16-octet binary values. They travel in the BIP `ImageHandle`
  header (`0x30`, UTF-16BE) and the image descriptor uses `0x71`.
- **OBEX SRM:** a client requests single-response mode with the `SRM` header;
  a server confirms it in the first response and may then stream `Continue`
  responses without further `GET` requests. Without SRM, the client sends a
  bare `GET` after each `Continue`. Do not send multiple unconfirmed responses.
- **OBEX packet boundary:** one L2CAP SDU carries one complete OBEX packet.
  `ObexSession` returns `Malformed` for a declared length that does not match
  the SDU; it never treats a trailing partial frame as valid.
- **OBEX connection ID:** the server picks the OBEX `ConnectionId` from its
  L2CAP channel identifier. Include it in every request and response after
  `CONNECT`; clients accept peers that omit it.
- **OBEX MOPL and L2CAP MTU:** a peer may advertise an OBEX MOPL larger than
  its L2CAP receive MTU. Android and iOS do this routinely. `ObexSession`
  clamps `peer_max_packet` to the negotiated MTU and bounds every outgoing
  packet with `outgoing_max_packet()`; without that check `Stack::l2cap_send`
  rejects the SDU after the OBEX layer has accepted it, so chunk larger
  objects to `outgoing_max_packet()`.
- **HID:** HIDP uses separate L2CAP control (`0x0011`) and interrupt (`0x0013`)
  channels. Keep boot and report protocol paths separate, and treat the report
  descriptor as application data with an optional bounded walker. Both PSMs
  are registered with manual policies so the device facade sees every inbound
  channel request; a reconnect-initiating device can open the channels before
  the host completes SDP discovery.
- **HIDP report IDs:** HIDP does not signal report IDs on the wire. The peer's
  report descriptor decides whether the first byte of SET_REPORT, GET_REPORT,
  and DATA is a report ID. The host detects this with
  `descriptor::uses_report_ids` from the SDP `HIDDescriptorList` (or an
  explicit `HidHostConfig::report_ids`), and the device uses
  `HidDeviceConfig::report_ids`. Report type `Other` (GET_PROTOCOL/GET_IDLE
  responses) never carries a report ID, even when report IDs are in use.
- **HID data before discovery:** a device can send an input report as soon as
  both channels open, before the host has read the report descriptor. The host
  drops HIDP data until discovery completes, because parsing it without the
  descriptor's report-ID declaration would hand the application misparsed
  bytes. Do not treat that as an error; the connection is still valid.
- **HID header layout:** HID_CONTROL, HANDSHAKE, GET/SET_PROTOCOL, and
  GET_IDLE use the low header nibble as their parameter; SET_PROTOCOL carries
  the protocol in bit 0 with no payload; GET_REPORT/SET_REPORT put the report
  type in bits 1..0 and the GET_REPORT buffer-size flag in bit 3; SET_IDLE
  carries the idle rate as a separate octet. DATC is deprecated and reported as
  an unsupported transaction.
- **HID GET_REPORT responses:** a device surfaces GET_REPORT as
  `HidEvent::ReportRequest` and must answer with `respond_report` or
  `respond_handshake`. When a second request arrives while one is pending, the
  facade replies `NotReady` instead of overwriting the pending request. A host
  receives the device's DATA response as `InputReport`/`OutputReport`/
  `FeatureReport`.
- **HID malformed control requests:** a device answers a malformed
  GET_REPORT/SET_REPORT/GET_PROTOCOL/SET_PROTOCOL/GET_IDLE/SET_IDLE instead of
  dropping it. A missing report ID in a descriptor that declares one maps to
  `InvalidReportId`; other parse errors map to `InvalidParameter`, and an
  unsupported transaction maps to `UnsupportedRequest`. Silent drops leave the
  host waiting for its response timeout.
- **HID SDP records:** use `hid_device_record!` with a static descriptor. The
  control PSM lives in `ProtocolDescriptorList`; the interrupt PSM lives in
  `AdditionalProtocolDescriptorList`. The descriptor is encoded as an SDP
  text/octet string with descriptor type `0x22`. Keep the record handle inside
  `HID_HANDLE_RANGE` and the attributes strictly ascending.
- **HID SDP PSM fallback:** HIDP fixes the control and interrupt PSMs, and the
  Linux kernel's HIDP transport ignores the record's copies and uses the
  well-known values. Some devices therefore ship an incomplete record. A
  missing control PSM defaults to `0x0011`, and a missing or echoed interrupt
  PSM defaults to `0x0013`; honour a different, explicit interrupt PSM.
- HID interop: BTstack is the only pinned peer with a native HID
  implementation. Its HID device uses Report ID 1 and its host is driven via
  `HID_SUBEVENT_*`. BTstack restores `HID_HOST_CONNECTION_ESTABLISHED` only
  after the SET_REPORT_RESPONSE callback returns, so issue the follow-up
  GET_REPORT from a short timer rather than from inside that event. The BTstack
  HID device also sends an input report immediately on channel open, before SDP
  discovery, which is why the host drops pre-discovery data.
- **SDP service search:** a record matches when every UUID in the search
  pattern appears anywhere in the record, not only in `ServiceClassIDList`.
  AVCTP peers search for the AVCTP protocol UUID, which lives in the protocol
  descriptor lists; matching only class IDs makes their AVRCP discovery fail
  with `SDP_SERVICE_NOT_FOUND` (`0x82`).
- **Alloc mode keeps the capacity bounds:** the `alloc` feature changes where
  collection storage lives, not how much is allowed. `push`,
  `extend_from_slice`, `resize`, and `insert` still fail at `N`, so overflow
  tests and `NoResources` paths behave identically in both builds. An allocation
  failure is reported through the same capacity error, and the final binary
  needs a global allocator. The `DefaultStack` alias itself differs: the `alloc`
  build uses 16/64/128 table capacities instead of 4/8/16, so code that names
  the concrete `Stack<...>` parameters must not assume the bounded defaults.
  Read `Stack::*_CAPACITY` instead of duplicating the numbers. Do not make the
  bound growth-dependent without auditing the wire parsers (AT lines, SDP
  responses, L2CAP reassembly, PCM rings), which rely on push failure to reject
  oversized input.
- **Slot tables grow on demand:** `L2capState`, `GapState`, `SdpState`, and
  `ScoState` store `Vec<Option<T>, N>` rather than `[Option<T>; N]`. Their
  vectors start empty and gain a `None` slot only when a new connection,
  channel, or link is allocated, so under `alloc` their memory tracks live
  slots. Iterate `0..table.len()`, never `0..MAX_*`, and allocate a slot through
  the `free_*_slot`/`evictable_slot` helpers before indexing; growth failure
  (capacity or allocation) maps to `NoResources`/`None`. Do not switch to
  `Vec<T>` plus `swap_remove`, because `PendingKind` and device-slot events keep
  the slot indices stable.
- **Logging is compile-time gated:** the level macros (`error!`, `warn!`,
  `info!`, `debug!`, `trace!`) and their shared `log_at!` expansion are always
  defined, but without the `log` feature *and* a backend (`std` or `defmt`) they
  expand to an empty block, so call sites stay unconditional and a build without
  it contains no log code (arguments are not evaluated). Two cfg-selected
  definitions provide that: `#[cfg]` inside a single `macro_rules!` body would
  be resolved against the *calling* crate. Core call sites import the same
  macros, so they are unconditional too. A backend is separate: `std` renders
  through `log`, `defmt` through defmt, and `std` wins when both are on (which
  is what `--all-features` does). `log` without a backend is also a no-op, so a
  logging build always costs nothing without a backend. `/README.md` documents
  the host commands.
- **Log call-site shape:** import the level macros directly
  (`use bt_classic_core::{debug, info, warn};` or `use crate::{debug, info,
  warn};` inside the core) and call them as `info!("l2cap", "channel opened",
  u16("cid", cid), bool("auto_accept", auto_accept))`. The macro renders
  `layer: what`; the remaining arguments are `Line` method calls
  (`text`/`bool`/`dec`/`u8`/`u16`/`u32`/`hex`). A call with no fields is just
  `info!("runner", "initializing stack")`. Use the closure form
  (`info!("layer", "what", |line| { ... })`) only for conditional or looped
  bodies; do not use `|_line| {}` for empty records. Import only the levels a
  module uses, or `-D warnings` rejects the unused rest. These names shadow the
  `log` crate's macros when both are imported; qualify backend calls as
  `log::info!` if a module needs both.
- **Log contents:** packet bytes are dumped only at the HCI boundary; do not
  add another hex dump of the same packet at L2CAP, SDP, RFCOMM, HFP, AVCTP,
  OBEX, HIDP, or RTP. Log instead why a branch was taken, a negotiation outcome
  or fallback, a deferred operation or timer, a rejection or drop reason, and a
  lifecycle transition. Levels are `ERROR` for invariant failures, `WARN` for
  malformed input/drops/rejections/timeouts/retries/security blocks, `INFO` for
  link/channel/session/stream up or down and codec selection, `DEBUG` for
  state-machine decisions and negotiations, and `TRACE` for byte-level detail.
- **Log secrets:** never render HCI parameters directly. The HCI call sites use
  `trace!` with `hci::event::carries_secret` and `Command::carries_secret` and
  print `<redacted>` for link keys, PINs, passkeys, and OOB data. A new
  secret-carrying command or event needs a matching entry in those predicates.
- **Log record size:** `log::Line` is a fixed `LINE_LEN` buffer; hex dumps are
  truncated at a byte boundary and end with `..`. SCO records log the packet
  length, the owning handle, and the packet's `Instant` (`us=`): the timestamp
  is what makes the codec pacing visible in a trace. Sample bytes are never
  logged.
- **Logging tests:** host log output needs the harness feature, not just the
  environment variable: `BT_LOG=<level>[,<module>=<level>...] cargo test
  -p bt-classic-tests --features log ...` and
  `cargo test -p bt-classic-interop-tests --features log ...`.
- **SDP truncated attribute lists:** some servers cap a response at their own
  L2CAP MTU and cut the attribute list mid-element, leaving the enclosing
  SEQUENCE lengths pointing past the included bytes (CSR-based Bose headsets do
  this). The `AttributeListByteCount` field is authoritative: the parser clamps
  such elements and drops the incomplete trailing attribute instead of
  returning `Malformed`. Do not reintroduce a strict `used == count` check;
  `sdp/pdu.rs` keeps a golden vector from a Bose capture.
- **Deferred L2CAP, SCO, and SDP operations:** `bt_classic_core::PendingActions`
  bundles `PendingL2cap`, `PendingSco`, and `PendingSdp`, which queue operations
  that returned `WouldBlock`; every service pass must call `retry` or the
  operation is silently dropped. The queues have fixed capacities and report
  `NoResources` when full. `L2capAction::apply` and the profile action helpers
  use them. The A2DP
  example hit this after an AVRCP SDP failure, when the AVRCP control-channel
  connect was deferred while the SDP channel was still closing.
- **Static SDP DB:** validate record handles and attribute ordering at startup.
- **Event borrow model:** payload events borrow internal storage. Do not call
  ingress while an event is alive.
- **One command in flight:** the scheduler deliberately serializes HCI
  commands. Do not assume concurrent command completion.
- **Zephyr security:** Zephyr's AVDTP L2CAP server requires `BT_SECURITY_L2`,
  so every Zephyr A2DP test authenticates and encrypts before A2DP. Start the
  peer with `Peer::spawn_encrypted` and answer SSP on the Rust side.
- **Zephyr SDP:** Zephyr's SDP client uses a 64-byte L2CAP receive MTU. The
  SDP server must split a Service Search Attribute response across continuation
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
- **Zephyr pinned patches:**
  `testing/bt-classic-interop-tests/interop/zephyr/patches/` fixes two 64-bit
  `native_sim` issues in Zephyr 4.4.2 (BR/EDR signaling-pool user data and the
  userchan read frame). The build script applies them to the ignored workspace;
  re-check them when moving the pin.
- **Zephyr console parsing:** the app emits `READY`/`EVENT`/`RESULT`/`ERROR`
  lines. Keep those prefixes stable; `zephyr_peer.py` turns them into the
  standard result file and tolerates unrelated log output.
- **Zephyr child lifetime:** `zephyr.exe` runs as a child of `zephyr_peer.py`.
  Keep the `die_with_parent` pre-exec hook: the Rust harness may kill the
  supervisor without unwinding, and an orphaned `native_sim` process spins at
  full CPU on the abandoned H4 socket.
- **Peer shutdown errors:** a peer that exits while data is queued makes the
  Unix socket report `ECONNRESET` instead of EOF. `HciLink::service` treats
  reset/aborted/broken transports as a closed link, so lifecycle drains end
  cleanly.
- **HSP PCM:** the facade rings hold 8 kHz, 8-bit mono samples. The controller
  applies CVSD; do not feed 16-bit PCM without converting it and do not add a
  host-side CVSD codec for the standard HCI path. `ScoParams::cvsd()` selects
  `VoiceSetting::CVSD` (`0x0060`: 8-bit linear PCM input, CVSD air coding);
  mSBC uses the transparent voice setting and a host codec instead.
  `poll_action` produces `SendSco` when the pacing deadline expires, and the
  packet is removed from the ring at that point. Call `poll_sco` to keep the
  controller queue drained; a rejected `SendSco` loses the packet.
- **HSP pacing:** audio output is paced at 8 kHz from
  `HspConfig::sco_packet_len`. `handle_timeout` must be called at
  `next_deadline`, or audio stalls until the next input event.
- **HSP SDP records:** the record macros always include
  `RemoteAudioVolumeControl`. Attribute IDs must stay strictly ascending inside
  the record; `ServiceName` (`0x0100`) precedes the volume attribute (`0x0302`).
- **HSP Audio Gateway:** register RFCOMM PSM `0x0003` with a manual policy and
  call `listen` before the ACL link arrives (or immediately after
  `Connected`). The facade auto-accepts inbound DLCs on the configured server
  channel.
- **BTstack encryption after authentication:** BTstack sends its own
  `Set Connection Encryption` as soon as authentication completes. An explicit
  Rust `encrypt` call can therefore overlap a peer-initiated procedure and
  return `WouldBlock`, and both controllers can report the same encryption
  state. `SecurityManager` retries `WouldBlock`; the controller-side failure,
  timeout, and on/off/on transitions are covered in-process by
  `bt-classic-tests`.
- **HSP SCO handles:** `SetupSco`, `AcceptSco`, and `RejectSco` carry the ACL
  handle; `SendSco` and `DisconnectSco` carry the SCO handle from
  `ScoConnected`. Do not mix them up.
- **HSP interop SCO framing:** the Rust H4 reader expects the controller-to-host
  packet-status octet as a payload prefix. `peer_common.ClassicController`
  advertises that convention through `sco_status_prefix` on the Rust-facing
  controller; Bumble's own host uses the handle flags instead.
- **HSP interop controller buffers:** Bumble reports zero synchronous buffers by
  default, which makes the core believe it can never submit an SCO packet. The
  shared `ClassicController` therefore advertises 60-byte buffers and handles
  both legacy SCO and enhanced eSCO setup/accept commands.
- **HFP SLC ordering:** the Audio Gateway marks the SLC established when it
  receives `AT+CMER`, then sends `AT+BAC` if both sides advertise codec
  negotiation. The Hands-Free unit finishes its optional `AT+CLIP`/`AT+CCWA`/
  `AT+NREC`/`AT+CMEE` steps before it reports `ServiceLevelConnection`. Do not
  assume the two sides emit that event on the same RFCOMM frame.
- **HFP 0.96 and rejected BRSF:** an Audio Gateway advertising HFP 0.96
  carries its features in SDP and may not implement `AT+BRSF`. The Hands-Free
  unit skips the exchange and masks the SDP feature bits to the low five. A
  missing profile version must not trigger that path (Bumble's AG record puts
  the Audio Gateway service UUID in `BluetoothProfileDescriptorList`, so the
  Hands-Free version lookup finds nothing); send `AT+BRSF`, and fall back to the
  SDP features if the gateway answers `ERROR`.
- **HFP codec negotiation:** when both sides advertise codec negotiation and
  mSBC is enabled, BOTH sides advertise their codec list with
  `AT+BAC=<codec list>`: the Hands-Free unit after `AT+BRSF`, and the Audio
  Gateway once the SLC is up (`AT+CMER` answered), which is what HFP 1.6
  section 4.11.1, BlueZ, BTstack, and Zephyr do. The Audio Gateway then selects
  a codec with the `+BCS: <id>` unsolicited result, and the Hands-Free unit
  confirms with `AT+BCS=<id>` before the gateway opens eSCO. The Hands-Free
  unit may request setup with `AT+BCC`. An unsupported `+BCS` offer makes the
  unit re-send `AT+BAC`. Some Hands-Free units also send `AT+BAC` themselves
  (Bose headsets do), so the gateway keeps accepting one; do not drop that
  path, and do not remove the gateway's own advertisement: a unit that needs
  the Audio Gateway's list keeps its narrowband audio path and plays noise
  when the host then sends mSBC frames over a transparent eSCO link.
- **HFP incoming eSCO:** when accepting an incoming eSCO request, use the codec
  selected by the `+BCS`/`AT+BCS` exchange. Re-deriving it from the peer's
  advertised codec list falls back to CVSD after a successful mSBC negotiation.
- **HFP mSBC interop:** live peers need an explicit wideband mode
  (`PeerOptions::wideband`, passed as `--wideband`). BTstack needs
  `ENABLE_HFP_WIDE_BAND_SPEECH` and a clean rebuild when `btstack_config.h`
  changes; its peer disables the in-band ring tone because BTstack otherwise
  opens a CVSD SCO link before the call is answered. Zephyr needs
  `CONFIG_BT_HFP_*_CODEC_NEG`/`_CODEC_MSBC`, an AG `.codec` callback, and HFP 1.6
  or newer in the SDP record so its HF keeps the wideband features. BTstack and
  Zephyr use the legacy setup command for transparent-codec links;
  `peer_common.py` maps a transparent voice setting onto an LMP eSCO request.
- **HFP PCM format:** `write_pcm`/`read_pcm` use 8-bit samples and are intended
  for CVSD. mSBC is 16 kHz and needs `write_pcm_i16`/`read_pcm_i16`; the ring
  stores signed 16-bit samples for both codecs. Pacing is 7.5 ms per packet
  (60 samples at 8 kHz, 120 samples at 16 kHz).
- **HFP indicator layout:** `+CIEV` indices follow the Audio Gateway's
  `+CIND=?` declaration. The Hands-Free unit must map names to indices instead
  of assuming the fixed AG order. Track up to ten indicators so a vendor
  indicator inserted before the standard list does not discard the layout.
- **HFP boolean parameters:** `AT+CLIP`, `AT+CCWA`, and `AT+NREC` take only the
  first comma-separated field; some units append the 3GPP service class (for
  example `AT+CCWA=1,1`).
- **HFP SCO fallback:** an SCO link cannot carry mSBC. If the negotiated codec
  is mSBC but the link comes up as SCO, the profile falls back to CVSD.
- **Shared RFCOMM session:** `bt_classic_hfp::AudioGateway` owns one
  `RfcommSession` and registers one server channel per profile; the two
  channels must differ and the SDP records must advertise them. It builds the
  session with `auto_accept = false` so it can accept inbound DLCs itself and
  route them by server channel (`RfcommEvent::Incoming`), then feeds the
  selected engine `ChannelOpened`/`Data`/`Closed`. Do not create two RFCOMM
  facades for one link: each owns a multiplexer and they would both accept the
  same L2CAP channel. SCO events are routed only to the first profile whose SLC
  opened because the core has one synchronous link per ACL connection.
- **HSP peer AT framing:** BTstack's HSP parsers accept one AT line per RFCOMM
  packet. The HSP engine therefore waits for the DLC transmit queue to drain and
  emits one complete line per frame; do not coalesce queued responses.
- **BTstack HSP PCM:** the BTstack peer defines `ENABLE_SCO_OVER_HCI` and
  registers `hci_register_sco_packet_handler`, then fills SCO packets with
  `hci_send_sco_packet_buffer`. HSP sets up a legacy SCO link without an L2CAP
  security gate, so BTstack does not query remote features automatically; call
  `hci_remote_features_query` on ACL connection complete or
  `hci_get_sco_packet_length_for_connection` returns 3 (zero payload). The
  Rust-facing controller must set `sco_status_prefix` in every supervisor.
- **HFP AT framing:** responses and unsolicited results use `<CR><LF>` framing;
  AT commands end with a lone `<CR>`. The Audio Gateway emits one complete AT
  line per RFCOMM frame and never appends a second line behind a frame that is
  still waiting for credits. Zephyr's HFP implementation parses only one AT
  command per RFCOMM frame, so coalescing breaks it.
- **HFP RFCOMM size:** `HfpConfig` raises the RFCOMM information-field size to
  `HFP_RFCOMM_FRAME_SIZE` (512). The generic RFCOMM default of 127 cannot carry
  the `+CIND` indicator list, and Zephyr rejects an oversized send.
- **HFP unknown commands:** syntactically valid commands the profile does not
  implement are `AtCommand::Unsupported`, not `AtCommand::Invalid`. The Audio
  Gateway answers `ERROR` without incrementing `protocol_errors`. Peers query
  optional commands such as `AT+COPS?` during SLC.
- **Zephyr HFP AG:** its `connected` callback runs before
  `notify_ongoing_calls`, which resets the internal call-setup indicator. The
  test peer defers `bt_hfp_ag_remote_incoming` to a work item and disables
  in-band ringing so the call and SCO setup stay deterministic.
- **HFP interop PCM:** only Bumble exchanges PCM. BTstack and Zephyr assert the
  SLC, call, and audio-link control plane in this harness.

## Milestone history

The detailed per-milestone implementation notes that used to live in `PLAN.md`
were removed once the work landed. In short:

- The core HCI/L2CAP/GAP/SDP stack, ERTM, the A2DP/AVDTP/SBC/RTP stack, the
  mSBC codec and H2 framing, the golden-vector corpus, and the Bumble/BTstack
  A2DP interop harness are complete. SCO/eSCO synchronous transport (M1) is
  complete. Profile infrastructure (M2) is complete. RFCOMM (M3) is complete:
  the frame/MCC codec, multiplexer and DLC state machines, credit flow control,
  SDP server-channel helpers, golden vectors, and two-stack integration tests
  landed. Live RFCOMM interop covers both multiplexer roles against Bumble,
  BTstack, and Zephyr.
- HSP (M4) is implemented and covered by two-stack simulated tests: SDP
  discovery, RFCOMM AT setup, volume, ring/answer, SCO audio, PCM flow, security
  gating, and teardown. Live HSP interop covers both roles against BTstack, the
  only peer with a native HSP implementation, and exchanges PCM over the raw
  SCO HCI path.
- HFP (M5) is implemented and covered by two-stack simulated tests: SLC
  establishment, feature and indicator negotiation, call lifecycle, dialling,
  CVSD and mSBC codecs, codec fallback, PCM flow, security gating, and teardown.
  Live HFP interop now covers both roles against Bumble, BTstack, and Zephyr on
  CVSD and on mSBC negotiation-only sessions; Bumble also exchanges CVSD PCM
  over the virtual SCO link.
- AVRCP (M6.1) is implemented and covered by codec goldens and two-stack
  simulated tests: SDP discovery, control and browsing channels, control
  commands, metadata, play status, capabilities, notifications, absolute
  volume, passthrough, browsing responses, transaction timeouts, malformed
  input, and teardown. Live AVRCP interop now covers both roles against Bumble
  and BTstack, including metadata, notifications, and volume; BTstack also
  covers live browsing in both directions over ERTM. Bumble has no browsing
  channel, so its coverage stays control-only.
- The remaining A2DP interop items (pinned CI job, hermetic transcript replay,
  optional BlueZ peer, and A2DP parser fuzzing) are tracked under the
  interoperability milestone in `PLAN.md`.
- M6.2 is implemented: `bt-classic-obex` provides OBEX/GOEP and BIP Image
  Pull, the AVRCP facades embed the client/server and expose cover-art
  actions/events, the target returns its `DefaultCoverArt` handle, and live
  interop covers our controller against Zephyr's BIP responder and our target
  against BTstack's cover-art client and Zephyr's cover-art controller.
  Simulated tests cover SRM, continuation, chunking, the default handle, and
  independent teardown. BTstack has no BIP Image Pull responder; Bumble has no
  BIP/OBEX implementation.
- M7 is implemented: `bt-classic-hid` provides the HIDP codec, host/device
  facades, boot and report protocols, report and control transactions, a
  bounded descriptor walker, and HID SDP records. Simulated two-stack tests
  cover discovery, both channels, reports, protocol/idle changes, report IDs,
  malformed input, security gating, and teardown. Live interop covers our host
  against BTstack's HID device and our device against BTstack's HID host;
  Bumble and Zephyr have no HID implementation.
- M10 is implemented: `bt-classic-embassy` drives the core and profiles
  unchanged over `bt-hci` transports. The async `Runner` selects between
  controller input, core/profile deadlines, and outbound writes; the blocking
  `BlockingRunner` provides the same loop for polled transports. Integration
  tests cover stack initialization over fake async and blocking transports,
  A2DP SDP discovery through the runner, reserved-handle rejection, and busy
  write backpressure. The separate `examples-embassy` crate uses `bt-hci-linux`
  for A2DP source streaming and for HFP/HSP Audio Gateway sessions with a real
  headset.

When a milestone lands, update `PLAN.md`, this file's "Current state" and
"Known pitfalls" sections, and `README.md` if the crate list or public usage
changed.
