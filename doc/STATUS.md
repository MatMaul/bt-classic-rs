# Status

This document records what is implemented and the per-milestone history. The
forward-looking plan is in [`PLAN.md`](../PLAN.md).

## Implemented baseline

- HCI command encoding and event parsing for the BR/EDR subset used by GAP,
  L2CAP, SDP, and A2DP.
- Initialization, command scheduling/correlation/timeouts, ACL credits, and
  bounded event queues.
- GAP discovery, names, ACL connections, link information, roles, SSP/legacy
  pairing, authentication, and encryption.
- Per-link link supervision timeouts (`Write Link Supervision Timeout`)
  through `HostConfig::link_supervision_timeout` for every new ACL link and
  `Host::set_link_supervision_timeout` for an established one. The local role
  requested when auto-accepting an inbound ACL link is configurable through
  `HostConfig::accept_role`.
- Local EIR construction and advertisement (`Write Extended Inquiry Response`),
  including `EirAdvertisement`, `HostConfig::eir`, and `Host::set_eir`.
- L2CAP basic mode, ERTM, and Streaming mode, including multi-channel-per-PSM
  support, FCS, retransmission/reliability, and per-channel cleanup. Mode
  configuration follows a peer's ERTM or Streaming request and settles on Basic
  when the peer requires it.
- SCO/eSCO synchronous audio: setup, accept/reject, enhanced eSCO parameters,
  voice settings, bounded per-link TX/RX buffers, and SCO packet credits.
- SDP server/client with a static `ServiceSet` registry and continuation.
- Profile SDP UUID constants (HSP, HFP, AVRCP, AVCTP, AVDTP, RFCOMM, Serial
  Port, OBEX, BIP, AVRCP cover art, PBAP, MAP, BNEP, and PAN roles), const record
  constructors, the `sdp_services!` composition macro, and documented per-profile
  record-handle ranges. A `Service` exposes the bearer endpoints derived from its
  record, and the composed stack validates its plan against the registry.
- A2DP/AVDTP/SBC/RTP source and sink, delay reporting, and live
  Bumble/BTstack/Zephyr interoperability. The Zephyr peer covers streams and
  source-driven lifecycle in both directions, plus multi-endpoint discovery,
  RTP header status, rejections, and raw AVDTP transactions. Sink media
  impairment, jitter, and PCM ring behaviour are asserted in-process by
  `bt-classic-tests`.
- RFCOMM: TS 07.10 frame/FCS coding, multiplexer startup, DLC setup and
  teardown, PN/RPN/RLS/MSC/FCON/FCOFF/TEST/NSC commands, credit-based flow
  control, per-DLC bounded TX buffers, retry timers, inbound acceptance, and
  RFCOMM SDP server-channel helpers. Live interoperability covers both
  multiplexer roles against Bumble, BTstack, and Zephyr.
- SPP: `bt-classic-spp` provides the `Spp` serial-port facade, the Serial Port
  service record (`0x1101`, SPP 1.2) through `spp_record!`, client-side SDP
  discovery of the peer's RFCOMM server channel, direct-channel connection,
  bounded byte-stream send/receive, partial-write reporting with `WriteReady`,
  manual or automatic inbound-channel acceptance, link-security gating, and
  close-versus-disconnect teardown. Simulated two-stack tests cover discovery,
  both acceptance modes, direct channel setup, bidirectional data, security
  gating, link loss, and record validation. Live SPP interop covers both roles
  against BTstack, which implements the SPP server record helper and an SDP
  RFCOMM-channel client. Bumble and Zephyr have no SPP profile implementation.
- mSBC for HFP wideband speech: the fixed 15-block configuration, raw `AD`
  frames, H2 packet framing, sequence-gap reporting, and packet-loss
  concealment, verified against FFmpeg in both directions.
- HSP 1.2: `HspHeadset`/`HspAudioGateway` facades, SDP discovery of the Audio
  Gateway's RFCOMM channel, the bounded `AT+CKPD`/`AT+VGS`/`AT+VGM`/`RING`
  engine, link security gating, 8 kHz PCM rings over caller-provided storage,
  and SCO setup/teardown with underrun/overrun reporting. An Audio Gateway can also initiate the SLC
  (discover the peer's Headset record and open RFCOMM), and a Headset can listen
  for it. HSP SDP records are built with `hsp_headset_record!`,
  `hsp_audio_gateway_record!`, or `hsp_records!`. Live HSP interoperability
  covers both roles against BTstack, the only peer with a native HSP
  implementation, and exchanges PCM over the raw SCO HCI path.
- HFP: `HfpHandsFree`/`HfpAudioGateway` facades, SDP discovery of the Audio
  Gateway, the SLC state machine (`AT+BRSF`, `AT+CIND=?`/`?`, `AT+CMER`,
  `AT+CHLD=?`, `AT+CLIP`, `AT+CCWA`, `AT+NREC`, `AT+CMEE`), indicator and call
  state tracking, call control (`ATA`, `AT+CHUP`, `ATD`, `AT+BLDN`, `AT+CHLD`),
  volume control, CVSD and mSBC codec negotiation (`AT+BAC`/`AT+BCC`/`AT+BCS`),
  and 8-bit/16-bit PCM rings over caller-provided storage in SCO/eSCO. An Audio Gateway can also
  initiate the SLC: it discovers the peer's Hands-Free record and opens the
  RFCOMM DLC on its server channel, and a Hands-Free unit can listen for such a
  connection. HFP SDP records are built with `hfp_hands_free_record!`,
  `hfp_audio_gateway_record!`, or `hfp_records!`.
- HFP and HSP are separate crates. Each exposes a session-less core
  (`HfpCore`, `HspCore`) and standalone facades. `bt-classic-stack` owns the
  shared `RfcommSession`, registers a distinct server channel per configured
  audio profile, routes inbound DLCIs by server channel, and arbitrates the one
  SCO link between the two cores. Simulated two-stack tests cover an HFP
  Hands-Free unit and an HSP headset over one shared session.
- AVRCP: AVCTP over L2CAP PSMs `0x0017` and `0x001B` with transaction
  labels, single/start/continue/end packets, fragmentation, reassembly, and
  transaction timeouts; the AV/C ctype/address/opcode codec; capabilities,
  player application settings, element attributes, play status, register
  notification, absolute volume, addressed player, and the AVRCP 1.4 browsing
  PDUs; `AvrcpController`/`AvrcpTarget` facades; and controller/target SDP
  records through AVRCP 1.6. A controller falls back to the well-known control
  PSM when SDP discovery fails. Live AVRCP control-channel interop covers both
  roles against Bumble and BTstack. BTstack also covers live browsing in both
  directions over an encrypted ACL link and an ERTM browsing channel; Bumble has
  no browsing implementation.
- AVRCP 1.6 cover art: a separate `AvrcpCoverArt` facade owns the
  `bt-classic-obex` BIP Image Pull client/server on a separate OBEX L2CAP
  channel; the core AVRCP facades carry no cover-art state or buffers. The
  target returns its `DefaultCoverArt` image handle through
  `GetElementAttributes`, the controller
  discovers the BIP Imaging Responder over SDP, and both roles stream image
  properties, images, and linked thumbnails in bounded chunks without putting
  image bytes in AVCTP messages. Live interop covers our controller against
  Zephyr's BIP responder, and our target against BTstack's cover-art client and
  Zephyr's cover-art controller. BTstack has a cover-art client but no BIP
  responder; Zephyr has both roles. Bumble has no BIP/OBEX implementation, so it
  does not run cover-art tests. Our target advertises the cover-art PSM in the
  AVRCP record's additional protocol descriptor list. Zephyr's AVRCP/BIP servers
  require `BT_SECURITY_L2`, GOEP selects ERTM for OBEX, and Zephyr needs
  `CONFIG_BT_L2CAP_FCS` to accept our FCS option.
- OBEX/GOEP and BIP Image Pull: the `bt-classic-obex` crate provides a pure,
  transport-neutral `ObexSession` (CONNECT/DISCONNECT/GET/PUT/ABORT/SETPATH,
  headers, application parameters, bounded body streaming, continuation, and
  SRM/SRMP), thin `ObexL2capTransport` and `ObexRfcommTransport` transports.
  The transports own transport policy and lifecycle but take `&mut ObexSession`;
  a profile facade owns exactly one session even when it listens on both
  bearers. The L2CAP transport owns PSM/MTU and security policy,
  `register_psms`, and the L2CAP lifecycle. The RFCOMM transport reassembles the OBEX byte stream by the
  3-byte length and emits actions for a shared `RfcommSession`, with
  credit-aware `WouldBlock` retry without packet loss or duplication. SDP
  parsing is bearer-aware (L2CAP, RFCOMM, both, and fallback). The
  core `SdpProbe` descriptors drive SDP discovery in the client facades: BIP,
  PBAP, and MAP each own one and pass the selected bearer to
  `connect_direct`/`connect_channel`, so the transports and servers carry no
  discovery state. BIP Image Pull `BipClient`/`BipServer` helpers, image-properties parsing, and
  Imaging Responder records use the L2CAP adapter. Simulated two-stack tests
  cover SDP discovery, direct-PSM connect, image properties, SRM and non-SRM
  chunked images, thumbnails, malformed input, security gating, and teardown.
  RFCOMM framing tests cover every split boundary, coalesced packets, malformed
  lengths, disconnect mid-packet, and WouldBlock retry.
- MAP: `bt-classic-map` provides `MapClient`/`MapServer` MAS facades and
  `MapNotificationClient`/`MapNotificationServer` MNS facades over OBEX on
  L2CAP or shared RFCOMM. The server facades are split by bearer at
  construction: L2CAP-only, RFCOMM-only, or dual. It includes client-side
  MAS/MNS discovery, L2CAP/RFCOMM/dual-bearer records, bearer selection, the
  MAP application-parameter codec, mailbox folder helpers, bounded message and
  folder listing parsers, event-report and bMessage access, folder navigation,
  listings, message download/upload, message status, notification registration
  and filtering, conversation listings, and owner status. Simulated two-stack
  tests cover MAS over L2CAP and shared RFCOMM, notification registration,
  message listings and downloads, uploads, status updates, and MNS event
  reports. Live interop runs both Zephyr v4.5 MAP roles over L2CAP: our MAS
  client against Zephyr's MSE and Zephyr's MCE against our MAS server.
- PBAP: `bt-classic-pbap` provides `PbapClient` and `PbapServer` facades over
  the new OBEX core, Phonebook Access PCE/PSE SDP records (L2CAP, RFCOMM, and
  dual-bearer), bearer selection from the PSE record, the PBAP
  application-parameter codec (order, search, listing limits, property
  selectors, vCard format, size, counters, database identifier, and supported
  features), repository/phonebook path helpers, a bounded vCard-listing parser,
  PullPhoneBook, PullvCardListing, PullvCardEntry, size queries, number lookup,
  root-relative SETPATH navigation, and ABORT. The server is split by bearer at
  construction: `PbapL2capServer`, `PbapRfcommServer`, or dual `PbapServer`.
  Simulated two-stack tests cover
  L2CAP and shared-RFCOMM PBAP, SDP discovery, bearer selection, folder
  navigation, size queries, phonebook/listing/vCard transfer, number lookup,
  and teardown. Live interop covers BTstack's PCE against our PSE over SDP,
  OBEX/L2CAP ERTM, size query, phonebook, folder navigation, listing, and vCard
  pull, plus Zephyr's PCE and PSE in both directions over encrypted OBEX/L2CAP
  ERTM. BTstack has no PSE, and the peer applications do not yet expose a PBAP
  PSE over RFCOMM, so that path remains covered by the in-process two-stack
  suite. Zephyr's PSE supports RFCOMM, and live coverage is planned in
  [`testing/bt-classic-interop-tests/PLAN.md`](../testing/bt-classic-interop-tests/PLAN.md).
- HID: `bt-classic-hid` provides `HidHost` and `HidDevice` facades, the
  HIDP message codec (HANDSHAKE, HID_CONTROL, HID_GET/SET_REPORT,
  HID_GET/SET_PROTOCOL, HID_GET/SET_IDLE, HID_DATA), boot and report
  protocols, input/output/feature reports, virtual-cable unplug,
  reconnect-initiate, bounded multi-device host tracking, and HID Device SDP
  records through `hid_device_record!` (plus boot keyboard/mouse records).
  Simulated two-stack tests cover discovery, both channels, reports, protocol
  and idle changes, report IDs, malformed messages, security gating, and
  teardown. Live HID interop covers both roles against BTstack and Zephyr;
  Zephyr's HID servers require an encrypted link.
- PAN/BNEP: `bt-classic-pan` provides the `Pan` NAP/GN/PANU facade, the BNEP
  codec (general and compressed Ethernet frames, control messages, filter
  requests, and setup handshakes), the L2CAP PSM `0x000F` lifecycle, the setup
  connection handshake with role validation, NAP/GN/PANU SDP records through
  `pan_record!`, client-side discovery, Ethernet frame transport, explicit
  network-type and multicast filter requests, and enforcement of the peer's
  filters on outbound frames. Compressed headers resolve an omitted destination
  from the local BD_ADDR and an omitted source from the remote BD_ADDR, matching
  Linux/BlueZ and BTstack. Simulated two-stack tests cover discovery, both
  roles, bidirectional frame exchange, filter enforcement, compressed-frame
  address recovery, and an acceptor that is not listening. Live interop runs
  both directions against BTstack: our PAN user connects to a BTstack NAP or
  GN, and our NAP or GN accepts a BTstack PAN user, including all compressed
  header forms, both filter directions, and teardown. BTstack's `bnep_*` API is
  driven over the virtual controller without the TAP interface used by its
  `panu_demo`.
- Composed stack: `bt-classic-stack` provides `ComposedStack`, one shared
  RFCOMM multiplexer for HFP, HSP, SPP, PBAP, and MAP, owner-tagged
  core-event routing (including SDP transactions), action application with
  per-profile owners, deferred action retries, and aggregated deadlines. It composes the A2DP source, AVRCP
  target, HFP/HSP Audio Gateway, and SPP facades behind feature flags, plus the
  opt-in PBAP PSE, MAP MAS, and MAP MNS servers. PBAP and MAP MAS share the OBEX
  L2CAP PSM, so `Config::obex_server` selects one; MAP MNS has its own PSM. The
  shared-session machinery is reusable outside the stack:
  `bt-classic-rfcomm::RfcommRouter`/`RfcommMux` provide the channel/DLCI routing
  and event pump, `bt-classic-spp::SppView` pairs a session-less SPP core with a
  caller-owned session, and `bt-classic-obex::drive_obex_for` applies an OBEX
  facade's L2CAP/SDP and RFCOMM actions. The `composed_source` example drives
  the same services as `audio_source` through it. The `bt-classic` facade
  re-exports this stack as `bt_classic::stack` behind the `stack` feature and
  re-exports each profile crate as a feature-gated module; it contains no
  composition logic of its own.
- `bt-classic-embassy` adapter: the async `Runner` selects between `bt-hci`
  controller input, the earliest core/profile deadline, and outbound writes;
  the blocking `BlockingRunner` mirrors it with a non-blocking `step` loop and
  retains a packet that the transport reports as busy. Applications implement
  `Application` to forward core events into profile facades and apply their
  actions from `service`. The core and profiles do not depend on `bt-hci` or
  `embassy`.
- `examples-embassy-linux` applications: the merged `audio_source` example runs an
  inquiry, pairs/encrypts the link, streams A2DP, serves the AVRCP target, and
  serves an HFP/HSP Audio Gateway over one ACL link. It advertises all four
  services, selects the profile with `--profile auto|a2dp|hfp|hsp`, and sets a
  link supervision timeout. The applications use the profile crates'
  `handle_core_event` adapters, the shared `bt_classic_core::L2capAction::apply`
  helper, and the core's `PendingActions` retry queues, so they do not depend on
  the harness support in `testing/`.
- Application adapters: the A2DP, AVRCP, RFCOMM, SPP, HFP, HSP, OBEX, HID, and
  PAN crates expose `handle_core_event`, plus profile-local PSM policy and
  registration helpers. SDP and L2CAP operations are the core's shared
  `bt_classic_core::L2capAction`, which owns the `apply` helper; profiles with
  extra operations (HFP/HSP SCO) add their own enum around it. `bt-classic-core`
  also provides the bounded `PendingActions` bundle (`PendingL2cap`,
  `PendingSco`, and `PendingSdp`) for operations returning `WouldBlock`.
- Opt-in heap storage: `bt_core::collections` exposes the same bounded wrapper
  types in every build. The default backend stores elements inline with
  `heapless`; the `alloc` feature switches the storage to lazily heap-backed
  `alloc::vec::Vec`, `alloc::collections::VecDeque`, and
  `alloc::string::String` behind the same documented method and error surface.
  Capacity `N` stays the logical length bound in both builds, so protocol
  limits, overflow handling, and failure modes are unchanged; only the storage
  location differs. The core, profiles, composed stack, and embassy adapter forward
  `alloc`; `bt-classic-sbc` has no `alloc` feature because its codec state is
  fixed-size. The `alloc` build's `DefaultHost` also uses larger table
  capacities (16 connections, 64 L2CAP channels, 128 events) while keeping the
  ACL/L2CAP/SCO payload bounds. See [Memory](MEMORY.md) for the measured
  footprints.
- Opt-in logging: `bt_core::log` renders bounded single-line records
  and provides the `error!`, `warn!`, `info!`, `debug!`, and `trace!` macros.
  Packet byte dumps are emitted once, at the HCI boundary; the core and every
  profile log layer decisions instead. The records are enabled by the `log`
  feature, which renders them through the host `log` crate, or by `defmt`,
  which renders them through defmt; with neither feature the level macros
  type-check their arguments but emit no code in release builds. The examples
  and both test harnesses install a `log` logger gated by
  `BT_LOG`, which takes a global level plus per-module overrides. See
  [Logging](LOGGING.md).

## Not implemented yet

- Dynamic SDP record registration (static multi-profile composition is
  implemented).
- Remaining classic profiles: OPP, FTP, SYNC, DUN, SAP, and Device ID/PnP.
  PAN/BNEP, PBAP, and MAP are implemented, and the shared OBEX core plus both
  bearers can host OPP, FTP, and SYNC without another session implementation.

Next work is M8 (interoperability and conformance completion). See the roadmap
in [`PLAN.md`](../PLAN.md).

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
- SPP is implemented on top of RFCOMM: the serial-port facade, SPP service
  record, client-side server-channel discovery, partial-write and
  write-readiness handling, manual/automatic inbound acceptance, security
  gating, and simulated two-stack coverage. Live SPP interop covers both roles
  against BTstack.
- HSP (M4) is implemented and covered by two-stack simulated tests: SDP
  discovery, RFCOMM AT setup, volume, ring/answer, SCO audio, PCM flow, security
  gating, and teardown. Live HSP interop covers both roles against BTstack, the
  only peer with a native HSP implementation, and exchanges PCM over the raw
  SCO HCI path.
- HFP (M5) is implemented and covered by two-stack simulated tests: SLC
  establishment, feature and indicator negotiation, call lifecycle, dialling,
  CVSD and mSBC codecs, codec fallback, PCM flow, security gating, and teardown.
  Live HFP interop covers both roles against Bumble, BTstack, and Zephyr on CVSD
  and on mSBC negotiation-only sessions; Bumble also exchanges CVSD PCM over the
  virtual SCO link.
- AVRCP (M6.1) is implemented and covered by codec goldens and two-stack
  simulated tests: SDP discovery, control and browsing channels, control
  commands, metadata, play status, capabilities, notifications, absolute
  volume, passthrough, browsing responses, transaction timeouts, malformed
  input, and teardown. Live AVRCP interop covers both roles against Bumble and
  BTstack, including metadata, notifications, and volume; BTstack also covers
  live browsing in both directions over ERTM. Bumble has no browsing channel,
  so its coverage stays control-only.
- The remaining interop items are tracked in `PLAN.md` and
  [`testing/bt-classic-interop-tests/PLAN.md`](../testing/bt-classic-interop-tests/PLAN.md):
  the optional BlueZ peer and targeted captured-trace regression fixtures.
  Parser fuzzing is M9 hardening work. The pinned Bumble, BTstack, and Zephyr
  live suites run in CI.
- M6.2 is implemented: `bt-classic-obex` provides OBEX/GOEP and BIP Image Pull,
  the `AvrcpCoverArt` facade owns the client/server and exposes cover-art
  actions/events, the target returns its `DefaultCoverArt` handle, and live
  interop covers our controller against Zephyr's BIP responder and our target
  against BTstack's cover-art client and Zephyr's cover-art controller.
  Simulated tests cover SRM, continuation, chunking, the default handle, and
  independent teardown. BTstack has no BIP Image Pull responder; Bumble has no
  BIP/OBEX implementation.
- MAP is implemented: `bt-classic-map` provides the MAS client/server and MNS
  client/server facades, the application-parameter codec, L2CAP/RFCOMM/dual
  MAS and MNS records and discovery, bearer selection, mailbox folder helpers,
  bounded message/folder listing and event-report parsers, bMessage access,
  and the full MAS operation set plus MNS event reports. Simulated two-stack
  tests cover MAS over L2CAP and shared RFCOMM and the MNS notification path.
- PBAP is implemented: `bt-classic-pbap` provides the PCE/PSE facades, the
  application-parameter codec, L2CAP/RFCOMM/dual SDP records and discovery,
  bearer selection, phonebook/folder helpers, a bounded listing parser, and the
  PullPhoneBook/PullvCardListing/PullvCardEntry/size/number-lookup/SETPATH
  flows. Simulated two-stack tests cover discovery, L2CAP and shared-RFCOMM
  transports, folder navigation, both size queries, the three object types,
  number lookup, and teardown. Live interop runs BTstack's client against our
  PSE over L2CAP and Zephyr's client and server in both directions over
  encrypted L2CAP ERTM; BTstack has no PSE, so its reverse direction remains
  in-process.
- M7 is implemented: `bt-classic-hid` provides the HIDP codec, host/device
  facades, boot and report protocols, report and control transactions, a
  bounded descriptor walker, and HID SDP records. Simulated two-stack tests
  cover discovery, both channels, reports, protocol/idle changes, report IDs,
  malformed input, security gating, and teardown. Live interop covers both
  roles against BTstack, and against Zephyr's HID device and host over an
  encrypted link; Bumble has no HID implementation.
- M10 is implemented: `bt-classic-embassy` drives the core and profiles
  unchanged over `bt-hci` transports. The async `Runner` selects between
  controller input, core/profile deadlines, and outbound writes; the blocking
  `BlockingRunner` provides the same loop for polled transports. Integration
  tests cover stack initialization over fake async and blocking transports,
  A2DP SDP discovery through the runner, reserved-handle preservation, and busy
  write backpressure. The separate `examples-embassy-linux` crate uses `bt-hci-linux`
  for A2DP source streaming and for HFP/HSP Audio Gateway sessions with a real
  headset.

## Keeping this current

When a milestone lands, update [`PLAN.md`](../PLAN.md), this document, the
affected topical document, and [`README.md`](../README.md) if the crate list or
public usage changed.
