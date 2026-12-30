# Code map

Where the implementation lives. Paths are relative to the repository root.

## Shared substrate (`bt-core`)

- `bt-core/src/wire.rs` — the bounded, fallible `Reader` and `Writer` cursors
  shared by the protocol decoders and slice encoders: rest-slice bounds checks,
  explicit-endianness accessors, and fixed-width arrays.
- `bt-core/src/collections.rs` — the bounded collection facade: wrapper types
  with an inline `heapless` backend by default and lazily heap-backed `alloc`
  storage under the `alloc` feature. Both builds expose the same method,
  trait, and error surface, and capacity `N` stays the logical length bound.
  `ByteQueue` is the bounded byte ring shared by the profiles.
- `bt-core/src/addr.rs` — protocol value types: `BdAddr`, `ConnHandle`,
  `ClassOfDevice`, and the security-related fixed-size values (`LinkKey`,
  `PinCode`, `Passkey`, and their enums).
- `bt-core/src/error.rs` — the shared `Error` type.
- `bt-core/src/time.rs` — `Instant`, `Duration`, and the wrap-safe `earliest`
  helper.
- `bt-core/src/uuid.rs` — `Uuid`, the Bluetooth base UUID, and `well_known`.
- `bt-core/src/eir.rs` — EIR/AD length-type-value parsing and the
  `EirAdvertisement` builder, including the `MAX_EIR_LEN` bound.
- `bt-core/src/hci/` — `acl.rs` ACL header helpers and `codes.rs`
  opcodes/event codes/status. The BR/EDR command and event codecs stay in
  `bt-classic-core/src/hci/`.
- `bt-core/src/log.rs` — the opt-in logging module: the `Level` type, the
  bounded `Line` renderer, the backend `log_at!` expansion behind the level
  macros, and the backend-gated `record`/`emit` used by the `log`/`defmt`
  backends.
- `bt-core/src/log_noop.rs` — the no-backend `log_at!` expansion: the same
  grammar as the backend, placed behind `if false` so arguments stay
  type-checked and variables used only in log calls stay used, while release
  builds emit no logging code.

## Core

- `bt-classic-core/src/host.rs` — the `Host` type, its configuration and
  capacities, the public constructor and state accessors, and the `host!`
  macro. The rest of the implementation is split by concern under
  `bt-classic-core/src/host/`:
  - `ingress.rs` — HCI event/data ingress, timers, and deadline selection.
  - `init.rs` — the HCI initialization sequence.
  - `command.rs` — command scheduling, command contexts, and completion/timeout
    dispatch.
  - `acl.rs` — raw ACL TX queueing and fragment polling.
  - `sco.rs` — synchronous link setup, TX/RX polling, and SCO event handling.
  - `gap.rs` — GAP requests and local configuration.
  - `gap_events.rs` — discovery, connection, disconnection, remote-name, and
    link-information event handling.
  - `security.rs` — pairing/authentication requests and security event handling.
  - `l2cap.rs` and `sdp.rs` — the L2CAP and SDP request surface.
  - `events.rs` — the internal event queue, payload resolution, and L2CAP/SDP
    effect translation.
- `bt-classic-core/src/hci/` — `cmd.rs` typed commands and `event.rs` parsing;
  the shared ACL header and constant modules live in `bt-core::hci`.
- `bt-classic-core/src/gap/` — local config, security, and connection state;
  EIR parsing and the `EirAdvertisement` builder live in `bt-core::eir`.
- `bt-classic-core/src/l2cap/` — public types, signaling, ERTM codec, and
  reliability state. The per-stack state machine (`state.rs`) is split into
  `api`, `rx`, `tx`, `configuration`, `signaling`, `timers`, and `lifecycle`
  submodules. `state/signaling.rs` keeps ingress, dispatch, and the shared
  rejection helpers, with the handlers split by family under
  `state/signaling/` (`connection`, `configure`, `disconnection`, `information`).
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
- `bt-classic-core/src/sdp/` — elements, PDUs, server, client, the registry
  (`Service`/`ServiceSet`), the `sdp_services!` database composition macro, and
  record-handle ranges. `Uuid` and `well_known` live in `bt-core`.
- `bt-classic-core/src/log.rs` — keeps `event_name` for the BR/EDR application
  events; the logging plumbing lives in `bt-core::log`.
- `bt-classic-core/src/pcm.rs` — `PcmRing`, the bounded FIFO over a caller
  slice, and `PcmBuffers`, the transmit/receive pair used by HFP and HSP. With
  `alloc`, `leaked` helpers allocate process-lifetime slices.

## Profiles

- `bt-classic-a2dp/src/profile.rs` — A2DP event/config types and the
  `bt_classic_core::L2capAction::apply` helper for applications that drive a
  `DefaultHost`; the source and sink SDP probe descriptors are in `sdp.rs`.
- `bt-classic-a2dp/src/avdtp/` — AVDTP signaling and stream state, including
  `SessionConfig::psm_policy`. The `state` machine is split into `api`, `tx`,
  `ingress`, `signaling`, `stream`, and `actions` submodules.
- `bt-classic-a2dp/src/source.rs`, `sink.rs` — profile facades and their
  `register_psm` helpers. Both take a caller-provided `PcmRing` for their PCM
  storage.
- `bt-classic-a2dp/src/rtp.rs`, `sdp.rs` — RTP, A2DP service records, and the
  declarative source/sink SDP probe descriptors.
- `bt-classic-sbc/src/` — SBC codec, AVDTP capability handling, and `msbc.rs`
  for HFP wideband framing and concealment.
- `bt-classic-rfcomm/src/frame.rs` — TS 07.10 address/control/length/credit/
  FCS coding.
- `bt-classic-rfcomm/src/mcc.rs` — PN, RPN, RLS, MSC, FCON/FCOFF, TEST, and NSC.
- `bt-classic-rfcomm/src/session.rs` — multiplexer and DLC state machines,
  credits, timers, and bounded buffers, split into `api`, `channels`,
  `polling`, `link`, `dlc_setup`, `ingress`, `tx`, `pump`, `teardown`, and
  `helpers` submodules.
- `bt-classic-rfcomm/src/sdp.rs` — server-channel allocation and RFCOMM
  `ProtocolDescriptorList` helpers.
- `bt-classic-spp/src/session.rs` — the `Spp` serial-port facade: an owned
  `RfcommSession` plus the session-less `SppCore`, with SDP/RFCOMM lifecycle,
  security gating, byte-stream sends, write readiness, and one-DLC policy.
- `bt-classic-spp/src/shared.rs` — `SppCore`, the session-less SPP state machine
  used by `bt-classic-stack`; every session operation takes the caller's
  `RfcommSession`.
- `bt-classic-spp/src/sdp.rs` — `spp_record!`, Serial Port record parsing, and
  client discovery.
- `bt-classic-spp/src/profile.rs` — the public configuration, state, and event
  types.
- `bt-classic-hfp/src/` — the HFP crate: facades (`hands_free.rs`,
  `audio_gateway.rs`), the session-less `HfpCore` (`core.rs`), the SLC/audio
  engine (`session.rs`), the bounded AT parser and writer (`at.rs`), and HFP SDP
  records and discovery (`sdp.rs`). The engine is split into `api`, `roles`,
  `pcm`, `polling`, `link`, `at`,
  `slc`, `indicators`, `output`, `codec`, `audio`, and `events` submodules.
- `bt-classic-hsp/src/` — the HSP crate: facades (`headset.rs`,
  `audio_gateway.rs`), the session-less `HspCore` (`core.rs`), the HSP state
  machine (`session.rs`), the AT parser (`at.rs`), and HSP SDP records and
  discovery (`sdp.rs`). The engine is split into `api`, `roles`, `pcm`,
  `polling`, `link`, `at`, `output`, `audio`, and `events` submodules.
  `bt-classic-stack` composes the two cores over one RFCOMM session, and
  `bt_core::collections::ByteQueue` provides the shared bounded AT
  output ring.
- `bt-classic-avrcp/src/avctp.rs` — AVCTP transport header, fragmentation,
  reassembly, and transaction labels.
- `bt-classic-avrcp/src/avc.rs` — AV/C ctype, subunit address, opcode, passthrough,
  unit/subunit info, and vendor-dependent frames.
- `bt-classic-avrcp/src/pdu.rs` — AVRCP control and browsing PDU codecs,
  notification values, element attributes, and status codes.
- `bt-classic-avrcp/src/sdp.rs` — AVRCP controller/target SDP records through
  1.6 and controller-side discovery.
- `bt-classic-avrcp/src/session.rs` — the shared control/browsing engine,
  transaction and notification tables, automatic target responses, and the
  controller's control-PSM fallback when SDP discovery fails. The engine is
  split into `api`, `roles`, `controller`, `notifications`, `core_input`,
  `link`, `target`, `responses`, `browsing`, and `helpers` submodules.
- `bt-classic-avrcp/src/cover_art.rs` — the optional `AvrcpCoverArt` facade, its
  config/events, and the `bt-classic-obex` BIP client/server routing.
- `bt-classic-avrcp/src/profile.rs` — shared AVRCP types, buffer profiles, and
  the control/browsing PSM policies; the facade returns
  `bt_classic_core::L2capAction`.
- `bt-classic-avrcp/src/controller.rs`, `target.rs` — profile facades and
  PSM-registration helpers.
- `bt-classic-obex/src/header.rs` — OBEX header identifiers, parsing, writing,
  and bounded values.
- `bt-classic-obex/src/packet.rs` — operations, response codes, and packet
  framing.
- `bt-classic-obex/src/protocol.rs` — the pure `ObexSession` state machine:
  operation tracking, continuation, headers, bounded body streaming, SRM/SRMP,
  and response timeouts, with no transport state.
- `bt-classic-obex/src/l2cap.rs` — `ObexL2capTransport` (PSM/MTU/security and
  the L2CAP lifecycle, taking `&mut ObexSession`).
- `bt-classic-obex/src/rfcomm.rs` — `ObexRfcommTransport` (3-byte OBEX stream
  reassembly, RFCOMM server channel policy, shared-`RfcommSession` actions, and
  credit/WouldBlock send retry, taking `&mut ObexSession`).
- `bt-classic-obex/src/bearer.rs` — the `ObexBearer` server surface, the
  `DualBearer` first-connection-wins transport combination, and the shared
  `ObexSession` ownership model.
- `bt-classic-obex/src/sdp.rs` — bearer-aware OBEX records, `BearerInfo`,
  `BearerPreference`, the BIP probe descriptor, and the `ObexDiscovery`
  compatibility wrapper for the runtime-pattern API.
- `bt-classic-obex/src/action.rs` — `ObexAction`, `RfcommObexAction`, apply
  helpers, and `ObexActionSource`.
- `bt-classic-obex/src/bip.rs` — BIP Image Pull client/server helpers over the
  L2CAP adapter, image handles, object types, and image-properties parsing.
- `bt-classic-obex/src/sdp.rs` — bearer-aware OBEX records and discovery
  (`Bearer`, `BearerInfo`, `BearerPreference`), the BIP probe descriptor, and BIP
  Imaging Responder helpers.
- `bt-classic-obex/src/profile.rs` — bearer-neutral session config, public
  events, `GetRequest`/`ResponseSpec`, and header/role/state types.
- `bt-classic-pbap/src/client.rs` — the `PbapClient` PCE facade: PSE SDP
  discovery, bearer selection, L2CAP/RFCOMM connect, folder navigation, object
  pulls, size queries, and number lookup.
- `bt-classic-pbap/src/server.rs` — the PBAP PSE facade, generic over one
  `ObexBearer`: `PbapL2capServer`, `PbapRfcommServer`, or the dual `PbapServer`;
  normalized requests, typed responses, and one active connection per facade.
- `bt-classic-pbap/src/params.rs` — the PBAP `ApplicationParameters` codec.
- `bt-classic-pbap/src/vcard.rs` — the bounded vCard-listing XML parser.
- `bt-classic-pbap/src/sdp.rs` — L2CAP, RFCOMM, and dual PSE/PCE records,
  bearer-aware record parsing, and client discovery.
- `bt-classic-pbap/src/profile.rs` — PBAP constants, folders, object types,
  feature/property masks, `PbapConfig`, and client/server events.
- `bt-classic-map/src/client.rs` — the `MapClient` MCE MAS facade: MAS SDP
  discovery, bearer selection, L2CAP/RFCOMM connect, folder navigation, folder
  and message listings, downloads, uploads, status, and notification
  registration.
- `bt-classic-map/src/server.rs` — the MAP MAS facade, generic over one
  `ObexBearer`: `MapL2capServer`, `MapRfcommServer`, or the dual `MapServer`;
  normalized requests, typed responses, and one active connection per facade.
- `bt-classic-map/src/notification.rs` — the MNS client/server facades for
  event reports; the server comes in L2CAP-only, RFCOMM-only, and dual-bearer
  forms.
- `bt-classic-map/src/params.rs` — the MAP `ApplicationParameters` codec.
- `bt-classic-map/src/listing.rs` — bounded message and folder listing parsers.
- `bt-classic-map/src/event_report.rs` — the bounded MNS event-report parser.
- `bt-classic-map/src/bmessage.rs` — borrowed bMessage envelope and body access.
- `bt-classic-map/src/sdp.rs` — L2CAP, RFCOMM, and dual MAS/MNS records,
  bearer-aware record parsing, and client discovery.
- `bt-classic-map/src/profile.rs` — MAP constants, folders, object types,
  feature/filter/mask types, `MapConfig`, and client/server events.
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
- `bt-classic-hid/src/profile.rs` — the shared
  `HidEvent` surface, and the host/device configuration and PSM policies.
- `bt-classic-pan/src/bnep.rs` — the BNEP codec: general and compressed
  Ethernet frames, control messages, filter requests, setup handshakes, and
  extension-header handling.
- `bt-classic-pan/src/sdp.rs` — `pan_record!`, the NAP/GN/PANU records, record
  parsing, and client discovery.
- `bt-classic-pan/src/session.rs` — the `Pan` facade: SDP discovery, L2CAP
  lifecycle, setup handshake, frame transport, filter enforcement, and
  timeouts.
- `bt-classic-pan/src/profile.rs` — `PanConfig`, `PanState`, and `PanEvent`.
- `bt-classic-stack/src/stack.rs` — `ComposedStack`: the shared
  `RfcommSession`, PSM registration and owner assignment, core-event owner
  routing, RFCOMM DLCI routing, action polling/application, deadline
  aggregation, and the `SppView`.
- `bt-classic-stack/src/config.rs` — `Config`, the per-profile audio configs,
  and the caller-owned `Media` PCM bundle.
- `bt-classic/src/lib.rs` — the entry-point facade: `core` (always), the
  feature-gated profile modules, the feature-gated `stack` module, and the
  core-only `prelude`. No protocol or composition code.
- `bt-classic-embassy/src/adapter.rs` — `ControllerToHostPacket` ingress
  (including reserved-handle preservation and the synchronous-header
  workaround) and `RawCommand`/`RawAcl`/`RawSync` egress.
- `bt-classic-embassy/src/runner.rs` — `HostAccess`, `Application`, `Buffers`,
  and the async `select`-based `Runner`.
- `bt-classic-embassy/src/blocking.rs` — the non-blocking `BlockingRunner` and
  its busy-write backpressure state.

## Examples

- `examples/examples-embassy-linux/` — `audio_source` (pairing, A2DP/AVRCP
  streaming, and an HFP/HSP Audio Gateway over one ACL link) over
  `bt-hci-linux`, with shared application glue in `common/`.
- `examples/examples-embassy-linux/common/mod.rs` — shared example setup: the
  `BT_LOG` logger, address and stack helpers, the legacy PIN from the
  environment, and security-notice logging. The security state machine itself
  lives in `bt-classic-core::security`.
- `examples/examples-embassy-linux/audio_source.rs` — the application logic:
  core-event forwarding, profile action application, profile selection, AVRCP
  target service, and audio generation for A2DP, HFP, and HSP.
- `examples/examples-embassy-linux/composed_source.rs` — the same services
  driven through `bt_classic::stack::ComposedStack`: register, listen, route,
  service, and typed accessors.
- `examples/examples-embassy-linux/hid_host.rs` — a standalone HID host driven
  by `bt-classic-core` and `bt-classic-hid` directly, without the composed
  stack.
- `examples/examples-embassy-esp32/` — the ESP32 Bluetooth Classic audio-source
  firmware (A2DP source) over `esp-hal`/`esp-radio`. It is a standalone
  `esp`-toolchain workspace with its own `AGENTS.md`.

## Simulated tests (`bt-classic-tests`)

- `testing/bt-classic-tests/src/support/` — transport-independent harness
  support: deferred L2CAP/SCO queues, profile action application, and owned core
  event records shared by the simulated and live suites.
- `testing/bt-classic-tests/tests/stack_rfcomm.rs` — two-stack RFCOMM multiplexer/DLC
  setup, credit-controlled data exchange, small ACL and peer L2CAP MTUs,
  malformed input, link loss, teardown, and SDP server-channel records.
- `testing/bt-classic-tests/tests/stack_spp.rs` — two-stack SPP SDP discovery,
  automatic and manual inbound acceptance, direct-channel setup, bidirectional
  data, write readiness, security gating, link loss, and record validation.
- `testing/bt-classic-tests/tests/stack_rfcomm_security.rs` — standalone RFCOMM
  servers over consecutive and overlapping ACL links, with and without a security
  requirement.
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
- `testing/bt-classic-tests/tests/stack_pbap.rs` — two-stack PBAP SDP discovery,
  OBEX setup, folder navigation, size queries, phonebook/listing/vCard transfer,
  number lookup, path helpers, record validation, and teardown.
- `testing/bt-classic-tests/tests/stack_pbap_rfcomm.rs` — two-stack PBAP over
  RFCOMM with one shared `RfcommSession` per side, bearer selection from an
  RFCOMM PSE record, size and phonebook pulls, teardown, and foreign-channel
  rejection.
- `testing/bt-classic-tests/tests/stack_map.rs` — two-stack MAP MAS SDP
  discovery, OBEX setup, folder navigation, folder/message listings, downloads,
  uploads, status updates, notification registration, and teardown.
- `testing/bt-classic-tests/tests/stack_map_rfcomm.rs` — two-stack MAP MAS over
  RFCOMM with one shared `RfcommSession` per side and bearer selection from an
  RFCOMM record.
- `testing/bt-classic-tests/tests/stack_map_notification.rs` — MSE-to-MCE MNS
  discovery, event report transfer, parsing, and teardown.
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
- `testing/bt-classic-tests/src/support/hid.rs` — HID action application shared
  with the live suite.
- `testing/bt-classic-tests/tests/support/fake_controller.rs` — scripted controller.

## Live interoperability (`bt-classic-interop-tests`)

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
- `testing/bt-classic-interop-tests/tests/support/pbap.rs` — shared live PBAP
  harness and the BTstack PCE against our PSE test.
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
- `testing/bt-classic-interop-tests/tests/support/spp.rs` — shared live SPP
  harness and the client/server role tests used by `interop_btstack.rs`. The
  Rust server advertises `spp_record!`; the client discovers the peer record
  and checks the reported server channel.
- `testing/bt-classic-interop-tests/tests/support/interop_suite/` — the
  peer-independent A2DP interop test bodies plus the `Backend` capability
  description and test macros. `mod.rs` holds the backend model; `source.rs`,
  `sink.rs`, `transactions.rs`, and `ertm.rs` group the bodies by direction;
  `session.rs`, `assertions.rs`, and `config.rs` hold shared helpers. Each
  `interop_*.rs` file instantiates only the tests its peer supports.
- `testing/bt-classic-interop-tests/interop/` — the thin `bumble_peer.py`,
  `btstack_peer.py`, and `zephyr_peer.py` process entry points. Their Python
  supervisors and profile drivers live in per-target packages under `peers/`
  (`peers/bumble/`, `peers/btstack/`, `peers/zephyr/`); `peer_common.py` holds
  the shared Bumble classic-controller workarounds, PTY bridge, result-file, and
  supervisor helpers. `btstack/` holds the C peer, split into
  `btstack_peer.c` (A2DP, ERTM, RFCOMM/SPP, HSP/HFP, startup), `peer.h`,
  `peer_result.c`, `peer_hid.c`, `peer_pbap.c`, and `peer_avrcp.c`; see its
  [README](../testing/bt-classic-interop-tests/interop/btstack/README.md).
  `zephyr/` is the out-of-tree Zephyr application, split across `src/main.c`
  (A2DP, HFP, RFCOMM, connection hooks), `src/peer_result.c`, `src/map.c`, and
  `src/avrcp.c`; see its
  [README](../testing/bt-classic-interop-tests/interop/zephyr/README.md).

## Tooling

- `scripts/check-docs.py` — checks that every local Markdown link resolves and
  that every project Markdown file is reachable from `AGENTS.md`. CI runs it
  before the Rust checks.
