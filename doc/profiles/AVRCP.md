# AVCTP and AVRCP (`bt-classic-avrcp`)

The crate implements AVCTP framing and transactions, the AV/C codec, AVRCP
control and browsing PDUs through 1.6, the `AvrcpController`/`AvrcpTarget`
facades, and controller/target SDP records. AVRCP 1.6 cover art is a separate
`AvrcpCoverArt` facade over BIP Image Pull, described in [OBEX](OBEX.md).

The AVCTP facades and `AvrcpCoverArt` are generic over their buffer capacities.
`DefaultBufferProfile`/`SmallBufferProfile` and
`DefaultCoverArtProfile`/`SmallCoverArtProfile` name common sets; the facades
default to the `Default*` values. `DefaultAvrcpTarget`, `DefaultAvrcpController`,
`DefaultAvrcpCoverArt`, `SmallAvrcpTarget`, `SmallAvrcpController`, and
`SmallAvrcpCoverArt` are ready-made aliases for the two sets. The core facades
carry no cover-art state, so an application that never instantiates
`AvrcpCoverArt` pays nothing for it.

## SDP records

`avrcp_controller_record!`, `avrcp_target_record!`, and
`avrcp_target_record_with_cover_art!` expand to a `ServiceRecord` value. Wrap a
record with `Service::new` (or use `sdp_services_from_records!`) to compose it
with the services of other profiles. The `avrcp_controller_records!`,
`avrcp_target_records!`, and `avrcp_target_records_with_cover_art!` variants
return the one-element array form. Each record builder accepts an optional
`name: b"..."` override for `ServiceName`; `SUPPORTED_FEATURES` and
`SERVICE_NAME` are re-exported from `bt_classic_core::sdp`.

## AVCTP

- L2CAP PSM `0x0017` for the control channel and `0x001B` for browsing.
- Frame header with transaction label, packet type (single/start/continue/end),
  and profile identifier (`0x110E` for AVRCP).
- Command/response bit and response matching.
- Fragmentation/reassembly with bounded buffers and transaction timeouts.
- One or more outstanding transactions per role, bounded by configuration.

## AVRCP

- AV/C frame codec: `ctype`, subunit type/ID, opcode, and operands.
- Unit Info and Subunit Info.
- Passthrough commands: play, pause, stop, next, previous, fast-forward,
  rewind, volume up/down.
- AVRCP PDUs:
  - Get Capabilities
  - List/Get/Set Player Application Setting attributes and values
  - Get Element Attributes
  - Get Play Status
  - Register Notification
  - Set Absolute Volume (AVRCP 1.4+)
  - Set Addressed Player
  - Browsing PDUs for AVRCP 1.4+: SetBrowsedPlayer, GetFolderItems,
    ChangePath, GetItemAttributes, GetTotalNumberOfItems, Search
- Roles:
  - Controller (CT): sends commands, receives responses and notifications.
  - Target (TG): receives commands, sends responses and notifications.
- Applications own the player state, metadata, play status, browsing database,
  and cover-art image store. The facade provides default target behavior for
  common cases.
- Security: require an authenticated/encrypted link before control/browsing
  channels open; `AvrcpCoverArt` applies its own security policy to the OBEX
  channel.
- A controller falls back to the well-known control PSM when SDP discovery
  fails (configurable).

## Cover art

- The TG advertises the `COVER_ART` feature and returns a `DefaultCoverArt`
  image handle in `GetElementAttributes`.
- The CT advertises `GET_IMAGE_PROPERTIES`, `GET_IMAGE`, and
  `GET_LINKED_THUMBNAIL` and uses BIP Image Pull to fetch images by handle.
- Cover art travels over a separate OBEX/GOEP session, not over AVCTP. The OBEX
  layer is implemented in `bt-classic-obex` and owned by `AvrcpCoverArt`.
- An application creates `AvrcpCoverArt` only when it wants cover art. It
  registers the OBEX PSM with `AvrcpCoverArt::register_psm` (target role), calls
  `listen` (target) or `connect` (controller), and forwards every core event to
  both the AVRCP facade and the cover-art facade. Actions from both are applied
  to the same stack and `PendingActions`.
- The controller passes `AvrcpController::peer_cover_art_psm()` as the optional
  PSM to `AvrcpCoverArt::connect`; `None` falls back to a separate BIP service
  search, which some peers do not publish.
- The application provides/consumes image bytes in bounded chunks; the profile
  does not allocate image-sized buffers.

## Service records

`bt-classic-avrcp::sdp` provides controller and target records through AVRCP
1.6.

For an AVRCP Controller (CT):

- `ServiceClassIDList` contains A/V Remote Control (`0x110E`) and, as
  appropriate, A/V Remote Control Controller (`0x110F`).
- `ProtocolDescriptorList` contains L2CAP + AVCTP over PSM `0x0017`.
- `BluetoothProfileDescriptorList` contains AVRCP and the supported version (up
  to 1.6).
- `SupportedFeatures` (`0x0311`) advertises CT feature bits for the selected
  version. For AVRCP 1.6 cover art, advertise the CT cover-art bits:
  `GET_IMAGE_PROPERTIES`, `GET_IMAGE`, and `GET_LINKED_THUMBNAIL`.
- Add an `AdditionalProtocolDescriptorList` (`0x000D`) for the browsing channel
  (L2CAP + AVCTP over PSM `0x001B`) when AVRCP 1.4+ browsing is supported.
- When cover art is supported, add the cover-art L2CAP PSM to the additional
  protocol descriptor list or publish a separate BIP service record.

For an AVRCP Target (TG):

- `ServiceClassIDList` contains A/V Remote Control Target (`0x110C`).
- Same AVCTP protocol/profile descriptors, with TG feature bits and the browsing
  channel when supported.
- The target advertises only the feature bits for features it actually
  implements. For AVRCP 1.6 cover art, advertise the TG `COVER_ART` feature bit
  and expose image handles through the `DefaultCoverArt` media attribute.

## Known pitfalls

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
- **AVRCP SDP fallback:** when `AvrcpConfig::control_psm_fallback` is set
  (the default), a controller whose AVRCP SDP discovery fails emits
  `AvrcpEvent::DiscoveryFallback` and opens the well-known control PSM instead
  of failing. The event is informational; do not treat it as terminal.
- **AVRCP control channel mode:** `AvrcpConfig::control_params` defaults to
  Basic mode but accepts ERTM, so CSR-based sinks (Bose speakers, for example)
  that request ERTM for AVCTP control are followed automatically. Narrow
  `accept_modes` only when a mode has to be enforced. `browsing_params` uses the
  same defaults, which covers BTstack's ERTM browsing channel without an
  explicit override.
- **AVRCP waits for `L2capTxReady`:** each AVCTP channel gives the core one
  frame and keeps the next one until `L2capTxReady` reports that it has left. So
  a browsing channel whose peer is not ready (ERTM) does not hold back the
  control channel or a disconnect. `drive` tells the facade through
  `ActionSource::action_applied` that the core took a frame. A hand-written loop
  has to do this after every action that did not fail, or all actions of the
  facade wait for the deferred frame. Pass every core event to
  `handle_core_event`. If the core's event queue overflows and an `L2capTxReady`
  is lost (`Host::events_dropped`), the channel sends nothing more until it
  closes.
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
  L2CAP channel discovered through SDP, not an AVCTP PDU. Create an
  `AvrcpCoverArt` and publish a BIP Imaging Responder record (from
  `bt-classic-obex`) alongside the AVRCP 1.6 target record. The target returns
  its `TargetConfig::default_cover_art` handle for `DefaultCoverArt`; the
  controller discovers the BIP service or uses the advertised PSM, then sends
  OBEX `GET` requests for image properties, the image, and linked thumbnails.
  Image bytes never cross AVCTP.
- **Cover-art PSM advertisement:** an AVRCP target advertises its cover-art
  OBEX PSM as the second entry in the record's additional protocol descriptor
  list, after the browsing PSM. Use
  `avrcp_target_record_with_cover_art!(features, version, psm)`; BTstack's
  cover-art client and Zephyr's controller discover the PSM there, and a
  standalone BIP record alone is not enough for an AVRCP controller.
- **Cover-art event routing:** `AvrcpCoverArt` owns the OBEX session. The
  AVRCP facades ignore non-AVCTP PSMs and unknown channel IDs, and the OBEX
  session filters SDP events by its own channel, so an application can forward
  every core event to both facades. Do not register the OBEX PSM with an
  `auto_accept` policy on the target side or the target will not see
  `L2capChannelRequest`. Start the AVRCP and BIP SDP discoveries separately if
  both are used, and deliver each facade's actions before polling it again.
- **Cover-art buffers:** `AvrcpCoverArt` is generic over `PACKET`, `BODY`,
  `ACTIONS`, `EVENTS`, and `OUT`. Keep `BODY >= PACKET`: a body header larger
  than `BODY` is rejected as malformed rather than truncated. Advertise and
  honour `max_packet`, chunk larger objects with `respond_cover_art`, and keep
  SRM state consistent: with SRM active the target may stream several
  responses without a new `GET`, while without SRM each `Continue` needs
  another bare `GET`.
