# MAP (`bt-classic-map`)

The crate implements the Message Access Profile: Message Client Equipment
(MCE) and Message Server Equipment (MSE) roles over OBEX, plus the Message
Notification Service (MNS) event-report channel. It builds on the
transport-neutral `bt-classic-obex` core and its L2CAP and RFCOMM adapters.

## Roles and services

| Role | Service | Facade |
|---|---|---|
| MCE | MAS client | `MapClient` |
| MSE | MAS server | `MapServer` |
| MCE | MNS server | `MapNotificationServer` |
| MSE | MNS client | `MapNotificationClient` |

The two MAS facades carry the mailbox operations. The MNS pair carries event
reports: the MSE discovers the MCE's MNS record, opens an OBEX connection with
the MNS target UUID, and sends `x-bt/MAP-event-report` objects with `PUT`.

## Scope and bearer

- MAP 1.4 application parameters and the standard MAS operations:
  folder navigation, folder listing, message listing, message download,
  message upload, message status, inbox update, MAS instance information,
  notification registration and filtering, conversation listing, and owner
  status.
- Client-side discovery of the peer's MAS or MNS record and server-side MAS/MNS
  SDP records.
- OBEX over L2CAP and OBEX over RFCOMM. A client chooses the bearer from the
  service record. The default preference is L2CAP with RFCOMM fallback;
  `MapConfig::preference` can require one bearer or prefer RFCOMM.
- The application owns the mailbox database, message bodies, folder
  authorization, notification policy, and (for RFCOMM) the shared
  `RfcommSession`. The facades never store or allocate a whole mailbox.

## Configuration

```rust
pub struct MapConfig {
    pub obex: ObexConfig,                 // target, SRM, packet size, timeout
    pub security: Option<SecurityRequirements>,
    pub l2cap_params: L2capChannelParams,
    pub sdp_max_bytes: u16,
    pub mas_psm: Psm,
    pub mns_psm: Psm,
    pub mas_rfcomm_server_channel: ServerChannel,
    pub mns_rfcomm_server_channel: ServerChannel,
    pub preference: BearerPreference,
}
```

The OBEX target UUID is always set to MAS or MNS by the facade. The client
registers the OBEX L2CAP PSM with `register_psms`; the application registers
the RFCOMM PSM on the `RfcommSession` it shares with SPP/HFP/PBAP/MAP. MAS and
MNS use distinct local L2CAP PSMs and RFCOMM server channels so both can run on
one device.

## Folders

`Folder` builds the standard mailbox paths:

| Variant | Path |
|---|---|
| `Inbox` | `/telecom/msg/inbox` |
| `Outbox` | `/telecom/msg/outbox` |
| `Sent` | `/telecom/msg/sent` |
| `Deleted` | `/telecom/msg/deleted` |
| `Draft` | `/telecom/msg/draft` |
| `Message` | `/telecom/msg` |

`MapClient::set_folder` returns to the root and then sends one `SETPATH` per
path element. A single multi-element `SETPATH` is not portable.

## Application parameters

`ApplicationParameters` encodes and parses the OBEX `ApplicationParameters`
header. Unknown tags are ignored; a known tag with the wrong length is
rejected.

| Tag | Name | Size |
|---|---|---|
| `0x01` | MaxListCount | 2 |
| `0x02` | ListStartOffset | 2 |
| `0x03` | FilterMessageType | 1 |
| `0x04` | FilterPeriodBegin | 0-255 |
| `0x05` | FilterPeriodEnd | 0-255 |
| `0x06` | FilterReadStatus | 1 |
| `0x07` | FilterRecipient | 0-255 |
| `0x08` | FilterOriginator | 0-255 |
| `0x09` | FilterPriority | 1 |
| `0x0a` | Attachment | 1 |
| `0x0b` | Transparent | 1 |
| `0x0c` | Retry | 1 |
| `0x0d` | NewMessage | 1 |
| `0x0e` | NotificationStatus | 1 |
| `0x0f` | MASInstanceID | 1 |
| `0x10` | ParameterMask | 4 |
| `0x11` | FolderListingSize | 2 |
| `0x12` | MessagesListingSize | 2 |
| `0x13` | SubjectLength | 1 |
| `0x14` | Charset | 1 |
| `0x15` | FractionRequest | 1 |
| `0x16` | FractionDeliver | 1 |
| `0x17` | StatusIndicator | 1 |
| `0x18` | StatusValue | 1 |
| `0x19` | MSETime | 0-255 |
| `0x1a` | DatabaseIdentifier | 0-32 |
| `0x1b` | ConversationListingVersionCounter | 0-32 |
| `0x1c` | PresenceAvailability | 1 |
| `0x1d` | PresenceText | 0-255 |
| `0x1e` | LastActivity | 0-255 |
| `0x1f` | FilterLastActivityBegin | 0-255 |
| `0x20` | FilterLastActivityEnd | 0-255 |
| `0x21` | ChatState | 1 |
| `0x22` | ConversationId | 0-32 |
| `0x23` | FolderVersionCounter | 0-32 |
| `0x24` | FilterMessageHandle | 0-32 |
| `0x25` | NotificationFilterMask | 4 |
| `0x26` | ConversationParameterMask | 4 |
| `0x27` | OwnerUci | 0-255 |
| `0x28` | ExtendedData | 0-255 |
| `0x29` | MAPSupportedFeatures | 4 |
| `0x2a` | MessageHandle | 0-32 |
| `0x2b` | ModifyText | 1 |

A listing-size query uses `FolderListingSize` or `MessagesListingSize` in the
response. `ApplicationParameters::notification_registration` and
`ApplicationParameters::message_status` build the two common request shapes.

## Objects and parsers

`ObjectType` maps the MAP `Type` strings:

| Object | OBEX `Type` |
|---|---|
| Message | `x-bt/message` |
| Message listing | `x-bt/MAP-msg-listing` |
| Folder listing | `x-obex/folder-listing` |
| Message status | `x-bt/messageStatus` |
| Notification registration | `x-bt/MAP-NotificationRegistration` |
| Inbox update | `x-bt/MAP-messageUpdate` |
| MAS instance information | `x-bt/MASInstanceInformation` |
| Event report | `x-bt/MAP-event-report` |
| Owner status | `x-bt/ownerStatus` |
| Conversation listing | `x-bt/MAP-convo-listing` |
| Notification filter | `x-bt/MAP-notification-filter` |

`MessageListing::messages()` iterates over borrowed `Message` values with
typed accessors for every `ParameterMask` attribute. `FolderListing::folders()`
does the same for `<folder>` elements. `EventReport` parses the MNS XML body,
and `BMessage` exposes the bMessage envelope, vCard section, and message body.
All parsers are bounded tag or line walkers; malformed input never panics.

## SDP records

- MAS L2CAP: `ServiceClassIDList` contains Message Access Server (`0x1132`);
  `ProtocolDescriptorList` contains L2CAP with the OBEX PSM and OBEX; the
  profile descriptor advertises MAP 1.4. `MASInstanceID` (`0x0315`),
  `SupportedMessageTypes` (`0x0316`), `MAPSupportedFeatures` (`0x0317`), and
  `GoepL2capPsm` (`0x0200`) carry the service parameters.
- MAS RFCOMM: the protocol descriptor list contains L2CAP PSM `0x0003`, the
  RFCOMM server channel, and OBEX. Build it with
  `mas_record! { bearer: rfcomm(channel), .. }`.
- MAS dual bearer: the primary list is L2CAP + OBEX and the
  `AdditionalProtocolDescriptorList` carries RFCOMM + OBEX. Build it with
  `mas_record! { bearer: dual(psm, channel), .. }`.
- MNS records use Message Notification Server (`0x1133`) with the same
  `mns_record!` builder and `bearer: l2cap(psm)`, `rfcomm(channel)`, or
  `dual(psm, channel)`.
- Use `sdp::MAS_RECORD` and `sdp::MNS_RECORD` for the default records. They
  advertise both L2CAP PSMs and the default RFCOMM channels.
- `mas_record!` and `mns_record!` accept an optional `name: b"..."` override for
  `ServiceName`. `GOEP_L2CAP_PSM_ATTRIBUTE` is an alias of
  `bt_classic_core::sdp::GOEP_L2CAP_PSM`.
- Record handles come from `bt_classic_core::MAP_HANDLE_RANGE`
  (`0x0009_0000`-`0x0009_00ff`); MAS is the first handle and MNS the second.
- Record parsing returns both bearer options, the selected `Bearer`, the MAS
  instance ID, supported message types, and supported features.

## Client

`MapClient` owns one `ObexSession`, both bearer transports, and one SDP
discovery:

```rust
client.connect(now, handle)?;                 // discover MAS and select bearer
client.set_folder(now, b"/telecom/msg/inbox")?;
client.get_folder_listing(now, None, &parameters)?;
client.get_message_listing(now, None, &parameters)?;
client.get_message(now, b"42", &parameters)?;
client.push_message(now, b"44", &parameters, body, true)?;
client.set_message_status(now, b"42", &status)?;
client.set_notification_registration(now, NotificationStatus::On)?;
client.update_inbox(now)?;
client.disconnect(now)?;
```

`connect_direct` skips SDP when the application already knows the peer's OBEX
PSM; `connect_channel` does the same for a known RFCOMM server channel.
Borrowed body chunks arrive as `ClientEvent::Data`; the final response arrives
as `ClientEvent::Complete`. `push_message` can be followed by `put_body` for
large bodies.

`poll_action` returns `MapAction` (`ObexAction`):

- `ObexAction::L2cap` covers SDP and L2CAP operations.
- `ObexAction::Rfcomm` covers shared-RFCOMM lifecycle and data operations.
  Apply it to the shared `RfcommSession`. After a `Send`, call
  `client.send_complete(result)` with the RFCOMM result; `WouldBlock` retains
  the packet for a retry.

## Server

`MapServer` accepts either bearer. It owns exactly one `ObexSession` plus the
bearer transport(s) and exposes `ServerEvent::Request` with a normalized
`MapRequest` (operation, object type, name, decoded parameters, SRM state). The
application answers with:

- `respond_folder_listing`
- `respond_message_listing`
- `respond_message`
- `respond_size`
- `respond_parameters`
- `respond_success`
- `respond_error`
- `respond` for a raw `ResponseSpec`

### Choosing the bearer at construction

Use the alias that matches the bearer the peer will use:

| Alias | Bearers | Storage |
|---|---|---|
| `MapL2capServer<...>` / `MapNotificationL2capServer<...>` | L2CAP only | one `ObexSession` + L2CAP transport |
| `MapRfcommServer<...>` / `MapNotificationRfcommServer<...>` | RFCOMM only | one `ObexSession` + RFCOMM transport |
| `MapServer<...>` / `MapNotificationServer<...>` | both, first connection wins | one `ObexSession` + both transports |

Every alias owns exactly one `ObexSession`; the dual server shares it across
the two transports, so enabling both bearers does not duplicate the protocol
core. The single-bearer aliases omit the unused transport. On a 32-bit MCU the
L2CAP transport is about 288 B and the RFCOMM transport about 640 B; see
`doc/MEMORY.md`. All aliases share the same request and response API, and
`register_psms` is a no-op for an RFCOMM-only server.

For `PUT` requests, collect the body chunks from `ServerEvent::Data` and answer
after the final chunk. The server does not enforce folder existence,
authorization, message ownership, or notification policy.

### Shared RFCOMM and coexistence

- The server facade does not own an `RfcommSession`. The application creates
  one per ACL link, shares it with SPP/HFP/PBAP/MAP, forwards every core event
  to it, and forwards its `RfcommEvent` values to
  `MapServer::handle_rfcomm_event`.
- One MAS facade uses one active connection at a time. With the dual
  `MapServer`, an L2CAP session and an RFCOMM session cannot coexist; the first
  bearer that becomes active wins. An inbound RFCOMM DLC on the MAS server
  channel while L2CAP is active is rejected cleanly through
  `RfcommObexAction::Reject`. The single-bearer aliases only listen on their
  bearer.
- Use a separate `MapNotificationServer` (and its own PSM/channel) when the
  MCE must also receive event reports.

## Notification flow

1. The MCE enables notifications with
   `MapClient::set_notification_registration(now, NotificationStatus::On)`.
   This is a `PUT` of `x-bt/MAP-NotificationRegistration` to MAS with the
   `NotificationStatus` application parameter.
2. The MCE advertises an MNS record and runs `MapNotificationServer::listen`
   (or the L2CAP/RFCOMM-only MNS alias).
3. The MSE discovers the MNS record with `MapNotificationClient::connect` and
   sends `send_event(now, instance_id, body, end_of_body)`. The request carries
   `x-bt/MAP-event-report` and the `MASInstanceID` application parameter.
4. The MCE collects `NotificationServerEvent::Data` chunks, parses them with
   `EventReport`, and acknowledges with `respond_event_report`.

## Known pitfalls

- **Notification registration and event reports are different services.**
  Registration is a MAS `PUT`; event reports travel over the separate MNS OBEX
  connection. Do not expect event reports on the MAS connection.
- **Filler body.** Some peers require a body on `PUT` operations that carry
  only application parameters. The client sends a one-byte `0` filler for
  registration, status, update, and filter requests.
- **`MaxListCount` defaults.** Peers commonly use `1024` when the parameter is
  absent for MAS listings. Treat a missing value as the peer's default, not as
  zero; zero requests a listing-size-only response.
- **`ParameterMask` is optional.** Some peers send no mask and expect the
  default listing subset. Parse every attribute defensively and ignore
  unexpected XML attributes.
- **Message handles are opaque strings.** Do not assume a numeric range or a
  fixed length; keep them with the mailbox entry that produced them.
- **`SETPATH` flags.** Bit 0 goes up one level; bit 1 means "do not create".
  MAP clients normally send bit 1 and an empty `Name` to return to the root.
- **Application-parameter bounds.** The OBEX header parser retains at most 255
  octets of `ApplicationParameters`; a request with more is truncated. Keep
  filter strings short.
- **Bearer selection.** Peers commonly advertise RFCOMM first. Parse the whole
  record (including `AdditionalProtocolDescriptorList`) and select with
  `MapConfig::preference`; do not assume the first protocol descriptor is the
  selected bearer.
- **MAP and SDP concurrency.** The core has one SDP client per link. The MAS
  client facade discovers the server before opening any OBEX channel; do not
  start another profile's SDP discovery on the same link at the same time.
- **RFCOMM flow control.** MAP responses and OBEX requests share the RFCOMM
  DLC with other profiles, so `send` may return `WouldBlock` even when the OBEX
  packet itself fits. Retain the packet through `send_complete`; do not
  regenerate it, or the OBEX sequence can duplicate a request or response.
- **MNS and MAS PSMs.** Use distinct L2CAP PSMs and RFCOMM server channels for
  MAS and MNS. Registering both on the same PSM policies them to one service
  and makes the inbound target ambiguous.
- **Zephyr MAP requirements.** Zephyr's GOEP L2CAP server requires an encrypted
  link and ERTM. Its MSE and MCE implementations also require the `Name` header
  on message-listing and message GET requests (an empty name is valid), the
  `Attachment` and `Charset` parameters on message GET, the `Charset` parameter
  on message push, and SRM on L2CAP GET requests. The client sets an empty
  `Name` for a current-folder listing so it works with those peers.
- **Disconnect ordering.** An OBEX server answers `DISCONNECT` and then closes
  the bearer. A live harness must let the final OBEX response reach the ACL TX
  path before delivering the L2CAP Disconnection Request; otherwise the
  signaling PDU can overtake the response and the peer never observes the
  disconnect.
