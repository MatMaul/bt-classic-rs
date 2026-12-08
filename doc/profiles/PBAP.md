# PBAP (`bt-classic-pbap`)

The crate implements the Phonebook Access Profile: a Phonebook Access Client
(PCE) that discovers and reads a peer's phonebook, and a Phonebook Access
Server (PSE) that exposes a local phonebook store over OBEX. It builds on the
transport-neutral `bt-classic-obex` core and its L2CAP and RFCOMM adapters.

## Scope and bearer

- PBAP 1.2 application parameters, PullPhoneBook, PullvCardListing,
  PullvCardEntry, GetPhonebookSize, SETPATH navigation, number lookup, and
  ABORT.
- Client-side discovery of the peer's PSE record and server-side PSE/PCE SDP
  records.
- OBEX over L2CAP on the OBEX PSM (`0x1001`) and OBEX over RFCOMM on the
  record's advertised server channel.
- A client chooses the bearer from the PSE record. The default preference is
  L2CAP with RFCOMM fallback; `PbapConfig::preference` can require one bearer
  or prefer RFCOMM.
- The application owns the phonebook database, vCard bodies, folder
  authorization, search policy, and (for RFCOMM) the shared `RfcommSession`.
  The server facade never stores or allocates a whole phonebook.

## Configuration

```rust
pub struct PbapConfig {
    pub obex: ObexConfig,                 // target, SRM, packet size, timeout
    pub security: Option<SecurityRequirements>,
    pub l2cap_params: L2capChannelParams,
    pub sdp_max_bytes: u16,
    pub rfcomm_server_channel: ServerChannel,
    pub preference: BearerPreference,
}
```

`PbapClient::new` and `PbapServer::new` take this config. The OBEX target UUID
is always set to PBAP. The client registers the OBEX L2CAP PSM with
`register_psms`; the application registers the RFCOMM PSM on the `RfcommSession`
it shares with SPP/HFP/PBAP.

## Objects and folder layout

| Object | OBEX `Type` | Request |
|---|---|---|
| Phonebook | `x-bt/phonebook` | `GET` with an absolute path |
| vCard listing | `x-bt/vcard-listing` | `GET` with a path relative to the current folder |
| vCard entry | `x-bt/vcard` | `GET` with a file name or handle relative to the current folder |

`Phonebook` and `Repository` helpers build the standard paths:

| Path | Meaning |
|---|---|
| `/telecom/pb.vcf` | Main phonebook |
| `/telecom/ich.vcf` | Incoming calls |
| `/telecom/och.vcf` | Outgoing calls |
| `/telecom/mch.vcf` | Missed calls |
| `/telecom/cch.vcf` | Combined call history |
| `/telecom/spd.vcf` | Speed dial |
| `/telecom/fav.vcf` | Favourites |
| `/sim1/telecom/pb.vcf` | SIM phonebook (the SIM repository nests a `telecom` folder) |

`Phonebook::folder_path` builds entry-folder paths such as `/telecom/pb` for
SETPATH. `PbapClient::set_folder` returns to the root and then sends one
`SETPATH` per element, which is what many phones require; a single `SETPATH`
with a multi-element name is not portable.

## Application parameters

`ApplicationParameters` encodes and parses the OBEX `ApplicationParameters`
header. Unknown tags are ignored; a known tag with the wrong length is
rejected.

| Tag | Name | Size |
|---|---|---|
| `0x01` | Order | 1 |
| `0x02` | SearchValue | 0-255 |
| `0x03` | SearchProperty | 1 |
| `0x04` | MaxListCount | 2 |
| `0x05` | ListStartOffset | 2 |
| `0x06` | PropertySelector | 8 |
| `0x07` | Format | 1 |
| `0x08` | PhonebookSize | 2 |
| `0x09` | NewMissedCalls | 1 |
| `0x0a` | PrimaryVersionCounter | 16 |
| `0x0b` | SecondaryVersionCounter | 16 |
| `0x0c` | vCardSelector | 8 |
| `0x0d` | DatabaseIdentifier | 16 |
| `0x0e` | vCardSelectorOperator | 1 |
| `0x0f` | ResetNewMissedCalls | 1 |
| `0x10` | PbapSupportedFeatures | 4 |

A size query is a request with `MaxListCount = 0`; the server answers with
`PhonebookSize` and no body. The client consumes `PhonebookSize` from the
response parameters (`ClientEvent::Response`).

## SDP records

- PSE L2CAP: `ServiceClassIDList` contains Phonebook Access PSE (`0x112f`) and
  Phonebook Access (`0x1130`); `ProtocolDescriptorList` contains L2CAP with the
  OBEX PSM and OBEX; the profile descriptor advertises PBAP 1.2; the
  `SupportedFeatures` attribute (`0x0317`) is a 32-bit bitmask and
  `GoepL2capPsm` (`0x0200`) carries the PSM.
- PSE RFCOMM: the protocol descriptor list contains L2CAP PSM `0x0003`, the
  RFCOMM server channel, and OBEX. Build it with
  `pbap_pse_record! { bearer: rfcomm(channel), .. }`.
- PSE dual bearer: the primary list is L2CAP + OBEX and the
  `AdditionalProtocolDescriptorList` carries RFCOMM + OBEX. Build it with
  `pbap_pse_record! { bearer: dual(psm, channel), .. }`.
- PCE: `ServiceClassIDList` contains Phonebook Access PCE (`0x112e`).
  `pbap_pce_record!` accepts `bearer: l2cap(psm)`, `rfcomm(channel)`,
  `dual(psm, channel)`, or `none`.
- Use `sdp::PSE_RECORD`/`sdp::PCE_RECORD` for the default records. The PSE
  record advertises both the OBEX L2CAP PSM and the default RFCOMM channel.
- `pbap_pse_record!` and `pbap_pce_record!` accept an optional `name: b"..."`
  override for `ServiceName`. `GOEP_L2CAP_PSM_ATTRIBUTE` is an alias of
  `bt_classic_core::sdp::GOEP_L2CAP_PSM`.
- Record handles come from `bt_classic_core::PBAP_HANDLE_RANGE`
  (`0x0008_0000`-`0x0008_00ff`).
- Record parsing returns both bearer options and the selected `Bearer`;
  `L2capOnly`/`RfcommOnly` reject a record that does not advertise that bearer.

## Client

`PbapClient` owns one `ObexSession`, both bearer transports, and one SDP
discovery:

```rust
client.connect(now, handle)?;              // discover PSE and select bearer
client.set_folder(now, b"/telecom/pb")?;   // root, telecom, pb
client.get_phonebook_size(now, b"/telecom/pb.vcf")?;
client.pull_phonebook(now, b"/telecom/pb.vcf", &parameters)?;
client.pull_vcard_listing(now, None, &parameters)?;
client.pull_vcard(now, b"1.vcf", &parameters)?;
client.lookup_by_number(now, b"12345", &parameters)?;
client.disconnect(now)?;
```

`connect_direct` skips SDP when the application already knows the peer's OBEX
PSM; `connect_channel` does the same for a known RFCOMM server channel.
Borrowed body chunks arrive as `ClientEvent::Data`; the final response arrives
as `ClientEvent::Complete`. The `vcard::Listing` parser iterates over a listing
body without allocating.

`poll_action` returns `PbapAction` (`ObexAction`):

- `ObexAction::L2cap` covers SDP and L2CAP operations.
- `ObexAction::Rfcomm` covers shared-RFCOMM lifecycle and data operations.
  Apply it to the shared `RfcommSession`. After a `Send`, call
  `client.send_complete(result)` with the RFCOMM result; `WouldBlock` retains
  the packet for a retry.

## Server

`PbapServer` can accept either bearer. It owns exactly one `ObexSession` plus
the bearer transport(s) and exposes `ServerEvent::Request` with a normalized
`PbapRequest` (operation, object type, name, decoded parameters, SRM state).
The application answers with:

- `respond_phonebook`
- `respond_listing`
- `respond_vcard`
- `respond_size`
- `respond_parameters`
- `respond_error`
- `respond` for a raw `ResponseSpec`

### Choosing the bearer at construction

Use the alias that matches the bearer the peer will use:

| Alias | Bearers | Storage |
|---|---|---|
| `PbapL2capServer<...>` | L2CAP only | one `ObexSession` + L2CAP transport |
| `PbapRfcommServer<...>` | RFCOMM only | one `ObexSession` + RFCOMM transport |
| `PbapServer<...>` | both, first connection wins | one `ObexSession` + both transports |

Every alias owns exactly one `ObexSession`; the dual server shares it across
the two transports, so enabling both bearers does not duplicate the protocol
core. The single-bearer aliases omit the unused transport. On a 32-bit MCU the
L2CAP transport is about 288 B and the RFCOMM transport about 640 B; see
`doc/MEMORY.md`. All three aliases share the same request and response API, and
`register_psms` is a no-op for the RFCOMM-only server.

`DefaultPbapL2capServer` and `DefaultPbapRfcommServer` are the 512-octet
presets; `DefaultPbapServer` remains the dual-bearer preset.

The server does not enforce folder existence or authorization. A PSE should
reject `PUT` (PBAP is read-only) and answer `ABORT` with success; the test
harness shows one policy.

### Shared RFCOMM and coexistence

- The server facade does not own an `RfcommSession`. The application creates
  one per ACL link, shares it with SPP/HFP/PBAP, forwards every core event to
  it, and forwards its `RfcommEvent` values to `PbapServer::handle_rfcomm_event`.
- PBAP on one facade uses one active connection at a time. With the dual
  `PbapServer`, an L2CAP session and an RFCOMM session cannot coexist; the first
  bearer that becomes active wins. An inbound RFCOMM DLC on the PBAP server
  channel while L2CAP is active is rejected cleanly through
  `RfcommObexAction::Reject`. The single-bearer aliases only listen on their
  bearer.
- If the application configures the shared `RfcommSession` with
  `auto_accept = true`, it must still forward `ChannelOpened` and `Data` to the
  PBAP facade. With `auto_accept = false`, the facade's `Accept`/`Reject`
  actions let PBAP decide.
- `PbapServer::listen` queues an RFCOMM `Listen` action even if the application
  only uses L2CAP. L2CAP-only applications may ignore that action and need not
  construct an `RfcommSession`. `PbapL2capServer::listen` does not touch RFCOMM
  at all, and `PbapRfcommServer::listen` does not register the OBEX L2CAP PSM.

## Known pitfalls

- **Size queries:** `MaxListCount = 0` means "return the size only". Some peers
  omit `MaxListCount` from listing requests; the default when absent is the
  maximum (`65535`), not zero.
- **Name paths:** PullPhoneBook uses an absolute path (`/telecom/pb.vcf`), while
  PullvCardListing and PullvCardEntry use paths relative to the current PBAP
  folder. `set_folder` uses one `SETPATH` per element because a multi-element
  `Name` is not portable.
- **`SETPATH` flags:** bit 0 goes up one level; bit 1 means "do not create".
  PBAP clients normally send bit 1 and an empty `Name` to return to the root.
- **Application-parameter bounds:** the OBEX header parser retains at most 255
  octets of `ApplicationParameters`; a request with more is truncated. Keep
  search values short or carry the data in the vCard body.
- **Bearer selection:** peers commonly advertise RFCOMM first. Parse the whole
  record (including `AdditionalProtocolDescriptorList`) and select with
  `PbapConfig::preference`; do not assume the first protocol descriptor is the
  selected bearer.
- **Folder version counters and database identifiers** are exposed as
  parameters but not validated or generated by the profile. The application
  decides whether they are stable.
- **PBAP and SDP concurrency:** the core has one SDP client per link. The client
  facade discovers PSE before opening any OBEX channel; do not start another
  profile's SDP discovery on the same link at the same time.
- **RFCOMM flow control:** PBAP responses and OBEX requests share the RFCOMM
  DLC with other profiles, so `send` may return `WouldBlock` even when the OBEX
  packet itself fits. Retain the packet through `send_complete`; do not
  regenerate it, or the OBEX sequence can duplicate a request or response.
