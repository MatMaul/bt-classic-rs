# PBAP (`bt-classic-pbap`)

The crate implements the Phonebook Access Profile: a Phonebook Access Client
(PCE) that discovers and reads a peer's phonebook, and a Phonebook Access
Server (PSE) that exposes a local phonebook store over OBEX. It builds on
`bt-classic-obex` and the core SDP/L2CAP APIs.

## Scope and bearer

- PBAP 1.2 application parameters, PullPhoneBook, PullvCardListing,
  PullvCardEntry, GetPhonebookSize, SETPATH navigation, number lookup, and
  ABORT.
- Client-side discovery of the peer's PSE record and server-side PSE/PCE SDP
  records.
- OBEX over L2CAP on the OBEX PSM (`0x1001`).
- The application owns the phonebook database, vCard bodies, folder
  authorization, and search policy. The server facade never stores or
  allocates a whole phonebook.
- PBAP over RFCOMM is not implemented. The shared `bt-classic-obex` session
  currently supports the L2CAP bearer only, so a peer that advertises PBAP only
  over RFCOMM cannot be reached. The PSE record advertises the L2CAP bearer and
  the `GoepL2capPsm` attribute.
- Live interoperability runs BTstack's Phonebook Access Client against our PSE:
  SDP discovery, OBEX over L2CAP in ERTM, phonebook size, phonebook, folder
  navigation, vCard listing, and vCard pull. BTstack has no PSE, so our client
  is exercised by the in-process two-stack suite rather than a live peer.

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

- PSE: `ServiceClassIDList` contains Phonebook Access PSE (`0x112f`) and
  Phonebook Access (`0x1130`); `ProtocolDescriptorList` contains L2CAP with the
  OBEX PSM and OBEX; the profile descriptor advertises PBAP 1.2; the
  `SupportedFeatures` attribute (`0x0317`) is a 32-bit bitmask and
  `GoepL2capPsm` (`0x0200`) carries the PSM.
- PCE: `ServiceClassIDList` contains Phonebook Access PCE (`0x112e`).
- Build a composed database with `pbap_pse_record!` and `pbap_pce_record!`, or
  use `sdp::PSE_RECORD`/`sdp::PCE_RECORD`. Pass the feature set the
  application actually implements to the PSE macro; the default record
  advertises every feature this crate names.
- Record handles come from `bt_classic_core::PBAP_HANDLE_RANGE`
  (`0x0008_0000`-`0x0008_00ff`).

## Client

`PbapClient` owns one `ObexSession` and one SDP discovery:

```rust
client.connect(now, handle)?;              // discover PSE over SDP
client.set_folder(now, b"/telecom/pb")?;   // root, telecom, pb
client.get_phonebook_size(now, b"/telecom/pb.vcf")?;
client.pull_phonebook(now, b"/telecom/pb.vcf", &parameters)?;
client.pull_vcard_listing(now, None, &parameters)?;
client.pull_vcard(now, b"1.vcf", &parameters)?;
client.lookup_by_number(now, b"12345", &parameters)?;
client.disconnect(now)?;
```

`connect_direct` skips SDP when the application already knows the peer's OBEX
PSM. Borrowed body chunks arrive as `ClientEvent::Data`; the final response
arrives as `ClientEvent::Complete`. The `vcard::Listing` parser iterates over a
listing body without allocating.

## Server

`PbapServer` accepts OBEX channels and exposes `ServerEvent::Request` with a
normalized `PbapRequest` (operation, object type, name, decoded parameters,
SRM state). The application answers with:

- `respond_phonebook`
- `respond_listing`
- `respond_vcard`
- `respond_size`
- `respond_parameters`
- `respond_error`
- `respond` for a raw `ResponseSpec`

The server does not enforce folder existence or authorization. A PSE should
reject `PUT` (PBAP is read-only) and answer `ABORT` with success; the test
harness shows one policy.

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
- **RFCOMM bearer:** PBAP peers commonly advertise RFCOMM first. This crate
  uses L2CAP only, so check the peer's PSE record and skip peers without the
  L2CAP/OBEX descriptor instead of trying RFCOMM.
- **Folder version counters and database identifiers** are exposed as
  parameters but not validated or generated by the profile. The application
  decides whether they are stable.
- **PBAP and SDP concurrency:** the core has one SDP client per link. The client
  facade discovers PSE before opening any OBEX channel; do not start another
  profile's SDP discovery on the same link at the same time.
