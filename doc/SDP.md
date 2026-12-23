# SDP

This document covers the SDP server and client, the data-element and UUID
codecs, the PDU set, continuation, robustness, and record composition. The
per-profile service records live in the profile documents under
[`profiles/`](profiles/).

## Scope

- SDP server and client over L2CAP PSM `0x0001`.
- Basic-mode L2CAP is sufficient.
- Initial server registry is static (`ServiceSet` over `ServiceRecord`s).
- Dynamic registration remains a post-core extension (M11).
- Client support covers the three request/response pairs and app-driven
  continuation.

## Data elements and UUIDs

Encoding types for application-provided records:

```rust
pub enum Value<'a> {
    Nil,
    Uint(u64),
    Uint16(u16),   // fixed 16-bit encoding for PSMs and profile versions
    Uint32(u32),   // fixed 32-bit encoding: ServiceRecordHandle and 32-bit attributes
    Int(i64),
    Uuid(Uuid),
    Text(&'a [u8]),
    Bool(bool),
    Sequence(&'a [Value<'a>]),
    Alternative(&'a [Value<'a>]),
    Url(&'a [u8]),
}
```

Decoding is zero-copy and non-recursive:

```rust
pub struct Element<'a>;
impl<'a> Element<'a> {
    pub fn element_type(&self) -> ElementType;
    pub fn as_uuid(&self) -> Option<Uuid>;
    pub fn as_uint(&self) -> Option<u64>;
    pub fn as_uint_bytes(&self) -> Option<&'a [u8]>;
    pub fn as_int(&self) -> Option<i64>;
    pub fn as_int_bytes(&self) -> Option<&'a [u8]>;
    pub fn as_bool(&self) -> Option<bool>;
    pub fn as_text(&self) -> Option<&'a [u8]>;
    pub fn as_str(&self) -> Option<&'a str>;
    pub fn sequence(&self) -> Option<ElementIter<'a>>;
    pub fn alternative(&self) -> Option<ElementIter<'a>>;
}
```

- Enforce a maximum nesting depth (`MAX_ELEMENT_DEPTH = 8`) and a maximum
  element count (`MAX_ELEMENTS = u16::MAX`, the most one-octet elements an SDP
  PDU can carry). `ElementIter::truncated()` and `AttributeIter::truncated()`
  distinguish reaching that bound from the end of the sequence; `remaining()`
  on either iterator reports the bytes that were not yielded.
- Size index 0–4 means 1/2/4/8/16 bytes; 5–7 means an additional 1/2/4-byte
  length.
- Reject truncated elements and invalid type/size combinations.
- Text/URL are byte slices; `as_str` validates UTF-8 without failing the raw
  view.

UUIDs:

```rust
pub enum Uuid {
    Uuid16(u16),
    Uuid32(u32),
    Uuid128([u8; 16]),
}
```

- Encode 16/32-bit UUIDs compactly; encode custom UUIDs as 128-bit.
- Expand 16/32-bit UUIDs to 128-bit using the Bluetooth base UUID.
- Extract 16/32-bit aliases from 128-bit UUIDs in the Bluetooth base UUID
  range.
- Provide constants for common UUIDs.

The core provides these profile UUID constants:

- RFCOMM protocol `0x0003`
- HSP Headset `0x1108` and HSP Audio Gateway `0x1112`
- HFP Handsfree `0x111E` and HFP Audio Gateway `0x111F`
- AVRCP Target `0x110C`, AVRCP `0x110E`, AVRCP Controller `0x110F`
- AVCTP protocol UUID `0x0017` and the AVCTP browsing PSM `0x001B`
- A2DP Source `0x110A`, A2DP Sink `0x110B`, Advanced Audio Distribution
  `0x110D`
- OBEX protocol `0x0008`, BIP `0x111A`, Imaging Responder `0x111B`, Imaging
  Automatic Archive `0x111C`, and Imaging Referenced Objects `0x111D`
- AVRCP 1.6 Cover Art OBEX target `7163dd54-4a7e-11e2-b47c-0050c2490048`

## PDUs

Common header: `PDU ID (1) | Transaction ID (2) | Parameter Length (2) |
Parameters`.

| PDU ID | PDU |
|---:|---|
| `0x01` | Error Response |
| `0x02` | Service Search Request |
| `0x03` | Service Search Response |
| `0x04` | Service Attribute Request |
| `0x05` | Service Attribute Response |
| `0x06` | Service Search Attribute Request |
| `0x07` | Service Search Attribute Response |

Request/response details:

- Search pattern: sequence of UUIDs; max record count (u16); continuation
  state.
- Search response: total/current record count, record handle list, continuation
  state.
- Attribute request: record handle (u32), max attribute byte count (u16),
  attribute ID/ranges, continuation state.
- Attribute response: attribute list byte count, `(attribute ID, data element)`
  list, continuation state.
- Search-attribute request/response combine the search pattern with attribute
  selection.
- Error response: error code (u16) plus optional info. A reserved/unknown
  code is surfaced as `SdpError::Unknown(code)` rather than remapped to
  `InvalidRequestSyntax`.

Implementation notes:

- Transaction IDs are client-selected and echoed.
- Continuation state is at most 16 bytes and opaque to the client.
- The server retains the effective request context from the first request
  (pattern, record handle, `AttributeIDList`, `MaximumAttributeByteCount`).
  A continuation reissues the original request (§4.3, §4.6.1, §4.7.1), and
  the stored parameters are used with the stored cursors even if a peer
  repeats altered values.
- The server may return fewer attributes to fit the maximum byte count and must
  include continuation state if more remain.
- `ServiceRecordHandle` (`0x0000`) is always available: a record that omits the
  attribute is served with one synthesized from the record handle.
- A record matches when every UUID in the search pattern appears anywhere in
  the record (see the pitfall below).
- Attribute ID lists may contain individual IDs and ranges; enforce expansion
  limits.

## Server

```rust
pub struct ServiceRecord {
    pub handle: u32,
    pub attributes: &'static [Attribute],
}

pub struct Attribute {
    pub id: u16,
    pub value: Value<'static>,
}
```

- `HostConfig` carries the static database and SDP client limits.
- The server registers on L2CAP PSM `0x0001` when enabled. When enabled, it
  also serves a synthesized SDP Server record at handle `0x0000_0000` with
  `ServiceClassIDList = [ServiceDiscoveryServer (0x1000)]`,
  `BrowseGroupList = [PublicBrowseGroup (0x1002)]`, and
  `VersionNumberList = [0x0100]`. Supplying a configured handle-`0x0000_0000`
  record replaces the synthesized one.
- Per SDP channel, store transaction ID, request kind, retained parameters,
  continuation cursor, and continuation state.
- Validate the static DB at startup; emit a configuration error rather than
  misbehaving at runtime. Every record must contain a non-empty
  `ServiceClassIDList` of UUIDs (SDP §5.1/§5.1.2); a `ServiceRecordHandle`
  attribute, when present, must match the record handle, otherwise the server
  synthesizes it.
- Attributes with a `Value::Nil` value have no value, so neither their ID nor
  a value appears in a `ServiceAttributeResponse` or
  `ServiceSearchAttributeResponse` list (SDP §4.6.2/§4.7.2); they also do not
  count toward the response byte budget.
- Respond with `ErrorResponse` for invalid record handles, malformed requests,
  stale continuation state, oversized PDUs, and insufficient resources.
- Bound simultaneous server transactions per connection.

### Response fragmentation

- Every multi-PDU response is one logical attribute-list sequence. The first
  response declares the length of the complete assembled list, and continuation
  responses append the remaining list bytes without another outer data-element
  header (the Appendix B.3 shape). Single-PDU responses are unchanged.
- Records are still packed whole when they fit: a response carries as many
  complete per-record sequences as the budget allows. When a record does not fit
  within a response, it is split at attribute-pair boundaries with its sequence
  header emitted once and its declared length covering the whole record.
- When a single attribute pair is too large for the response budget (a large
  `ServiceName`/`IconURL` value, or a small `MaximumAttributeByteCount`), the
  transaction switches to a byte-stream continuation. The first response
  declares the length of the complete assembled attribute list; continuation
  responses append raw bytes without a repeated header. A value, an attribute
  ID, or a per-record sequence header may therefore span PDUs, as §4.3, §4.6.2,
  and §4.7.2 allow. A continuation continues from the exact byte where the
  previous response stopped; the server does not revisit an attribute boundary
  unless the budget permits it.
- Both `ServiceAttributeResponse` and `ServiceSearchAttributeResponse` use this
  same shape, so a strict peer that concatenates continuation payloads as
  Appendix B.3 instructs parses the result.
- The client's continuation reassembly (see below) consumes this shape: it
  appends the raw payloads until the declared length is reached and then parses
  the assembled attribute list once.
- If nothing can make progress (for example, not even the sequence header fits
  the budget), the server returns `SDP_ERROR_RSP` 0x0006
  (`InsufficientResources`). It never answers with an empty attribute list and
  a zero continuation state while data remains.
- An oversized `ServiceName` is exercised end to end through the real server
  and client by the `stack_sdp` tests for `sdp_get_attributes` and
  `sdp_search_attributes`; multi-record whole-mode splits are covered by the
  `stack_sdp` search-attribute tests.

## Client

States: `Idle`, `ConnectingL2cap`, `WaitingResponse`, `Parsing`,
`EmittingEvents`, `WaitingForContinue`, `WaitingRaw`.

- `sdp_connect(handle)` opens an L2CAP channel to PSM `0x0001`.
- `sdp_search`, `sdp_get_attributes`, and `sdp_search_attributes` encode
  requests.
- Validate transaction ID, PDU type, lengths, and continuation state.
- Emit `Event::SdpServiceRecord`, `Event::SdpComplete`, and `Event::SdpMore`.
- Deliver records lazily from the retained response rather than through a
  fixed-size event array. Every record of a response is surfaced, followed by
  exactly one terminal `Complete` or `More`, regardless of how many records
  the response carries (up to the `0xFFFF` record count the specification
  allows, bounded in practice by the response buffer for one record and by the
  transaction timeout across continuations).
- Reject a new response while records from the previous one are still awaiting
  delivery instead of overwriting the bytes they reference.
- `sdp_continue(handle)` resends the original request with the returned
  continuation state. A prepared request or continuation is committed only
  after L2CAP accepts the PDU, so a transient `WouldBlock` leaves the previous
  transaction state intact and the operation can be retried; `PendingSdp`
  queues `SdpSearch` and `SdpContinue` actions that return `WouldBlock`.
- Enforce a per-response timeout and an overall transaction timeout
  (`SdpConfig::transaction_timeout`, default 120 s). Continuation rounds are
  bounded by that deadline, not by a fixed round count.
- `sdp_disconnect(handle)` closes the channel.
- Provide `sdp_send_raw_pdu` and raw response access as an escape hatch.

The core has a single per-link SDP client, shared by every profile. Start one
discovery at a time per link.

## Declarative profile probe

Profiles do not implement the client discovery lifecycle. Each role declares
one `SdpProbeDescriptor<T, C>` with its search pattern, requested attributes,
maximum response size, and a callback that decodes and validates one service
record:

```rust
pub type SdpProbeDecoder<T, C = ()> =
    for<'a> fn(AttributeList<'a>, &C) -> Result<Option<T>, DiscoveryError>;

pub struct SdpProbeDescriptor<T: Copy, C: Copy = ()> {
    pub pattern: &'static [Uuid],
    pub attributes: &'static [AttributeRange],
    pub max_bytes: u16,
    pub decode: SdpProbeDecoder<T, C>,
}
```

`C` carries per-facade decoding configuration such as an OBEX bearer
preference. A descriptor is a plain `Copy` value, so it can be a `const` or
`static` with no allocation. `SdpProbe<T, C>` owns the bounded state and drives
the complete lifecycle: connect, search, continuation, completion/failure, and
disconnect. `handle_event` consumes core events, runs the descriptor's decoder
for matching `ServiceRecord` events, and reports `Record`, `Complete`, or
`Ignored`; `pop_action` yields ordinary `L2capAction` values carrying the
descriptor's parameters. Applying them through `drive_for`/`L2capAction::apply_for`
with the profile's owner preserves core owner routing, the one-client-per-link
queue in `PendingSdp`, and deferred/retry ordering. `SdpProbe` implements
`ActionSource`, so a standalone probe can be driven directly by `drive_for`.

Role and feature validation stays in the profile decoder: returning
`Ok(None)` or `DiscoveryError::NotFound` rejects a record (for example the
wrong HSP/HFP role), while other parse failures determine the final
`DiscoveryError`. `SdpProbe` keeps the low-level `Discovery<T>` state machine
for callers that need manual record delivery; the `ObexDiscovery` wrapper
retains its runtime-pattern API on top of the probe.

## Transaction ownership

Each SDP client (and its outbound SDP L2CAP channel) is stamped with the
`OwnerId` passed to `sdp_connect_for` or to `L2capAction::apply_for` through
`PendingSdp`. Every SDP client event and the SDP channel's L2CAP events carry
that owner in `RoutedEvent`, so `dispatch` and `ComposedStack` deliver them
only to the owning facade. Search, continue, disconnect, and raw requests on a
transaction owned by another facade fail with `Error::NotOwner`.

The core still allows one SDP client per link. When two profiles start
discovery on the same link, the first connect wins and the second returns
`WouldBlock`; `PendingSdp` keeps each deferred operation with its owner,
deduplicates connects, disconnects, and continuations per owner, and retries
in order after the first transaction closes its channel. The shared
`SdpProbe`/`Discovery` state machines also ignore events for handles outside
their active transaction, so broadcast or legacy fan-out does not cross-talk
into an idle profile.

Use `poll_routed_event` plus `dispatch` (or `ComposedStack`) for concurrent
multi-profile SDP use, including in standalone facades and test harnesses.

## Memory and continuation

- SDP PDUs fit within the L2CAP MTU; the client uses the channel buffers.
- The server generates responses directly into the channel TX buffer.
- Retained request context and continuation cursors are small and bounded.
- A partial response may end inside a data element (Core Spec §4.3 permits an
  arbitrary split boundary); the declared sequence length always describes the
  complete assembled list, not the bytes in the current PDU. Use continuation
  rather than emitting a silently shortened list.
- Only use the byte-stream continuation when a pair does not fit; otherwise
  pack whole records per response. Either way the response uses the Appendix B.3
  shape: the first PDU declares the complete assembled length and continuations
  append raw bytes, so peers that concatenate continuations still parse complete
  attributes.
- Choose the default maximum response size to fit the default 672-byte L2CAP
  MTU.
- A client keeps a dedicated 4096-byte SDP response buffer
  (`SDP_RESPONSE_CAPACITY`) independent of the L2CAP MTU. A
  `ServiceAttribute` response is reassembled into that buffer; a complete
  attribute list larger than the buffer fails with `SdpError::NoResources`.
  A `ServiceSearchAttribute` response whose complete sequence does not fit is
  streamed record by record: complete per-record sequence elements are
  delivered as they arrive across continuations, and only the in-flight
  record is retained, so the total attribute list may exceed the buffer. A
  single record larger than the buffer fails with `SdpError::NoResources`
  after any complete records already delivered. Continuation payloads are
  appended raw, as Appendix B.3 specifies (no repeated outer data-element
  header). A valid multi-round result therefore completes within
  `transaction_timeout` regardless of the reassembled size (and, for search
  responses, the `u16` total record count).
- `sdp_last_response` retains the raw response PDU for diagnostics; on a
  streamed Service Search Attribute response it contains the current record
  region rather than the complete reassembled sequence.
- Parsed records are not buffered in the client event queue. The client keeps
  the response and a small cursor, and the stack pulls one record (or the
  terminal event) at a time as the application polls. A response may therefore
  carry more records than the application event queue; none are dropped and the
  terminal `Complete`/`More` event is always delivered after the last record.
  A new SDP request or continuation is refused with `WouldBlock` until every
  pending record has been delivered.

## Robustness

- Enforce PDU/parameter length consistency exactly.
- Reject nesting beyond the configured depth.
- Reject oversized UUID/attribute lists rather than allocating.
- Reject continuation state longer than 16 bytes.
- Treat unknown PDU IDs as an error response or drop with a counter.
- Fuzz all SDP parsers.

## Record composition and service registration

`SdpConfig.services` accepts one [`ServiceSet`]. A [`Service`] wraps the
`ServiceRecord` advertised to peers and exposes the L2CAP PSMs and RFCOMM
channels encoded in that record, so one registry drives both SDP and the
stack's bearer registration. Profile crates export `*_SERVICE` values and the
`sdp_services!` macro composes them into a static set:

```rust
static SERVICES: ServiceSet = sdp_services![
    a2dp::sdp::AUDIO_SINK_SERVICE,
    hfp::sdp::HANDS_FREE_SERVICE,
    avrcp::sdp::TARGET_SERVICE,
    bip::sdp::COVER_ART_SERVICE,
];
```

Callers that already have records can use `sdp_services_from_records!`, which
wraps each record in `Service::new`. `ServiceRecord::new` and `Attribute::new`
are `const` constructors for application records. `sdp_record!` expands to a
`&'static [ServiceRecord; 1]`; `sdp_record_value!` yields the bare
`ServiceRecord`. Profile record macros keep that shape: the AVRCP
`avrcp_*_record!` macros return a `ServiceRecord`, and the
`avrcp_*_records!` variants return the one-element array. The registry is
validated when the stack is created: handles must be unique, attribute IDs
strictly ascending, and `ServiceClassIDList` present, non-empty, and containing
only UUID data elements. A hand-written record must include that attribute;
the server synthesizes `ServiceRecordHandle` from `ServiceRecord::handle` when
the attribute is omitted. A record built by the macros has both.

The composed stack takes the same `ServiceSet` in its `Config`. When the set is
non-empty, `ComposedStack::new` rejects a configuration whose RFCOMM channels
or L2CAP PSMs are not advertised by a service, so a profile cannot listen on a
bearer that peers cannot discover. The stack exposes the validated set through
`ComposedStack::services` for `HostConfig.sdp`. An empty set disables SDP and
skips the cross-check.

The specification reserves handles below `0x0001_0000`; `0x0000_0000` is the
SDP Server service record and is accepted only for a record whose
`ServiceClassIDList` contains `ServiceDiscoveryServer` (`0x1000`). Startup
validation rejects any other handle below `0x0001_0000`. Profile crates
allocate handles from the disjoint
ranges documented in `bt-classic-core::sdp` (`A2DP_HANDLE_RANGE`,
`HSP_HANDLE_RANGE`, `HFP_HANDLE_RANGE`, `AVRCP_HANDLE_RANGE`,
`OBEX_HANDLE_RANGE`, `RFCOMM_HANDLE_RANGE`, `HID_HANDLE_RANGE`,
`PAN_HANDLE_RANGE`, `PBAP_HANDLE_RANGE`, and `MAP_HANDLE_RANGE`). Application
records use handles outside those ranges, for example `0x000b_0001`.

Dynamic SDP registration remains a post-core extension (M11). The `alloc`
build is the intended home for an owned service source; the static `ServiceSet`
API is designed so that addition does not change callers.

## Record views and client discovery

Client-side parsing is shared through `bt_classic_core::sdp::RecordView`, a
zero-copy wrapper around a decoded `AttributeList`:

```rust
pub struct RecordView<'a>;
impl<'a> RecordView<'a> {
    pub const fn new(attributes: AttributeList<'a>) -> Self;
    pub fn classes(&self) -> impl Iterator<Item = Uuid> + 'a;
    pub fn has_class(&self, class: Uuid) -> bool;
    pub fn profile_version(&self, profile: Uuid) -> Option<u16>;
    pub fn l2cap_psm(&self) -> Option<u16>;
    pub fn rfcomm_channel(&self) -> Option<u8>;
    pub fn uint(&self, id: u16) -> Option<u64>;
    pub fn uint16(&self, id: u16) -> Option<u16>;
    pub fn uint32(&self, id: u16) -> Option<u32>;
    pub fn bool(&self, id: u16) -> Option<bool>;
    pub fn attribute(&self, id: u16) -> Option<Element<'a>>;
    pub fn service_name(&self) -> Option<&'a [u8]>;
}
```

`rfcomm_channel` checks the primary `ProtocolDescriptorList` first and then the
additional descriptor lists, so dual-bearer OBEX records resolve the same way
as RFCOMM-only records. Semantic failures use
`bt_classic_core::sdp::SdpRecordError`, which is separate from the wire-level
`SdpError`:

```rust
pub enum SdpRecordError {
    Missing(u16),
    UnexpectedType(u16),
    Malformed,
    NotFound,
    Unsupported,
}
```

Profiles map it into their own error type at the discovery boundary.

`sdp_discovery_attributes!` supplies the common client attribute set
(`ServiceClassIDList`, `ProtocolDescriptorList`,
`BluetoothProfileDescriptorList`, `ServiceName`, and `SupportedFeatures`) and
accepts profile-specific ranges:

```rust
const ATTRIBUTES: &[AttributeRange] = sdp_discovery_attributes![
    AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
];
```

Profiles normally use a `SdpProbeDescriptor` and `SdpProbe` (see
[Declarative profile probe](#declarative-profile-probe)). The lower-level
`Discovery` holds a search pattern of up to `MAX_SERVICE_UUIDS` (12) UUIDs.
`Discovery::new` and `start_with` take a single UUID;
`start_with_pattern` takes a slice for an AND search where every UUID must
appear in the record. An empty or oversized pattern is rejected with
`DiscoveryError::Malformed`. A close of the outbound SDP channel on the
discovery's target connection while it is still connecting (for example the
peer refuses the SDP L2CAP connection) fails the discovery with
`DiscoveryError::NotFound`, clears queued actions, and returns it to idle so it
can be retried. `Event::L2capChannelClosed` carries the channel PSM and
direction so closes of other PSMs, inbound channels, or channels on another
connection are ignored. `on_record`, `on_complete`, `on_more`, and `on_error`
ignore events that do not belong to the discovery's active transaction;
`on_complete` returns `Ok(None)` and `on_error` returns `None` for a foreign
event.

The universal attribute IDs have a single definition in
`bt_classic_core::sdp`: `SERVICE_NAME` (`0x0100`), `PROVIDER_NAME` (`0x0102`),
`GOEP_L2CAP_PSM` (`0x0200`), `RFCOMM_PSM` (`0x0003`), and
`SUPPORTED_FEATURES` (`0x0311`). Profile crates re-export or alias these
instead of redefining the numbers.

## Optional service names

Every profile record macro keeps its historical default `ServiceName` and
accepts an optional `name:` field (or first argument) to override it:

```rust
static DEFAULT: ServiceRecord = mas_record! {
    bearer: l2cap(0x1001),
    instance: 0,
    message_types: SupportedMessageType::ALL,
    features: SupportedFeatures::MANDATORY,
};

static CUSTOM: ServiceRecord = mas_record! {
    name: b"Alice's MAS",
    bearer: l2cap(0x1001),
    instance: 0,
    message_types: SupportedMessageType::ALL,
    features: SupportedFeatures::MANDATORY,
};
```

A custom name is emitted as the standard `ServiceName` attribute (`0x0100`) and
still passes the macro's compile-time `const_validate` check.

Zephyr's SDP client uses a 64-byte receive MTU, so a large response must be
split across continuation chunks; see [Interoperability](INTEROP.md).

## Known pitfalls

- **SDP composition:** `SdpConfig.services` is one `ServiceSet`. Compose
  profile `*_SERVICE` values with `sdp_services!`, or records with
  `sdp_services_from_records!`; both expand to a `const` block, so they work in
  `static` initializers and function scope. Keep handles inside each profile's
  documented range. Dynamic registration is not implemented.
- **Service/config coherency:** when `bt-classic-stack`'s `Config.services` is
  non-empty, every RFCOMM channel and PSM the plan registers must be advertised
  by a service. Add the matching record or the stack rejects the configuration.
- **Static SDP DB:** validate record handles, attribute ordering, and require a
  non-empty UUID `ServiceClassIDList` in every record at startup.
- **SDP service search:** a record matches when every UUID in the search
  pattern appears anywhere in the record, not only in `ServiceClassIDList`.
  AVCTP peers search for the AVCTP protocol UUID, which lives in the protocol
  descriptor lists; matching only class IDs makes their AVRCP discovery fail
  with `SDP_SERVICE_NOT_FOUND` (`0x82`).
- **SDP truncated attribute lists:** some servers cap a response at their own
  L2CAP MTU and cut the attribute list mid-element, leaving the enclosing
  SEQUENCE lengths pointing past the included bytes (CSR-based Bose headsets do
  this). The `AttributeListByteCount` field is authoritative: the parser clamps
  such elements and drops the incomplete trailing attribute instead of
  `Malformed`. Do not reintroduce a strict `used == count` check;
  `sdp/pdu.rs` keeps a golden vector from a Bose capture.
- **SDP element iteration bound:** `ElementIter` and `AttributeIter` stop at
  `MAX_ELEMENTS` so a hostile length cannot drive unbounded work. The bound is
  the maximum a `u16`-length SDP PDU can carry, so a valid PDU is never
  truncated; direct callers that iterate larger buffers must check
  `truncated()` instead of assuming `None` means end-of-sequence.
