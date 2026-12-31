# L2CAP

This document describes the core L2CAP implementation: basic mode, signaling,
configuration, fragmentation, the PSM registry, the security hook, Enhanced
Retransmission Mode (ERTM), and Streaming mode.

## Scope and layering

- BR/EDR only.
- Fixed channel: signaling (`0x0001`). ATT/SMP routing hooks remain a post-core
  extension.
- Dynamic connection-oriented channels in basic mode, ERTM, and Streaming
  mode.
- One L2CAP PDU at a time per channel in each direction.
- L2CAP is the transport for SDP, A2DP/AVDTP, RFCOMM, and AVCTP.

## Non-goals

These L2CAP features are deliberately out of scope and will not be implemented.
They are optional in Vol 3 Part A, and no profile in this workspace needs them;
Basic mode remains the fallback for any peer that cannot negotiate ERTM.

- **Extended Window Size option** (§5.7) and the Extended Control Field
  (§3.3.2). The transmit window therefore stays within 1–63 frames and the
  6-bit Enhanced Control Field is always used.
- **Legacy Retransmission mode** (0x01, §8.4). Superseded by ERTM.
- **Flow Control mode** (0x02, §8.5). Superseded by ERTM.
- **Connectionless data channel** (CID `0x0002`, G-frames; §3.2, §7.6) and the
  Connectionless MTU information request (InfoType `0x0001`; §4.10, §4.11). No
  profile in this workspace uses UCD; InfoType `0x0001` is reported as Not
  supported and PDUs on CID `0x0002` are not routed.

## CIDs and channel table

- Signaling CID: `0x0001`.
- Dynamic local CIDs: allocate from a configurable range starting at `0x0040`,
  avoiding CIDs in use; return `NoResources` if none are free.
- A `Channel` records local/remote CID, PSM, owner, state, MTUs, security,
  RX/TX state, and per-direction buffers.
- `L2CAP_MTU` is the SDU capacity, excluding the 4-byte L2CAP header.
- When a connection is disconnected, all its channels are closed locally
  without sending disconnection requests.

## Signaling channel

PDU format:

```text
Command Code (1) | Identifier (1) | Length (2) | Data (Length)
```

Commands: Command Reject, Connection Request/Response, Configure
Request/Response, Disconnection Request/Response, Echo Request/Response,
Information Request/Response.

Implementation details:

- Command identifiers are per connection, 1–255, wrapping. Do not reuse an
  identifier while a response is outstanding.
- Keep one outstanding outbound signaling request per connection. Inbound
  requests are answered independently.
- Match responses by identifier and expected command type. Unknown identifiers
  are ignored and counted.
- Signaling identifier `0x00` is invalid (§4). Inbound commands and responses
  carrying it are dropped before dispatch: a command is not answered, the rest
  of the C-frame is still processed, and the protocol-error counter is
  incremented.
- A Disconnection Request is matched by DCID. If the SCID does not equal the
  resolved channel's remote CID the request is silently discarded: no response
  is sent and the channel is left untouched (§4.6). A matching request is
  answered and closed.
- A Disconnection Response completes the outstanding local Disconnect only when
  both CIDs match the pending channel (DCID = its remote CID, SCID = its local
  CID). A mismatch is silently discarded, so the transaction stays pending and
  keeps its RTX deadline; an unknown or mismatched identifier is likewise
  ignored (§4.7).
- `Connection Response` with `Pending` keeps the channel waiting under ERTX; a
  final response completes it. A duplicate `Pending` response for the same
  outstanding request is silently discarded and never extends ERTX (§4, §6.2.2).
  A peer that retransmits its Connection Request with the same identifier
  receives the same Pending (or final) response again.
- A Configure Response is matched by identifier and source CID. Its result is
  decoded from Table 4.8 (§4.5): `0x0004 Pending` is not final. The outstanding
  Configure Request stays on the connection, the channel deadline switches from
  RTX to ERTX, and the channel state does not advance until the final response
  for the same identifier arrives (§6.2.2, §7.1.3). A Pending response may carry
  parameter adjustments, which are applied like a positive response. A duplicate
  `Pending` response for the same identifier is silently discarded and does not
  restart the configuration timer. `0x0005 Flow Spec Rejected` is a defined negative result: since this stack does
  not negotiate Extended Flow Specifications there is no adjusted QoS to retry
  with, so the channel is closed as a configuration failure. Any result outside
  `0x0000`-`0x0005` is a protocol violation: the channel is closed and the
  protocol-error counter is incremented. A duplicate or out-of-order response
  (no outstanding matching request) is counted and ignored, so the channel is
  never opened twice.
- Unknown command codes produce a Command Reject.
- Requests referencing unknown CIDs produce the appropriate Command Reject or
  Connection Response error.
- `MTU_sig` is 64 octets (`MAX_PDU`). An inbound C-frame longer than that is
  discarded and answered with a single Command Reject, reason `0x0001`
  (signaling MTU exceeded), whose Reason Data carries the local `MTU_sig`.
  While discarding it, the receiver scans the command headers (skipping response
  payloads) so the Identifier matches the frame's first request command, even
  when responses precede it; a multi-command frame gets one reject. A frame
  carrying only responses is silently discarded (§4.1), and a truncated frame
  with no complete request header is dropped and counted as a protocol error.
- A C-frame may carry several commands and every request in it is answered
  (§4, §4.1). The outbound signaling queue is sized for the largest legal frame
  (`MTU_sig / 4` minimum-size commands) plus the single outstanding local
  Request, which shares the queue. If it is still full, the remaining commands
  are retained in order and resumed as the ACL TX path frees slots: a full
  queue is flow control, not a protocol error, and no command is dropped while
  it fits the retained buffer.
- Multi-byte fields are little-endian; enforce the signaled length exactly.

## Channel state machine

```mermaid
stateDiagram-v2
    [*] --> Closed
    Closed --> WaitConnectRsp: outbound connect
    Closed --> WaitConnect: inbound Connection Request
    WaitConnectRsp --> WaitConnectRsp: Pending response
    WaitConnectRsp --> Config: success response
    Config --> Config: Configure Response Pending (ERTX)
    WaitConnectRsp --> Closed: local disconnect / failure / timeout
    WaitConnect --> WaitConnect: Pending (security / authorization / manual)
    WaitConnect --> Config: security satisfied / accept
    WaitConnect --> Closed: local disconnect / reject / security failure
    Config --> Open: local and remote configuration complete
    Open --> Config: peer Configure Request (acceptable)
    Open --> WaitDisconnect: local disconnect
    Open --> Closed: remote Disconnection Request
    Config --> WaitDisconnect: local disconnect
    Config --> Closed: remote Disconnection Request
    Config --> Closed: configuration failure / RTX expiry
    WaitDisconnect --> Closed: response / timeout
```

- A local disconnect follows Vol 3 Part A §6.1.4 Table 6.6 and §6.1.5:
  - `Open` and `Config` send `L2CAP_DISCONNECTION_REQ` and enter
    `WaitDisconnect`. When another signaling transaction is outstanding (for
    example this channel's own Configure Request, or a sibling channel's
    request), the disconnect is deferred and sent when that transaction
    completes; the channel stays visible to the application until the peer
    answers or RTX expires.
  - `WaitConnect` sends the final `L2CAP_CONNECTION_RSP` refusal required
    after a `Pending` response and removes the channel (§4.3, §6.1.3).
    `WaitConnectRsp` is closed locally: the peer has not answered our
    Connection Request, so its DCID is unknown and a Disconnection Request
    cannot be addressed (§6.1.2).

- Configuration directions are independent; both sides may send Configure
  Requests simultaneously.
- A Configure Request that arrives in `Open` is a **reconfiguration** (Vol 3
  Part A §6.1.5 Table 6.7, §7.1). When its options are acceptable and the mode
  is allowed by the §5.4 state-1 rule, the channel moves back to `Config`
  (substate WAIT_SEND_CONFIG), reports `Event::L2capChannelReconfiguring`,
  answers with a positive Configure Response, and sends its own Configure
  Request for the reverse direction. The channel returns to `Open` only when
  both directions are configured and reports `Event::L2capChannelReconfigured`
  (with the new peer MTU) instead of a second `Event::L2capChannelOpened`, so
  profiles do not mistake it for a new channel. An SDU already accepted by the
  TX path is completed (transmitted, and acknowledged for ERTM) before the
  channel enters `Config`, as Table 6.7 requires; new `l2cap_send` calls are
  refused while the outgoing SDU drains and until the reconfiguration
  completes. If the request is unacceptable (mode conflict, unknown options),
  the stack answers negatively and the channel stays `Open` with its previous
  parameters: nothing is half-applied and no reverse request is sent.
- A reconfiguration request that omits MTU or the Retransmission and Flow
  Control option keeps the previously agreed peer MTU/mode and segmentation
  parameters (§4.4); only an initial configuration falls back to the defaults.
- Once an ERTM channel has reached `Open`, only the Retransmission and Monitor
  timeout fields may change in a reconfiguration; every other ERTM parameter is
  fixed (Vol 3 Part A §5.4). A request that changes the mode (handled by the
  state-1 precedence rules above), TxWindow, MPS, MaxTransmit, or FCS is refused
  with `Unacceptable Parameters` that proposes the locally acceptable ERTM
  values (§7.1.4), and the channel stays `Open` with its previous values and
  live ERTM state. A timeout-only change is accepted: the effective values are
  adopted by the live reliability state and advertised in the positive
  response. The zero timeout fields that §8.6.2.1 requires in an ACL-U request
  mean "keep the locally derived timer" rather than resetting it to zero.
- `WaitConnect` may auto-accept (SDP, configured PSMs) or emit
  `Event::L2capChannelRequest`.
- L2CAP_Data received in a non-`Open` state follows Vol 3 Part A §6.1
  (Tables 6.1–6.6, 6.8) instead of closing the channel:
  - `Config`: the PDU is processed and the channel stays in its CONFIG
    substate. Basic-mode SDUs are buffered (one outstanding SDU, as in `Open`)
    and delivered once the channel reaches `Open`; ERTM S-frames run their
    normal acknowledgement/poll processing, and ERTM I-frames are held when an
    ERTM receive state already exists (a reconfiguration) or discarded when it
    does not (discarding during ERTM configuration is allowed).
  - `WaitDisconnect`, `WaitConnect`, `WaitConnectRsp`: data is silently
    discarded.
- A malformed Basic-mode PDU (an MTU/MPS violation) increments the protocol-error
  counter and emits `RxOverrun` without tearing the channel down (§6.1: L2CAP
  data never closes a channel). ERTM framing violations are fatal instead (see
  ERTM below).
- Deadlines follow the two signaling timers in Vol 3 Part A §6.2:

| Timer | Guards | `HostConfig` field | Range | Default |
|---|---|---|---|---|
| RTX | First transmission of a Connect/Configure/Disconnect Request | `l2cap_rtx` | 1–60 s | 30 s |
| ERTX | A request the peer answered `Pending` | `l2cap_ertx` | 60–300 s | 300 s |

  Values outside the ranges are clamped. A `Pending` Connection Response or
  Configure Response cancels RTX and starts ERTX; duplicate `Pending` responses
  are discarded without resetting it, and ERTX never outlives 300 s from its
  initial start (§6.2.2). The final response disables RTX. For a Connect
  Response the channel keeps its ordinary RTX deadline while configuration
  starts; after a final positive Configure Response with the peer's Configure
  Request still outstanding, only the overall 120 s configuration limit bounds
  the wait (§6.2.1, §7.1.4). An inbound
  request held with a `Pending` Connection Response (application, authorization,
  or security wait) is bounded by the local ERTX timer as well; on expiry or
  local close the stack sends a final refusal (`SecurityBlock` for a
  security-pending request, `NoResourcesAvailable` otherwise), satisfying the
  §4.3 follow-up requirement. An outbound channel still pending 300 s after a
  `Pending` Connection Response is closed directly, without a Disconnection
  Request (§6.2.2).

  The whole configuration exchange for one channel is bounded to 120 s from the
  moment it enters `CONFIG` (Vol 3 Part A §7.1.4). Retries, mode switches,
  fragmented responses, and a `Pending` Configure Response's ERTX all share that
  window, so configuration cannot outlive it regardless of the timer values.
  When the bound expires the channel is closed with `HOST_TIMEOUT`.

## Configuration

- Configure Requests include only options that differ from their default or
  previously agreed value (§4.4): the MTU option carries the local RX MTU only
  when it differs from 672 or the previously agreed local MTU, and the Flush
  Timeout option only when it differs from `0xFFFF` or the previously agreed
  value. When every parameter is at its default or previous value, the request
  has no options (Data Length 4, C=0). The Flush Timeout option is not sent for
  ERTM, which recovers loss through its own ARQ.
- A Flush Timeout option in a positive or Pending Configure Response adjusts the
  outgoing Flush Timeout for Basic and Streaming channels (§4.5), changing the
  Packet_Boundary_Flag reliability decision accordingly; it is ignored in ERTM.
- Parse MTU, flush timeout, QoS, Retransmission/Flow Control, FCS, and
  Extended Flow Specification options. Basic-mode peers keep working
  unchanged; ERTM is requested only by callers that need it. The QoS option's
  Service Type is checked: No traffic and Best effort are accepted, while
  Guaranteed (and reserved values) is rejected because this sans-IO host
  performs no admission control (§5.3). Flush Timeout `0x0000` is undefined
  (§5.2); a lenient receiver tolerates it as the default infinite timeout and
  ignores the option rather than forcing renegotiation. The Extended Flow Specification option is non-negotiable (§5.6) and
  is not supported because this stack does not advertise the feature bit and
  does not implement the Lockstep process (§7.1), so it fails the
  configuration with `Rejected` (0x0002), carries no options, and closes the
  channel (§7.1.4 rule 4).
- The FCS option is non-negotiable (§5.5). A valid 0/1 value is applied in
  ERTM or Streaming mode; a reserved value is ignored leniently, keeping the
  mode default FCS behavior rather than failing the configuration; a Basic-mode
  request that carries it is answered positively and the meaningless option is
  ignored. Neither FCS nor Extended Flow Specification is ever placed in a
  negative Configure Response.
- Unknown option types (`0x00`-`0x7F`) receive an "Unknown Options" response
  containing only those offending option bytes. Hint options (`0x80`-`0xFF`)
  are ignored and never echoed.
- A negative Configure Response proposes values this device accepts rather than
  echoing the rejected ones (§7.1.4 rule 2): a rejected MTU is answered with the
  local receive MTU (at least 48), a rejected Flush Timeout with the local
  value (or the `0xFFFF` default), a rejected mode with the local
  preferred/required Retransmission and Flow Control option and its validated
  parameters (§5.4), and a rejected QoS service type with a Best-effort QoS
  proposal. Accepted options are omitted, which the peer treats as accepted
  (§7.1.4 rule 5); a Best-effort QoS may also be omitted from a positive
  response (§5.3). `ConfigOptions::echo` still records the raw rejected bytes
  for diagnostics and the golden vectors; the response is built from
  `mtu_rejected`/`flush_timeout_rejected`/`rfc_rejected`/`qos_rejected`/`unknown`.
  A `Rejected` result carries no options at all.
- Streaming mode requires a finite Flush Timeout on the transmitter (§8.7):
  the Streaming constructors and policy builders take the timeout explicitly,
  and validation rejects a Streaming channel or PSM policy whose timeout is
  absent, `0x0000`, or `0xFFFF` (§5.2).
- Option-list capacity is checked, never silently truncated. If a negative
  Configure Response's complete options exceed one command, the first chunk is
  sent with the Continuation flag and the rest is returned from null-option
  Configure Requests (§4.5). Options are never split across packets; an unknown
  option too large to fit a response command cannot be echoed and is dropped
  rather than producing a partial option.
- Record the peer's MTU for TX sizing. Validate option lengths and reject
  malformed options.
- Decode the Configure Request/Response Flags continuation bit (C, §4.4/§4.5).
  A request with `C=1` is answered with `C=1` and its option bytes are joined
  with later fragments; only the `C=0` fragment advances the configuration
  state machine and is parsed as a whole. A response with `C=1` keeps the
  transaction alive: the stack sends a null-option Configure Request with
  `C=0` and waits for the peer's final `C=0` response, applying the joined
  response options then. The join buffers use a dedicated per-channel budget
  (`MAX_CONFIG_OPTIONS`, larger than `MTU_sig`): §4.4 lets a fragmented option
  list exceed one signaling frame, so it must not be capped at the signaling
  MTU. Malformed options, or an accumulation beyond that budget, close the
  channel without opening it. Outgoing requests and ordinary `C=0`
  single-fragment exchanges are unchanged.
- Data that arrives while the channel is still in CONFIG is not a protocol
  error: it is buffered and reported with `Event::L2capData` immediately after
  `Event::L2capChannelOpened`, so a peer that sends right after its Configure
  Response is not torn down.

## Fragmentation and reassembly

TX:

- Reliable traffic (the signaling channel and ERTM) uses
  `PbFlag::FirstNonFlushable` for the first fragment, Basic-mode data channels
  and Streaming-mode channels use `PbFlag::FirstFlushable` (Core Vol 3 Part A
  §7.5/§8.7). L2CAP never emits `PbFlag::Complete` because `0b11` is reserved
  for ACL data packets.
- Later fragments of either kind use `PbFlag::Continuing`.
- Each fragment is at most `min(controller ACL MTU, output buffer, remaining
  L2CAP bytes)`.
- Only emit when the controller has ACL credit. A controller `Flush Occurred`
  only covers user data already submitted for the handle (and the remaining
  fragments of a partially submitted PDU): it cancels the active fragmented
  PDU, drops only a partially sent signaling PDU, and rewinds/aborts only
  segmented channels that have frames in the controller. Queued SDUs on other
  channels and unsent signaling PDUs stay queued.

RX:

- `Complete` carries the whole PDU.
- `First*` starts reassembly from the 4-byte L2CAP header.
- `Continuing` appends to the per-connection reassembly state.
- A new start while incomplete discards the incomplete PDU and increments an
  error counter.
- An ACL fragment rejected by the host layer for being larger than `ACL_MTU`
  or carrying the reserved PB flag `0b11` also aborts the connection's partial
  L2CAP reassembly (including a staged ERTM PDU) and counts a protocol error,
  so a later `Continuing` fragment cannot append across the dropped packet.
- The L2CAP header PDU Length is a consistency check (§7.2.2): a complete ACL
  packet shorter than the signaled length or carrying bytes beyond it discards
  the PDU and increments the protocol-error counter. For a reliable Basic-mode
  channel (infinite/absent Flush Timeout), the channel is marked unreliable in
  `ChannelInfo::unreliable` and reported once with
  `Event::L2capChannelUnreliable`; the channel remains open.
- Reject PDUs larger than the destination channel RX capacity; never truncate
  silently. In a non-`Open` channel this is counted as a protocol error and may
  emit `RxOverrun`, but the channel is retained.
- Signaling is processed immediately; application PDUs become events; SDP PDUs
  are routed to the SDP client/server.

## PSM registry and data API

- `register_psm_for(psm, owner, PsmPolicy)` stores a bounded entry and claims
  it for one facade. Re-registering the same owner updates the policy; another
  owner reports `Error::PsmInUse` instead of replacing it.
- `register_psm(psm, PsmPolicy)` registers an unowned entry and cannot replace
  an owned or core-reserved PSM.
- `PsmPolicy` includes auto-accept, security requirements, MTU, mode/accept
  modes, ERTM parameters, and flush timeout.
- `Psm` models the 16-bit PSM value space shared by the registry, the public
  API, and SDP. The canonical two-octet encoding requires the raw value to be
  odd with an even high octet (`raw & 0x0001 == 1 && (raw >> 8) & 0x0001 == 0`).
  This rejects all even values and the ranges in Table 4.5 note 1
  (`0x0100-0x01FF`, `0x0300-0x03FF`, …); one-octet values such as `0x0001`
  remain valid because their high octet is zero. Fixed PSMs are
  `0x0001-0x0EFF` and dynamic PSMs are above `0x1000`.
- An invalid PSM is rejected at registration (`Error::InvalidParameter`) and on
  an outbound connect (`Error::InvalidParameter`).
- An inbound Connection Request PSM field is decoded as the variable-length
  field of §4.2: it ends at the first octet whose least significant bit is
  clear and the two-octet Source CID must be the whole remainder. A
  multi-octet PSM is well-formed, but the registry only stores two-octet PSM
  values, so no local service can match it and the request is answered with
  `PSM Not Supported`. A field with no terminating octet, or that does not
  leave exactly two octets for the Source CID, is answered with `Command not
  understood`.
- The SDP server automatically reserves PSM `0x0001`; profiles cannot claim it.
- Profile PSMs:
  - RFCOMM: `0x0003`
  - HID control: `0x0011`
  - HID interrupt: `0x0013`
  - AVCTP control: `0x0017`
  - AVCTP browsing: `0x001B`
  - AVDTP: `0x0019`
  - OBEX: `0x1001`
- Incoming Connection Request:
  - Unknown PSM → `PSM Not Supported`.
  - No free channel → `No Resources Available`.
  - Security not satisfied → `Pending` response plus `Event::SecurityRequired`,
    then hold the request until the link's `SecurityState` satisfies the policy.
    The final response is `Success` (auto-accept) or
    `Event::L2capChannelRequest` (manual or authorization); a failed
    authentication/pairing or an application rejection sends
    `Security Block`.
  - Auto-accept → accept and configure.
  - Manual or authorization → answer `Pending` immediately, hold the request
    under ERTX, and emit `Event::L2capChannelRequest`; `l2cap_accept` sends the
    final `Success`, `l2cap_reject` sends the failure.
- `l2cap_send` copies the SDU into the channel TX buffer and returns
  `WouldBlock` if busy.
- `poll_acl` drains one fragment at a time.
- Received data is surfaced as `Event::L2capData`; lifecycle and backpressure
  use `L2capChannelOpened`, `L2capChannelReconfiguring`,
  `L2capChannelReconfigured`, `L2capChannelClosed`, `L2capChannelUnreliable`,
  and `L2capTxReady`.

## Security hook

- Each PSM can require authentication, encryption, MITM protection, and/or
  authorization, plus a GAP Security Mode 4 `SecurityLevel`. The level adds the
  Table 5.8 link-key-type and encryption-key-size (56-bit / 128-bit) checks.
- L2CAP checks the connection's `SecurityState` before accepting/opening.
- Inbound requests that do not satisfy the policy are answered with `Pending`
  (result code `0x0001`) and retained in `WaitConnect`, as Vol 3 Part C
  §5.2.2.2 requires before any procedure that may prompt the user. The peer's
  L2CAP RTX timer stops and its ERTX timer (at least 60 s) takes over. The
  response is queued before `Event::SecurityRequired` is delivered; a sans-IO
  caller should drain `poll_acl` before issuing the authentication/encryption
  command so the peer observes `Pending` first.
- When `SecurityState` later satisfies the policy the stack sends the final
  Connection Response (`Success` for auto-accept, or a held request for
  manual/authorization policies) and continues normal configuration. The event
  that reports the new state is queued before `Event::L2capChannelRequest`, so a
  profile can judge the request by the last state it was given. A request still
  held for the application after security resolves is bounded by ERTX.
- A failed authentication, pairing, or security-procedure timeout sends
  `Security Block` (`0x0003`). The application can also reject a held or
  pending request through `l2cap_reject(cid, SecurityBlock)`.
- A request held for link security is bounded by the local ERTX timer like any
  other `Pending` response. On expiry the stack sends the final `Security Block`
  refusal and releases the channel. Pending responses are repeated if the peer
  retransmits, so a long user prompt does not strand the peer's ERTX timer.
- A manually accepted request, and a request answered `Pending` for application
  authorization (an auto-accept policy with `SecurityRequirements::authorization`),
  is bounded by ERTX like any other Pending response; the application has 60–300 s
  to accept or reject it.
- Outbound `l2cap_connect` still returns `Error::InsufficientSecurity` (and
  reports `Event::SecurityRequired`) so the caller can authenticate and retry.
- RFCOMM, SPP, HFP/HSP, and AVRCP should normally require an authenticated and
  encrypted link. HID also normally requires one.

## ERTM

Basic mode remains the preferred mode for signaling, SDP, RFCOMM, AVCTP, and
application channels. `L2capChannelParams::accept_modes` and
`PsmPolicy::accept_modes` default to every supported mode. Mode negotiation
follows the §5.4 state-1 precedence algorithm: Basic has the highest
precedence, then ERTM, then Streaming. A higher-precedence peer proposal that
is in `accept_modes` is adopted; a lower-precedence proposal is rejected with a
negative Configure Response proposing the local mode. Narrowing `accept_modes`
to a single mode makes the channel a state-2 device that disconnects on a
conflict. ERTM
and Streaming share the frame codec in `l2cap/frame.rs` and the segmented state
machine in `l2cap/reliability.rs`; ERTM is used by A2DP media when configured.
`SegmentedParams` carries the MPS and FCS shared by both modes, while
`ErtmParams` carries the flow-control and retransmission parameters that only
exist in ERTM.

- Mode negotiation uses the Retransmission and Flow Control option (`0x04`),
  FCS option (`0x05`), and extended-feature advertisement.
- ERTM and the FCS option are only offered to a peer that advertised them in its
  Extended Feature Mask (InfoType `0x0002`). The stack queries the mask the first
  time a channel would configure ERTM, caches it on the connection, and resolves
  an accepted mode if the peer rejects the query or does not answer before the
  channel's RTX deadline (§5.4, §5.5, §4.10). Fallback picks the
  highest-precedence mode in `accept_modes` that the peer supports. A channel
  that requires one mode (state 2, `accept_modes` excludes the alternatives) is
  disconnected when the peer does not advertise it instead of silently opening
  Basic. A masked-off FCS bit leaves FCS enabled (the default) without sending
  the option.
- The frame codec supports I-frames and S-frames (RR, RNR, REJ, SREJ), the
  extended control field, SAR, MPS-boundary rules, and FCS. The decoder keeps
  a received S-frame with both P=1 and F=1 structurally intact so the receiver
  can ignore it (§8.6.5.4); the outbound encoder rejects that combination
  (§8.6.1.5).
- The reliability state machine covers sequence assignment, retransmission,
  duplicate discard, reordering recovery, RR/RNR, retransmission/monitor timers,
  maximum transmit (`MaxTransmit = 0` means unlimited), flush recovery, and
  per-channel counters.
- A RetransTimer expiry sends RR/RNR(P=1) and enters WAIT_F before any
  I-frame retransmission (§8.6.5.7); it never closes the channel directly.
  `MaxTransmit` is enforced when `Retransmit-I-frames` or
  `Retransmit-Requested-I-frame` actually resends I-frames, including the
  go-back range released by an F=1 response and a controller-flush recovery
  (§8.6.5.6). The MonitorTimer bounds the poll retries in WAIT_F.
- A received frame with F=1 while no local poll is unanswered (not in WAIT_F)
  is ignored before its ReqSeq or payload is processed (§8.6.5.5
  `With-Valid-F-bit`). An outstanding poll belongs to the channel rather than
  the SDU: accepting a new SDU keeps WAIT_F and the Monitor Timer intact, and
  new I-frames stay pending until F=1 (§8.6.1.5, §8.6.5.8).
- A fatal ERTM outcome (the Monitor Timer reaching `MaxTransmit`, or an
  I-frame retransmission exceeding `MaxTransmit`) closes the channel through
  the normal disconnection procedure
  rather than removing it locally: the stack sends `L2CAP_DISCONNECTION_REQ`,
  enters `WAIT_DISCONNECT`, and reports `L2capChannelClosed` with
  `CONNECTION_TIMEOUT` once the peer answers (or RTX expires). If no signaling
  slot is free, it closes the channel locally as a fallback, and the peer
  releases its half when its own timers expire. This follows Vol 3 Part A
  §8.6.5.6 "Close Channel" and §5.4 MaxTransmit. The channel is never
  disconnected this way before it has a peer endpoint (`WaitConnect` /
  `WaitConnectRsp`).
- A frame whose ReqSeq is outside `ExpectedAckSeq..=NextTxSeq`
  (`With-Invalid-ReqSeq`) is a protocol error: it is not acknowledged, its
  payload is discarded, and the channel is closed through the same Section 4.6
  disconnection procedure as a fatal timer. `invalid_req_seq` counts it.
  `L2capChannelClosed` reports `CONNECTION_TERMINATED_BY_LOCAL_HOST`.
- An SREJ is only an acknowledgement when its P-bit is set (Vol 3 Part A
  §8.6.1.4): SREJ(P=1) acknowledges the I-frames up to `ReqSeq - 1`, while an
  SREJ with P=0 (`PassToTxFbit` in the §8.6.5.9 RECV table) leaves
  `ExpectedAckSeq`, the outstanding-frame count, and the per-frame retry
  counters untouched and only selects the frame named by `ReqSeq` for selective
  retransmission. A later RR, RNR, REJ, or SREJ(P=1) acknowledges that range
  normally. An SREJ(P=0) does not process ReqSeq as an acknowledgement, but its
  ReqSeq must still name an outstanding frame: a value outside
  `ExpectedAckSeq..=NextTxSeq` closes the channel through `With-Invalid-ReqSeq`,
  and one that names no outstanding frame is counted in `sequence_errors`. The
  receiver likewise never advances its `BufferSeq` acknowledgement anchor from
  the ReqSeq of an SREJ(P=0) it sends (§8.6.1.4).
- An I-frame whose TxSeq is ahead of the receive window (`With-Invalid-TxSeq`)
  is distinguished from a behind-window duplicate using the window advertised
  to the peer (`BufferSeq .. BufferSeq + TxWindow`). A duplicate still only
  prompts an acknowledgement. An ahead-of-window frame never delivers data and
  is counted in `invalid_tx_seq`; when `TxWindow > MaxTxWin/2` it closes the
  channel, and when `TxWindow <= MaxTxWin/2` the ambiguous frame is ignored so a
  wrapped sequence does not tear down a small-window channel.
- The Vol 3 Part A §3.3.7 invalid-frame checks close the channel through the
  same Section 4.6 disconnection procedure (`CONNECTION_TERMINATED_BY_LOCAL_HOST`):
  - step 3a: an I-frame information field larger than the local MPS;
  - step 3b: a PDU too short to hold the control field and FCS;
  - step 3c: an S-frame whose PDU Length is not 2 without FCS or 4 with FCS
    (an S-frame carrying an information field);
  - step 4a/4b: a Start frame without the two-octet L2CAP SDU Length, a
    continuation/end without a matching Start, or any other invalid SAR
    sequence for the channel (`decide`);
  - step 4c: a Start L2CAP SDU Length larger than the receive MTU
    negotiated for the channel (the local receive MTU, not the peer's). The
    shared receive buffer capacity is kept as a secondary bound; a valid SDU
    whose length is at most the MTU still reassembles and is delivered.
  These frames are never acknowledged, reassembled, or delivered, and are
  counted in `framing_errors` (not `sequence_errors`). An FCS error (step 2) is
  ignored without altering the receive state: the incoming information payload
  is staged separately and committed to the receive SDU only after FCS and all
  framing checks pass, so a corrupted PDU cannot erase a previously delivered
  or partially reassembled SDU. The channel stays open and `fcs_errors` records
  the FCS error. ERTM fixed channels do not
  exist in this stack (only the signaling channel is fixed and it never uses
  ERTM), so the ACL-disconnection alternative in the specification is
  unreachable; connection-oriented channels use the channel disconnection.
- ERTM Configure Requests send zero for the Retransmission and Monitor timeout
  fields (Core Vol 3 Part A §8.6.2.1); the effective timers are derived locally
  with the ACL-U no-flush floors of 2 s and 12 s (see Known pitfalls).
- Several channels may share a PSM; each negotiates its own mode, parameters,
  windows, and timers.
- The signaling channel remains in basic mode.
- ERTM buffers are bounded by `L2CAP_MTU`; the negotiated TX window bounds
  outstanding frames.
- ERTM is not required for RFCOMM, SPP, HSP/HFP, or AVCTP; those Basic-preferring
  channels still use ERTM only when needed, and Basic wins over a peer's ERTM
  proposal under the state-1 precedence rules.

## Streaming mode

Streaming mode (RFC mode `0x04`) is for isochronous traffic that must not be
stalled by L2CAP flow control (Core Vol 3 Part A §8.7). It reuses the ERTM
frame format, sequence space, SAR, MPS, and FCS, but is not acknowledged.

- It is selected through the Retransmission and Flow Control option and may
  only be offered to a peer that advertised bit 4 (Streaming) in its Extended
  Feature Mask. Like ERTM, the stack queries and caches the mask and resolves an
  accepted fallback when the peer does not advertise the mode (§5.4); a state-2
  channel with no accepted fallback is disconnected rather than downgraded to
  Basic.
- Only I-frames are sent or accepted. S-frames (RR, RNR, REJ, SREJ) are never
  generated; a well-formed received S-frame is ignored, while one carrying an
  information field is the §3.3.7 step 3c fatal framing error. ReqSeq is always
  sent as zero and the received ReqSeq and F-bit are ignored (§8.7).
- The Retransmission and Flow Control option reserves TxWindow, MaxTransmit,
  Retransmission Timeout, and Monitor Timeout. Only MPS and the FCS option are
  meaningful; parsers ignore the reserved wire values and encoders zero them.
- There is no transmit window, retransmission, poll, or L2CAP timer. Every
  segment of an SDU is emitted as soon as the ACL path has room, and the SDU
  buffer is released when its last I-frame has been fully written. The
  application is told through `Event::L2capTxReady` at that point. Streaming
  PDUs use the flushable Packet_Boundary_Flag, unlike ERTM (§7.5).
- The receive side does not apply backpressure. An in-order I-frame advances
  `ExpectedTxSeq`; a frame with a later TxSeq causes the skipped frames to be
  treated as lost and the stream resynchronises. A lost Start frame leaves the
  following Continue/End fragments to be dropped until the next Start or
  Complete arrives. A complete SDU that the application has not consumed is
  replaced by a newer one instead of being reported as an overrun (§8.7.2).
- §3.3.7 invalid-frame conditions are fatal in Streaming mode as in ERTM: an
  MPS-violating I-frame, an S-frame with an information field, or an in-sequence
  invalid SAR transition (Continue/End without an active Start, a Start during
  reassembly, or a Start SDU Length above the MTU) closes the channel. Only
  frames after missing sequence numbers may be ignored (§3.3.7 step 5), and the
  partial SDU is abandoned while the stream resynchronises.
- Streaming mode requires a finite Flush Timeout on the transmitter (§8.7).
  The `L2capChannelParams` and `PsmPolicy` Streaming constructors take the
  timeout, and channel/policy validation rejects an absent, `0x0000`, or
  `0xFFFF` value (§5.2). The stack advertises the timeout but does not program
  the Controller's ACL flush timeout.
- After a channel reaches `Open`, its MPS and FCS are fixed; Streaming reserves
  the timeout fields that ERTM may still reconfigure (§5.4).

## Known pitfalls

- **L2CAP mode negotiation (§5.4 precedence):** `L2capChannelParams::mode` is
  the preferred mode and `accept_modes` (default `L2capModeMask::ALL`) is what
  the channel may settle on. A peer's higher-precedence proposal (Basic > ERTM >
  Streaming) in `accept_modes` is adopted and the local Configure Request is
  reissued in that mode. A lower-precedence proposal is rejected with a
  negative response proposing the local mode; a second request that still lacks
  the desired mode, or a negative response in that conflict, disconnects the
  channel. Narrow `accept_modes` to one mode to make the channel a state-2
  device: a different mode in initial configuration disconnects the channel.
  A negative Configure Response is retried with the acceptable values it
  proposes for the rejected negotiable options (MTU, Flush Timeout, RFC mode and
  parameters, FCS), keeping every other option unchanged (§7.1.4 rule 3). If the
  response proposes no different value, fallback only considers modes with
  higher precedence once (`local_cfg_retried`); otherwise the channel closes.
- **Mode switch ordering:** when an accepted Configure Request changes the mode,
  queue the replacement Configure Request before the positive response when the
  signaling channel is free. Never withhold the Configure Response behind a
  sibling signaling transaction: §7.1 requires the response not to be blocked.
  If our own lower-precedence request is outstanding, answer immediately and
  mark it superseded (`local_cfg_superseded`); its eventual response is ignored
  and the replacement is sent when it arrives. With a sibling transaction, the
  response is sent immediately and the replacement request is sent when the
  signaling channel frees.
- **Positive ERTM configuration responses:** a successful Configure Response
  must carry the Retransmission and Flow Control option (capped by the values
  the peer offered) and the FCS option. A bare `Success` leaves the peer
  without our receive window and MPS and is not accepted by all peers.
- **Simultaneous mode negotiation:** both sides may send Configure Requests with
  different modes before either sees the other. The §5.4 state-1 precedence
  rules resolve the crossing deterministically: Basic wins over ERTM, which wins
  over Streaming. The higher-precedence side answers positively and re-issues
  its request; the lower-precedence side rejects with the local mode proposed.
  An outstanding request of our own is marked superseded
  (`local_cfg_superseded`), its eventual response is ignored, and a replacement
  Configure Request in the adopted mode is sent when the transaction completes.
  Configure Responses are never withheld behind a sibling transaction (§7.1);
  `start_next_configuration` sends the replacement request when it frees.
- **Unknown and unacceptable configuration options:** `Unknown Options` and
  `Unacceptable Parameters` both leave the channel in the configuration state so
  the requester can retry. Only structurally malformed options, a `Rejected`
  result, or a failed retry close the channel.
- **Mode switch precedence (§5.4 state 1):** compare the peer's requested mode
  with the local preferred mode using Basic > Enhanced Retransmission >
  Streaming. A higher-precedence proposal in `accept_modes` is adopted and the
  local Configure Request is reissued in that mode so both directions agree. A
  lower-precedence proposal is rejected with a negative Configure Response
  proposing the local mode; a repeated lower request or a negative response then
  disconnects the channel (§5.4 part two). A channel that requires a mode
  (state 2, `accept_modes` excludes the request) disconnects on a mode conflict
  in initial configuration. A post-OPEN reconfiguration option conflict follows
  Table 6.7 (negative response, channel stays OPEN).
- **ERTM peer MPS:** a peer may segment with a smaller MPS than the one you
  advertised; only the upper bound is enforceable. Validate that Start and
  Continue payloads are at most the local MPS rather than equal to it. Zephyr
  caps its transmit MPS at `CONFIG_BT_L2CAP_MPS` (48 by default), so a peer that
  announced a 672-octet MPS still sends 48-octet I-frames.
- **ERTM peer config MPS:** the MPS in a peer's Configuration Request describes
  the largest I-frame that peer can receive. It does not have to fit our channel
  buffer; our receive limit is advertised separately in our own MPS.
- **ERTM FCS default:** an absent FCS option in Enhanced Retransmission mode
  means the default 16-bit FCS. Zephyr and BTstack omit the option when they use
  that default, so do not read absence as "no FCS". FCS is also channel-wide in
  practice: BTstack activates it when either Configuration Request asks for it
  (`local || remote`) and uses that setting in both directions. Our reliability
  state uses the same union; negotiating each direction independently makes us
  omit the FCS that such a peer still expects. The extended-features mask uses
  the specification bit positions: ERTM is bit 3, Streaming is bit 4, FCS is
  bit 5, and Fixed Channels over BR/EDR is bit 7 (`0xb8`). The last bit must
  stay set because the stack answers InfoType `0x0003`, and §4.10 forbids peers
  from asking until they have seen it.
- **ERTM timers on ACL-U:** the Retransmission and Monitor timeout fields in a
  Configure Request are zero over ACL-U (Core Vol 3 Part A §8.6.2.1), and the
  stack always encodes them that way via `encode_rfc_request_option`. The
  runtime timers are derived locally from `ErtmParams`: with no flush timeout
  the floor is 2 s for Retransmission and 12 s for Monitor, so a zero or a
  sub-floor configured value is raised to that floor (`effective_*`), and a
  peer's wire zeros can never become a zero-duration timer. A positive
  Configure Response carries the effective values (`encode_rfc_response_option`),
  as §5.4 requires. The stack does not configure a controller-level ACL flush
  timeout, but it still marks reliable PDUs (the signaling channel and ERTM) as
  non-automatically-flushable (`PbFlag::FirstNonFlushable`) as §7.5 requires;
  Basic-mode data stays flushable (`FirstFlushable`). Deriving the 3× flush
  (clamped to 1–2 s) and 6× flush rules would require plumbing the ACL link's
  flush timeout into `ErtmParams`. After the
  channel reaches `Open`, §5.4 permits a reconfiguration to change only these
  two timers; non-zero requested values are adopted (floored like a local
  value) by the live channel and advertised in the response, while zero keeps
  the locally derived timer. `ErtmParams::is_valid` accepts every 16-bit timeout
  value, since §5.4 defines no bounds beyond the field width.
- **ERTM zero timeouts in a peer request:** some peers (CSR-based headsets, for
  example) leave the retransmission and monitor timeout fields zero. Zero is the
  required ACL-U value, so `parse_config_options` accepts it unchanged instead
  of rejecting the request; rejecting it stalls the configuration procedure.
- **ERTM `Flush_Occurred`:** ERTM ACL packets are marked non-automatic-flushable
  (`PbFlag::FirstNonFlushable`, §7.5), so a controller `Flush_Occurred` mid-stream
  can only come from an explicit host `HCI_Flush` (typically during teardown),
  not from an automatic flush timeout. §8.3.1.1 requires a retransmitted
  I-frame to keep its original TxSeq, so on `Flush_Occurred` the stack retains
  the transmit SDU and rewinds every unacknowledged frame for retransmission
  from `ExpectedAckSeq`, reporting `L2capFlush` with the affected range (§8.6.2.1
  permits immediate error recovery). The SDU is not released with `TxReady`.
  Only channels with frames already submitted to the controller are affected;
  host-local queued SDUs and unsent signaling PDUs remain queued. If a
  retransmission would exceed `MaxTransmit`, the channel is closed through the
  normal disconnection procedure instead.
- **ERTM MaxTransmit direction:** the sender of the Retransmission and Flow
  Control option in a Configure Request specifies the value its peer must use,
  and MaxTransmit values in a Configure Response are ignored (Vol 3 Part A
  §5.4). Our reliability state therefore adopts the peer's requested
  `max_transmit`; the local value is only what we advertise to the peer for its
  own transmissions. The peer's request likewise supplies our `tx_window` and
  remote `mps`, because all three describe limits the peer asked us to honour.
  A peer's zero still means infinite.
- **ERTM infinite retransmissions:** in Enhanced Retransmission mode
  `MaxTransmit = 0` means unlimited retransmissions (Core Vol 3 Part A §5.4).
  `ErtmParams::is_valid` accepts it, the parser accepts it in a peer's
  Configure Request, and the retransmission and monitor (`WAIT_F`) close checks
  are skipped so a zero-`MaxTransmit` channel never closes on the retry limit.
  Set `max_transmit: ERTM_INFINITE_MAX_TRANSMIT` (or `0`) to request it locally;
  `0` is invalid in legacy Retransmission mode, which is a non-goal (see
  [Non-goals](#non-goals)).
- **Unacceptable configuration parameters:** a responder that answers
  `Unacceptable Parameters` must keep the channel in the configuration state so
  the requester can retry; the configuration deadline still bounds it. The one
  exception is a non-negotiable option this stack cannot honour (Extended Flow
  Specification): it is answered with `Rejected` (no options) and the channel is
  released, as §7.1.4 rule 4 forbids placing non-negotiable options in a
  negative response. Removing the channel for a merely negotiable rejection
  makes the peer's retry arrive for an unknown CID, which it answers with a
  Command Reject, and the two hosts ping-pong rejects forever.
