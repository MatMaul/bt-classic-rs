# RFCOMM (`bt-classic-rfcomm`)

RFCOMM provides serial-port emulation over L2CAP PSM `0x0003`, based on
TS 07.10. The crate implements frame and MCC coding, the multiplexer and DLC
state machines, credit-based flow control, timers, and RFCOMM SDP
server-channel helpers. The Serial Port Profile facade built on this layer is
in [`bt-classic-spp`](SPP.md).

## Required behavior

- L2CAP channel establishment to PSM `0x0003`; inbound and outbound roles.
- Multiplexer control channel DLCI 0 and data DLCIs 2–61.
- Frame coding: address, control, length (1- or 2-octet), optional credits,
  information, FCS.
- Link control commands: SABM, UA, DM, DISC, and unnumbered UIH data.
- MCC commands: Parameter Negotiation (PN), Remote Port Negotiation (RPN),
  Modem Status (MSC), Flow Control (FC), and Non-Supported Command (NSC).
  RLS, FCON/FCOFF, and TEST are also handled.
- DLC state machine: disconnected, connecting, connected, disconnecting.
- Credit-based flow control when negotiated; bounded TX queue and credit
  accounting.
- Server channel allocation and SDP RFCOMM protocol descriptor support.
- Per-DLC RX/TX buffers and backpressure; no silent drops.
- Security: RFCOMM sessions can require authentication/encryption through the
  L2CAP PSM policy.
- Timers for SABM/UA/DISC responses and multiplexer startup.
- Robustness: malformed frames, unknown MCC commands, invalid DLCIs, FCS
  errors, and credit exhaustion are reported without panicking.

## SDP helpers

`bt-classic-rfcomm::sdp` allocates server channels and builds the RFCOMM
`ProtocolDescriptorList` used by HSP, HFP, and other RFCOMM profiles.

## Known pitfalls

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
- **RFCOMM L2CAP mode:** `RfcommConfig::l2cap_params` defaults to Basic and
  accepts either mode, so a peer that requests Enhanced Retransmission is
  followed. Asking for ERTM is opt-in. Because the core keeps one SDU
  outstanding per channel and RFCOMM emits one frame per SDU, ERTM serializes
  frames on acknowledgement and lowers throughput; keep Basic unless the
  application needs baseband-flush recovery or the peer requires ERTM.
- **RFCOMM credit control:** PN commands use flow-control value `0xF0` and PN
  responses use `0xE0`. The PN credit field grants the peer its initial TX
  credits; later grants travel in UIH frames with P/F set and a credit octet.
  A grant goes out ahead of queued frames, but not ahead of a queued PN frame,
  which may be the response that turns credits on.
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
  credits, so every `send` would queue forever. The receive credits from our PN
  command stay valid. A peer that sends its own PN command after SABM gets its
  credits in the PN response.
- **RFCOMM action queue:** at most eight data frames wait for the L2CAP channel
  at the same time. The rest of the data stays in the transmit buffer of its
  DLC, where `send` returns `WouldBlock` once it is full. Three more places are
  for control frames, so a stream cannot keep the session from answering the
  peer or from opening and closing other DLCs. When these are taken too, a
  received command waits in the receive backlog. On an open multiplexer,
  `accept`, `reject`, `connect`, `close`, and `disconnect` do not fail for lack
  of room. Their frames leave when there is room again: after the next
  `L2capTxReady`, or once the application has taken the events that were in the
  way. Nothing has to be repeated. A `connect` that waits counts as a DLC, and
  `close` takes it back.
- **RFCOMM receive backlog:** frames are handled in order, so everything waits
  behind a command that has no room for its answer, and behind data that has no
  room in the event queue. The credits bound what can wait: `initial_credits`
  frames of up to `max_frame_size + 6` bytes for each DLC. The default
  `RX_BACKLOG` of 1,024 bytes holds this for one DLC with the default
  configuration (7 × 133 = 931 bytes). A session with larger frames, or with
  several DLCs that receive at the same time, can overflow it if the
  application does not read its events for a while. The SDU is dropped then.
  `handle_core_event` returns `NoResources`, `RfcommEvent::Error` reports it,
  and `rx_dropped()` counts it. The composed stack has a backlog of the default
  size and frames of up to 512 bytes. It takes the events out at once, so only
  commands that wait for room can fill the backlog there.
- **RFCOMM grants and the backlog:** a grant does not depend on the space that
  is left in the backlog. Credits cannot be taken back, so an idle DLC keeps its
  share, and that alone is most of the default backlog. A strict limit would
  leave the next DLC with a single credit. Its peer could then send one frame
  per round trip, a quarter of the usual rate.
- **RFCOMM teardown:** `close(dlci)` closes one DLC; `disconnect(now)` closes
  the multiplexer and releases the L2CAP channel. The session emits `Closed`
  with `dlci == 0` for the multiplexer. The release waits behind an SDU that
  the channel has not taken yet, as D6 in [Decisions](../DECISIONS.md) says.
