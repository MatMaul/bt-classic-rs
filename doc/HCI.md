# HCI and synchronous audio

This document covers the HCI boundary, the command and event subset, the
initialization sequence, ACL/SCO flow control, and the HCI synchronous-audio
path. The public `Host` methods for SCO are in the
[`bt-classic-core` rustdoc](https://docs.rs/bt-classic-core/latest/bt_classic_core/).

## Boundary

The core deliberately does not define an HCI transport trait; the adapter
boundary is packet-shaped. [Architecture](ARCHITECTURE.md#sans-io-contract)
lists the ingress and egress shapes. The adapter maps them to `bt-hci`, a
blocking UART, or a simulator. H4 framing uses indicator `0x01` for commands,
`0x02` for ACL, and `0x03` for synchronous data.

Event ingress is framed by the transport: it reads the one-octet
`Event_Code` and `Parameter_Total_Length`, then passes exactly that many
parameter octets to `Host::handle_hci_event`. The core's `hci::event::parse`
does not see the length octet, so it rejects a short payload but accepts
unexpected trailing octets (Vol 4 Part E §5.4.4).

## Command subset

Implemented controller/baseband, discovery, connection, link-information, and
security commands are listed by `hci::Command` in
`bt-classic-core/src/hci/cmd.rs`.

The core implements the synchronous-audio commands:

- `Setup Synchronous Connection` (also modifies an existing eSCO link when
  addressed with its synchronous handle)
- `Accept Synchronous Connection Request`
- `Reject Synchronous Connection Request`
- `Enhanced Setup Synchronous Connection` (eSCO; also modifies an existing
  eSCO link)
- `Enhanced Accept Synchronous Connection Request` (eSCO)
- `Change Connection Packet Type` (SCO link reconfiguration; `Host::change_sco_packet_type`)
- `Read Voice Setting`
- `Write Voice Setting`

`Write Extended Inquiry Response` is implemented for local EIR advertisement.
`Write Inquiry Mode` is implemented to request RSSI and Extended Inquiry Result
reporting during discovery; `HostConfig::inquiry_mode` selects the mode and the
stage is optional, so a controller that rejects the command still reaches
`Ready`.
`Write Link Supervision Timeout` is implemented for ACL links:
`HostConfig::link_supervision_timeout` applies a timeout to every new Central
link and `Host::set_link_supervision_timeout` changes an established Central
link. Both are opt-in, so the controller keeps its own value unless the
application configures one. `0` means no timeout; every other `u16` is the
legal HCI range `0x0001..=0xFFFF` (Vol 4 Part E §7.3.42). The host does not
clamp below the controller's mandatory `0x0190` floor: the controller answers
`Parameter Out Of Mandatory Range` when it cannot support the value, and that
rejection is reported through `Event::ConfigChanged`. A Peripheral link never
has the command written for it.
`Read Encryption Key Size` (opcode `0x1408`, OGF Status Parameters, Vol 4 Part E
§7.5.7) is implemented. The host issues it automatically after a v1
`Encryption Change` (or a v2 event without a usable key size) reports encryption
on, and the application can call `Host::read_encryption_key_size`. The
completion is decoded as `Status + Connection_Handle + Key_Size`, with the size
accepted only in `0x07..=0x10`.

Use `Command` variants with fixed-size inline parameter data. Keep the command
queue small; do not hide allocations.

## Event subset

Implemented events cover inquiry, ACL connection/disconnection,
authentication/encryption, remote features/version, role changes, command
completion/status, completed packets, pairing, hardware errors, data-buffer
overflow, and flush.

The core implements the synchronous-audio events:

- `Synchronous Connection Complete` (code `0x2C`)
- `Synchronous Connection Changed` (code `0x2D`)
- `Connection Packet Type Changed` (code `0x1D`)
- `Connection Request` with `link_type == 0x00` (SCO)
- `Disconnection Complete` for SCO handles
- `Number Of Completed Packets` for SCO handles

The default `Set Event Mask` value enables event codes `0x1D`, `0x2C`, and
`0x2D`, so controllers deliver synchronous-link events without application
configuration.

Parse rules:

- Little-endian multi-byte fields.
- `Command Complete`: `num_hci_cmd_pkts`, `opcode`, return parameters. Treat the
  first return byte as `Status` and use opcode-specific layouts where needed.
- `Command Status`: `status`, `num_hci_cmd_pkts`, `opcode`.
- Inquiry results may contain multiple fixed-size records; expose an iterator.
  Every record is 14 octets: `Inquiry Result` carries two reserved octets after
  the page scan repetition mode, while `Inquiry Result with RSSI` carries one
  reserved octet and the RSSI octet after the clock offset. The extra reserved
  octet means the class of device sits one octet later in the standard event.
- Extended inquiry results carry one reserved octet, the RSSI, and the fixed
  240-octet EIR field. All 240 octets are required: the controller zero-fills
  the field when it did not receive an EIR, so a short tail is a framing error.
- Remote names are a fixed 248-octet field, truncated at the first NUL. A
  successful completion must carry all 248 octets; a failed one may end after
  `BD_ADDR` (Vol 4 Part E §4.5.1), in which case the name is empty.
- Connection Complete exposes the raw link type; non-ACL links are routed to the
  SCO path when supported, otherwise rejected.
- Unknown event codes are ignored safely. Trailing bytes are accepted; missing
  bytes return a parse error.
- A completion event reporting a failure may be shorter (Vol 4 Part E §4.5.1,
  Table 4.1). `Connection Complete` and `Synchronous Connection Complete`
  decode `Status + BD_ADDR` directly after the status and tolerate
  implementation-specific trailing octets without shifting the address; only a
  body with exactly the full event length is decoded with the preceding
  `Connection_Handle` (the layout Linux, BlueZ, and BTstack assume). A
  `Connection Complete` failure still exposes the first trailing octets through
  its optional `link_type`/`encryption` fields. `Disconnection Complete`,
  `Encryption Change`, and the remote feature/version reads accept
  `Status + Handle`, and `Role Change` accepts `Status + BD_ADDR`. Omitted
  fields are neutral (`0x000` handle, encryption off, zeroed features/version)
  and the failure event is still delivered. A success status still requires the
  full parameter set.

## Initialization sequence

`Host::init(now)` issues commands sequentially:

1. `Reset`
2. `Read Local Version Information`
3. `Read BD_ADDR`
4. `Read Buffer Size`
5. `Read Local Supported Features` (page 0 feature mask)
6. `Read Local Supported Commands` (64-octet `Supported_Commands` mask)
7. `Read Local Extended Features` (page 2 when the controller reports
   Extended Features or advertises the command; an optional-stage success
   response that returns another page leaves page 2 unknown instead of failing
   initialization)
8. `Set Event Mask`
9. `Set Event Mask Page 2`
10. `Write Simple Pairing Mode` (when page 0 feature bit 51 is set)
11. `Write Secure Connections Host Support` (when enabled and page 2 feature
    bit 136 is set; the LMP version is only a fallback when page 2 could not be
    read)
12. `Write Local Name`
13. `Write Class of Device`
14. Optional `Write Extended Inquiry Response` (when `HostConfig::eir` is set)
15. Optional `Write Inquiry Mode` (when `HostConfig::inquiry_mode` is set)
16. Optional `Write Inquiry/Page Scan Activity` and `Write Inquiry/Page Scan
    Type` (each when the corresponding `HostConfig` field is set)
17. `Write Page Timeout`
18. `Write Connection Accept Timeout`
19. `Write Authentication Enable` (legacy policy)
20. Optional flow-control setup
21. Optional voice setting for synchronous audio
22. `Write Scan Enable` (last, so the device is not discoverable or
    connectable before the rest of the configuration completes)
23. Emit `Event::Ready { bd_addr, ... }`

Optional stages whose command is absent from the controller's
`Supported_Commands` mask are skipped. When the mask is unavailable, the host
keeps the tolerance fallback: an optional command rejected with `Unknown HCI
Command`, `Command Disallowed`, `Unsupported Feature`, or `Invalid HCI Command
Parameters` is logged and initialization continues. Required failures abort
initialization with `Event::InitFailed`.

The cached local feature pages are exposed through `Host::local_features`
(page 0), `Host::local_feature_page`, and `Host::local_feature` (including
Secure Connections Controller Support at bit 136). `Host::local_supported_commands`
exposes the supported-command mask when it was read.

## Command scheduling and flow control

- At most one HCI command is in flight.
- A bounded command queue holds commands generated by initialization, GAP,
  security, SCO setup, and profile requests.
- `CommandContext` identifies the owner. Add contexts for synchronous
  setup/accept/reject, voice setting, and profile-initiated commands.
- On `Command Status`, record success and keep the procedure waiting for its
  asynchronous completion event. On error, abort and emit the corresponding
  failure event.
- On `Command Complete`, parse the return parameters and release the slot.
- Track `Num_HCI_Command_Packets` from both event types.
- A command completion timeout aborts the procedure and emits an error event.
  A timeout during initialization is a failed stage (`Event::InitFailed`).
  A timeout after `Ready` enters a transport-fault state: the controller never
  returned the credit for the timed-out command, so the host stops emitting
  commands instead of fabricating one. `Host::is_faulted` reports the state and
  `Host::retry_init` resets the controller and re-reads the credit.
- `Read Buffer Size` supplies the controller ACL MTU, SCO MTU, ACL packet count,
  and SCO packet count. The stack retains all four. A zero ACL length or count,
  or a zero synchronous length with a non-zero synchronous count, is rejected as
  a protocol error (`InitFailed` at `ReadBufferSize`) instead of silently
  disabling transmission (Vol 4 Part E §4.1.1, §7.4.5). A zero synchronous
  packet count means the controller does not support SCO or eSCO over HCI and
  the synchronous length is ignored (§7.4.5); the stack stores zero length,
  reports `Host::controller_supports_sco_over_hci` as false, skips synchronous
  flow-control/routing setup, advertises zero synchronous inbound buffers,
  refuses `setup_sco`/`accept_sco`/`sco_send` with `Error::Unsupported`, and
  never emits a synchronous data packet.
- `Host Buffer Size` advertises the host's inbound ACL and SCO buffers. It is
  sent at initialization even when controller-to-host flow control is off,
  because the host buffers are always bounded by `ACL_MTU`/`SCO_MTU` and the
  controller otherwise assumes unlimited host buffers (Vol 4 Part E §7.3.39).
  Controller-to-host flow control is only enabled when the controller
  advertises `Host Buffer Size` (bit 86 of `Supported_Commands`). If `Host
  Buffer Size` is rejected after `Set Controller To Host Flow Control`
  succeeded, initialization fails with `Event::InitFailed` at `HostBufferSize`
  instead of clearing local flags while the controller still has flow control
  enabled; `Host::retry_init` resets the controller. With flow control off the
  stage stays optional and a rejection is tolerated.
- The stack maintains outstanding ACL and SCO counts. `Number Of Completed
  Packets` is the sole authority that returns host-to-controller ACL/SCO
  buffers; `Flush Occurred` does not adjust the credit counters because the
  controller still reports flushed packets as completed (Vol 4 Part E §4.1,
  §4.1.1, §7.7.17). A disconnection returns the remaining outstanding credits
  because the controller frees those buffers without a completion event (§4.3).
  Reports for unknown handles are counted and exposed.
- `ACL_MTU` and `SCO_MTU` const generics bound host buffers. The runtime
  fragment/packet size is `min(const, controller limit, caller buffer)`. The
  advertised `Host Buffer Size` lengths are clamped the same way and are never
  zero: `0x0001..=0xFFFF` for ACL and `0x01..=0xFF` for SCO.
- SCO packets are not fragmented by L2CAP; they are HCI synchronous data with a
  2-byte handle/length header and a received packet-status byte.
- If controller-to-host flow control is configured, the host advertises finite
  ACL and (when SCO is routed over HCI and the controller supports it) SCO
  packet counts and returns each consumed packet, including ACL and
  synchronous packets for stale or unknown handles. Unknown handles are tracked
  per handle up to the bounded table; additional unknown-handle completions are
  aggregated under an unknown handle's value rather than dropped, so no
  controller credit is lost. Without flow control the packet counts are
  advertised as `0xFFFF` (effectively unlimited) because no completions are
  returned.
- `Host Number Of Completed Packets` uses no command credit or completion event
  (Vol 4 Part E §4.2), so the host still returns inbound buffers after a runtime
  command timeout (while faulted). Only ordinary commands are blocked until
  `Host::retry_init`.

## Status and error codes

- `Status(u8)` with well-known constants and human-readable names.
- Command `Reason` parameters use validated types that reject codes the Core
  specification does not permit: `DisconnectReason` (§7.1.6: only `0x05`,
  `0x13`–`0x15`, `0x1A`, `0x29`, `0x3B`), `HostRejectReason` for Reject
  Connection Request and Reject Synchronous Connection Request (§7.1.9/§7.1.28:
  only `0x0D`–`0x0F`), and `IoCapabilityNegativeReplyReason` (§7.1.36: any
  error code except `0x37`). All three reject `Success` (`0x00`) and the
  host-synthesized status sentinels (`0xFC`–`0xFE`).
- No detailed error strings in the core; use `defmt`/`Debug` mappings.
- Redact security-sensitive values.

## Synchronous audio

SCO/eSCO support belongs to the core. Profiles use it as follows:

- The application sets up or accepts an SCO/eSCO link with `ScoParams` (link
  type, packet type, voice setting, optional eSCO parameters). Calling
  `Host::setup_sco` with an established eSCO handle reconfigures that link
  through the same setup commands (`Packet_Type`, `Retransmission_Effort`, and
  `Max_Latency` may change) and reports `Synchronous Connection Changed`; a
  SCO link is reconfigured with `Host::change_sco_packet_type` and reported
  through `Connection Packet Type Changed`.
- An incoming request's `Connection_Accept_Timeout` deadline only bounds the
  accept/reject decision. Once `Host::accept_sco` queues the accept command the
  request can no longer be rejected; setup completion is bounded by
  `HostConfig::connect_timeout` and a timeout reports `ScoConnectionFailed`
  with `HOST_TIMEOUT`. An outgoing setup and an incoming request cannot coexist
  for one ACL connection/address; the second is refused or rejected.
- `Host::accept_sco` checks the parameters against the pending request. The
  link type must match and the packet-type mask must select at least one type
  for the requested transport: HV1/HV2/HV3 for an SCO request, EV3/EV4/EV5 for
  an eSCO request (Vol 4 Part E §7.1.27/§7.1.46; the controller ignores the
  other transport's bits). An SCO request therefore takes basic parameters
  with `esco == None`, so the default `ScoParams::cvsd()` cannot accept an eSCO
  request and `ScoParams::transparent_esco` cannot accept an SCO request; a
  mismatch returns `Error::InvalidParameter` before any command is queued.
- Vol 4 Part E §7.1.26/§7.1.27/§7.1.28, Vol 2 Part C §4.6.1, and Vol 2 Part B
  §6.5.2 forbid SCO while the ACL link uses AES-CCM encryption.
  `Host::setup_sco` returns `Error::InsufficientSecurity` when the requested
  `Packet_Type` selects no eSCO packet type, and `Host::accept_sco` returns it
  for an incoming SCO request; eSCO requests remain allowed. An incoming SCO
  request on an AES-CCM link is rejected automatically with `Rejected due to
  Security Reasons` (§7.1.28) and is not surfaced to the profile. The basic
  setup command has no explicit link-type field; an eSCO bit in the mask keeps
  the request valid, and `ScoParams::transparent_basic` reports
  `ScoLinkType::Esco` while selecting the basic command through `esco == None`.
  A reserved `Encryption_Enabled` value, or encryption enabled without a
  reported cipher from `Connection Complete`, is treated as AES-CCM (fail
  closed) because the Host cannot prove the link is safe for SCO. If `accept_sco` still
  encounters a manually queued doomed request, the pending request stays
  available for `reject_sco(.., Status::REJECTED_DUE_TO_SECURITY_REASONS)`.
- The controller performs CVSD encoding/decoding for CVSD links; the
  application/host performs mSBC encoding/decoding for mSBC links.
- HFP/HSP facades read/write 8 kHz or 16 kHz mono PCM through bounded rings and
  call the core's SCO send/receive APIs.
- The core exposes SCO packet credits and a `ScoTxReady`-style event so the
  profile can pace audio without blocking.
- HCI Synchronous Data packets use the three-octet header from Core 6.3, Vol 4,
  Part E, section 5.4.3 (`hci::ScoHeader`): a 12-bit handle, the two-bit
  `Packet_Status_Flag` in bits 12-13, two RFU bits, and a one-octet
  `Data_Total_Length`. Receiving ignores RFU bits 14-15 (the encoder clears
  them); `Host::poll_sco` returns the header with `Packet_Status_Flag = 0b00`;
  `Host::handle_sco_data` takes the decoded header and surfaces the controller's
  raw status in `Event::ScoData`. The status is never a payload octet.
- The profile never reads a clock and never touches audio hardware.

## Known pitfalls

- **Connection handles:** HCI connection handles occupy 12 bits, but only
  `0x0000..=0x0EFF` are valid; `0x0F00..=0x0FFF` is reserved for future use
  (Vol 4 Part E §5.4.2/§5.4.3). `ConnHandle::new` rejects the reserved range
  for outbound use, and `AclHeader::to_raw`/`AclHeader::write` return
  `Error::InvalidParameter` for a header carrying one, while
  `ConnHandle::from_bits` and the HCI decoders preserve reserved wire values
  so a value reported by a controller is tolerated rather than dropped; the
  `bt-classic-embassy` adapter ingress also preserves reserved ACL and
  synchronous handles this way rather than rejecting them.
  Check `ConnHandle::is_reserved()` before treating a decoded handle as valid.
- **Reserved broadcast flags:** the ACL `Broadcast_Flag` values `0b10` and
  `0b11` are reserved for future use (Vol 4 Part E §5.4.2) and are not valid
  to transmit. `AclHeader::from_raw` and `AclPacket::parse` preserve them as
  `BroadcastFlag::Reserved10`/`Reserved11` for diagnostics, while
  `AclHeader::to_raw`/`AclHeader::write` return `Error::InvalidParameter` for a
  header carrying one. Check `BroadcastFlag::is_reserved()` on decoded
  headers.
- **Inquiry mode:** a controller left in its default standard mode reports
  devices with the plain `Inquiry Result` event, which carries neither RSSI nor
  EIR data, so `DeviceInfo::rssi`, `DeviceInfo::name`, and `DeviceInfo::eir`
  stay empty during discovery. `HostConfig::inquiry_mode` defaults to
  `InquiryMode::RssiAndExtended` so the controller sends `Inquiry Result with
  RSSI` and `Extended Inquiry Result`; set it to `None` to keep the controller
  default. The stage is optional.
- **SCO buffering:** `SCO_MTU` is a `Host` const generic that bounds both the
  per-link TX queue and the RX buffer. `poll_sco` does not fragment, so the
  caller's output buffer must hold a complete `max_sco_packet()` payload.
- **SCO packet lengths:** once a link is established, `sco_send` also caps the
  payload at the link's negotiated `TX_Packet_Length` (`ScoInfo`), rejecting a
  larger buffer with `Error::InvalidParameter`, and `handle_sco_data` drops an
  inbound payload larger than the negotiated `RX_Packet_Length` (counting it in
  `sco_protocol_errors`). A negotiated length of zero disables that direction's
  check. For SCO links the controller should report `0` for both lengths
  (Vol 4 Part E §7.7.35) and does not report which HV1/HV2/HV3 packet was
  selected, so the profile owns SCO packet sizing: it must match the negotiated
  packet type and `Voice_Setting` (the HCI payload is in the host input format,
  not necessarily the over-air frame size). In that case the core only enforces
  `SCO_MTU`.
- **SCO flow control:** `Write Synchronous Flow Control Enable` is sent
  whenever `HostConfig::sco_over_hci` is set, because it controls whether the
  controller reports completions for the synchronous packets the host sends
  (Vol 4 Part E §7.3.37); that host-to-controller direction is independent of
  controller-to-host flow control. The `Total_Num_Synchronous_Data_Packets`
  from `Read Buffer Size` is a host-to-controller credit limit shared by every
  synchronous link from the first packet (Vol 4 Part E §4.1.1), replenished by
  those completions. A reported count of zero means the controller does not
  support SCO or eSCO over HCI (Vol 4 Part E §7.4.5): it is zero credit, never
  an unlimited budget, and the stack then refuses synchronous setup/accept and
  emits no synchronous packets. `Host::poll_sco` therefore enforces that count
  from the first packet and `Host::sco_host_to_controller_flow_control` reports
  whether the completions that replenish it are enabled. The init stage records its
  success in `HciState::sco_flow_control_enabled`; a rejection leaves it off and
  the advertised count becomes the link's entire credit budget.
  Separately, `Set Controller To Host Flow Control` requests both ACL and
  synchronous *inbound* completions (`0x03`) only when `sco_over_hci` is set;
  otherwise it sends the ACL-only value (`0x01`). If a controller rejects the
  combined value with `Command Disallowed` (`0x0c`), initialization retries with
  `0x01` and advertises zero synchronous inbound buffers, but the
  host-to-controller synchronous completions remain enabled.
  Some controllers (Intel parts, for example) accept synchronous flow control
  but then never send `NumberOfCompletedPackets` for SCO/eSCO packets. The
  advertised count would then stop submission after a few packets, which looks
  like a live link with silent audio and `NoResources` from the profile action
  once the per-link TX queue fills. The opt-in
  `HostConfig::sco_missing_completion_quirk` (default off) keeps such a link
  flowing by exceeding the advertised count until the first completion proves
  the controller accounts for it; a `controller does not report synchronous
  completions` warning is logged once and `synchronous completions in use` when
  the first completion arrives. Do not enable that quirk for a conformant
  controller: it deliberately overruns the controller's synchronous buffers.
  Do not reintroduce the old blanket `credits_reported` bypass.
- **ACL flow control:** the controller's advertised ACL buffer count from `Read
  Buffer Size` is a credit limit only after `Set Controller To Host Flow
  Control` succeeds, because that is the stage after which the stack trusts
  `NumberOfCompletedPackets` to decrement `acl_outstanding`. A controller that
  rejects the command with `Command Disallowed` never reports ACL completions,
  so gating `poll_acl` on the count without tracking success would stall
  transmission after that many fragments. `HciState::acl_flow_control` records
  the successful init stage; do not gate on `acl_total_packets` without it.
- **Controller-to-host flow control:** `Set Controller To Host Flow Control`
  controls the *inbound* direction, so the host must return each consumed ACL
  and synchronous packet with `Host Number Of Completed Packets`. The stack
  tracks the consumed count per link (`Connection::host_completions` and
  `ScoLink::host_completions`) and emits the command from `poll_command`. It
  generates no `Command Complete` or `Command Status`, so it bypasses the
  single in-flight command slot and the command-credit accounting. Without it
  the controller silently stops delivering inbound data once `Host Buffer Size`
  advertised counts are exhausted, which looks like a peer that stopped
  responding mid-handshake. Do not enable this stage without returning the
  completions. A controller that rejects `Host Buffer Size` never learns the
  counts at all; the ESP32 then withholds inbound ACL data indefinitely while
  flow control is on, so make sure the advertised host ACL length is accepted
  (see the next bullet) before enabling it. Because the controller still has
  controller-to-host flow control enabled in that case, the host treats a
  rejected `Host Buffer Size` as an initialization failure requiring a reset
  rather than silently disabling its local completion path. The flow-control
  stage is also skipped when the controller does not advertise `Host Buffer
  Size` in `Supported_Commands`.
- **Host buffer size:** `Host Buffer Size` advertises the configured host
  buffers clamped to the controller's own data packet length from `Read Buffer
  Size` **and** to the `ACL_MTU`/`SCO_MTU` const generics that bound the receive
  path. Advertising more than `ACL_MTU` would make the controller send packets
  that `handle_acl_data` rejects with `BufferTooSmall`; advertising more than the
  controller's length is rejected by some controllers. A zero
  `host_acl_mtu`/`host_sco_mtu` means "use the const capacity", and a zero ACL
  packet count is repaired to the spec minimum of one. Vol 4 Part E §7.3.39
  defines `Host_Total_Num_Synchronous_Data_Packets` as a total across all
  handles: the core advertises the synchronous link-table capacity
  (`MAX_CONNECTIONS`), because each link owns one inbound packet buffer
  (`ScoLink::rx`) and drops a second pending packet with `ScoRxOverrun`. The
  clamp is an upper bound
  only: some controllers reject a host ACL length *smaller* than their own ACL
  MTU. The ESP32 in dual mode, for example, returns `Unsupported Feature or
  Parameter Value` (0x11) below 1021 bytes, so configure `host_acl_mtu` at least
  as large as the controller's ACL MTU and size the receive path for it.
- **Host buffers without flow control:** `Host Buffer Size` is sent even when
  `controller_to_host_flow_control` is `false`. Vol 4 Part E §7.3.39 lets the
  controller assume unlimited host buffers only when the command was never
  issued, while this stack's `ACL_MTU`/`SCO_MTU` receive buffers are always
  bounded. Because the host does not return completions in that mode, the
  advertised packet counts are `0xFFFF` so a finite credit cannot stall inbound
  data; the advertised lengths still bound each packet.
- **Receive buffer size:** size the transport's receive buffer with
  `Host::MAX_CONTROLLER_PACKET`. It is the largest of the ACL packet bound
  (`ACL_MTU + 5`), the mandatory 258-octet HCI Event packet (Vol 4 Part E
  §5.4.4), and a synchronous packet; a small `ACL_MTU` does not reduce the
  event buffer below 258 octets.
- **One SCO per ACL:** the SCO table is sized like the ACL connection table and
  each ACL link owns at most one synchronous link. Opening a second one returns
  `WouldBlock`.
- **SCO RX lifetime:** a received packet is moved into the link's `delivered`
  buffer when `Event::ScoData` is produced and is not reused until the next
  `poll_event` call. Do not queue new ingress while an `ScoData` event is alive.
- **Command timeouts and command credits:** a host command timeout frees the
  in-flight slot but does not restore the controller command credit, because
  Vol 4 Part E §4.4 only permits sending while `Num_HCI_Command_Packets` is
  non-zero and the controller never granted the credit back. A timeout during
  initialization fails that stage; a timeout after `Ready` sets the explicit
  fault state reported by `Host::is_faulted`. While faulted `poll_command`
  returns nothing, queued commands are dropped, and a late `Command Status` or
  `Command Complete` for the timed-out command is ignored rather than restoring
  the credit or completing the operation twice. Recovery is the explicit
  `Host::retry_init`, which clears the in-flight slot and queue, resets the
  cached controller state (including `command_credits`), and reruns the
  initialization sequence starting with `HCI_Reset`; the reset response reports
  the controller's real credit. Adapters should call `retry_init` when
  `is_faulted` is set and must keep servicing the transport during recovery.
  `Reset` also drops the controller's links without individual `Disconnection
  Complete` events. `retry_init` tears the host's own connection, L2CAP, and
  SCO tables down at the same time, through the normal lost-link path: the
  application receives `Disconnected`/`ScoDisconnected`, L2CAP channels report
  `ChannelClosed`, and the ACL/SCO credits are refunded. Pending connection
  attempts and security prompts from the old controller session are cancelled,
  and the queued events are drained, so the stack never keeps a link the
  controller has forgotten.
- **One command in flight:** the scheduler deliberately serializes HCI
  commands. Do not assume concurrent command completion.
- **SCO packet types are a bitmask:** HV1, HV2, and HV3 are bits 0, 1, and 2
  (`0x0001`, `0x0002`, `0x0004`); EV3, EV4, and EV5 are bits 3, 4, and 5
  (`0x0008`, `0x0010`, `0x0020`). `ScoParams::cvsd()` asks for HV3 and must use
  `0x0004`. Sending `0x0020` (EV5) in the legacy `Setup Synchronous Connection`
  makes the controller attempt an eSCO link, which peers commonly reject with
  `Connection Failed to be Established` (`0x3E`). `Change Connection Packet
  Type` uses a different table for SCO links: HV1/HV2/HV3 are bits 5-7
  (`0x0020`, `0x0040`, `0x0080`, `ScoParams::SCO_CHANGE_PACKET_TYPE_MASK`),
  and bit 0 is reserved in every link-type table. Do not pass setup masks to
  `change_sco_packet_type`.
- **SCO payload length:** the HCI Synchronous Data `Data_Total_Length` field
  is one octet (Vol 4 Part E §5.4.3), so payloads are capped at 255 octets even
  when `SCO_MTU` is configured larger. `Host::SCO_PAYLOAD_CAPACITY` and
  `Host::MAX_SCO_PACKET` expose the effective cap, and both TX and RX reject
  payloads above it.
- **Coding format equality:** Vol 4 Part E §7.1.45/§7.1.46 require octets 1-4
  (Company ID and vendor codec ID) to be ignored unless octet 0 is `0xFF`, so
  validation compares only the format octet for non-vendor formats. CVSD
  input/output coded data sizes shall be 8 bits.
- **Transparent eSCO parameters:** `EscoParams::transparent` must describe a
  host-side codec, not linear PCM. The Linux kernel's controller-validated
  block uses transparent input/output coding formats (`0x03`), PCM data format
  `0x02`, and transport unit size `0` over the HCI data path, with coded data
  size `16`. Vol 4 Part E §7.1.45/§7.1.46 define the transport unit size as a
  bit count for non-HCI transports and require both sizes to be equal; for the
  HCI data path both **shall** be `0` ("not applicable"). `EscoParams::validate`
  enforces that rule together with the non-zero codec frame sizes, equal or
  one-zero bandwidth pairs, matching coding formats and transparency pairs, and
  the non-reserved `Max_Latency` range; `ScoParams::validate` also checks the
  `Voice_Setting` reserved fields and that `Packet_Type` selects a type for the
  intended transport. The host setup/accept paths and the HCI encoder reject an
  invalid hand-built block with `InvalidParameter`. The mSBC default
  uses the kernel's **T2** timing (13 ms,
  retransmission effort `0x02`). The T2 packet-type mask (3-EV3, 2-EV5, and
  3-EV5, `0x0380`) is carried by both setup forms. `Enhanced Setup Synchronous
  Connection` places `Packet_Type` between `Max_Latency` and
  `Retransmission_Effort`, so its payload is 59 octets (and the enhanced accept
  command's is 63). Omitting the field shifts `Retransmission_Effort` and the
  controller rejects the command with `Invalid HCI Command Parameters`
  (`0x12`). The legacy `Setup Synchronous Connection` fallback carries the same
  mask in its own `Packet_Type` field. The T1 mask (`0x03c8`, 8 ms) is what the
  kernel tries only when the peer lacks 2M eSCO, and it can settle on an EV3
  link whose 30-octet payload cannot carry a 60-octet mSBC packet, which looks
  like a working link with silent audio.
- **Enhanced vs. legacy synchronous setup:** `HfpConfig::sco_msbc` uses
  `ScoParams::transparent_esco`, i.e. `Enhanced Setup Synchronous Connection`,
  because that is what the kernel sends whenever the controller advertises the
  command (`enhanced_sync_conn_capable`). Only Qualcomm and MediaTek set
  `HCI_QUIRK_BROKEN_ENHANCED_SETUP_SYNC_CONN` and fall back to the legacy
  command; Intel does not. A controller can still reject the enhanced
  parameters with `Invalid HCI Command Parameters` (`0x12`), so the HFP engine
  retries once with `ScoParams::transparent_basic` instead of failing the call.
  Keep that fallback: the basic command with `ScoLinkType::Esco` and an eSCO
  mask (`esco == None`) is deliberate, the controller still reports an eSCO
  link.
- **Legacy transparent voice setting:** the basic setup command has no coding
  format parameters, so its `Voice_Setting` selects both the air coding
  (bits 0..1) and the input coding (bits 8..9). Transparent air coding is
  `0b11`; input coding `0b11` is reserved, so it must stay `0b00` (linear).
  `VoiceSetting::TRANSPARENT` is therefore `0x0063`: transparent air
  coding on linear 16-bit two's-complement input. `0x0003` would use 8-bit
  one's-complement input, and the older `0x0303` encoding set the reserved
  input coding, which strict controllers reject with `Invalid HCI Command
  Parameters` (`0x12`). The enhanced command does not use the voice setting;
  it takes the air mode from its input/output coding formats.
- **eSCO setup is not gated by the ACL role on this hardware:** an Intel
  controller completes `Enhanced Setup Synchronous Connection` while the host
  is the Peripheral. BlueZ's working trace accepts the inbound link as Central
  and is then switched to Peripheral by the headset ~3 s later, and the
  enhanced setup still succeeds, so a failing setup cannot be blamed on the
  ACL role alone. `HostConfig::accept_role` exists to match BlueZ's accept
  request, not to fix a rejection.
- **H4 framing:** synchronous data uses indicator `0x03`, a 2-byte handle, and
  a 1-byte length. Controller-to-host packets prefix the payload with the
  received packet-status octet; host-to-controller packets do not.
- **Bose QC35 II refuses legacy SCO:** `Setup Synchronous Connection` with the
  HV3 packet type is rejected with `Connection Failed to be Established`
  (`0x3E`), so `audio_source --cvsd` never opens a link with that headset and
  cannot be used to bisect the wideband path against it. The same headset
  accepts a transparent eSCO link through the legacy command (packet-type mask
  `0x0380`; older builds sent the reserved voice setting `0x0303`, the current
  encoding is `0x0063`).
