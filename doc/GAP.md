# GAP

GAP covers local configuration, discoverability, connectability, discovery, name
discovery, connection establishment/teardown, link information, and security.
Service discovery is SDP.

## Non-goals

These GAP features are deliberately out of scope and will not be implemented.
They are optional in Vol 3 Part C, and no profile in this workspace needs them.

- **Limited discoverable mode / LIAC** (§4.1.2). Only general discoverable mode
  (GIAC) is supported; the host never scans the LIAC, does not manage Class of
  Device bit 13, and does not track the T_GAP(104) limited-discoverable timeout.
- **Periodic Inquiry Mode** (`HCI_Periodic_Inquiry_Mode`, Vol 4 Part E §7.1.3–
  §7.1.4). `start_inquiry` is a single one-shot Inquiry with a host-side safety
  deadline; the controller is never put into periodic inquiry mode. Applications
  that want continuous discovery re-arm `start_inquiry` from their own loop.

## Local configuration

`HostConfig` includes:

- Local name (bounded, max 248 bytes).
- Class of Device.
- Inquiry result reporting mode (`inquiry_mode`).
- Discoverable/connectable mode.
- Inquiry/page scan activity (`inquiry_scan_activity`, `page_scan_activity`) and
  scan type (`inquiry_scan_type`, `page_scan_type`), so the host can apply the
  GAP discovery-speed/power trade-offs instead of relying on controller
  defaults. Each is optional; an interlaced-scan or activity command the
  controller rejects leaves its previous value in place.
- Page timeout and connection accept timeout.
- Security configuration (bondable mode, IO capability, OOB data,
  authentication requirements, SSP policy, optional auto-reply).
- SDP server records and whether SDP is enabled.
- L2CAP capacity/PSM configuration.
- Host ACL/SCO buffer sizes when controller-to-host flow control is enabled.
- Voice setting / synchronous-audio defaults.
- Link supervision timeout and the local role requested when auto-accepting an
  inbound ACL link (`accept_role`).
- Whether outbound connections allow a peer-requested role switch during setup
  (`allow_role_switch`, default `true`).

Local configuration setters queue the corresponding HCI command and return
`Ok` once it is queued; `WouldBlock` or comparable reports a full command queue.
They do not allocate. The cached value changes only after the controller accepts
the command: a completion emits `Event::ConfigChanged`, and a rejection or
timeout leaves the previous value in place and reports the failure with the same
event. Callers that must observe the applied state should wait for that event
rather than treating the setter result as confirmation.

`Write Scan Enable` bits: bit 0 inquiry scan, bit 1 page scan. Discoverable
implies inquiry scan; connectable implies page scan. The scan interval, window,
and scan type are configured independently with `Write Inquiry/Page Scan
Activity` and `Write Inquiry/Page Scan Type`.

## Discovery

- `start_inquiry` sends `Inquiry`, tracks a safety timeout, and emits
  `InquiryComplete`. The encoded inquiry length is never shorter than
  T_GAP(100) (10.24 s), per GAP §6.1.4/§6.2.4; a shorter requested duration is
  raised to that floor. Abort early via `cancel_inquiry` or `max_responses`
  instead of shortening the duration.
- `cancel_inquiry` sends `Inquiry Cancel`. A successful cancel ends the local
  inquiry and synthesizes `InquiryComplete` from the command completion
  (Vol 4 Part E §7.1.2). A failed cancel leaves the inquiry active and waits
  for the controller's real `Inquiry Complete`; it is not reported as the end
  of the inquiry. A queued cancel is dropped if the inquiry procedure ends
  before it reaches the controller. On the host timeout, the timeout
  `InquiryComplete` is emitted and a best-effort cancel stops the controller
  without a second completion.
- `HostConfig::inquiry_mode` requests RSSI and Extended Inquiry Result
  reporting during initialization, so a real controller reports RSSI, name, and
  EIR instead of the plain `Inquiry Result` event that carries none of them.
- Handle `Inquiry Result`, `Inquiry Result with RSSI`, and `Extended Inquiry
  Result`.
- Deduplicate by `BdAddr` in the bounded device cache; update RSSI/CoD/name/EIR.
- Emit `Event::DeviceDiscovered` for new or updated entries.
- EIR parsing covers flags, 16/32/128-bit service UUIDs, names, TX power, CoD,
  service/manufacturer data, and unknown records.
- Expose both parsed fields and the raw EIR slice. `Eir::local_name_with_kind`
  distinguishes a complete local name (`0x09`) from a shortened one (`0x08`);
  the convenience `Eir::local_name` returns either (complete wins) without the
  kind. Likewise `Eir::service_uuid_lists16` (and the 32/128-bit forms) yield
  each list with its complete or incomplete kind preserved, while
  `Eir::service_uuids16` (and the 32/128-bit forms) flatten both kinds in
  record order for callers that do not need completeness.
- `Eir::is_empty` means "no parseable records", not "no raw octets". An EIR
  whose significant part is empty, including the all-zero 240-octet sentinel a
  controller reports when it set the EIR bit but did not receive the response
  (Vol 4 Part E §7.7.38), is cached as absent and `DeviceInfo::eir` is `None`.
- A plain `Inquiry Result` or `Inquiry Result with RSSI` carries no EIR; an EIR
  cached for that device by an earlier extended result is preserved rather
  than discarded. A later `Extended Inquiry Result` with no parseable records
  (including the all-zero sentinel) also preserves the previously cached EIR
  instead of erasing it.

## Remote names and device cache

- `remote_name(addr)` uses cached page-scan mode/clock offset when known. A
  nonzero inquiry-derived clock offset is sent with `Clock_Offset_Valid_Flag`
  (bit 15) set in `Remote Name Request` and `Create Connection` (Vol 4 Part E
  §7.1.5, §7.1.19).
- `Remote Name Request Complete` trims at the first NUL, validates UTF-8, and
  stores a bounded name. `Event::RemoteName` carries the controller's
  `Status`; an empty name can still be a successful completion.
- `cancel_remote_name(addr)` sends `Remote Name Request Cancel` but keeps the
  pending request until the mandatory `Remote Name Request Complete` arrives.
  The outcome (including a successful name that raced the cancel, or the
  `Unknown Connection Identifier` cancellation status) is still reported
  through `Event::RemoteName` (Vol 4 Part E §7.1.20).
- The cache is keyed by `BdAddr` and stores address, CoD, RSSI, name, last-seen
  time, and EIR.
- Evict the oldest/least-recently-seen entry unless it is referenced by an
  unconsumed event.
- Provide an iterator over discovered devices.
- Names longer than storage are truncated at a valid UTF-8 boundary with a
  `truncated` flag.
- Merge names by precedence: full Remote Name Request > complete EIR name >
  shortened EIR name > empty. A shortened (or plain EIR) name never replaces a
  name obtained by Remote Name Request, and an empty name (including a
  zero-length complete-name tag) never clears a cached name.
- `DeviceInfo::name_is_shortened` is set when the current name came from a
  shortened EIR tag, so the application knows a Remote Name Request is still
  required. `DeviceInfo::name_truncated` remains cache truncation only; a
  shortened name is not marked `name_truncated` unless the cache bound also
  clipped it.

## Connection management

Outbound:

- `connect(addr)` rejects duplicate pending/connected addresses, sends `Create
  Connection`, and tracks a timeout.
- On success, allocate a connection, emit `Event::Connected` with the
  `Connection Complete` encryption state, and queue link-information discovery.
  When `Connection Complete` reports encryption enabled, the host also queues
  the mandatory `Read Encryption Key Size` query.
- On failure, release pending state and emit `Event::ConnectionFailed`.
- `cancel_connect` sends `Create Connection Cancel` and tolerates a late
  completion until the original connect deadline.

Inbound:

- `Connection Request` includes address, CoD, and link type.
- ACL with link type `0x01` follows the normal accept/reject/auto-accept path.
- SCO with link type `0x00` is routed to the synchronous-audio path when
  enabled; otherwise reject it.
- If the stack is not connectable or the table is full, reject with a meaningful
  HCI reason.
- The local role requested when auto-accepting is `HostConfig::accept_role`.
- Each incoming ACL request is either pending a decision or accepted. Only a
  pending request can be accepted or rejected: a duplicate `accept_connection`,
  a `reject_connection` after acceptance, or an application accept after
  auto-accept returns `WouldBlock` without queueing a second command, and an
  accepted request returns `NotFound` after a rejection.
- An accepted request is never followed by `Reject Connection Request`
  (Vol 4 Part E §7.1.8/§7.1.9). Its completion is bounded by
  `HostConfig::connect_timeout`; expiry fails the wait locally with
  `ConnectionFailed` and `HOST_TIMEOUT` instead of rejecting on the wire. A
  still-undecided request expires at the controller's accept timeout and is
  rejected with `Rejected due to Limited Resources`.

Completion:

- A successful `Connection Complete` is only accepted when it matches an
  outstanding outbound connect, an inbound link the host already accepted, or
  the tolerated late completion after `cancel_connect`.
- An unmatched successful completion is not tracked and emits no `Connected`
  event; the host queues a `Disconnect` for the unexpected link. An inbound
  request the application has not accepted counts as unmatched.
- The role of an accepted inbound link comes from the accept request; the paged
  device is the `Peripheral` unless a role switch occurred. `Accept Connection
  Request` and `Create Connection` only request a role, so when a setup-time
  switch is possible the host queries `Role Discovery` before applying
  role-dependent policy (for example the Central-only supervision timeout) and
  reports a different controller role through `Event::RoleChanged`.
- A `Role Change` event that arrives before `Connection Complete` is retained
  with the pending procedure and applied to the new connection.

Disconnection:

- `disconnect(handle, reason)` sends `Disconnect`.
- `Disconnection Complete` releases the connection, closes L2CAP channels and
  any associated SCO link, emits cleanup events, then `Event::Disconnected`.
- Partial state is cleaned up on disconnects during setup/configuration.

Roles:

- Track the requested role and update it on `Role Change`. The host queries
  `Role Discovery` after a setup that could have performed a role switch.
- Emit `Event::RoleChanged { handle, addr, role, status }` for every `Role Change`
  event on a known link. A failed role change keeps the stored role and
  carries the failure status; a successful change resets the cached supervision
  timeout (Vol 2 Part C §4.4.2) and re-applies the configured value when the
  local device becomes Central.
- Do not drive role-switch policy; `HostConfig::allow_role_switch` only controls
  whether the peer may switch roles during connection setup (Vol 4 Part E
  §7.1.5).

## Link information

After a successful ACL connection, queue:

1. `Read Remote Supported Features`
2. `Read Remote Extended Features` (page 0 and additional pages when indicated)
3. `Read Remote Version Information`
4. Optionally `Read Clock Offset`

Cache results in the connection and expose them. These are used by ERTM
negotiation and by profiles that check remote features (for example, eSCO
support for HFP mSBC).

## Security

The stack implements the host side of the HCI security flow; cryptographic
operations remain in the controller.

Per-connection `SecurityState`: `authenticated`, `encryption`
(`EncryptionEnabled`: off, enabled with an unspecified cipher from
`Connection Complete`, E0, AES-CCM, or a preserved reserved value),
`mitm_protected`, `key_size`, `bonded`, `key_type`, `remote_supports_ssp`, and
the derived `level()` and `encrypted()`. `Connection Complete` and the v1
`Encryption Change` event carry no key size, so `key_size` stays zero (unknown)
rather than assuming 16 octets; the host queues `Read Encryption Key Size`
automatically after a `Connection Complete` that reports encryption enabled and
after a v1 (or out-of-range v2) `Encryption Change` that reports encryption on.
`Event::EncryptionChanged::key_size` is `None` in the initial event and carries
the resolved value when the query completes. `key_type`
is `None` until the controller reports a `Link Key Notification` or the host
records the type supplied with a reused stored key; a `Changed Combination`
key keeps the previous type because it preserves the strength of the key it
replaces, and re-applies that type's `authenticated` and `mitm_protected`
state. An authenticated prior key restores both flags even when the change is
reported before `Authentication Complete`; an unauthenticated prior key clears
`mitm_protected` but leaves `authenticated` to the HCI authentication result.
With no remembered type, `mitm_protected` is cleared because an unknown key
type cannot prove MITM protection. `remote_supports_ssp` records the peer's
Secure Simple Pairing (Host Support) feature bit (Vol 3 Part C §5.2.2.8) once
its feature pages are read, or `None` while unknown; `None` selects the
stricter SSP column of Table 5.8.

Link key handling:

- `Link Key Request` is address-based; emit `Event::LinkKeyRequest`, which
also carries `remote_supports_ssp` from the peer's LMP feature pages so the
stored-key check can select the correct Table 5.8 column.
- The application calls `reply_link_key` or `reject_pairing`.
- The peer's IO capability, OOB-present, and authentication-requirement values
  are retained for the whole pairing attempt until `Link Key Notification`
  consumes them, even when `Simple Pairing Complete` arrives first (Vol 4 Part
  E §7.7.24/§7.7.45 impose no ordering). A failed pairing clears them.
- The requirements advertised in `IO Capability Request Reply` are retained on
  the link, so the MITM Protection Required verification still runs after a
  one-shot `request_mitm_protection` override has been consumed.
- `Link Key Notification` is emitted with the generated key, its type, the
  bonding flag, the connection handle when the link is known, and the updated
  `SecurityState` snapshot, so the application can persist the key and a
  `SecurityManager` can refresh readiness even when no later `Authentication
  Complete` or `Encryption Change` follows (for example on the responder or a
  controller-initiated key change). An all-zero (NULL) link key is never
  reported: the host emits `Event::LinkKeyRejected`, records no bond, and
  disconnects the link with `Authentication Failure` (the BR/EDR PIN-pairing
  downgrade of CVE-2020-26555, matching Linux's
  `hci_link_key_notify_evt`).
- Simple Pairing completion updates state and emits `Event::SimplePairingComplete`;
  the HCI `Authentication Complete` event emits `Event::AuthenticationComplete`,
  so one pairing yields at most one `AuthenticationComplete`. `SecurityManager`
  maps them to distinct notices and advances the link from either event, and
  also from a `Link Key Notification` carrying a fresh security snapshot.
- `SecurityConfig::auto_security` advances from whichever completion establishes
  authentication. A responder receives no `Authentication Complete` (Vol 4 Part
  E §7.7.6), so a successful `Simple Pairing Complete` or `Link Key
  Notification` also starts the configured encryption once no authentication
  procedure is still outstanding; an initiator keeps waiting for its own
  completion so it never sends `Set Connection Encryption` too early.
- The host core does not persist link keys. `SecurityManager` keeps a bounded
  per-peer cache of the keys it has seen (see below); persistence remains
  application-owned.

SSP and legacy pairing:

- Enable SSP/secure connections during init when configured.
- Handle IO capability, user confirmation, passkey, OOB, Simple Pairing
  Complete, and keypress notifications.
- Handle legacy PIN requests.
- Do not log keys, PINs, or passkeys.
- OOB data is configured per peer (`Host::set_oob_data` at runtime, or
  `SecurityConfig::set_oob_data` and the `with_oob_*` builders at construction)
  and carries independent P-192 and P-256 C/R pairs. A `Remote OOB Data
  Request` with a matching entry is answered automatically. When Secure
  Connections host support was accepted, the answer is always `Remote OOB
  Extended Data Request Reply`; a missing P-192 or P-256 pair is encoded as
  zeros, as Vol 4 Part E §7.1.53 requires. Without Secure Connections, the host
  uses the legacy P-192 reply when P-192 data exists and rejects a P-256-only
  entry, which the legacy command cannot carry.
- An application that manages OOB data dynamically can advertise it with
  `SecurityConfig::oob_data_present` and no static table entry. The resulting
  `Remote OOB Data Request` is surfaced as `Event::RemoteOobDataRequest`, and
  the application answers it with `Host::reply_oob_data` (or rejects it with
  `Host::reject_pairing`). A request is still rejected immediately when the host
  advertised no OOB data.
- If Secure Simple Pairing fails, the host discards the peer's OOB data (Vol 3
  Part C §5.2.2.7) so a retry falls back to the in-band association model
  instead of reusing stale C/R values. This is triggered by a negative `Simple
  Pairing Complete` and by a failed `Authentication Complete` that follows an
  SSP attempt. Discarding also suppresses advertisement for that peer until
  fresh values are provisioned, even when `SecurityConfig::oob_data_present`
  is set globally. `Host::remove_oob_data` and
  `SecurityConfig::remove_oob_data` perform the same discard explicitly: they
  remove any per-peer entry and suppress the global fallback for that peer only.
  Fresh per-peer data installed with `set_oob_data` clears the discard. The
  application can observe the removal through `Host::security_config`. When the
  local host originally initiated the failed authentication, it also queues a
  new `Authentication Requested` after the failure completion so the same
  section's mandatory in-band re-initiation happens; a peer-initiated failure
  is left to the peer as the section specifies.
- `SecurityConfig::reported_oob_data_present_for` is the effective
  advertisement for a peer: it applies the Secure Connections P-192/P-256
  filter and per-peer discard state. The `has_configured_oob_data` and
  `has_configured_oob_data_for` helpers are raw configuration checks that do
  not apply either filter.
- The host does not issue `Read Local OOB Data` or `Read Local OOB Extended
  Data`; generating local C/R values for an out-of-band exchange remains an
  application/controller-side gap.

Bondable mode (Vol 3 Part C §4.3):

- `SecurityConfig::bondable` defaults to `true`. In non-bondable mode the host
  declines an `IO Capability Request` whose recorded peer
  `Authentication_Requirements` requests dedicated (`0x02`/`0x03`) or general
  (`0x04`/`0x05`) bonding with `IO Capability Request Negative Reply`
  (`Pairing Not Allowed`), and masks those bits out of its own reply so it never
  requests a bond either. A peer that does not request bonding is still
  accepted.
- The peer's requirements come from the `IO Capability Response` event. If the
  controller has not reported them yet (for example before the local host
  replies on the initiating side), the request proceeds and the key-type check
  below still applies. Legacy (non-SSP) pairing in non-bondable mode is not
  intercepted at this layer.

Association model and key-type verification (Vol 3 Part C §5.2.2.6, Vol 4
Part E §7.1.29):

- The recorded peer IO capability/OOB/authentication requirements and the
  local configuration are mapped to an `AssociationModel` (OOB, Just Works,
  Numeric Comparison, Numeric Comparison with automatic confirmation, Passkey
  Entry). BR/EDR defines only `0x00`–`0x03`; the LE-only `KeyboardDisplay`
  (`0x04`) and other reserved peer values are recorded as `NoInputNoOutput`
  rather than mapped to an undefined model. In `IO Capability Response`, only
  `0x01` means OOB data present for BR/EDR (Vol 4 Part E §7.7.41); reserved
  `OOB_Data_Present` values are treated as not present. The local OOB flag used
  for the model calculation is the same Secure-Connections-filtered value that
  is advertised on the wire (Vol 2 Part C §4.2.7.1 Table 4.24). When neither
  side requires MITM protection, §5.2.2.6 fixes the model to Just Works without
  consulting the IO capabilities, so a missing peer `IO Capability Response`
  still yields a determinate model. When either side requires MITM protection
  and the mapping yields an unauthenticated model, the IO capability request is
  declined with `Insufficient Security` instead of pairing a key that cannot
  satisfy the requirement.
- On `Link Key Notification` the effective key type (honouring `Changed
  Combination`) is ranked with `link_key_meets_level` against the level implied
  by the model (Level 3 for authenticated, Level 2 for unauthenticated) or
  Level 3 when either side requested MITM without a known model. A weaker key
  raises `Event::SecurityMismatch`; the link's `authenticated` and
  `mitm_protected` flags stay clear, so a service requiring them remains
  blocked. The controller cannot be asked to withdraw an already generated key,
  and the key is still reported through `LinkKeyNotification` because the
  application owns persistence.

Encryption:

- `encrypt(handle, enable)` sends `Set Connection Encryption`.
- `Encryption Change` (v1/v2) updates state and emits
  `Event::EncryptionChanged`, preserving the raw `Encryption_Enabled` value
  (E0 versus AES-CCM), an optional key size, and a `status`. A failed event, a
  rejected `Set Connection Encryption`, or a security timeout sets `status` to
  the failure while `encryption` keeps the link's previous state, so an
  application can distinguish a failed enable from an already-off link.
  `SecurityNotice::EncryptionChanged` carries the same status.
- `Encryption Change` only completes an outstanding `Encrypt` request. The
  controller generates the event on both devices, so a peer-triggered change
  does not clear an outstanding `Authentication Requested` procedure; that
  procedure keeps its own completion or the security timeout.
- A v1 `Encryption Change` carries no key size, so when it reports encryption
  on the host sends `Read Encryption Key Size` (Vol 4 Part E §7.5.7) instead of
  guessing; the same automatic query follows a `Connection Complete` that
  reports encryption enabled, since that event carries no key size either. A v2
  event whose size is outside the mandated `0x07..=0x10` range is treated the
  same way. The query is appended to the command queue, so it never
  displaces an in-flight or already-queued security command. The completion
  updates `SecurityState.key_size` and emits a second `Event::EncryptionChanged`
  with the resolved size. A failed, timed-out, mismatched, or out-of-range
  query leaves the size unknown (`0`) and emits `Event::EncryptionChanged` with
  the query failure status and `key_size: None`, so a `SecurityManager` fails
  closed instead of waiting in `Encrypting` forever. An on-demand query for a
  link whose size is already known does not discard that value.
  `Host::read_encryption_key_size(handle)` issues the same query on demand.

Security replies:

- A reply to a controller prompt (`Link Key Request`, `PIN Code Request`,
  `IO Capability Request`, `User Confirmation Request`, `User Passkey Request`)
  is only considered answered once `Command Status`/`Command Complete`
  confirms that the controller accepted the command (Vol 4 Part E §7.7.15).
  The pending request is kept until then, so a rejected or timed-out reply
  does not silently lose the prompt.
- On a failed reply the host emits
  `Event::SecurityReplyFailed { addr, kind, status, prompt_available }` and
  leaves the request pending (`prompt_available: true`) so the application can
  call the corresponding `reply_*` / `reject_pairing` method again. When an
  unanswered prompt reaches its `security_timeout`, the host drops it and emits
  the same event with `HOST_TIMEOUT` and `prompt_available: false` so the expiry
  is observable to the application. `SecurityManager` maps the event to
  `SecurityNotice::ReplyFailed` with the same availability flag and clears any
  matching deferred prompt so a late answer returns `Error::NotFound`. A
  successful completion clears the request.
- A second reply for the same prompt is refused (`WouldBlock`) while the first
  command is queued or in flight. A disconnect clears the pending request and
  drops any queued reply, so a stale answer never reaches a dead link.

Security requirements:

- Per-PSM requirements are checked by L2CAP, on both the inbound auto-accept
  path and the outbound `l2cap_connect` API.
- An inbound request that does not satisfy the policy is answered with a
  `Pending` L2CAP Connection Response and held while the link is secured, per
  Vol 3 Part C §5.2.2.2. `Event::SecurityRequired` carries the link handle and
  remote address and asks the application to authenticate/encrypt; once the
  link satisfies the policy the stack sends the final response and reports the
  channel (or auto-accepts it). Failure of the authentication/pairing procedure
  sends `Security Block` and releases the request.
- Outbound `l2cap_connect` still returns `Error::InsufficientSecurity` and
  reports `Event::SecurityRequired`; the caller secures the link and retries.
- Requirements combine the legacy booleans (`authentication`, `encryption`,
  `mitm_protection`, `authorization`) with an explicit GAP Security Mode 4
  `SecurityLevel` (`Level0`–`Level4`, Vol 3 Part C §5.2.2.8 / Table 5.8). The
  booleans are ANDed with the level so existing callers keep their behaviour;
  `SecurityRequirements::at_level` sets only the level.

Table 5.8 mapping used by `SecurityState::meets_level`. The SSP column applies
when `remote_supports_ssp` is `Some(true)` or `None` (unknown); the non-SSP
column applies when it is `Some(false)`. Level 1 does not constrain the
link-key type (a legacy `Combination` key satisfies an encrypted Level-1
link).

| Level | Authentication | MITM | Encryption | SSP peer link key | Non-SSP peer link key | Min encryption key |
|---|---|---|---|---|---|---|
| 0 | not required | not required | not required | none | none | — |
| 1 | when encrypted | not required | not required | none | none | 56-bit when encrypted |
| 2 | required | not required | required | unauthenticated or better | combination or better | 56-bit |
| 3 | required | required | required | authenticated or better | combination or better | 56-bit |
| 4 | required | required | required (AES-CCM) | authenticated P-256 | not applicable | 128-bit |

For SSP peers, legacy combination keys rank below unauthenticated SSP keys
(§5.2.2.8 line 1592), so they do not satisfy Level 2 or higher. For non-SSP
peers, Table 5.8 accepts a combination key for Levels 2 and 3 (with a 16-digit
PIN recommended) and Level 4 is not applicable. Level 4 requires AES-CCM
encryption: §5.2.2.8 mandates FIPS-approved algorithms and forbids E0 (as well
as SAFER+ and P-192), while E0 remains acceptable at Levels 1-3. An unknown key
size (zero, for example after a v1 `Encryption Change`) never satisfies an
encrypted level—including Level 1, whose 56-bit minimum applies whenever
encryption is on—and an unreported/ambiguous key type never satisfies a level
that requires it. `SecurityState::level()` reports the strongest level the link
can prove, so an encrypted link whose key size is unknown or below 56 bits
reports `Level0`; a stored key that is reused without a new
`Link Key Notification` and without a type supplied by `reply_link_key` leaves
`key_type` unknown and therefore caps the reported/required level.

`link_key_meets_level(key_type, level, remote_supports_ssp)` exposes the same
Table 5.8 key-type ranking before a link exists, so a host can decide whether a
stored key is good enough for a service.

`bt_classic_core::SecurityManager` is the bounded application-facing state
machine that answers pairing prompts and drives authentication/encryption.
It answers `Event::IoCapabilityRequest` with
`SecurityConfig::io_capability`, so the automatic and manager-driven reply
paths cannot disagree. Prefer `SecurityManager::accept_pairing`,
`reject_pairing`, and `disconnect` over a separate action queue: they are
applied from `SecurityManager::service`. BTstack may send its own
`Set Connection Encryption` as soon as authentication completes, which can
overlap an explicit `encrypt` call; `SecurityManager` retries `WouldBlock`. See
[Interoperability](INTEROP.md).

SSP user interaction is selected by `SecurityPolicy`. Numeric Comparison is
MITM-protected only when the user compares the six-digit value on both devices
(Vol 2 Part H §7.2.1 step 8), and Passkey Entry needs a real passkey. Set
`SecurityPolicy::user_confirmation` to `UserConfirmationPolicy::Deferred` (or
`SecurityPolicy::passkey` to `PasskeyPolicy::Deferred`) to leave the controller
prompt outstanding; the manager reports
`SecurityNotice::UserConfirmation { addr, numeric_value }` /
`SecurityNotice::UserPasskeyRequest { addr }` and the application answers with
`SecurityManager::confirm_user_confirmation(addr, accept)` or
`SecurityManager::enter_passkey(addr, passkey)` before its next `service` pass. `UserConfirmationPolicy::Accept`/`Reject` and
`PasskeyPolicy::Fixed`/`Reject` answer immediately, which is appropriate for a
`NoInputNoOutput` device. A `Deferred` answer returns `Error::NotFound` once the
prompt is no longer outstanding (answered, expired, or replaced), so a late UI
decision cannot answer a different prompt; prompt expiry clears the manager's
deferred state through `Event::SecurityReplyFailed` with
`prompt_available: false`.

Readiness follows Security Mode 4 (§5.2.2): `SecurityManager::is_ready()` means
the link is authenticated **and** encrypted. An authenticated but unencrypted
link stays in `SecurityStage::Authenticated`, so a profile gated on
`is_ready()` cannot start on plaintext. The manager reports that state through
`SecurityNotice::AuthenticatedUnencrypted { handle, ready }` and
`SecurityManager::is_authenticated_unencrypted()`. Every notice, including the
one describing each security event, is delivered through the bounded
`SecurityManager::poll_notice` queue; drain it after forwarding events and
after `SecurityManager::service`. The configured
`SecurityLevel` (default `Level2`) decides whether encryption is required:
`SecurityManager::with_level(SecurityLevel::Level0)` allows `is_ready()` on an
authenticated plaintext link and skips the encryption procedure, which is the
opt-in for SDP-only/Level 0 traffic. Levels 1-4 keep requiring encryption;
link-key-type and key-size constraints remain enforced by
`SecurityState::satisfies` and the per-PSM requirements.

Link-key replies follow Vol 4 Part E §7.7.23. The manager keeps a bounded
per-peer store keyed by `BdAddr`, holding each key next to the `LinkKeyType`
and `bonded` flag reported by `Link Key Notification`, and answers a `Link Key
Request` from that peer's own entry (Vol 4 Part E §7.7.24, Vol 3 Part C §6.5).
`bonded` is true when either side's `Authentication_Requirements` requested
dedicated or general bonding; application-seeded keys default to bonded. The
store retains up to `MAX_STORED_LINK_KEYS` (8) peers; a new peer evicts the
least-recently used non-bonded entry first, so a transient pairing cannot evict
a persisted bond, and falls back to the least-recently used bond only when every
entry is bonded. Re-pairing or re-seeding an existing peer refreshes its
recency. The
key is offered only when `link_key_meets_level` accepts its type for the active
level and the peer's `remote_supports_ssp` column. The active level is the
configured `SecurityLevel`, raised by the most recent `Event::SecurityRequired`
requirements (a MITM requirement implies Level 3) only when that request's
address matches the tracked link; requirements learned for one peer never
change the stored-key decision for another peer. When the stored key is too
weak, or no key is stored for the peer, the manager sends `Link Key Request
Negative Reply` so the controller falls back to pairing and, if the active
requirement needs an authenticated key and the peer supports SSP, calls
`Host::request_mitm_protection` so the next IO capability reply reports a
`MITM Protection Required` authentication requirement. Actions the stack
refuses with a non-retryable error are reported through
`SecurityNotice::ActionFailed` rather than dropped silently.

On a failed authentication or pairing, `SecurityManager` moves the link to
`SecurityStage::Failed` and applies `SecurityPolicy::authentication_failure`.
The default `AuthenticationFailurePolicy::Notify` leaves the link up for the
application to decide whether to call `SecurityManager::retry_authentication`
or disconnect (GAP Table 5.2's notify-and-ask option).
`AuthenticationFailurePolicy::Reinitiate` automatically retries a non-bonded
link after the backoff; bonded links are only notified, matching Table 5.2.
After three consecutive failures the manager disconnects with
`Authentication Failure` (Vol 3 Part C §5.2.2.1.1/§5.2.2.2.1). Per-peer
authentication failures are rate-limited as Vol 2 Part H §5.1 requires: the
manager waits 1 s after the first failure and doubles the interval for each
consecutive failure up to 64 s before replying to security prompts or initiating
a new authentication for that peer, and clears the record on a successful
authentication/link key or after 5 minutes without another failure. The manager
learns the peer address from `Event::Connected` (for a tracked handle),
`Event::SecurityRequired`, and `AuthenticationComplete`/`LinkKeyNotification`,
so forward those events to it for the backoff to apply across reconnections.

`SecurityManager::store_link_key(StoredLinkKey::new(addr, key))` seeds a key
with an unknown type, so it only satisfies Level 0/1 (the levels that do not
constrain the key type). Use `StoredLinkKey::with_type(addr, key, key_type)`
when a persisted bond's reported type is known. An all-zero key is refused with
`Error::InvalidParameter` and never enters the store; a synthetic all-zero
`Link Key Notification` is ignored the same way. `SecurityManager::link_key(addr)`
returns the stored `StoredLinkKey`, and `SecurityManager::link_keys()` iterates
every stored peer for persistence. A `Changed Combination` notification keeps
the type it replaces, matching `SecurityState`, and refreshes the manager's
snapshot and stage through the event's `SecurityState` so a downgraded key can
move a ready link to `Failed` and an upgraded key can recover
`Failure`/unready states.

Vol 4 Part E §7.7.24 states that the host is responsible for remembering the
key type before a link-key change. A reused stored bond does not produce a new
`Link Key Notification`, so `Host::reply_link_key` takes the persisted type and
records it on the link, deriving `mitm_protected` from that type (so reusing an
authenticated key proves Level 3 and a weaker key clears a stale value). A
later `Changed Combination` notification then keeps that type instead of
leaving the link untyped. When the type is passed as `None`, or when a
changed-combination notification arrives with no prior type, the link stays
untyped and cannot prove a Level 2+ requirement: the host must not invent a
strength the controller never reported.

Pairing authorization:

- `SecurityConfig::pairing_authorization` defaults to
  `PairingAuthorization::Always`. Set `AppDecision` to hold the first prompt of
  a pairing attempt and emit `Event::PairingRequest { addr }` instead of
  answering the controller.
- `Host::accept_pairing(addr)` authorizes the link and releases the held
  prompt, so the normal sequence (IO capability, confirmation, and so on)
  continues. `Host::reject_pairing(addr, reason)` aborts the bond.
  `SecurityManager::accept_pairing`/`reject_pairing` queue the same replies for
  its service pass, so an application using the manager can answer every prompt
  through one mechanism.
- Authorization is independent of `auto_reply_io_capability`: authorization
  decides *whether* to pair, while the auto-reply flag decides who answers the
  IO capability stage after the application accepts.
- `SecurityManager::clear_link_key()` drops every stored peer key and
  `forget(addr)` drops one, without discarding the configured policy.
  `reset()` already keeps the stored keys. Such a request is answered with
  `Link Key Request Negative Reply` when no key is stored for the peer or the
  active level rejects its type.

## Events and accessors

Representative events include `Ready`, `InitFailed`, `ConfigChanged`,
`DeviceDiscovered`, `InquiryComplete`, `RemoteName`, `ConnectionRequest`,
`Connected`, `ConnectionFailed`, `Disconnected`, security request/completion
events, L2CAP channel/data events, SDP events, and hardware errors.

The core also emits SCO events (see [HCI](HCI.md); the exact event type is in
the [core rustdoc](https://docs.rs/bt-classic-core/latest/bt_classic_core/)):
`ScoConnectionRequest`, `ScoConnected`, `ScoConnectionFailed`,
`ScoDisconnected`, `ScoData`, `ScoTxReady`, `ScoRxOverrun`, and
`ScoConnectionChanged`.

Accessors (`connections()`, `devices()`, `connection(handle)`,
`peer_features(handle)`, and the SCO equivalents) expose cached state without
forcing everything through the event queue. Secret material remains redacted.

## Local EIR advertisement

The core builds and advertises a local Extended Inquiry Response with
`EirAdvertisement` and `Write Extended Inquiry Response`. `HostConfig::eir`
writes the configured advertisement during initialization; `Host::set_eir`
updates it at runtime. The builder covers flags, complete and incomplete
16/32/128-bit service UUID lists, local names, Class of Device, transmit power,
service data, and manufacturer data. Records that do not fit the 240-octet EIR
limit are rejected rather than truncated.

Local EIR is an optimization: a controller that rejects the command leaves the
stack initialized, and SDP discovery remains the authoritative
service-discovery path.

## Known pitfalls

- **Local EIR:** the wire format allows at most 240 octets, including the
  length and type octets. `EirAdvertisement` rejects records that do not fit and
  `Write Extended Inquiry Response` zero-pads the payload to 240 octets. The
  initialization stage is optional, so old controllers that reject the command
  still reach `Ready`; SDP remains the authoritative discovery path.
- **Concurrent authentication:** a peer or the controller can start
  authenticating a link before the host's `Authentication Requested` arrives,
  and the controller then answers that command with `Command Disallowed`
  (`0x0c`). That status means "already in progress", not failure: the host keeps
  the authentication procedure pending so the eventual `Authentication Complete`
  or `Simple Pairing Complete` drives it, and a concurrent `encrypt` still
  returns `WouldBlock`. Do not surface it as an `AuthenticationComplete` failure,
  which would make `SecurityManager` move to `Failed` and disconnect a link that
  is being authenticated. The `HostConfig::security_timeout` deadline still
  bounds the wait.
- **Disconnect on a phantom link:** a controller can keep a link alive after the
  headset is switched off (link supervision is opt-in: set
  `HostConfig::link_supervision_timeout` or call
  `Host::set_link_supervision_timeout`), and a `Disconnect` for such a link can
  come back as `Invalid HCI Command Parameters` instead of `Disconnection
  Complete`. That status does **not** mean the link is gone; Intel controllers
  answer it while the connection still exists and then reject `Create
  Connection` for the address with `Connection Already Exists`, so the stack
  keeps the link and lets the application retry. Only `Unknown Connection
  Identifier` tears the host state down. The page loop is deadline-driven and
  polls `Host::connect` (which reports an in-flight page as `WouldBlock`), so
  it recovers without a link event.
