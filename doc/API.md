# API reference

This document summarizes the public API surface of the core and profile crates.
The type listings are representative; the rustdoc for each crate is the
authoritative reference. See [Architecture](ARCHITECTURE.md) for the sans-IO
contract and the driving loop.

`Event` is `#[non_exhaustive]`: match it with a wildcard arm. Retryable
operations report `WouldBlock`, and each crate's error type exposes
`is_would_block()` so a service loop can treat it uniformly.

## Core `Host`

```rust
pub struct Host<const MAX_CONNECTIONS: usize = 4, ...> { /* private */ }
pub type DefaultHost = Host<4, 8, 1024, 672, 16, 64>;
// With the `alloc` feature, `DefaultHost` and `HeapHost` both name the
// larger heap-backed layout.
pub type HeapHost = Host<16, 64, 1024, 672, 128, 64>;

// The positional const generics are easy to mis-order; `host!` takes the
// capacities by name and expands to the type.
type MyStack = bt_classic_core::host! {
    connections: 4,
    channels: 8,
    acl_mtu: 1024,
    l2cap_mtu: 672,
    events: 16,
    sco_mtu: 64,
};

impl Host<...> {
    pub fn new(config: HostConfig) -> Self;
    pub fn init(&mut self, now: Instant);

    pub fn handle_hci_event(&mut self, now: Instant, code: u8, params: &[u8]) -> Result<(), Error>;
    pub fn handle_acl_data(&mut self, now: Instant, handle: ConnHandle, pb: PbFlag, data: &[u8]) -> Result<(), Error>;
    pub fn handle_timeout(&mut self, now: Instant);

    pub fn next_deadline(&self) -> Option<Instant>;
    pub fn poll_command(&mut self) -> Option<hci::Command>;
    pub fn poll_acl<'a>(&'a mut self, out: &'a mut [u8]) -> Option<AclTx<'a>>;
    pub fn poll_event(&mut self) -> Option<Event<'_>>;
    pub fn poll_routed_event(&mut self) -> Option<RoutedEvent<'_>>;
    pub fn register_psm(&mut self, psm: Psm, policy: PsmPolicy) -> Result<(), Error>;
    pub fn register_psm_for(&mut self, psm: Psm, owner: OwnerId, policy: PsmPolicy) -> Result<(), Error>;
    pub fn psm_owner(&self, psm: Psm) -> Option<OwnerId>;
    pub fn set_psm_owner(&mut self, psm: Psm, owner: OwnerId) -> Result<(), Error>;
    pub fn max_acl_fragment(&self) -> usize;

    // Buffer sizes for the caller's transport, so it never has to guess.
    pub const MAX_COMMAND_LEN: usize;
    pub const MAX_ACL_FRAGMENT: usize;
    pub const MAX_SCO_PACKET: usize;
    pub const MAX_CONTROLLER_PACKET: usize;
}
```

`poll_routed_event` returns the event together with an optional `OwnerId`.
Channel-scoped L2CAP events carry the owner assigned to their PSM or channel;
link, security, GAP, SDP, and SCO events are broadcast. The core also exposes
`CoreEventHandler`, `RoutedHandler`, and `dispatch` for composed applications.
The lifecycle traits (`Registrar`, `Timeline`, `Profile`, `ActionProfile`, and
`Listening`) give every facade the same register/service/time/listen surface:

```rust
pub trait CoreEventHandler {
    type Error: core::fmt::Debug;
    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error>;
}

pub struct RoutedHandler<'a> { /* private */ }
impl<'a> RoutedHandler<'a> {
    pub fn new<H: CoreEventHandler>(owner: OwnerId, handler: &'a mut H) -> Self;
}

pub trait Registrar: CoreEventHandler {
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Self::Error>;
}

pub trait Timeline {
    fn handle_timeout(&mut self, now: Instant);
    fn next_deadline(&self) -> Option<Instant>;
}

pub trait Profile: CoreEventHandler + Registrar + Timeline {}
pub trait ActionProfile: Profile + ActionSource {}
pub trait Listening: CoreEventHandler {
    fn listen(&mut self, now: Instant) -> Result<(), Self::Error>;
    fn is_listening(&self) -> bool;
}
pub trait ListeningProfile: Profile + Listening {}

pub fn assign_owner<S: HostOps + ?Sized>(
    stack: &mut S,
    psm: u16,
    owner: OwnerId,
) -> Result<(), Error>;

pub fn dispatch(
    now: Instant,
    routed: RoutedEvent<'_>,
    handlers: &mut [RoutedHandler<'_>],
    on_error: &mut dyn FnMut(&dyn core::fmt::Debug),
);
```

`Registrar::register` installs PSM policies and assigns their owner in one
call, so registration and routing cannot drift apart. `Profile` is implemented
automatically for any facade that consumes core events, registers, and reports
timers; `ActionProfile` adds the core action queue. OBEX profiles use the
`bt_classic_obex::ObexProfile`/`ListeningObexProfile` bundles instead.

Events borrow the stack's internal storage. With the `alloc` feature,
`Event::into_owned()` copies an event into an `OwnedEvent` (with an
`OwnedDeviceInfo` for discovery events) so it can be buffered, forwarded, or
stored past the stack borrow.

The core also exposes the caller-provided audio storage used by A2DP and
HFP/HSP:

```rust
pub struct PcmRing<'a, T> { /* private */ }
impl<'a, T: Copy> PcmRing<'a, T> {
    pub const fn new(data: &'a mut [T]) -> Self;
    pub fn push_back(&mut self, item: T) -> Result<(), T>;
    pub fn pop_front(&mut self) -> Option<T>;
    pub const fn capacity(&self) -> usize;
    pub fn clear(&mut self);
    pub fn copy_prefix(&self, out: &mut [T]);
    pub fn remove_prefix(&mut self, count: usize);
}

pub struct PcmBuffers<'a, T> { /* private */ }
impl<'a, T> PcmBuffers<'a, T> {
    pub const fn new(tx: &'a mut [T], rx: &'a mut [T]) -> Self;
    pub fn into_parts(self) -> (&'a mut [T], &'a mut [T]);
}

// With `alloc`: allocate and leak a process-lifetime slice or pair.
impl<T: Copy + Default> PcmRing<'static, T> { pub fn leaked(len: usize) -> Self; }
impl<T: Copy + Default> PcmBuffers<'static, T> { pub fn leaked(tx_len: usize, rx_len: usize) -> Self; }
```

The synchronous-audio extension adds:

```rust
pub struct ScoParams {
    pub link_type: ScoLinkType,          // SCO or eSCO
    pub packet_type: u16,
    pub voice_setting: VoiceSetting,
    pub esco: Option<EscoParams>,
}

pub struct ScoTx<'a> {
    pub handle: ConnHandle,
    pub data: &'a [u8],
}

impl Host<...> {
    pub fn handle_sco_data(&mut self, now: Instant, handle: ConnHandle, packet_status: u8, data: &[u8]) -> Result<(), Error>;
    pub fn setup_sco(&mut self, now: Instant, handle: ConnHandle, params: ScoParams) -> Result<(), Error>;
    pub fn accept_sco(&mut self, now: Instant, handle: ConnHandle, params: ScoParams) -> Result<(), Error>;
    pub fn reject_sco(&mut self, handle: ConnHandle, reason: Status) -> Result<(), Error>;
    pub fn disconnect_sco(&mut self, handle: ConnHandle) -> Result<(), Error>;
    pub fn poll_sco<'a>(&'a mut self, out: &'a mut [u8]) -> Option<ScoTx<'a>>;
    pub fn max_sco_packet(&self) -> usize;
    pub fn sco_connection(&self, handle: ConnHandle) -> Option<ScoInfo>;
    pub fn sco_connections(&self) -> impl Iterator<Item = ScoInfo> + '_;
}
```

`AclTx` remains unchanged. `ScoTx` is data-only because HCI synchronous
packets have no packet-boundary flag.

The GAP, security, L2CAP, and SDP request methods remain available. Local GAP
configuration includes `set_local_name`, `set_class_of_device`,
`set_scan_enable`, `set_eir(EirAdvertisement)`, `set_page_timeout`,
`set_connection_accept_timeout`, `set_voice_setting`, and
`set_link_supervision_timeout`. New profile crates should use these public APIs
rather than adding profile-specific hooks to the core.

Pairing authorization is a first-class policy: with
`SecurityConfig::pairing_authorization = PairingAuthorization::AppDecision`,
the first prompt of a pairing attempt is held and reported as
`Event::PairingRequest`. `Host::accept_pairing(addr)` releases the prompt and
`Host::reject_pairing(addr, reason)` aborts the bond. See [GAP](GAP.md).

## Shared L2CAP/SDP action

All profiles return the core's shared action type for SDP and L2CAP operations:

```rust
pub enum L2capAction<'a> {
    SdpConnect { handle: ConnHandle },
    SdpSearch { handle: ConnHandle, pattern: &'a [Uuid], attributes: &'a [AttributeRange], max_bytes: u16 },
    SdpContinue { handle: ConnHandle },
    SdpDisconnect { handle: ConnHandle },
    Connect { handle: ConnHandle, psm: u16, params: L2capChannelParams },
    Accept { cid: ChannelId, params: L2capChannelParams },
    Reject { cid: ChannelId, result: ConnectionResult },
    Send { cid: ChannelId, data: &'a [u8] },
    Disconnect { cid: ChannelId },
}
```

`L2capAction::apply` applies an action to any `HostOps` implementation using
the core's bounded `PendingActions` retry bundle. `L2capAction::apply_for` does
the same on behalf of an `OwnerId` and rejects an operation against a channel
that belongs to another facade with `Error::NotOwner`. The ownerless `apply` is
equivalent to `apply_for(OwnerId::UNOWNED)`: it works on unowned channels but is
rejected on an owned one.

Profiles with extra operations (HFP/HSP SCO) wrap the L2CAP action in their own
enum, which implements the core's `ProfileAction` trait; `apply_for` forwards
the owner to the wrapped action. `HostOps` covers the SCO control operations
(`setup_sco`, `accept_sco`, `reject_sco`, `disconnect_sco`) as well as
`sco_send`, so every profile action can be applied generically. Every facade
implements `ActionSource` (OBEX facades implement `ObexActionSource` instead),
whose action type is a GAT, so `drive_for` can apply its queue and retry
deferred operations in one call.

Every facade implements `CoreEventHandler`, `Registrar`, and `Timeline`. Facades
that emit core actions also implement `ActionSource`; OBEX facades implement
`ObexActionSource`. `Actions` requires `ActionProfile`, and `drive_obex` requires
`ObexProfile`, so a driver can rely on the full lifecycle for either family.

A connect assigns its channel to the action owner. Accept and reject may claim a
channel that has no owner yet; send and disconnect require an exact match.

`PendingActions::sco` defers SCO control as well as SCO sends. A `WouldBlock`
from setup, accept, reject, or disconnect is queued in submission order and
retried on the next pass; `NotFound` on those operations is treated as already
done (the link or request is gone). Any other error is surfaced, and `drive`
stops at that action and leaves the rest of the queue for the next call.

`bt_classic_core::drive_for(facade, owner, stack, now, &mut pending)` applies
the queued actions on behalf of `owner` and retries deferred ones in one call.
`drive` is the ownerless shorthand:

```rust
pub trait ProfileAction {
    fn apply<S: HostOps>(self, stack: &mut S, now: Instant, pending: &mut PendingActions) -> Result<(), Error>;
    fn apply_for<S: HostOps>(self, owner: OwnerId, stack: &mut S, now: Instant, pending: &mut PendingActions) -> Result<(), Error>;
}

pub trait ActionSource {
    type Action<'a>: ProfileAction where Self: 'a;
    fn poll_action(&mut self) -> Option<Self::Action<'_>>;
}

pub fn drive_for<F: ActionSource, S: HostOps>(
    facade: &mut F,
    owner: OwnerId,
    stack: &mut S,
    now: Instant,
    pending: &mut PendingActions,
) -> Result<(), Error>;

pub fn drive<F: ActionSource, S: HostOps>(/* ... */) -> Result<(), Error>;
```

`bt_classic_core::Driver` bundles the retry queue with the uniform lifecycle,
so a lightweight multi-profile driver can register, service, and time each
facade without profile-specific glue:

```rust
pub struct Driver { /* private */ }
impl Driver {
    pub const fn new() -> Self;
    pub fn register<F: Registrar, S: HostOps>(&self, facade: &F, stack: &mut S, owner: OwnerId) -> Result<(), F::Error>;
    pub fn service<F: ActionProfile, S: HostOps>(&mut self, facade: &mut F, stack: &mut S, owner: OwnerId, now: Instant) -> Result<(), Error>;
    pub fn timeout<F: Timeline>(&self, facade: &mut F, now: Instant);
    pub fn next_deadline<F: Timeline>(&self, facade: &F) -> Option<Instant>;
    pub fn pending(&mut self) -> &mut PendingActions;
}
```

`bt_classic_embassy::Actions` wraps `Driver` and adds the OBEX service pass
with `drive_for` and
`drive_obex_for`. Use the `_for` variant whenever the facade has an `OwnerId`;
the deferred-action queues preserve the owner across `WouldBlock` retries. The
sans-IO `bt_classic_obex::drive_obex_for` is the same helper without the embassy
runner, so applications that drive an OBEX facade directly can use it.

## SDP record helpers

The core exposes a profile-neutral view over a decoded attribute list:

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

pub enum SdpRecordError {
    Missing(u16),
    UnexpectedType(u16),
    Malformed,
    NotFound,
    Unsupported,
}

sdp_discovery_attributes![profile_specific_ranges...] -> &'static [AttributeRange]
```

`sdp_discovery_attributes!` expands to the common client attribute set followed
by any profile-specific ranges. Profile record macros keep their default
`ServiceName` and accept an optional `name:` override. Shared attribute IDs
(`SERVICE_NAME`, `PROVIDER_NAME`, `GOEP_L2CAP_PSM`, `RFCOMM_PSM`, and
`SUPPORTED_FEATURES`) are defined once in `bt_classic_core::sdp` and re-exported
or aliased by the profile crates.

## A2DP

```rust
pub struct A2dpSource<'a, const MEDIA_LEN: usize = DEFAULT_MEDIA_LEN>;
pub struct A2dpSink<'a>;

// Both take caller-provided PCM storage, e.g. a static or DMA-capable slice.
A2dpSource::new(config, PcmRing::new(&mut pcm_slice));
A2dpSink::new(config, PcmRing::new(&mut pcm_slice));

pub enum A2dpEvent {
    Connected { handle: ConnHandle, addr: BdAddr },
    Configured { handle: ConnHandle, codec: CodecConfig },
    Streaming { handle: ConnHandle },
    Suspended { handle: ConnHandle },
    DelayReported { handle: ConnHandle, delay: u16 },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    PcmUnderrun { handle: ConnHandle, frames: usize },
    PcmOverrun { handle: ConnHandle, frames: usize },
    RtpLoss { handle: ConnHandle, lost: u16 },
    Error(Error),
}
```

`A2dpSource::poll_media` returns a `MediaTx` borrowing the internal media
buffer. `MediaTx::apply` sends it, and `L2capAction::from(media)` feeds it
through the retry queue instead.

Semantics are described in [A2DP](profiles/A2DP.md).

Both facades expose the same control, PCM, event, and timer surface:

```rust
impl<'a> A2dpSink<'a> {
    pub fn new(config: SinkConfig, pcm: PcmRing<'a, i16>) -> Result<Self, Error>;
    pub fn config(&self) -> SinkConfig;
    pub fn state(&self) -> SinkState;
    pub fn stats(&self) -> SinkStats;
    pub fn codec(&self) -> Option<CodecConfig>;
    pub fn media_cid(&self) -> Option<ChannelId>;

    pub fn listen(&mut self, now: Instant) -> Result<(), Error>;
    pub fn is_listening(&self) -> bool;
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error>;
    pub fn connect_direct(&mut self, now: Instant, handle: ConnHandle, addr: BdAddr) -> Result<(), Error>;
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error>;

    pub fn buffered_samples(&self) -> usize;
    pub fn buffered_frames(&self) -> usize;
    pub fn read_pcm(&mut self, out: &mut [i16]) -> usize;
    pub fn discard_pcm(&mut self, samples: usize) -> usize;
    pub fn discard_frames(&mut self, frames: usize) -> usize;

    pub fn queue_delay_report(&mut self, now: Instant, delay: u16);
    pub fn clear_delay_report(&mut self);
    pub fn report_delay(&mut self, now: Instant, delay: u16) -> Result<(), Error>;

    pub fn next_deadline(&self) -> Option<Instant>;
    pub fn handle_timeout(&mut self, now: Instant);
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>>;
    pub fn poll_event(&mut self) -> Option<A2dpEvent>;
    pub fn events_dropped(&self) -> u32;
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error>;
}

impl<'a, const MEDIA_LEN: usize> A2dpSource<'a, MEDIA_LEN> {
    pub fn new(config: SourceConfig, pcm: PcmRing<'a, i16>) -> Result<Self, Error>;
    pub fn config(&self) -> SourceConfig;
    pub fn state(&self) -> SourceState;
    pub fn codec(&self) -> Option<CodecConfig>;
    pub fn media_cid(&self) -> Option<ChannelId>;

    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error>;
    pub fn connect_direct(&mut self, now: Instant, handle: ConnHandle, addr: BdAddr) -> Result<(), Error>;
    pub fn suspend(&mut self, now: Instant) -> Result<(), Error>;
    pub fn resume(&mut self, now: Instant) -> Result<(), Error>;
    pub fn close(&mut self, now: Instant) -> Result<(), Error>;
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error>;

    pub fn write_pcm(&mut self, samples: &[i16]) -> Result<usize, Error>;
    pub fn buffered_frames(&self) -> usize;
    pub fn poll_media(&mut self) -> Option<MediaTx<'_>>;

    pub fn next_deadline(&self) -> Option<Instant>;
    pub fn handle_timeout(&mut self, now: Instant);
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>>;
    pub fn poll_event(&mut self) -> Option<A2dpEvent>;
    pub fn events_dropped(&self) -> u32;
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error>;
}
```

`queue_delay_report` keeps the latest value and lets the sink schedule and retry
the AVDTP Delay Reporting transaction, stopping when the peer did not negotiate
the capability (reported as `Error::DelayNotNegotiated`). `report_delay` sends
one report immediately. `discard_pcm` drops buffered samples for clock-drift
correction without reporting `PcmUnderrun`.

## RFCOMM

```rust
/// A validated RFCOMM server channel in `1..=30`.
pub struct ServerChannel(/* NonZeroU8 */);
impl ServerChannel {
    pub const fn new(raw: u8) -> Option<Self>;
    pub const fn get(self) -> u8;
}

pub struct RfcommSession<...>;

pub enum RfcommEvent<'a> {
    Connected { handle: ConnHandle, dlci: u8 },
    Incoming { handle: ConnHandle, dlci: u8, server_channel: ServerChannel },
    ChannelOpened { handle: ConnHandle, dlci: u8 },
    Data { handle: ConnHandle, dlci: u8, data: &'a [u8] },
    Closed { handle: ConnHandle, dlci: u8, reason: Status },
    Credit { handle: ConnHandle, dlci: u8, credits: u8 },
    Error(Error),
}

impl RfcommSession<...> {
    pub fn new(config: RfcommConfig) -> Result<Self, Error>;
    pub fn listen(&mut self, now: Instant, handle: ConnHandle, server_channel: ServerChannel) -> Result<(), Error>;
    pub fn unlisten(&mut self, server_channel: ServerChannel) -> Result<(), Error>;
    pub fn connect(&mut self, now: Instant, handle: ConnHandle, server_channel: ServerChannel) -> Result<(), Error>;
    pub fn accept(&mut self, now: Instant, dlci: u8) -> Result<(), Error>;
    pub fn reject(&mut self, now: Instant, dlci: u8) -> Result<(), Error>;
    pub fn send(&mut self, dlci: u8, data: &[u8]) -> Result<(), Error>;
    pub fn close(&mut self, dlci: u8) -> Result<(), Error>;
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error>;
    pub fn register_psms(&self, stack: &mut impl HostOps) -> Result<(), Error>;
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>>;
    pub fn has_action(&self) -> bool;
    pub fn poll_event(&mut self) -> Option<RfcommEvent<'_>>;
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error>;
    pub fn handle_timeout(&mut self, now: Instant);
    pub fn next_deadline(&self) -> Option<Instant>;
}

/// Bounded channel and DLCI routing table for one shared session.
pub struct RfcommRouter<K, const DLCS: usize = 8, const ROUTES: usize = 8>;
impl<K: Copy + Eq, ...> RfcommRouter<K, ...> {
    pub const fn new() -> Self;
    pub fn register(&mut self, key: K, server_channel: ServerChannel) -> Result<(), RouteError<K>>;
    pub fn unregister(&mut self, server_channel: ServerChannel);
    pub fn key_for_channel(&self, server_channel: ServerChannel) -> Option<K>;
    pub fn key_for_dlci(&self, dlci: u8) -> Option<K>;
    pub fn bind(&mut self, dlci: u8, key: K) -> bool;
    pub fn unbind(&mut self, dlci: u8);
    pub fn clear_dlcis(&mut self);
    pub fn clear(&mut self);
}

/// One shared session plus its routing table.
pub struct RfcommMux<K, ...>; // owns `RfcommSession` and `RfcommRouter`
pub enum MuxEvent<K> {
    Routed { key: K, event: RoutedRfcommEvent },
    Unrouted(RoutedRfcommEvent),
}
impl<K: Copy + Eq, ...> RfcommMux<K, ...> {
    pub fn new(config: RfcommConfig) -> Result<Self, Error>;
    pub fn register(&mut self, key: K, server_channel: ServerChannel) -> Result<(), RouteError<K>>;
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error>;
    pub fn poll_step(&mut self, now: Instant) -> Option<MuxEvent<K>>;
    pub fn bind(&mut self, dlci: u8, key: K) -> bool;
    pub fn unbind(&mut self, dlci: u8);
    pub fn clear_dlcis(&mut self);
}
```

`RfcommSession::poll_action` returns the shared `L2capAction`. Registration is
available through `register_psms`, which installs a manual-accept policy for
PSM `0x0003` using the session's `l2cap_params` (receive MTU and requested
mode), so the session sees inbound L2CAP channel requests. The profile passes
DLCIs, server channels, credits, and data
to the application. Inbound DLCs are reported with `Incoming` so the
application can call `accept` or `reject`; setting `RfcommConfig::auto_accept`
accepts them automatically on a listened server channel. Data larger than the
negotiated frame size is fragmented across UIH frames and paced by the peer's
credit grants. `tx_free` reports the remaining per-DLC transmit-buffer space,
and `close_at` is the time-aware form of `close`.

`RfcommRouter` and `RfcommMux` make shared-session composition reusable. A
profile registers each server channel once; `RfcommMux::poll_step` yields
`MuxEvent::Routed` for DLCs bound to that channel and `MuxEvent::Unrouted` for
events no route claimed. `RoutedRfcommEvent` owns a copy of the data, so the
caller can keep the session borrowed while dispatching to facades.
`bt-classic-stack` is built on this mux instead of carrying its own routing
table.

## SPP

```rust
pub struct Spp<...>;
pub type DefaultSpp = Spp<2, 1024, 1024, 16>;

pub enum SppState {
    Idle, WaitingForLink, WaitingForSecurity, Discovering, Connecting,
    Listening, Connected, Disconnecting,
}

pub enum SppEvent<'a> {
    Connected { handle: ConnHandle, dlci: u8, server_channel: ServerChannel },
    Incoming { handle: ConnHandle, dlci: u8, server_channel: ServerChannel },
    Data { handle: ConnHandle, dlci: u8, data: &'a [u8] },
    WriteReady { handle: ConnHandle, dlci: u8 },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Error(Error),
}

impl Spp<...> {
    pub fn new(config: SppConfig) -> Result<Self, Error>;
    pub fn register_psms(&self, stack: &mut impl HostOps) -> Result<(), bt_classic_core::Error>;
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error>;
    pub fn connect_channel(&mut self, now: Instant, addr: BdAddr, server_channel: ServerChannel) -> Result<(), Error>;
    pub fn listen(&mut self, now: Instant) -> Result<(), Error>;
    pub fn accept(&mut self, now: Instant, dlci: u8) -> Result<(), Error>;
    pub fn reject(&mut self, now: Instant, dlci: u8) -> Result<(), Error>;
    pub fn send(&mut self, data: &[u8]) -> Result<usize, Error>;
    pub fn close(&mut self, now: Instant) -> Result<(), Error>;
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error>;
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>>;
    pub fn poll_event(&mut self) -> Option<SppEvent<'_>>;
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error>;
    pub fn handle_timeout(&mut self, now: Instant);
    pub fn next_deadline(&self) -> Option<Instant>;
}

pub const SPP_PROFILE: Uuid;       // 0x1101
pub const SPP_VERSION: u16;        // 0x0102
pub const SERIAL_PORT_HANDLE: u32; // RFCOMM_HANDLE_RANGE.0

// Expands to `&'static [ServiceRecord; 1]`.
spp_record!(server_channel);
spp_record!(server_channel, service_name);
```

`Spp` returns the shared `L2capAction` for SDP, L2CAP, and RFCOMM operations. A
client discovers the peer's Serial Port service and opens the advertised RFCOMM
server channel; `connect_channel` skips SDP for out-of-band channel knowledge.
`Spp::send` queues as many bytes as the RFCOMM transmit buffer accepts and
returns the count; a zero result waits for `WriteReady`. `SppConfig::rfcomm`
leaves inbound acceptance manual or automatic, matching the RFCOMM session.
`close` releases only the data DLC; `disconnect` tears down the multiplexer and
L2CAP channel.

`SppCore` is the session-less form. `SppView::new(core, &mut rfcomm)` borrows the
core together with a caller-owned session, which is the same ergonomic surface
`bt-classic-stack` exposes through `ComposedStack::spp` (re-exported as
`bt_classic::stack` by the facade).

## HSP and HFP (separate crates)

`Hsp*` types live in `bt-classic-hsp`; `Hfp*` types live in `bt-classic-hfp`.

```rust
pub struct HspHeadset<'a, ...>;
pub struct HspAudioGateway<'a, ...>;
pub struct HfpHandsFree<'a, ...>;
pub struct HfpAudioGateway<'a, ...>;
pub struct PcmBuffers<'a, T>;

impl<'a, T> PcmBuffers<'a, T> {
    pub const fn new(tx: &'a mut [T], rx: &'a mut [T]) -> Self;
}

// HFP facades borrow 16-bit rings; HSP facades borrow 8-bit rings.
// PcmBuffers lives in `bt_classic_core::pcm` and is re-exported by both crates.
HfpHandsFree::new(config, PcmBuffers::new(&mut tx_i16, &mut rx_i16));
HspHeadset::new(config, PcmBuffers::new(&mut tx_u8, &mut rx_u8));
```

```rust
pub enum HspAction<'a> {
    L2cap(L2capAction<'a>),
    SetupSco { handle: ConnHandle, params: ScoParams },
    AcceptSco { handle: ConnHandle, params: ScoParams },
    RejectSco { handle: ConnHandle, reason: Status },
    SendSco { handle: ConnHandle, data: &'a [u8] },
    DisconnectSco { handle: ConnHandle },
}

pub enum HspEvent {
    ServiceLevelConnection { handle: ConnHandle },
    Ring { handle: ConnHandle },
    ButtonPressed { handle: ConnHandle, duration: u8 },
    Volume { handle: ConnHandle, speaker: u8, microphone: u8 },
    AudioConnected { handle: ConnHandle },
    AudioDisconnected { handle: ConnHandle },
    PcmUnderrun { handle: ConnHandle, frames: usize },
    PcmOverrun { handle: ConnHandle, frames: usize },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Disconnected { handle: ConnHandle, reason: Status },
    Error(Error),
}
```

- The application owns call policy and drives `ring`, `answer`, `hang_up`, and
  the gain setters explicitly.
- The profile owns SDP discovery, the RFCOMM AT channel, HSP command parsing,
  and SCO routing.
- `SetupSco`, `AcceptSco`, and `RejectSco` carry the ACL handle; `SendSco` and
  `DisconnectSco` carry the SCO handle.
- Register the RFCOMM PSM with `Registrar::register`. Every HFP/HSP facade
  implements `Registrar`, `Timeline`, and `Listening` (and therefore `Profile`);
  all four roles implement `ActionSource`, so `drive`/`drive_for` work uniformly.
- Sco control actions defer a transient `WouldBlock` through `PendingActions`;
  see the shared-action section above.
- HSP PCM is 8 kHz, 8-bit mono. The controller applies CVSD; the profile
  borrows the caller's ring and reports underrun/overrun and audio state
  changes.

HFP reuses the AT engine and SCO plumbing:

```rust
pub enum HfpAction<'a> {
    L2cap(L2capAction<'a>),
    SetupSco { handle: ConnHandle, params: ScoParams },
    AcceptSco { handle: ConnHandle, params: ScoParams },
    RejectSco { handle: ConnHandle, reason: Status },
    SendSco { handle: ConnHandle, data: &'a [u8] },
    DisconnectSco { handle: ConnHandle },
}

pub enum HfpEvent {
    ServiceLevelConnection { handle: ConnHandle },
    AudioConnected { handle: ConnHandle, codec: AudioCodec },
    AudioDisconnected { handle: ConnHandle },
    Indicators { handle: ConnHandle, indicators: Indicators },
    CallState { handle: ConnHandle, state: CallState },
    Volume { handle: ConnHandle, speaker: u8, microphone: u8 },
    Ring { handle: ConnHandle },
    Clip { handle: ConnHandle, number: PhoneNumber },
    Dial { handle: ConnHandle, number: PhoneNumber },
    Redial { handle: ConnHandle },
    PcmUnderrun { handle: ConnHandle, frames: usize },
    PcmOverrun { handle: ConnHandle, frames: usize },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Disconnected { handle: ConnHandle, reason: Status },
    Error(Error),
}
```

- The application owns telephone/call state and supplies it through explicit
  calls; the profile serializes AT responses and unsolicited results.
- The profile owns the SLC state machine, feature/indicator negotiation, codec
  negotiation, and audio routing.
- The Hands-Free unit runs `AT+BRSF`, `AT+CIND=?`, `AT+CIND?`, `AT+CMER`,
  `AT+CHLD=?`, the optional `AT+CLIP`/`AT+CCWA`/`AT+NREC`/`AT+CMEE` steps, and
  call/volume commands. The Audio Gateway answers those and publishes `+BRSF`,
  `+CIND`, `+CIEV`, `+CLIP`, `+BAC`, and `+BCS`.
- CVSD is controller-side. mSBC is host-side and uses the
  `bt-classic-sbc::msbc` encoder/decoder with H2 framing, sequence tracking, and
  concealment. Codec negotiation follows `AT+BAC`/`AT+BCC`/`AT+BCS` before
  SCO/eSCO setup.
- Audio PCM is application-owned and bounded. The facade borrows a
  `PcmBuffers` pair for its lifetime, so the application chooses the storage
  (static, `StaticCell`, or DMA-capable memory) and the ring capacity is the
  slice length. The facade exposes 8-bit accessors for narrowband CVSD and
  16-bit accessors for wideband mSBC, and reports underrun/overrun and state
  changes.

HFP and HSP are separate crates. Each exposes a session-less core over a
caller-owned `RfcommSession`; `bt-classic-stack` owns the shared multiplexer and
composes the two cores when both features are enabled. See
[HFP](profiles/HFP.md).

```rust
pub struct HfpCore<'a, ...>;
pub struct HspCore<'a, ...>;

impl<'a, ...> HfpCore<'a, ...> {
    pub fn new(role: HfpRole, config: HfpConfig, pcm: PcmBuffers<'a, i16>)
        -> Result<Self, Error>;
    pub fn listen(&mut self, now: Instant, rfcomm: &mut RfcommSession<...>) -> Result<(), Error>;
    pub fn handle_core_event(
        &mut self,
        now: Instant,
        event: &Event<'_>,
        rfcomm: &mut RfcommSession<...>,
    ) -> Result<(), Error>;
    pub fn handle_rfcomm_event(&mut self, now: Instant, event: &RfcommEvent<'_>);
    pub fn poll_action<'b>(&'b mut self, rfcomm: &'b mut RfcommSession<...>)
        -> Option<HfpAction<'b>>;
    pub fn handle_timeout(&mut self, now: Instant, rfcomm: &mut RfcommSession<...>);
    pub fn disconnect(&mut self, now: Instant, rfcomm: &mut RfcommSession<...>)
        -> Result<(), Error>;
}
```

`HspCore` mirrors it with `HspRole`, `HspConfig`, `HspAction`, and an 8-bit PCM
pair. The cores expose profile-specific state, control, and PCM methods
directly; there is no combined event or action enum. The stack routes RFCOMM
events to the owning core by slot and routes SCO events to the active audio
profile.

## AVCTP and AVRCP

```rust
pub struct AvrcpController<...>;   // CT
pub struct AvrcpTarget<...>;       // TG

// Both facades return the shared `L2capAction` from `poll_action`.
// `<...>` is `CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS`.

pub enum AvrcpEvent<'a> {
    Connected { handle: ConnHandle, role: AvrcpRole },
    BrowsingConnected { handle: ConnHandle },
    Passthrough { handle: ConnHandle, operation: PassthroughOperation, pressed: bool },
    Notification { handle: ConnHandle, event: NotificationEvent },
    Volume { handle: ConnHandle, absolute: u8 },
    Metadata { handle: ConnHandle, attributes: ... },
    PlayStatus { handle: ConnHandle, status: PlayStatus },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Error(Error),
}

pub struct AvrcpCoverArt<...>;  // optional, separate OBEX/BIP transport
pub enum AvrcpCoverArtEvent<'a> {
    Connected { handle: ConnHandle },
    Request { handle: ConnHandle, kind: Option<CoverArtKind>, image_handle: Option<ImageHandle>, srm: bool },
    Continue { handle: ConnHandle, kind: CoverArtKind },
    Data { handle: ConnHandle, kind: CoverArtKind, data: &'a [u8], end: bool },
    Complete { handle: ConnHandle, kind: Option<CoverArtKind>, response: ResponseCode },
    Response { handle: ConnHandle, kind: Option<CoverArtKind>, response: ResponseCode, length: Option<u32> },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Error(Error),
}
```

- CT and TG are separate roles but share the AVCTP transaction layer and AV/C
  codec.
- The control channel uses L2CAP PSM `0x0017`; browsing (AVRCP 1.4+) uses PSM
  `0x001B`.
- AVRCP 1.6 cover art uses a separate `AvrcpCoverArt` facade over an OBEX/BIP
  channel. The target returns a cover-art image handle through the
  `DefaultCoverArt` element attribute; the controller uses it with BIP Image
  Pull. `AvrcpCoverArt` exposes connection/request/data events and lets the
  application supply image bytes for the target role. The core AVRCP facades
  carry no cover-art state or buffers.
- Applications own the player/browsing database and cover-art image store; the
  facade provides defaults for common metadata and player settings.
- `DefaultBufferProfile`/`SmallBufferProfile` and
  `DefaultCoverArtProfile`/`SmallCoverArtProfile` name buffer capacities; the
  `DefaultAvrcp*`/`SmallAvrcp*` type aliases select them.

## OBEX/GOEP and BIP

`bt-classic-obex` is split into a pure protocol core and two bearer adapters.
`ObexConfig` is bearer-neutral; `ObexL2capConfig` and `ObexRfcommConfig` carry
the transport policy.

```rust
pub struct ObexSession<const PACKET, const BODY, const EVENTS, const OUT>;

impl ObexSession<...> {
    pub fn new(role: ObexRole, config: ObexConfig) -> Result<Self, Error>;
    pub fn connected(&mut self, now: Instant, connection_id_hint: u32);
    pub fn connected_with_link(&mut self, now: Instant, link_id: u32, connection_id_hint: u32);
    pub fn received(&mut self, now: Instant, packet: &[u8]) -> Result<(), Error>;
    pub fn disconnected(&mut self, now: Instant, reason: DisconnectReason);
    pub fn handle_timeout(&mut self, now: Instant);
    pub fn poll_packet(&mut self) -> Option<&[u8]>;
    pub fn poll_event(&mut self) -> Option<ObexEvent<'_>>;
    pub fn has_event(&self) -> bool;
    pub fn raise_security_required(&mut self, link_id: u32, requirements: SecurityRequirements);
    pub fn report_error(&mut self, error: Error);
    pub fn next_deadline(&self) -> Option<Instant>;
}

pub struct ObexL2capTransport<...>;
pub struct ObexRfcommTransport<...>;
pub struct DualBearer<...>;

pub enum ObexAction<'a> {
    L2cap(L2capAction<'a>),
    Rfcomm(RfcommObexAction<'a>),
}

pub enum RfcommObexAction<'a> {
    Listen { handle: ConnHandle, server_channel: ServerChannel },
    Connect { handle: ConnHandle, server_channel: ServerChannel },
    Accept { dlci: u8 },
    Reject { dlci: u8 },
    Send { dlci: u8, data: &'a [u8] },
    Disconnect { dlci: u8 },
}

pub struct ObexL2capConfig {
    pub obex: ObexConfig,
    pub security: Option<SecurityRequirements>,
    pub params: L2capChannelParams,
}

pub struct ObexRfcommConfig {
    pub obex: ObexConfig,
    pub security: Option<SecurityRequirements>,
    pub server_channel: ServerChannel,
}

pub struct ObexDiscovery<T: Copy> {
    /* private core discovery + max SDP response size */
}

pub struct BipClientConfig {
    pub obex: ObexL2capConfig,
    pub discovery_uuid: Uuid,
    pub sdp_max_bytes: u16,
}
```

- `ObexSession` owns only OBEX semantics. It has no `ConnHandle`, `ChannelId`,
  L2CAP action, RFCOMM session, or SDP state. `received` takes exactly one
  complete OBEX packet. `poll_packet` returns an outbound packet borrowed until
  the next poll; `current_packet`/`packet_delivered` support RFCOMM send retry.
  It also owns the only bounded event queue; adapters translate its events
  lazily when the application calls their `poll_event`, so an adapter adds no
  second `EVENTS`-sized queue. Adapters use `connected_with_link` to carry their
  own handle through events and `raise_security_required`/`report_error` to
  enqueue adapter-level events in protocol order.
- `ObexL2capTransport` owns PSM/MTU/security policy, `register_psms`, and the
  connect/accept/listen/disconnect lifecycle, but **not** the `ObexSession`.
  Every operation that needs protocol state takes `&mut ObexSession`. One
  L2CAP SDU is one OBEX packet.
- `ObexRfcommTransport` consumes `RfcommEvent` and emits `ObexAction::Rfcomm`.
  It does not own an `RfcommSession` or an `ObexSession`; the application shares
  one `RfcommSession` per ACL link with SPP, HFP, and PBAP, and passes the
  facade's session to the transport. It reassembles the byte stream by the
  3-byte OBEX length, handles partial and coalesced packets, and bounds
  reassembly by the configured packet limit.
- `ObexBearer` is the server-side bearer surface shared by the PBAP and MAP
  server facades. `ObexL2capTransport` and `ObexRfcommTransport` implement it
  directly, and `DualBearer` implements it for the first-connection-wins
  combination of both transports. The profile facade owns exactly one
  `ObexSession` (the trait's `Core` associated type) and passes it to the
  bearer operations. Profiles expose L2CAP-only and RFCOMM-only aliases so the
  bearer is chosen at construction.
- `ObexDiscovery<T>` is the client-side SDP driver shared by the OBEX facades.
  It wraps `bt_classic_core::sdp::Discovery<T>`, maps queued actions to
  `L2capAction`, and carries the SDP response bound. A client facade owns one and
  feeds it `Event::sdp` and the SDP channel open/close events. `BipClient` owns
  one internally; PBAP and MAP clients own their own profile-typed instances.
- Apply RFCOMM actions to the shared session with `RfcommObexAction::apply`.
  After an RFCOMM `Send`, call `send_complete(result)`; `WouldBlock` keeps the
  packet queued and returns the same bytes on the next poll.
  `bt_classic_obex::drive_obex` / `drive_obex_for` drives a facade together
  with a shared `RfcommSession`; `bt_classic_embassy::Actions` re-exports the
  same helper for the embassy runner.
- OBEX CONNECT, DISCONNECT, GET, PUT, ABORT, and SETPATH are implemented;
  unsupported operations are rejected with the proper OBEX response.
- Headers: Name, Type, Length, Body/EndOfBody, ConnectionId,
  ApplicationParameters, SRM/SRMP, image handle (`0x30`), and image descriptor
  (`0x71`). `get_with`/`put_with`/`respond_with` take generic
  `GetRequest`/`PutRequest`/`ResponseSpec` values for profiles such as PBAP and
  MAP.
- SDP is bearer-aware: `BearerInfo` extracts L2CAP PSM and RFCOMM server
  channel from protocol descriptor lists, additional lists, and
  `GoepL2capPsm`. `BearerPreference` defaults to L2CAP with RFCOMM fallback.
- BIP Image Pull client/server helpers use the L2CAP adapter: image properties
  (`x-bt/img-properties`), images (`x-bt/img-img`), linked thumbnails
  (`x-bt/img-thm`), bounded chunks, and SRM/SRMP. Cover Art target UUID:
  `7163DD54-4A7E-11E2-B47C-0050C2490048`.
- The application supplies and consumes image data in bounded chunks; the OBEX
  layer never allocates an image-sized buffer.

## PBAP

`bt-classic-pbap` provides sans-IO Phonebook Access client and server facades
over `bt-classic-obex`. It depends on the core SDP APIs and both OBEX adapters.
Both facades expose `poll_action() -> Option<PbapAction>`, where `PbapAction`
is `ObexAction`.

```rust
pub struct PbapClient<...>;         // one ObexSession + both transports
pub struct PbapServer<...>;        // both bearers, one shared session
pub struct PbapL2capServer<...>;   // L2CAP only
pub struct PbapRfcommServer<...>;  // RFCOMM only

pub struct PbapConfig {
    pub obex: ObexConfig,
    pub security: Option<SecurityRequirements>,
    pub l2cap_params: L2capChannelParams,
    pub sdp_max_bytes: u16,
    pub rfcomm_server_channel: ServerChannel,
    pub preference: BearerPreference,
}

pub enum ClientEvent<'a> {
    Connected { handle: ConnHandle, connection_id: u32 },
    Response {
        handle: ConnHandle,
        object: Option<ObjectType>,
        code: ResponseCode,
        length: Option<u32>,
        parameters: Option<ApplicationParameters>,
    },
    Data { handle: ConnHandle, object: ObjectType, data: &'a [u8], end: bool },
    Complete { handle: ConnHandle, object: Option<ObjectType>, response: ResponseCode },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Error(Error),
}

pub enum ServerEvent<'a> {
    Connected { handle: ConnHandle, connection_id: u32 },
    Request { handle: ConnHandle, request: PbapRequest },
    Data { handle: ConnHandle, data: &'a [u8], end: bool },
    Complete { handle: ConnHandle, response: ResponseCode },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Error(Error),
}
```

- `PbapClient::connect` discovers the PSE record, selects L2CAP or RFCOMM from
  the advertised bearers using `PbapConfig::preference`, and opens that bearer.
  `connect_direct` selects a known OBEX PSM; `connect_channel` selects a known
  RFCOMM server channel.
- Client operations: folder navigation with `set_folder`, PullPhoneBook,
  PullvCardListing, PullvCardEntry, size queries, number lookup, and ABORT.
  Size queries use `MaxListCount = 0`; number lookup sets `SearchValue` and
  `SearchProperty = Number`.
- Server: `PbapL2capServer` accepts L2CAP only, `PbapRfcommServer` accepts
  RFCOMM only, and `PbapServer` accepts either bearer with the first connection
  winning. Choose at construction; every variant owns exactly one `ObexSession`,
  and the dual variant shares it across both transports. Servers expose
  normalized `PbapRequest` values and answer with `respond_phonebook`,
  `respond_listing`, `respond_vcard`, `respond_size`, `respond_parameters`, or
  `respond_error`. The dual type rejects an inbound RFCOMM DLC while L2CAP is
  active.
- `ApplicationParameters` is a typed, fixed-size codec for order, search,
  listing limits, property/vCard selectors, format, size, counters, database
  identifier, and supported features.
- `Phonebook`/`Repository` build the standard `/telecom/...` and `/sim1/...`
  paths; `Listing` parses a PullvCardListing body into borrowed `Card` values.
- SDP constructors: `pbap_pse_record!` and `pbap_pce_record!`, each
  parameterized by `bearer: l2cap(psm)`, `rfcomm(channel)`, or
  `dual(psm, channel)` (PCE also accepts `bearer: none`). The dual form uses an
  `AdditionalProtocolDescriptorList` for RFCOMM.
- For RFCOMM, the application owns and forwards events through the shared
  `RfcommSession`; call `send_complete` after each RFCOMM `Send` action.

## MAP

`bt-classic-map` provides sans-IO MAS client/server and MNS client/server
facades over `bt-classic-obex`. It depends on the core SDP APIs and both OBEX
adapters. The MAS facades expose `poll_action() -> Option<MapAction>`, where
`MapAction` is `ObexAction`.

```rust
pub struct MapClient<...>;                  // one ObexSession + both transports
pub struct MapServer<...>;                  // both MAS bearers, one session
pub struct MapL2capServer<...>;             // MAS over L2CAP only
pub struct MapRfcommServer<...>;            // MAS over RFCOMM only
pub struct MapNotificationClient<...>;
pub struct MapNotificationServer<...>;      // both MNS bearers, one session
pub struct MapNotificationL2capServer<...>; // MNS over L2CAP only
pub struct MapNotificationRfcommServer<...>;// MNS over RFCOMM only

pub struct MapConfig {
    pub obex: ObexConfig,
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

- `MapClient::connect` discovers the MAS record, selects L2CAP or RFCOMM from
  the advertised bearers using `MapConfig::preference`, and opens that bearer.
  `connect_direct` selects a known OBEX PSM; `connect_channel` selects a known
  RFCOMM server channel.
- MAS client operations: `set_folder`, `get_folder_listing`,
  `get_message_listing`, `get_message`, `push_message`, `set_message_status`,
  `update_inbox`, `get_mas_instance_information`, `get_owner_status`,
  `get_conversation_listing`, `set_notification_registration`,
  `set_notification_filter`, `put_body`, and `abort`.
- `MapServer` accepts either MAS bearer, exposes normalized `MapRequest`
  values, and answers with `respond_folder_listing`, `respond_message_listing`,
  `respond_message`, `respond_size`, `respond_parameters`, `respond_success`,
  or `respond_error`. Choose `MapL2capServer`, `MapRfcommServer`, or the dual
  `MapServer` at construction. Collect `PUT` body chunks and answer after the
  final one.
- `ApplicationParameters` is a typed, fixed-size codec for the full MAP 1.4
  parameter set: listing limits and filters, status, notifications, MAS
  instance, message/conversation/notification masks, conversation and owner
  status, and supported features.
- `Folder` builds the standard `/telecom/msg/...` paths. `MessageListing` and
  `FolderListing` parse listing bodies into borrowed values. `EventReport`
  parses MNS event reports, and `BMessage` exposes the bMessage envelope,
  vCard, and message body.
- `MapNotificationServer` is the MCE-side MNS OBEX server; the application
  collects `NotificationServerEvent::Data` chunks and calls
  `respond_event_report`. Use `MapNotificationL2capServer`,
  `MapNotificationRfcommServer`, or the dual `MapNotificationServer` at
  construction. `MapNotificationClient` is the MSE-side MNS OBEX client and
  sends reports with `send_event`.
- SDP constructors: `mas_record!` and `mns_record!`, both parameterized by
  `bearer: l2cap(psm)`, `rfcomm(channel)`, or `dual(psm, channel)`. MAS and MNS
  use distinct handles from `MAP_HANDLE_RANGE`.
- For RFCOMM, the application owns and forwards events through the shared
  `RfcommSession`; call `send_complete` after each RFCOMM `Send` action.

## HID

`bt-classic-hid` provides sans-IO HIDP host and device facades. It depends only
on the core's L2CAP and SDP APIs. The facades return the core's shared
`L2capAction` (`HidAction` is an alias) and expose `handle_core_event`,
`register_psms`, and the usual `poll_action`/`poll_event`/`handle_timeout`/
`next_deadline` surface. The host tracks a configurable number of links; each
link copies a bounded report descriptor and uses the descriptor walker only to
decide whether report IDs precede report data.

```rust
pub struct HidHost<...>;
pub struct HidDevice<...>;

/// The HID facades use the shared action type under a profile-specific name.
pub type HidAction<'a> = L2capAction<'a>;
```

```rust

pub enum HidEvent<'a> {
    Connected { handle: ConnHandle, channels: HidChannels },
    InputReport { handle: ConnHandle, report_type: ReportType, report_id: u8, data: &'a [u8] },
    OutputReport { handle: ConnHandle, report_id: u8, data: &'a [u8] },
    FeatureReport { handle: ConnHandle, report_id: u8, data: &'a [u8] },
    ReportRequest { handle: ConnHandle, request: HidReportRequest },
    Handshake { handle: ConnHandle, status: HandshakeStatus },
    ProtocolChanged { handle: ConnHandle, protocol: HidProtocol },
    IdleChanged { handle: ConnHandle, idle: u8 },
    VirtualCableUnplug { handle: ConnHandle },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Error(Error),
}
```

- Host: discover the HID Device SDP record, open the control (`0x0011`) and
  interrupt (`0x0013`) L2CAP channels, set boot or report protocol,
  request/set reports, and receive input reports.
- Device: advertise the HID SDP record, accept control/interrupt channels,
  answer GET/SET requests, and send input reports.
- Boot protocol and report protocol are both supported. The application owns
  the report descriptor and report data; a bounded descriptor walker may be
  provided as an optional helper, but the profile must not require a full HID
  parser to move bytes.
- Virtual cable, reconnect-initiate, normally-connectable, and remote-wake flags
  are exposed from SDP and reflected in events/accessors.
- The application owns device-specific policy (report maps, output-report
  handling, idle timers) and supplies reports in bounded chunks.

## PAN

`bt-classic-pan` provides a sans-IO Personal Area Networking facade over BNEP
on L2CAP PSM `0x000F`. It depends only on the core's L2CAP and SDP APIs. The
facade returns the core's shared `L2capAction` and exposes
`handle_core_event`, `register_psms`, `listen`, `connect`, `send`,
`disconnect`, and the usual `poll_action`/`poll_event`/`handle_timeout`/
`next_deadline` surface.

```rust
pub struct Pan<...>;
pub type DefaultPan = Pan<4, 1691, 8, 8, 4, 8>;

pub struct PanConfig {
    pub role: PanRole,
    pub peer_role: PanRole,
    pub security: Option<SecurityRequirements>,
    pub params: L2capChannelParams,
    pub sdp_max_bytes: u16,
    pub connect_timeout: Duration,
}

pub enum PanState {
    Idle, WaitingForLink, WaitingForSecurity, Discovering, Connecting,
    SettingUp, Connected, Disconnecting,
}

pub enum PanEvent<'a> {
    Connected { handle: ConnHandle, peer_role: PanRole },
    Frame { handle: ConnHandle, frame: EthernetFrame<'a> },
    FilterChanged { handle: ConnHandle },
    FilterResponse { handle: ConnHandle, multicast: bool, code: FilterResponse },
    SetupFailed { handle: ConnHandle, code: SetupResponse },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Error(Error),
}
```

- A PAN user configures `role = Panu` and `peer_role = Nap` (or `Gn`), calls
  `connect`, and discovers the peer's PAN record before opening the BNEP
  channel and sending the setup request.
- A NAP or GN configures `role = Nap`/`Gn`, calls `listen`, and accepts inbound
  BNEP channels. The setup request must name the local role as destination and
  an allowed source role.
- `send` encodes a general Ethernet frame and applies the peer's network-type
  and multicast filters. A filtered frame returns `Error::Filtered`.
- `set_net_type_filter` and `set_multicast_filter` ask the peer to filter the
  frames it sends.
- The application owns ARP, DHCP, IP configuration, routing, and bridging. The
  profile transports Ethernet frames.
- `PanRole`, `EthernetFrame`, `MacAddr`, `NetTypeRange`, and `MulticastRange`
  are in `bt_classic_pan`; the BNEP codec is in `bt_classic_pan::bnep`.

## Composed stack (`bt-classic-stack`)

`bt-classic-stack` composes one role of A2DP, AVRCP, HFP, and HSP (either
direction), the SPP core, and the opt-in PBAP PSE / MAP MAS / MAP MNS servers
around one shared RFCOMM multiplexer. The `bt-classic` facade re-exports it as
`bt_classic::stack` behind the `stack` feature. A composed application also
depends on this crate to select the role features; the facade's profile
features are role-neutral.

```rust
pub struct ComposedStack<
    'a,
    const RFCOMM_DLCS: usize = 8,
    const RFCOMM_TX_CAPACITY: usize = 1024,
    const RFCOMM_RX_BACKLOG: usize = 1024,
    const RFCOMM_EVENTS: usize = 16,
    const AUDIO_SCO_PACKET: usize = 60,
    const AUDIO_EVENTS: usize = 16,
    const SPP_EVENTS: usize = 16,
> { /* private */ }
pub type DefaultComposedStack<'a> = ComposedStack<'a>;

pub struct Config {
    pub rfcomm: bt_classic_rfcomm::RfcommConfig,
    #[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
    pub a2dp: Option<A2dpRoleConfig>,
    #[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
    pub avrcp: Option<AvrcpRoleConfig>,
    #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
    pub hfp: Option<HfpRoleConfig>,
    #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
    pub hsp: Option<HspRoleConfig>,
    #[cfg(feature = "spp")] pub spp: Option<bt_classic_spp::SppConfig>,
    #[cfg(any(feature = "pbap-server", feature = "map-server"))]
    pub obex_server: Option<ObexServerConfig>,
    #[cfg(feature = "map-server")]
    pub map_notification: Option<bt_classic_map::MapConfig>,
}

impl Config {
    /// Rejects duplicate RFCOMM channels and L2CAP PSMs before construction.
    pub fn validate(&self) -> Result<(), PlanError>;
}

pub struct ServicePlan; // validated bindings, available from ComposedStack
pub enum PlanError {
    RfcommChannelInUse { channel: ServerChannel, first: Slot, second: Slot },
    PsmInUse { psm: Psm, first: Slot, second: Slot },
    TooManyRfcommChannels,
    TooManyPsms,
    PsmNotRegistered { psm: Psm, slot: Slot },
}
pub enum Slot { /* SDP, RFCOMM, and every enabled profile */ }

// Each role enum only exposes the variants compiled by its role features.
pub enum A2dpRoleConfig {
    #[cfg(feature = "a2dp-source")] Source(bt_classic_a2dp::SourceConfig),
    #[cfg(feature = "a2dp-sink")] Sink(bt_classic_a2dp::SinkConfig),
}
pub enum AvrcpRoleConfig {
    #[cfg(feature = "avrcp-target")] Target(bt_classic_avrcp::AvrcpConfig),
    #[cfg(feature = "avrcp-controller")] Controller(bt_classic_avrcp::AvrcpConfig),
}
pub enum HfpRoleConfig {
    #[cfg(feature = "hfp-ag")] AudioGateway(bt_classic_hfp::HfpConfig),
    #[cfg(feature = "hfp-hf")] HandsFree(bt_classic_hfp::HfpConfig),
}
pub enum HspRoleConfig {
    #[cfg(feature = "hsp-ag")] AudioGateway(bt_classic_hsp::HspConfig),
    #[cfg(feature = "hsp-hs")] Headset(bt_classic_hsp::HspConfig),
}

// PBAP and MAP MAS share the OBEX L2CAP PSM, so a stack picks one.
#[cfg(any(feature = "pbap-server", feature = "map-server"))]
pub enum ObexServerConfig {
    #[cfg(feature = "pbap-server")] Pbap(bt_classic_pbap::PbapConfig),
    #[cfg(feature = "map-server")] Map(bt_classic_map::MapConfig),
}

pub struct Media<'a> { /* A2DP ring, HFP 16-bit pair, HSP 8-bit pair */ }

impl<'a, const ...> ComposedStack<'a, ...> {
    pub fn new(config: Config, media: Media<'a>) -> Result<Self, Error>;
    pub fn register(&self, core: &mut impl HostOps) -> Result<(), Error>;
    pub fn listen(&mut self, now: Instant) -> Result<(), Error>;
    pub fn handle_event(&mut self, now: Instant, routed: RoutedEvent<'_>) -> Result<(), Error>;
    pub fn service(&mut self, now: Instant, core: &mut impl HostOps) -> Result<(), Error>;
    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), Error>;
    pub fn next_deadline(&self) -> Option<Instant>;
    pub fn disconnect_rfcomm(&mut self, now: Instant) -> Result<(), Error>;

    #[cfg(feature = "a2dp-source")]
    pub fn a2dp_source(&mut self) -> Option<&mut bt_classic_a2dp::DefaultSource<'a>>;
    #[cfg(feature = "a2dp-sink")]
    pub fn a2dp_sink(&mut self) -> Option<&mut bt_classic_a2dp::A2dpSink<'a>>;
    #[cfg(feature = "avrcp-target")]
    pub fn avrcp_target(&mut self) -> Option<&mut bt_classic_avrcp::DefaultAvrcpTarget>;
    #[cfg(feature = "avrcp-controller")]
    pub fn avrcp_controller(&mut self) -> Option<&mut bt_classic_avrcp::DefaultAvrcpController>;
    #[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
    pub fn hfp(&mut self) -> Option<&mut bt_classic_hfp::HfpCore<'a, AUDIO_SCO_PACKET, AUDIO_EVENTS>>;
    #[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
    pub fn hsp(&mut self) -> Option<&mut bt_classic_hsp::HspCore<'a, AUDIO_SCO_PACKET, AUDIO_EVENTS>>;
    #[cfg(feature = "spp")] pub fn spp(&mut self) -> Option<SppView<'_>>;
    #[cfg(feature = "pbap-server")]
    pub fn pbap(&mut self) -> Option<&mut bt_classic_pbap::DefaultPbapServer>;
    #[cfg(feature = "map-server")]
    pub fn map(&mut self) -> Option<&mut bt_classic_map::DefaultMapServer>;
    #[cfg(feature = "map-server")]
    pub fn map_notification(&mut self) -> Option<&mut bt_classic_map::DefaultMapNotificationServer>;
}
```

`register` registers PSM `0x0003` once through the shared session (with
auto-accept disabled), registers the AVDTP and AVCTP PSMs, and, when enabled,
the OBEX L2CAP PSMs. It assigns `RFCOMM_OWNER`, `A2DP_OWNER`, `AVRCP_OWNER`,
`AUDIO_OWNER`, `SPP_OWNER`, `OBEX_OWNER`, and, for MAP MNS,
`MAP_NOTIFICATION_OWNER`. `handle_event` forwards link and L2CAP events
to the session, drains `RfcommEvent`s, routes inbound DLCs by server channel and
later traffic by DLCI, and delivers the core event to each facade whose owner
matches. `service` polls every facade, applies actions with the right owner,
retries deferred operations, applies the shared session's actions, and drains
new RFCOMM events. `SppView` borrows the SPP core and the session together so
the application can call `send`, `accept`, `reject`, `connect`, `close`, and
`disconnect` without touching the multiplexer.

`listen` starts every passive role: the A2DP sink (when selected), the AVRCP
target (when selected), the HFP/HSP cores whose `Config::hfp`/`Config::hsp` is
set, SPP, and the OBEX servers. The A2DP source and AVRCP controller initiate
connections instead; call `connect` through their accessors.
`disconnect_rfcomm` tears down the one shared multiplexer and therefore affects
every RFCOMM profile (HFP/HSP SLCs and SPP), not just one; the independent A2DP
and AVRCP L2CAP channels stay open. The const parameters default to the profile
crates' capacities, so `ComposedStack<'a>` and `DefaultComposedStack<'a>` are
the common case and a constrained target can spell out smaller values.

Profile crates expose single-profile facades and session-less cores;
combinations of profiles that share one multiplexer live in `bt-classic-stack`.
The standalone `HfpAudioGateway`, `HspAudioGateway`, and `Spp` facades own a
session for one-profile applications, while `HfpCore`, `HspCore`, and `SppCore`
are the session-less forms the composed stack drives.

## Entry-point facade (`bt-classic`)

The facade contains no types of its own:

```rust
pub use bt_classic_core as core;                 // always
pub use bt_classic_a2dp as a2dp;                 // feature `a2dp`
pub use bt_classic_avrcp as avrcp;               // feature `avrcp`
pub use bt_classic_hfp as hfp;                   // feature `hfp`
pub use bt_classic_hsp as hsp;                   // feature `hsp`
pub use bt_classic_spp as spp;                   // feature `spp`
pub use bt_classic_pbap as pbap;                 // feature `pbap`
pub use bt_classic_map as map;                   // feature `map`
pub use bt_classic_hid as hid;                   // feature `hid`
pub use bt_classic_pan as pan;                   // feature `pan`
pub use bt_classic_stack as stack;               // feature `stack`

pub mod prelude {
    pub use crate::core::{/* common core types */};
}
```

`default = []`. Each profile feature enables its crate. `stack` only re-exports
the composed stack; the role each profile builds is selected with
`bt-classic-stack`'s role features, so a composed application depends on both
crates. `bt-classic-rfcomm` and the composed stack stay out of a HID- or
PAN-only build. See [`ENTRY_POINTS.md`](ENTRY_POINTS.md).

## Embassy adapter (`bt-classic-embassy`)

```rust
pub trait Application {
    type Host: HostAccess;
    fn handle_event(&mut self, now: Instant, event: Event<'_>);
    fn next_deadline(&self) -> Option<Instant>;
    fn handle_timeout(&mut self, now: Instant);
    fn service(&mut self, now: Instant, host: &mut Self::Host) -> Result<(), CoreError>;
    fn poll_host_action(&mut self) -> Option<HostAction>;
    fn handle_core_error(&mut self, error: CoreError);
    fn finished(&self) -> bool;
}

pub enum HostAction {
    Disconnect { handle: ConnHandle, reason: Status },
    AcceptPairing { addr: BdAddr },
    RejectPairing { addr: BdAddr, reason: Status },
}

pub struct Actions { /* private */ }
impl Actions {
    pub const fn new() -> Self;
    pub fn drive<F: bt_classic_core::ActionProfile>(&mut self, facade: &mut F, now: Instant, host: &mut DefaultHost) -> Result<(), CoreError>;
}
```

- `handle_event` cannot call the host because the event borrows it, so an
  application queues `HostAction` values (for example a pairing decision) and
  the runner applies them after `service`.
- `Actions` wraps `bt_classic_core::Driver`, so a profile wrapper no longer
  writes the poll/apply/retry loop by hand; `register`, `timeout`, and
  `next_deadline` cover the rest of the lifecycle.
- Core and `embassy-time` durations are converted with `core_duration` and
  `embassy_duration`, because the orphan rules prevent a `From` impl in this
  crate.
