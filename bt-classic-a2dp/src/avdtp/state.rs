//! AVDTP signaling and stream state machines.
//!
//! One [`Session`] owns the AVDTP state for one ACL link. It accepts both
//! inbound and outbound signaling channels and creates the media transport
//! channel after a stream is opened. The session never touches the transport:
//! it emits [`L2capAction`] values and consumes core
//! [`Event`](bt_classic_core::Event) values.

use bt_classic_core::{debug, info, warn};

use bt_classic_core::collections::{Deque, Vec};
use bt_classic_core::{
    ChannelId, ConnHandle, ConnectionResult, Duration, ErtmParams, Event as CoreEvent, Instant,
    L2capAction, L2capChannelParams, L2capEvent, L2capMode, LinkEvent, PsmPolicy,
    SecurityRequirements, SecurityState, Status,
};

use crate::avdtp::sep::{
    Capabilities, LocalSep, MAX_CAPABILITY_LEN, MAX_LOCAL_SEPS, MAX_REMOTE_SEPS, RemoteSep,
    StreamState,
};
use crate::avdtp::signal::{
    self, AVDTP_PSM, Body, Header, MAX_SIGNAL_MESSAGE, MAX_SIGNAL_PACKET, MediaType, MessageType,
    PacketType, ProtocolError, SepInfo, SepType, SignalId, category,
};
use crate::error::Error;

/// Maximum number of queued actions.
pub const MAX_ACTIONS: usize = 8;

/// Maximum number of queued application events.
pub const MAX_EVENTS: usize = 16;

/// Maximum number of signal messages waiting for the signaling channel.
const MAX_PENDING_SIGNALS: usize = 2;

/// Maximum number of pending outbound channel associations.
const MAX_PENDING_CHANNELS: usize = 4;

/// Maximum number of bytes buffered for media payload inspection.
const MAX_MEDIA_RX: usize = 128;

/// Scratch capacity for queued action payloads.
const ACTION_DATA_LEN: usize = MAX_SIGNAL_PACKET;

/// Session timing and stream configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SessionConfig {
    /// Security requirements for stream setup.
    pub security: SecurityRequirements,
    /// Local receive MTU advertised for the signaling channel.
    pub signaling_mtu: u16,
    /// Local receive MTU advertised for the media transport channel.
    pub media_mtu: u16,
    /// Optional flush timeout for the media transport channel.
    ///
    /// `None` by default: some peers reject the configuration option
    /// outright, and ERTM does not use it.
    pub media_flush_timeout: Option<u16>,
    /// Preferred L2CAP mode for the media transport channel.
    ///
    /// Basic mode interoperates with stacks that do not support Enhanced
    /// Retransmission and is the default, matching BlueZ and BTstack. Set this
    /// to [`L2capMode::EnhancedRetransmission`] to ask for ERTM with
    /// [`Self::media_ertm`]. The configuration procedure still follows a peer
    /// that requests another mode, and retreats to Basic when the peer rejects
    /// ERTM.
    pub media_mode: L2capMode,
    /// ERTM parameters, used when [`Self::media_mode`] is
    /// [`L2capMode::EnhancedRetransmission`].
    pub media_ertm: ErtmParams,
    /// Time to wait for a signaling response.
    pub response_timeout: Duration,
    /// Largest AVDTP signaling packet emitted before fragmentation.
    pub max_signal_packet: u16,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            security: SecurityRequirements::NONE,
            signaling_mtu: 672,
            media_mtu: 672,
            media_flush_timeout: None,
            media_mode: L2capMode::Basic,
            media_ertm: ErtmParams::new(),
            response_timeout: Duration::from_secs(30),
            max_signal_packet: 672,
        }
    }
}

impl SessionConfig {
    /// Returns the PSM policy for inbound AVDTP channels.
    ///
    /// The policy follows the session's security requirements, receive MTU,
    /// preferred media mode, ERTM parameters, and flush timeout. It accepts
    /// either L2CAP mode so a peer that requests Enhanced Retransmission is
    /// followed; the A2DP facades set the preferred mode with
    /// [`Self::media_mode`].
    #[must_use]
    pub const fn psm_policy(&self) -> PsmPolicy {
        let mtu = if self.media_mtu > self.signaling_mtu {
            self.media_mtu
        } else {
            self.signaling_mtu
        };
        let mut policy = PsmPolicy::manual(mtu).with_security(self.security);
        policy.mode = self.media_mode;
        policy.ertm = self.media_ertm;
        policy.flush_timeout = self.media_flush_timeout;
        policy
    }
}

/// Counters describing recoverable AVDTP protocol events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Counters {
    /// Malformed or truncated signaling packets.
    pub malformed_packets: u32,
    /// Responses with a transaction label that does not match the request.
    pub wrong_transaction_labels: u32,
    /// Commands whose signal identifier is not supported.
    pub unsupported_signals: u32,
    /// Signaling transactions that timed out.
    pub timeouts: u32,
    /// Inbound commands rejected by the state machine.
    pub rejected_commands: u32,
    /// Application events dropped because the queue was full.
    pub events_dropped: u32,
}

/// Application-visible AVDTP events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Event {
    /// The signaling channel completed configuration.
    SignalingConnected {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The signaling channel closed.
    SignalingClosed {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// One remote stream endpoint was discovered.
    EndpointDiscovered {
        /// Remote endpoint identifier.
        seid: u8,
        /// Media type.
        media_type: MediaType,
        /// Source or sink.
        tsep: SepType,
        /// Whether the peer reported the endpoint as in use.
        in_use: bool,
    },
    /// A Discover response was fully processed.
    DiscoveryComplete {
        /// Number of remote endpoints.
        count: u8,
    },
    /// Capabilities for a remote endpoint were cached.
    CapabilitiesReceived {
        /// Remote endpoint identifier.
        seid: u8,
    },
    /// A stream configuration was established or updated.
    Configured {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// A stream was opened.
    Opened {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// A stream started.
    Started {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// A stream was suspended.
    Suspended {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// A stream was closed.
    Closed {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// A stream was aborted.
    Aborted {
        /// Local endpoint identifier.
        local_seid: u8,
        /// Remote endpoint identifier.
        remote_seid: u8,
    },
    /// The media transport channel completed configuration.
    MediaConnected {
        /// Local channel identifier.
        cid: ChannelId,
    },
    /// The media transport channel closed.
    MediaClosed {
        /// Local channel identifier.
        cid: ChannelId,
        /// Closure reason.
        reason: Status,
    },
    /// A complete media SDU was received.
    MediaData {
        /// Local channel identifier.
        cid: ChannelId,
        /// Payload length.
        len: u16,
    },
    /// The peer reported its audio delay.
    DelayReported {
        /// Reported delay in tenths of a millisecond.
        delay: u16,
    },
    /// The link does not satisfy the configured security requirements.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// A signaling command was rejected by the peer.
    Rejected {
        /// Rejected signal.
        signal: SignalId,
        /// AVDTP error code.
        error: ProtocolError,
    },
    /// A signaling transaction timed out.
    Timeout {
        /// Signal that timed out.
        signal: SignalId,
    },
    /// A recoverable protocol error was observed.
    ProtocolError {
        /// Error detail.
        error: ProtocolError,
    },
    /// The ACL link was disconnected.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
}

/// A snapshot of the active stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamInfo<'a> {
    /// Local endpoint identifier.
    pub local_seid: u8,
    /// Remote endpoint identifier.
    pub remote_seid: u8,
    /// Current stream state.
    pub state: StreamState,
    /// Whether this side initiated the stream setup.
    pub initiator: bool,
    /// Media transport channel, once open.
    pub media_cid: Option<ChannelId>,
    /// Negotiated service capabilities.
    pub capabilities: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChannelRole {
    Signaling,
    Media,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingChannel {
    handle: ConnHandle,
    role: ChannelRole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingInbound {
    cid: ChannelId,
    role: ChannelRole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MediaState {
    None,
    Connecting,
    AwaitingInbound,
    Open,
}

#[derive(Clone, Copy)]
struct ActiveStream {
    local_seid: u8,
    remote_seid: u8,
    state: StreamState,
    initiator: bool,
    capabilities: Capabilities,
    media: MediaState,
    media_cid: Option<ChannelId>,
}

#[derive(Clone, Copy)]
enum TxContext {
    Discover,
    GetCapabilities {
        seid: u8,
    },
    GetAllCapabilities {
        seid: u8,
    },
    SetConfiguration {
        acp_seid: u8,
        int_seid: u8,
        capabilities: Capabilities,
    },
    GetConfiguration {
        seid: u8,
    },
    Reconfigure {
        seid: u8,
        capabilities: Capabilities,
    },
    Open {
        seid: u8,
    },
    Start {
        seid: u8,
    },
    Close {
        seid: u8,
    },
    Suspend {
        seid: u8,
    },
    DelayReporting,
}

#[derive(Clone, Copy)]
struct PendingTransaction {
    label: u8,
    signal: SignalId,
    deadline: Instant,
    context: TxContext,
}

#[derive(Clone, Copy)]
struct PendingSignal {
    label: u8,
    message_type: MessageType,
    signal: Option<SignalId>,
    body: [u8; MAX_SIGNAL_MESSAGE],
    body_len: usize,
    offset: usize,
    started: bool,
}

struct RxFragment {
    active: bool,
    transaction: u8,
    message_type: MessageType,
    signal: SignalId,
    /// Number of signal packets announced by the Start packet.
    packets: u8,
    /// Number of signal packets received so far.
    received: u8,
    data: Vec<u8, MAX_SIGNAL_MESSAGE>,
    deadline: Instant,
}

impl RxFragment {
    fn new() -> Self {
        Self {
            active: false,
            transaction: 0,
            message_type: MessageType::Command,
            signal: SignalId::Unknown(0),
            packets: 0,
            received: 0,
            data: Vec::new(),
            deadline: Instant::ZERO,
        }
    }

    fn reset(&mut self) {
        self.active = false;
        self.packets = 0;
        self.received = 0;
        self.data.clear();
    }
}

/// Returns the number of signal packets needed for a fragmented message.
fn fragmented_packet_count(body_len: usize, max: usize) -> Result<u8, Error> {
    let first = max.checked_sub(3).ok_or(Error::InvalidParameter)?;
    if body_len <= first {
        return Ok(1);
    }
    let per_packet = max - 1;
    let remaining = body_len - first;
    let packets = 1 + remaining.div_ceil(per_packet);
    u8::try_from(packets).map_err(|_| Error::InvalidParameter)
}

#[derive(Clone, Copy)]
enum ActionMeta {
    Connect {
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    },
    Accept {
        cid: ChannelId,
        params: L2capChannelParams,
    },
    Reject {
        cid: ChannelId,
        result: ConnectionResult,
    },
    Send {
        cid: ChannelId,
        offset: usize,
        len: usize,
    },
    Disconnect {
        cid: ChannelId,
    },
}

/// An AVDTP session for one ACL link.
///
/// # Channel association
///
/// AVDTP signaling and media transport share PSM `0x0019`. The first inbound
/// channel request on the link is accepted as the signaling channel; a later
/// request while a stream is Open is accepted as its media transport channel.
/// Outbound channels are associated with the role recorded when the
/// corresponding [`L2capAction::Connect`] was emitted. A channel that opens
/// without an expected role is disconnected, and the first SDU on a media
/// channel must carry RTP version 2. This rejects a signaling packet delivered
/// on the wrong channel while keeping the AVDTP layer codec-agnostic.
///
/// Only one outbound signaling transaction is outstanding at a time. Inbound
/// commands are answered independently.
pub struct Session {
    config: SessionConfig,
    now: Instant,
    handle: Option<ConnHandle>,
    local_seps: Vec<LocalSep, MAX_LOCAL_SEPS>,
    remote_seps: Vec<RemoteSep, MAX_REMOTE_SEPS>,
    signaling: Option<ChannelId>,
    signaling_connecting: bool,
    media: Option<ChannelId>,
    stream: Option<ActiveStream>,
    pending_outbound: Deque<PendingChannel, MAX_PENDING_CHANNELS>,
    pending_inbound: Vec<PendingInbound, MAX_PENDING_CHANNELS>,
    pending_transaction: Option<PendingTransaction>,
    rx_fragment: RxFragment,
    tx_queue: Deque<PendingSignal, MAX_PENDING_SIGNALS>,
    tx_in_flight: bool,
    actions: Deque<ActionMeta, MAX_ACTIONS>,
    action_data: [u8; ACTION_DATA_LEN],
    action_data_len: usize,
    pending_sends: usize,
    events: Deque<Event, MAX_EVENTS>,
    security: SecurityState,
    counters: Counters,
    next_label: u8,
    last_delay: u16,
    media_rx: [u8; MAX_MEDIA_RX],
    media_rx_len: usize,
    media_validated: bool,
}

impl Session {
    /// Creates a session.
    pub fn new(config: SessionConfig) -> Result<Self, Error> {
        if config.max_signal_packet < 4
            || usize::from(config.max_signal_packet) > MAX_SIGNAL_PACKET
            || config.signaling_mtu < 48
            || config.media_mtu < 48
            || config.response_timeout == Duration::ZERO
        {
            return Err(Error::InvalidParameter);
        }
        Ok(Self {
            config,
            now: Instant::ZERO,
            handle: None,
            local_seps: Vec::new(),
            remote_seps: Vec::new(),
            signaling: None,
            signaling_connecting: false,
            media: None,
            stream: None,
            pending_outbound: Deque::new(),
            pending_inbound: Vec::new(),
            pending_transaction: None,
            rx_fragment: RxFragment::new(),
            tx_queue: Deque::new(),
            tx_in_flight: false,
            actions: Deque::new(),
            action_data: [0; ACTION_DATA_LEN],
            action_data_len: 0,
            pending_sends: 0,
            events: Deque::new(),
            security: SecurityState::NONE,
            counters: Counters::default(),
            next_label: 0,
            last_delay: 0,
            media_rx: [0; MAX_MEDIA_RX],
            media_rx_len: 0,
            media_validated: false,
        })
    }

    /// Returns the session configuration.
    #[must_use]
    pub const fn config(&self) -> SessionConfig {
        self.config
    }

    /// Adds a local stream endpoint.
    pub fn add_local_sep(
        &mut self,
        seid: u8,
        tsep: SepType,
        media_type: MediaType,
        capabilities: &[u8],
    ) -> Result<(), Error> {
        if self.local_seps.iter().any(|sep| sep.seid == seid) {
            return Err(Error::InvalidParameter);
        }
        let sep = LocalSep::new(seid, tsep, media_type, capabilities)?;
        self.local_seps.push(sep).map_err(|_| Error::NoResources)
    }

    /// Returns the lowest unused local SEID, 1–62.
    pub fn allocate_seid(&self) -> Option<u8> {
        (1..=62u8).find(|seid| !self.local_seps.iter().any(|sep| sep.seid == *seid))
    }

    /// Adds an audio endpoint with the lowest unused SEID.
    pub fn add_audio_sep(&mut self, tsep: SepType, capabilities: &[u8]) -> Result<u8, Error> {
        let seid = self.allocate_seid().ok_or(Error::NoResources)?;
        self.add_local_sep(seid, tsep, MediaType::Audio, capabilities)?;
        Ok(seid)
    }

    /// Returns the local stream endpoints.
    #[must_use]
    pub fn local_seps(&self) -> &[LocalSep] {
        &self.local_seps
    }

    /// Returns the cached remote stream endpoints.
    #[must_use]
    pub fn remote_seps(&self) -> &[RemoteSep] {
        &self.remote_seps
    }

    /// Returns one cached remote endpoint.
    pub fn remote_sep(&self, seid: u8) -> Option<&RemoteSep> {
        self.remote_seps.iter().find(|sep| sep.seid == seid)
    }

    /// Returns the signaling channel, once configured.
    pub const fn signaling_cid(&self) -> Option<ChannelId> {
        self.signaling
    }

    /// Returns the media transport channel, once configured.
    pub const fn media_cid(&self) -> Option<ChannelId> {
        self.media
    }

    /// Returns a snapshot of the active stream.
    pub fn stream(&self) -> Option<StreamInfo<'_>> {
        self.stream.as_ref().map(|stream| StreamInfo {
            local_seid: stream.local_seid,
            remote_seid: stream.remote_seid,
            state: stream.state,
            initiator: stream.initiator,
            media_cid: stream.media_cid,
            capabilities: stream.capabilities.as_slice(),
        })
    }

    /// Returns the most recently reported peer delay.
    #[must_use]
    pub const fn last_delay(&self) -> u16 {
        self.last_delay
    }

    /// Returns the counters.
    #[must_use]
    pub const fn counters(&self) -> Counters {
        self.counters
    }

    /// Returns the payload of the most recent media SDU.
    #[must_use]
    pub fn media_rx(&self) -> &[u8] {
        &self.media_rx[..self.media_rx_len]
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = None;
        if let Some(transaction) = self.pending_transaction {
            deadline = Some(transaction.deadline);
        }
        if self.rx_fragment.active {
            deadline = Some(match deadline {
                Some(current) if Instant::reached(current, self.rx_fragment.deadline) => {
                    self.rx_fragment.deadline
                }
                Some(current) => current,
                None => self.rx_fragment.deadline,
            });
        }
        deadline
    }

    /// Expires due timers.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        if let Some(transaction) = self.pending_transaction {
            if Instant::reached(now, transaction.deadline) {
                self.pending_transaction = None;
                self.counters.timeouts = self.counters.timeouts.saturating_add(1);
                warn!(
                    "avdtp",
                    "transaction timeout",
                    u8("signal", transaction.signal.as_raw())
                );
                self.emit(Event::Timeout {
                    signal: transaction.signal,
                });
            }
        }
        if self.rx_fragment.active && Instant::reached(now, self.rx_fragment.deadline) {
            self.rx_fragment.reset();
            self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
            warn!(
                "avdtp",
                "fragment timeout",
                text("discarding partial signaling message")
            );
            self.emit(Event::ProtocolError {
                error: ProtocolError::BadLength,
            });
        }
    }

    /// Returns the next queued action.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        let action = self.actions.pop_front()?;
        if matches!(action, ActionMeta::Send { .. }) {
            self.pending_sends = self.pending_sends.saturating_sub(1);
        }
        Some(match action {
            ActionMeta::Connect {
                handle,
                psm,
                params,
            } => L2capAction::Connect {
                handle,
                psm,
                params,
            },
            ActionMeta::Accept { cid, params } => L2capAction::Accept { cid, params },
            ActionMeta::Reject { cid, result } => L2capAction::Reject { cid, result },
            ActionMeta::Send { cid, offset, len } => L2capAction::Send {
                cid,
                data: &self.action_data[offset..offset + len],
            },
            ActionMeta::Disconnect { cid } => L2capAction::Disconnect { cid },
        })
    }

    /// Returns the next queued event.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Opens the outbound AVDTP signaling channel.
    ///
    /// Returns `true` when this call queued an outbound connection, so this
    /// side is the initiator and must drive endpoint discovery. Returns `false`
    /// when the session is already attached to (or accepting) a peer-initiated
    /// signaling channel: the peer is the initiator and this side must wait
    /// for its commands. Some sinks, including the Bose QC35, open the
    /// signaling channel themselves.
    pub fn connect_signaling(&mut self, now: Instant, handle: ConnHandle) -> Result<bool, Error> {
        self.now = now;
        if let Some(current) = self.handle {
            if current != handle {
                return Err(Error::UnexpectedState);
            }
        }
        if self.signaling.is_some() {
            // A peer that opens the signaling channel first (some sinks do this
            // during SDP discovery) already attached the session: a later local
            // connect must not surface a spurious error.
            return Ok(false);
        }
        if self.signaling_connecting {
            // The peer's inbound signaling channel is accepted but has not
            // opened yet, so the session is already attaching to it.
            // `SignalingConnected` follows when it opens; a local connect
            // racing the peer's request must not surface a spurious error.
            if self
                .pending_inbound
                .iter()
                .any(|pending| pending.role == ChannelRole::Signaling)
            {
                return Ok(false);
            }
            return Err(Error::UnexpectedState);
        }
        if !self.security_ok() {
            warn!(
                "avdtp",
                "signaling connect blocked by security",
                u16("handle", handle.raw())
            );
            self.emit(Event::SecurityRequired {
                handle,
                requirements: self.config.security,
            });
            return Err(Error::InsufficientSecurity);
        }
        self.handle = Some(handle);
        self.signaling_connecting = true;
        self.pending_outbound
            .push_back(PendingChannel {
                handle,
                role: ChannelRole::Signaling,
            })
            .map_err(|_| Error::NoResources)?;
        self.queue_connect(handle, L2capChannelParams::basic(self.config.signaling_mtu))?;
        Ok(true)
    }

    /// Closes the signaling and media channels, if any.
    pub fn disconnect(&mut self) -> Result<(), Error> {
        if let Some(cid) = self.media.take() {
            self.queue_disconnect(cid)?;
        }
        if let Some(cid) = self.signaling.take() {
            self.queue_disconnect(cid)?;
        }
        self.signaling_connecting = false;
        self.stream = None;
        self.pending_transaction = None;
        self.pending_outbound.clear();
        self.pending_inbound.clear();
        self.rx_fragment.reset();
        self.tx_queue.clear();
        self.tx_in_flight = false;
        self.media_rx_len = 0;
        self.media_validated = false;
        for sep in &mut self.local_seps {
            sep.state = StreamState::Idle;
        }
        Ok(())
    }

    /// Discovers remote stream endpoints.
    pub fn discover(&mut self, now: Instant) -> Result<(), Error> {
        self.send_command(now, SignalId::Discover, TxContext::Discover, Body::Empty)
    }

    /// Requests the capabilities of a remote endpoint.
    pub fn get_capabilities(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.send_command(
            now,
            SignalId::GetCapabilities,
            TxContext::GetCapabilities { seid },
            Body::Seid(seid),
        )
    }

    /// Requests every capability of a remote endpoint.
    pub fn get_all_capabilities(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.send_command(
            now,
            SignalId::GetAllCapabilities,
            TxContext::GetAllCapabilities { seid },
            Body::Seid(seid),
        )
    }

    /// Configures `acp_seid` on the peer with the local `int_seid`.
    pub fn set_configuration(
        &mut self,
        now: Instant,
        acp_seid: u8,
        int_seid: u8,
        capabilities: &[u8],
    ) -> Result<(), Error> {
        let capabilities = Capabilities::new(capabilities)?;
        let Some(local) = self.local_seps.iter().find(|sep| sep.seid == int_seid) else {
            return Err(Error::NotFound);
        };
        if local.state != StreamState::Idle {
            return Err(Error::UnexpectedState);
        }
        let Some(remote) = self.remote_sep(acp_seid) else {
            return Err(Error::NotFound);
        };
        if remote.tsep != local.tsep.opposite() {
            return Err(Error::InvalidParameter);
        }
        self.send_command(
            now,
            SignalId::SetConfiguration,
            TxContext::SetConfiguration {
                acp_seid,
                int_seid,
                capabilities,
            },
            Body::Configuration {
                acp_seid,
                int_seid: Some(int_seid),
                capabilities: capabilities.as_slice(),
            },
        )
    }

    /// Reads the current configuration of a remote endpoint.
    pub fn get_configuration(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.send_command(
            now,
            SignalId::GetConfiguration,
            TxContext::GetConfiguration { seid },
            Body::Seid(seid),
        )
    }

    /// Reconfigures a remote endpoint in the Open state.
    pub fn reconfigure(
        &mut self,
        now: Instant,
        seid: u8,
        capabilities: &[u8],
    ) -> Result<(), Error> {
        let capabilities = Capabilities::new(capabilities)?;
        let Some(stream) = self.stream else {
            return Err(Error::UnexpectedState);
        };
        if stream.remote_seid != seid || stream.state != StreamState::Open {
            return Err(Error::UnexpectedState);
        }
        self.send_command(
            now,
            SignalId::Reconfigure,
            TxContext::Reconfigure { seid, capabilities },
            Body::Configuration {
                acp_seid: seid,
                int_seid: None,
                capabilities: capabilities.as_slice(),
            },
        )
    }

    /// Opens a configured stream.
    pub fn open(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.require_stream(seid, StreamState::Configured)?;
        self.send_command(
            now,
            SignalId::Open,
            TxContext::Open { seid },
            Body::Seid(seid),
        )
    }

    /// Starts an open stream.
    pub fn start(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.require_stream(seid, StreamState::Open)?;
        self.send_command(
            now,
            SignalId::Start,
            TxContext::Start { seid },
            Body::Seid(seid),
        )
    }

    /// Suspends a streaming stream.
    pub fn suspend(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.require_stream(seid, StreamState::Streaming)?;
        self.send_command(
            now,
            SignalId::Suspend,
            TxContext::Suspend { seid },
            Body::Seid(seid),
        )
    }

    /// Reports the sink latency to the peer, in tenths of a millisecond.
    ///
    /// The ACP SEID is the peer's stream endpoint. This succeeds only when the
    /// negotiated stream capabilities include Delay Reporting.
    pub fn report_delay(&mut self, now: Instant, delay: u16) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return Err(Error::UnexpectedState);
        };
        if !stream
            .capabilities
            .contains_category(category::DELAY_REPORTING)
        {
            return Err(Error::DelayNotNegotiated);
        }
        let acp_seid = stream.remote_seid;
        self.send_command(
            now,
            SignalId::DelayReporting,
            TxContext::DelayReporting,
            Body::Delay { acp_seid, delay },
        )
    }

    /// Closes a stream.
    pub fn close(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return Err(Error::UnexpectedState);
        };
        if stream.remote_seid != seid
            || !matches!(
                stream.state,
                StreamState::Configured | StreamState::Open | StreamState::Streaming
            )
        {
            return Err(Error::UnexpectedState);
        }
        self.send_command(
            now,
            SignalId::Close,
            TxContext::Close { seid },
            Body::Seid(seid),
        )
    }

    /// Aborts a stream. Abort has no response.
    pub fn abort(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return Err(Error::UnexpectedState);
        };
        if stream.remote_seid != seid {
            return Err(Error::UnexpectedState);
        }
        self.now = now;
        let mut body = [0u8; 1];
        let len = signal::encode_body(&mut body, Body::Seid(seid))?;
        let label = self.next_label();
        let send_result = self
            .enqueue_message(
                label,
                MessageType::Command,
                Some(SignalId::Abort),
                &body[..len],
            )
            .and_then(|()| self.schedule_tx());
        self.teardown_stream(true)?;
        send_result
    }

    /// Consumes one core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &CoreEvent<'_>) -> Result<(), Error> {
        self.now = now;
        if let Some(link) = event.link() {
            return match link {
                LinkEvent::SecurityState { handle, state } => {
                    if self.handle.is_none() {
                        self.handle = Some(handle);
                    }
                    self.security = state;
                    Ok(())
                }
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    self.emit(Event::SecurityRequired {
                        handle,
                        requirements,
                    });
                    Ok(())
                }
                LinkEvent::Disconnected { handle, reason } => {
                    if self.handle == Some(handle) || self.handle.is_none() {
                        self.reset_link();
                        self.handle = None;
                        self.emit(Event::Disconnected { handle, reason });
                    }
                    Ok(())
                }
                LinkEvent::Connected { .. } => Ok(()),
            };
        }
        let Some(l2cap) = event.l2cap() else {
            return Ok(());
        };
        match l2cap {
            L2capEvent::Request { handle, cid, psm } => {
                self.handle_channel_request(handle, cid, psm)
            }
            L2capEvent::Opened {
                handle,
                cid,
                psm,
                mtu,
                ..
            } => self.handle_channel_opened(handle, cid, psm, mtu),
            L2capEvent::Data { handle, cid, data } => self.handle_data(handle, cid, data),
            L2capEvent::Closed {
                handle,
                cid,
                reason,
            } => self.handle_channel_closed(handle, cid, reason),
            L2capEvent::TxReady { cid } => {
                if Some(cid) == self.signaling {
                    self.tx_in_flight = false;
                    self.schedule_tx()?;
                }
                Ok(())
            }
        }
    }

    fn security_ok(&self) -> bool {
        self.config.security.is_satisfied_by(self.security)
    }

    fn require_stream(&self, seid: u8, state: StreamState) -> Result<(), Error> {
        match self.stream {
            Some(stream) if stream.remote_seid == seid && stream.state == state => Ok(()),
            _ => Err(Error::UnexpectedState),
        }
    }

    fn next_label(&mut self) -> u8 {
        let label = self.next_label & 0x0f;
        self.next_label = (self.next_label + 1) & 0x0f;
        label
    }

    fn send_command(
        &mut self,
        now: Instant,
        signal: SignalId,
        context: TxContext,
        body: Body<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        if self.signaling.is_none() {
            return Err(Error::UnexpectedState);
        }
        if self.pending_transaction.is_some() {
            debug!(
                "avdtp",
                "command deferred",
                text("another signaling transaction is in flight")
            );
            return Err(Error::WouldBlock);
        }
        if !self.security_ok() {
            let handle = self.handle.ok_or(Error::UnexpectedState)?;
            warn!(
                "avdtp",
                "command blocked by security",
                u8("signal", signal.as_raw())
            );
            self.emit(Event::SecurityRequired {
                handle,
                requirements: self.config.security,
            });
            return Err(Error::InsufficientSecurity);
        }

        let mut buffer = [0u8; MAX_SIGNAL_MESSAGE];
        let len = signal::encode_body(&mut buffer, body)?;
        let label = self.next_label();
        self.enqueue_message(label, MessageType::Command, Some(signal), &buffer[..len])?;
        self.pending_transaction = Some(PendingTransaction {
            label,
            signal,
            deadline: now.wrapping_add(self.config.response_timeout),
            context,
        });
        self.schedule_tx()
    }

    fn enqueue_message(
        &mut self,
        label: u8,
        message_type: MessageType,
        signal: Option<SignalId>,
        body: &[u8],
    ) -> Result<(), Error> {
        if body.len() > MAX_SIGNAL_MESSAGE || self.tx_queue.is_full() {
            return Err(Error::WouldBlock);
        }
        let mut message = PendingSignal {
            label,
            message_type,
            signal,
            body: [0; MAX_SIGNAL_MESSAGE],
            body_len: body.len(),
            offset: 0,
            started: false,
        };
        message.body[..body.len()].copy_from_slice(body);
        self.tx_queue
            .push_back(message)
            .map_err(|_| Error::WouldBlock)
    }

    fn schedule_tx(&mut self) -> Result<(), Error> {
        if self.tx_in_flight {
            return Ok(());
        }
        let Some(cid) = self.signaling else {
            return Ok(());
        };
        let Some(message) = self.tx_queue.front_mut() else {
            return Ok(());
        };
        let max =
            usize::from(self.config.max_signal_packet).min(usize::from(self.config.signaling_mtu));
        let mut packet = [0u8; MAX_SIGNAL_PACKET];
        let remaining = message.body_len - message.offset;

        let (len, new_offset, new_started, finish) = if !message.started {
            if message.message_type == MessageType::GeneralReject || remaining + 2 <= max {
                let header = Header {
                    transaction: message.label,
                    packet_type: PacketType::Single,
                    message_type: message.message_type,
                };
                let len = signal::encode_single(
                    &mut packet,
                    header,
                    message.signal,
                    &message.body[message.offset..message.body_len],
                )?;
                (len, message.body_len, true, true)
            } else {
                let signal = message.signal.ok_or(Error::InvalidParameter)?;
                let header = Header {
                    transaction: message.label,
                    packet_type: PacketType::Start,
                    message_type: message.message_type,
                };
                let chunk = max - 3;
                let end = message.offset + chunk;
                let packets = fragmented_packet_count(message.body_len, max)?;
                let len = signal::encode_start(
                    &mut packet,
                    header,
                    signal,
                    packets,
                    &message.body[message.offset..end],
                )?;
                (len, end, true, false)
            }
        } else if remaining < max {
            let header = Header {
                transaction: message.label,
                packet_type: PacketType::End,
                message_type: message.message_type,
            };
            let len = signal::encode_end(
                &mut packet,
                header,
                &message.body[message.offset..message.body_len],
            )?;
            (len, message.body_len, true, true)
        } else {
            let header = Header {
                transaction: message.label,
                packet_type: PacketType::Continue,
                message_type: message.message_type,
            };
            let chunk = max - 1;
            let end = message.offset + chunk;
            let len =
                signal::encode_continue(&mut packet, header, &message.body[message.offset..end])?;
            (len, end, true, false)
        };

        self.queue_send(cid, &packet[..len])?;
        if let Some(message) = self.tx_queue.front_mut() {
            message.offset = new_offset;
            message.started = new_started;
        }
        if finish {
            self.tx_queue.pop_front();
        }
        self.tx_in_flight = true;
        Ok(())
    }

    fn handle_channel_request(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    ) -> Result<(), Error> {
        if psm != AVDTP_PSM {
            // Another profile owns this PSM; its facade decides.
            return Ok(());
        }
        if let Some(current) = self.handle {
            if current != handle {
                return self.queue_reject(cid, ConnectionResult::NoResourcesAvailable);
            }
        } else {
            self.handle = Some(handle);
        }
        if !self.security_ok() {
            warn!(
                "avdtp",
                "channel rejected",
                text("security requirements not met")
            );
            self.emit(Event::SecurityRequired {
                handle,
                requirements: self.config.security,
            });
            return self.queue_reject(cid, ConnectionResult::SecurityBlock);
        }

        let role = if self.signaling.is_none() && !self.signaling_connecting {
            ChannelRole::Signaling
        } else if self.media.is_none()
            && self
                .stream
                .map(|stream| matches!(stream.state, StreamState::Open | StreamState::Streaming))
                .unwrap_or(false)
            && !matches!(
                self.stream.map(|stream| stream.media),
                Some(MediaState::Open)
            )
        {
            ChannelRole::Media
        } else {
            warn!(
                "avdtp",
                "channel rejected",
                text("no free signaling or media role")
            );
            return self.queue_reject(cid, ConnectionResult::NoResourcesAvailable);
        };

        debug!("avdtp", "channel accepted", |line| {
            line.text(if role == ChannelRole::Signaling {
                "signaling"
            } else {
                "media"
            });
        });

        match role {
            ChannelRole::Signaling => {
                self.signaling_connecting = true;
                self.pending_inbound
                    .push(PendingInbound { cid, role })
                    .map_err(|_| Error::NoResources)?;
                self.queue_accept(cid, L2capChannelParams::basic(self.config.signaling_mtu))
            }
            ChannelRole::Media => {
                self.pending_inbound
                    .push(PendingInbound { cid, role })
                    .map_err(|_| Error::NoResources)?;
                self.queue_accept(cid, self.media_params())
            }
        }
    }

    fn handle_channel_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        _mtu: u16,
    ) -> Result<(), Error> {
        if psm != AVDTP_PSM {
            // Another profile owns this PSM; do not tear it down.
            return Ok(());
        }
        if self.handle.is_none() {
            self.handle = Some(handle);
        }
        if self.handle != Some(handle) {
            return self.queue_disconnect(cid);
        }

        let role = if let Some(index) = self
            .pending_inbound
            .iter()
            .position(|pending| pending.cid == cid)
        {
            Some(self.pending_inbound.swap_remove(index).role)
        } else if let Some(index) = self
            .pending_outbound
            .iter()
            .position(|pending| pending.handle == handle)
        {
            Some(
                self.pending_outbound
                    .swap_remove_back(index)
                    .expect("pending outbound index is valid")
                    .role,
            )
        } else {
            None
        };

        match role {
            Some(ChannelRole::Signaling) => {
                if self.signaling.is_some() {
                    return self.queue_disconnect(cid);
                }
                self.signaling_connecting = false;
                self.signaling = Some(cid);
                self.emit(Event::SignalingConnected { handle });
                Ok(())
            }
            Some(ChannelRole::Media) => {
                if self.stream.is_none() || self.media.is_some() {
                    return self.queue_disconnect(cid);
                }
                self.media = Some(cid);
                self.media_validated = false;
                self.media_rx_len = 0;
                if let Some(stream) = self.stream.as_mut() {
                    stream.media = MediaState::Open;
                    stream.media_cid = Some(cid);
                }
                self.emit(Event::MediaConnected { cid });
                Ok(())
            }
            None => self.queue_disconnect(cid),
        }
    }

    fn handle_data(
        &mut self,
        _handle: ConnHandle,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<(), Error> {
        if Some(cid) == self.signaling {
            self.handle_signaling_data(data)
        } else if Some(cid) == self.media {
            if !self.validate_media(data)? {
                return Ok(());
            }
            let len = data.len().min(MAX_MEDIA_RX);
            self.media_rx[..len].copy_from_slice(&data[..len]);
            self.media_rx_len = len;
            self.emit(Event::MediaData {
                cid,
                len: len as u16,
            });
            Ok(())
        } else {
            // Data for a channel this profile does not own.
            Ok(())
        }
    }

    /// Validates a media PDU for a facade that consumes the payload itself.
    ///
    /// The `A2dpSink` facade decodes the borrowed input directly, so it does not
    /// need [`Self::media_rx`] to retain a copy. This performs the same
    /// first-packet RTP check and teardown as [`Self::handle_data`] without
    /// buffering.
    pub(crate) fn validate_media_data(
        &mut self,
        now: Instant,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<(), Error> {
        self.now = now;
        if Some(cid) != self.media {
            return Ok(());
        }
        self.validate_media(data)?;
        Ok(())
    }

    /// Checks that the first media PDU is RTP.
    ///
    /// Returns `false` when the stream was torn down because the channel does
    /// not carry RTP; the caller must not surface the payload in that case.
    fn validate_media(&mut self, data: &[u8]) -> Result<bool, Error> {
        if self.media_validated {
            return Ok(true);
        }
        // A2DP media is RTP; the version field distinguishes it from an
        // AVDTP signaling packet that arrived on the wrong channel.
        if data.is_empty() || data[0] >> 6 != 2 {
            self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
            warn!(
                "avdtp",
                "media rejected",
                text("not RTP; tearing down stream")
            );
            self.emit(Event::ProtocolError {
                error: ProtocolError::BadHeaderFormat,
            });
            self.media_validated = false;
            self.teardown_stream(true)?;
            return Ok(false);
        }
        self.media_validated = true;
        Ok(true)
    }

    fn handle_signaling_data(&mut self, data: &[u8]) -> Result<(), Error> {
        let packet = match signal::decode(data) {
            Ok(packet) => packet,
            Err(error) => {
                self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
                self.emit(Event::ProtocolError { error });
                let label = data.first().map_or(0, |octet| octet >> 4);
                self.send_general_reject(label, ProtocolError::BadHeaderFormat)?;
                return Ok(());
            }
        };

        match packet.packet_type {
            PacketType::Single => self.process_message(
                packet.transaction,
                packet.message_type,
                packet.signal,
                packet.data,
            ),
            PacketType::Start => {
                let Some(signal) = packet.signal else {
                    return self.protocol_failure(ProtocolError::BadHeaderFormat);
                };
                let Some(packets) = packet.num_packets else {
                    return self.protocol_failure(ProtocolError::BadHeaderFormat);
                };
                self.rx_fragment.reset();
                self.rx_fragment.active = true;
                self.rx_fragment.transaction = packet.transaction;
                self.rx_fragment.message_type = packet.message_type;
                self.rx_fragment.signal = signal;
                self.rx_fragment.packets = packets;
                self.rx_fragment.received = 1;
                self.rx_fragment.deadline = self.now.wrapping_add(self.config.response_timeout);
                if self
                    .rx_fragment
                    .data
                    .extend_from_slice(packet.data)
                    .is_err()
                {
                    self.rx_fragment.reset();
                    return self.protocol_failure(ProtocolError::BadLength);
                }
                Ok(())
            }
            PacketType::Continue | PacketType::End => {
                if !self.rx_fragment.active
                    || self.rx_fragment.transaction != packet.transaction
                    || self.rx_fragment.message_type != packet.message_type
                    || self.rx_fragment.received >= self.rx_fragment.packets
                {
                    self.rx_fragment.reset();
                    return self.protocol_failure(ProtocolError::BadLength);
                }
                self.rx_fragment.received = self.rx_fragment.received.saturating_add(1);
                if self
                    .rx_fragment
                    .data
                    .extend_from_slice(packet.data)
                    .is_err()
                {
                    self.rx_fragment.reset();
                    return self.protocol_failure(ProtocolError::BadLength);
                }
                if packet.packet_type == PacketType::End {
                    if self.rx_fragment.received != self.rx_fragment.packets {
                        self.rx_fragment.reset();
                        return self.protocol_failure(ProtocolError::BadLength);
                    }
                    let mut buffer = [0u8; MAX_SIGNAL_MESSAGE];
                    let len = self.rx_fragment.data.len();
                    buffer[..len].copy_from_slice(&self.rx_fragment.data);
                    let transaction = self.rx_fragment.transaction;
                    let message_type = self.rx_fragment.message_type;
                    let signal = self.rx_fragment.signal;
                    self.rx_fragment.reset();
                    self.process_message(transaction, message_type, Some(signal), &buffer[..len])?;
                }
                Ok(())
            }
        }
    }

    fn protocol_failure(&mut self, error: ProtocolError) -> Result<(), Error> {
        self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
        self.emit(Event::ProtocolError { error });
        Ok(())
    }

    fn process_message(
        &mut self,
        transaction: u8,
        message_type: MessageType,
        signal: Option<SignalId>,
        data: &[u8],
    ) -> Result<(), Error> {
        match message_type {
            MessageType::Command => {
                let signal = signal.unwrap_or(SignalId::Unknown(0));
                self.handle_command(transaction, signal, data)
            }
            MessageType::GeneralReject => self.handle_rejection(transaction, None, data),
            MessageType::Accept | MessageType::Reject => {
                let Some(signal) = signal else {
                    return self.protocol_failure(ProtocolError::BadHeaderFormat);
                };
                self.handle_response(transaction, message_type, signal, data)
            }
        }
    }

    fn handle_command(
        &mut self,
        transaction: u8,
        signal: SignalId,
        data: &[u8],
    ) -> Result<(), Error> {
        if !signal.is_known() {
            self.counters.unsupported_signals = self.counters.unsupported_signals.saturating_add(1);
            warn!("avdtp", "unsupported signal", u8("signal", signal.as_raw()));
            return self.send_general_reject(transaction, ProtocolError::NotSupportedCommand);
        }

        let body = match signal::decode_body(signal, MessageType::Command, data) {
            Ok(body) => body,
            Err(error) => {
                self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
                self.counters.rejected_commands = self.counters.rejected_commands.saturating_add(1);
                return self.send_reject(transaction, signal, error);
            }
        };

        if matches!(
            signal,
            SignalId::SetConfiguration
                | SignalId::GetConfiguration
                | SignalId::Reconfigure
                | SignalId::Open
                | SignalId::Start
                | SignalId::Close
                | SignalId::Suspend
                | SignalId::DelayReporting
        ) && !self.security_ok()
        {
            warn!(
                "avdtp",
                "command blocked by security",
                u8("signal", signal.as_raw())
            );
            if let Some(handle) = self.handle {
                self.emit(Event::SecurityRequired {
                    handle,
                    requirements: self.config.security,
                });
            }
            return self.send_reject(transaction, signal, ProtocolError::BadState);
        }

        match (signal, body) {
            (SignalId::Discover, Body::Empty) => self.handle_discover(transaction),
            (SignalId::GetCapabilities | SignalId::GetAllCapabilities, Body::Seid(seid)) => {
                self.handle_get_capabilities(transaction, signal, seid)
            }
            (
                SignalId::SetConfiguration,
                Body::Configuration {
                    acp_seid,
                    int_seid: Some(int_seid),
                    capabilities,
                },
            ) => self.handle_set_configuration(transaction, acp_seid, int_seid, capabilities),
            (SignalId::GetConfiguration, Body::Seid(seid)) => {
                self.handle_get_configuration(transaction, seid)
            }
            (
                SignalId::Reconfigure,
                Body::Configuration {
                    acp_seid,
                    int_seid: None,
                    capabilities,
                },
            ) => self.handle_reconfigure(transaction, acp_seid, capabilities),
            (SignalId::Open, Body::Seid(seid)) => self.handle_open(transaction, seid),
            (SignalId::Start, Body::Seid(seid)) => self.handle_start(transaction, seid),
            (SignalId::Suspend, Body::Seid(seid)) => self.handle_suspend(transaction, seid),
            (SignalId::Close, Body::Seid(seid)) => self.handle_close(transaction, seid),
            (SignalId::Abort, Body::Seid(seid)) => self.handle_abort(seid),
            (SignalId::SecurityControl, Body::Security { .. }) => {
                self.counters.unsupported_signals =
                    self.counters.unsupported_signals.saturating_add(1);
                self.send_reject(transaction, signal, ProtocolError::NotSupportedCommand)
            }
            (SignalId::DelayReporting, Body::Delay { acp_seid, delay }) => {
                self.handle_delay_reporting(transaction, acp_seid, delay)
            }
            _ => self.send_reject(transaction, signal, ProtocolError::BadLength),
        }
    }

    fn handle_discover(&mut self, transaction: u8) -> Result<(), Error> {
        let mut buffer = [0u8; MAX_LOCAL_SEPS * signal::SEP_INFO_LEN];
        let mut len = 0;
        for sep in &self.local_seps {
            let encoded = sep.info().encode();
            buffer[len..len + signal::SEP_INFO_LEN].copy_from_slice(&encoded);
            len += signal::SEP_INFO_LEN;
        }
        self.send_accept(
            transaction,
            SignalId::Discover,
            Body::Discover(&buffer[..len]),
        )
    }

    fn handle_get_capabilities(
        &mut self,
        transaction: u8,
        signal: SignalId,
        seid: u8,
    ) -> Result<(), Error> {
        let mut buffer = [0u8; MAX_CAPABILITY_LEN];
        let len = match self.local_seps.iter().find(|sep| sep.seid == seid) {
            Some(sep) => {
                let capabilities = sep.capabilities();
                let len = capabilities.len().min(MAX_CAPABILITY_LEN);
                buffer[..len].copy_from_slice(&capabilities[..len]);
                len
            }
            None => {
                return self.send_reject(transaction, signal, ProtocolError::BadAcpSeid);
            }
        };
        self.send_accept(transaction, signal, Body::Capabilities(&buffer[..len]))
    }

    fn handle_set_configuration(
        &mut self,
        transaction: u8,
        acp_seid: u8,
        int_seid: u8,
        capabilities: &[u8],
    ) -> Result<(), Error> {
        let Some(local) = self.local_seps.iter().find(|sep| sep.seid == acp_seid) else {
            return self.send_reject(
                transaction,
                SignalId::SetConfiguration,
                ProtocolError::BadAcpSeid,
            );
        };
        if local.state != StreamState::Idle
            || self.stream.is_some()
            || matches!(
                self.pending_transaction
                    .map(|transaction| transaction.context),
                Some(TxContext::SetConfiguration { .. })
            )
        {
            return self.send_reject(
                transaction,
                SignalId::SetConfiguration,
                ProtocolError::SepInUse,
            );
        }
        if local.media_type != MediaType::Audio {
            return self.send_reject(
                transaction,
                SignalId::SetConfiguration,
                ProtocolError::BadServiceCategory,
            );
        }
        let capabilities = match Capabilities::new(capabilities) {
            Ok(capabilities) => capabilities,
            Err(error) => {
                return self.send_reject(transaction, SignalId::SetConfiguration, error);
            }
        };
        if !capabilities.contains_category(category::MEDIA_TRANSPORT) {
            return self.send_reject(
                transaction,
                SignalId::SetConfiguration,
                ProtocolError::BadPayloadFormat,
            );
        }
        let tsep = local.tsep;
        let media_type = local.media_type;

        if self.remote_sep(int_seid).is_none() {
            let remote = RemoteSep::inferred(int_seid, tsep.opposite(), media_type)?;
            self.remote_seps
                .push(remote)
                .map_err(|_| Error::NoResources)?;
        } else if self.remote_sep(int_seid).map(|sep| sep.tsep) != Some(tsep.opposite()) {
            return self.send_reject(
                transaction,
                SignalId::SetConfiguration,
                ProtocolError::BadAcpSeid,
            );
        }

        self.stream = Some(ActiveStream {
            local_seid: acp_seid,
            remote_seid: int_seid,
            state: StreamState::Configured,
            initiator: false,
            capabilities,
            media: MediaState::None,
            media_cid: None,
        });
        if let Some(local) = self.local_seps.iter_mut().find(|sep| sep.seid == acp_seid) {
            local.state = StreamState::Configured;
        }
        self.send_accept(transaction, SignalId::SetConfiguration, Body::Empty)?;
        info!(
            "avdtp",
            "stream configured",
            u8("local_seid", acp_seid),
            u8("remote_seid", int_seid)
        );
        self.emit(Event::Configured {
            local_seid: acp_seid,
            remote_seid: int_seid,
        });
        Ok(())
    }

    fn handle_get_configuration(&mut self, transaction: u8, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(
                transaction,
                SignalId::GetConfiguration,
                ProtocolError::BadState,
            );
        };
        if stream.local_seid != seid
            || !matches!(
                stream.state,
                StreamState::Configured | StreamState::Open | StreamState::Streaming
            )
        {
            return self.send_reject(
                transaction,
                SignalId::GetConfiguration,
                ProtocolError::BadState,
            );
        }
        let mut buffer = [0u8; MAX_CAPABILITY_LEN];
        let len = stream.capabilities.write_to(&mut buffer);
        self.send_accept(
            transaction,
            SignalId::GetConfiguration,
            Body::Capabilities(&buffer[..len]),
        )
    }

    fn handle_reconfigure(
        &mut self,
        transaction: u8,
        seid: u8,
        capabilities: &[u8],
    ) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(transaction, SignalId::Reconfigure, ProtocolError::BadState);
        };
        if stream.local_seid != seid || stream.state != StreamState::Open {
            return self.send_reject(transaction, SignalId::Reconfigure, ProtocolError::BadState);
        }
        let capabilities = match Capabilities::new(capabilities) {
            Ok(capabilities) => capabilities,
            Err(error) => {
                return self.send_reject(transaction, SignalId::Reconfigure, error);
            }
        };
        if !capabilities.contains_category(category::MEDIA_CODEC)
            && !capabilities.contains_category(category::CONTENT_PROTECTION)
        {
            return self.send_reject(
                transaction,
                SignalId::Reconfigure,
                ProtocolError::BadPayloadFormat,
            );
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        if let Some(stream) = self.stream.as_mut() {
            stream.capabilities = capabilities;
        }
        self.send_accept(transaction, SignalId::Reconfigure, Body::Empty)?;
        debug!(
            "avdtp",
            "stream reconfigured",
            u8("local_seid", local_seid),
            u8("remote_seid", remote_seid)
        );
        self.emit(Event::Configured {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    fn handle_open(&mut self, transaction: u8, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(transaction, SignalId::Open, ProtocolError::BadState);
        };
        if stream.local_seid != seid || stream.state != StreamState::Configured {
            return self.send_reject(transaction, SignalId::Open, ProtocolError::BadState);
        }
        let (local_seid, remote_seid, initiator) =
            (stream.local_seid, stream.remote_seid, stream.initiator);
        if let Some(stream) = self.stream.as_mut() {
            stream.state = StreamState::Open;
        }
        if let Some(local) = self
            .local_seps
            .iter_mut()
            .find(|sep| sep.seid == local_seid)
        {
            local.state = StreamState::Open;
        }
        self.send_accept(transaction, SignalId::Open, Body::Empty)?;
        info!(
            "avdtp",
            "stream open",
            u8("local_seid", local_seid),
            u8("remote_seid", remote_seid)
        );
        self.emit(Event::Opened {
            local_seid,
            remote_seid,
        });
        if initiator {
            self.open_media_outbound()
        } else {
            if let Some(stream) = self.stream.as_mut() {
                stream.media = MediaState::AwaitingInbound;
            }
            Ok(())
        }
    }

    fn handle_start(&mut self, transaction: u8, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(transaction, SignalId::Start, ProtocolError::BadState);
        };
        if stream.local_seid != seid || stream.state != StreamState::Open {
            return self.send_reject(transaction, SignalId::Start, ProtocolError::BadState);
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        if let Some(stream) = self.stream.as_mut() {
            stream.state = StreamState::Streaming;
        }
        if let Some(local) = self
            .local_seps
            .iter_mut()
            .find(|sep| sep.seid == local_seid)
        {
            local.state = StreamState::Streaming;
        }
        self.send_accept(transaction, SignalId::Start, Body::Empty)?;
        info!(
            "avdtp",
            "stream started",
            u8("local_seid", local_seid),
            u8("remote_seid", remote_seid)
        );
        self.emit(Event::Started {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    fn handle_suspend(&mut self, transaction: u8, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(transaction, SignalId::Suspend, ProtocolError::BadState);
        };
        if stream.local_seid != seid || stream.state != StreamState::Streaming {
            return self.send_reject(transaction, SignalId::Suspend, ProtocolError::BadState);
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        if let Some(stream) = self.stream.as_mut() {
            stream.state = StreamState::Open;
        }
        if let Some(local) = self
            .local_seps
            .iter_mut()
            .find(|sep| sep.seid == local_seid)
        {
            local.state = StreamState::Open;
        }
        self.send_accept(transaction, SignalId::Suspend, Body::Empty)?;
        info!(
            "avdtp",
            "stream suspended",
            u8("local_seid", local_seid),
            u8("remote_seid", remote_seid)
        );
        self.emit(Event::Suspended {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    fn handle_close(&mut self, transaction: u8, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(transaction, SignalId::Close, ProtocolError::BadState);
        };
        if stream.local_seid != seid
            || !matches!(
                stream.state,
                StreamState::Configured | StreamState::Open | StreamState::Streaming
            )
        {
            return self.send_reject(transaction, SignalId::Close, ProtocolError::BadState);
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        self.send_accept(transaction, SignalId::Close, Body::Empty)?;
        // The peer that sent Close owns the transport-channel teardown; closing
        // it here would race with the peer's L2CAP Disconnection Request.
        self.teardown_stream(false)?;
        info!(
            "avdtp",
            "stream closed by peer",
            u8("local_seid", local_seid),
            u8("remote_seid", remote_seid)
        );
        self.emit(Event::Closed {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    fn handle_abort(&mut self, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return Ok(());
        };
        if stream.local_seid != seid {
            return Ok(());
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        self.teardown_stream(true)?;
        warn!(
            "avdtp",
            "stream aborted",
            u8("local_seid", local_seid),
            u8("remote_seid", remote_seid)
        );
        self.emit(Event::Aborted {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    fn handle_delay_reporting(
        &mut self,
        transaction: u8,
        seid: u8,
        delay: u16,
    ) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(
                transaction,
                SignalId::DelayReporting,
                ProtocolError::BadAcpSeid,
            );
        };
        if stream.local_seid != seid {
            return self.send_reject(
                transaction,
                SignalId::DelayReporting,
                ProtocolError::BadAcpSeid,
            );
        }
        self.last_delay = delay;
        self.send_accept(transaction, SignalId::DelayReporting, Body::Empty)?;
        self.emit(Event::DelayReported { delay });
        Ok(())
    }

    fn handle_response(
        &mut self,
        transaction: u8,
        message_type: MessageType,
        signal: SignalId,
        data: &[u8],
    ) -> Result<(), Error> {
        let Some(pending) = self.pending_transaction else {
            self.emit(Event::ProtocolError {
                error: ProtocolError::BadState,
            });
            return Ok(());
        };
        if pending.label != transaction {
            self.counters.wrong_transaction_labels =
                self.counters.wrong_transaction_labels.saturating_add(1);
            warn!(
                "avdtp",
                "response rejected",
                text("wrong transaction label")
            );
            self.emit(Event::ProtocolError {
                error: ProtocolError::BadHeaderFormat,
            });
            return Ok(());
        }
        if pending.signal != signal {
            warn!(
                "avdtp",
                "response rejected",
                text("response does not match the outstanding command")
            );
            self.emit(Event::ProtocolError {
                error: ProtocolError::BadHeaderFormat,
            });
            return Ok(());
        }
        self.pending_transaction = None;

        if message_type == MessageType::Reject {
            let error = match signal::decode_body(signal, message_type, data) {
                Ok(Body::Error(raw)) => ProtocolError::from_raw(raw),
                _ => ProtocolError::BadLength,
            };
            warn!(
                "avdtp",
                "command rejected by peer",
                u8("signal", signal.as_raw()),
                u8("error", error.as_raw())
            );
            self.emit(Event::Rejected { signal, error });
            return Ok(());
        }

        let body = match signal::decode_body(signal, message_type, data) {
            Ok(body) => body,
            Err(error) => {
                self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
                self.emit(Event::ProtocolError { error });
                return Ok(());
            }
        };

        match (pending.context, body) {
            (TxContext::Discover, Body::Discover(bytes)) => self.handle_discover_response(bytes),
            (
                TxContext::GetCapabilities { seid } | TxContext::GetAllCapabilities { seid },
                Body::Capabilities(bytes),
            ) => self.handle_capabilities_response(seid, bytes),
            (
                TxContext::SetConfiguration {
                    acp_seid,
                    int_seid,
                    capabilities,
                },
                Body::Empty,
            ) => {
                self.stream = Some(ActiveStream {
                    local_seid: int_seid,
                    remote_seid: acp_seid,
                    state: StreamState::Configured,
                    initiator: true,
                    capabilities,
                    media: MediaState::None,
                    media_cid: None,
                });
                if let Some(local) = self.local_seps.iter_mut().find(|sep| sep.seid == int_seid) {
                    local.state = StreamState::Configured;
                }
                self.emit(Event::Configured {
                    local_seid: int_seid,
                    remote_seid: acp_seid,
                });
                Ok(())
            }
            (TxContext::GetConfiguration { seid }, Body::Capabilities(capabilities)) => {
                self.handle_capabilities_response(seid, capabilities)
            }
            (TxContext::Reconfigure { seid, capabilities }, Body::Empty) => {
                let Some(stream) = self.stream else {
                    return self.protocol_failure(ProtocolError::BadState);
                };
                if stream.remote_seid != seid {
                    return self.protocol_failure(ProtocolError::BadAcpSeid);
                }
                if let Some(stream) = self.stream.as_mut() {
                    stream.capabilities = capabilities;
                }
                self.emit(Event::Configured {
                    local_seid: stream.local_seid,
                    remote_seid: stream.remote_seid,
                });
                Ok(())
            }
            (TxContext::Open { seid }, Body::Empty) => self.handle_open_response(seid),
            (TxContext::Start { seid }, Body::Empty) => self.handle_start_response(seid),
            (TxContext::Close { seid }, Body::Empty) => self.handle_close_response(seid),
            (TxContext::Suspend { seid }, Body::Empty) => self.handle_suspend_response(seid),
            (TxContext::DelayReporting, Body::Empty) => Ok(()),
            (_, _) => self.protocol_failure(ProtocolError::BadLength),
        }
    }

    fn handle_rejection(
        &mut self,
        transaction: u8,
        signal: Option<SignalId>,
        data: &[u8],
    ) -> Result<(), Error> {
        let Some(pending) = self.pending_transaction else {
            return Ok(());
        };
        if pending.label != transaction {
            self.counters.wrong_transaction_labels =
                self.counters.wrong_transaction_labels.saturating_add(1);
            self.emit(Event::ProtocolError {
                error: ProtocolError::BadHeaderFormat,
            });
            return Ok(());
        }
        self.pending_transaction = None;
        let error = if data.len() == 1 {
            ProtocolError::from_raw(data[0])
        } else {
            ProtocolError::BadLength
        };
        warn!(
            "avdtp",
            "general reject received",
            u8("error", error.as_raw())
        );
        self.emit(Event::Rejected {
            signal: signal.unwrap_or(pending.signal),
            error,
        });
        Ok(())
    }

    fn handle_discover_response(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if !bytes.len().is_multiple_of(signal::SEP_INFO_LEN) {
            return self.protocol_failure(ProtocolError::BadLength);
        }
        self.remote_seps.clear();
        for chunk in bytes.chunks_exact(signal::SEP_INFO_LEN) {
            let info = match SepInfo::decode(chunk) {
                Ok(info) => info,
                Err(error) => {
                    self.remote_seps.clear();
                    return self.protocol_failure(error);
                }
            };
            if self.remote_seps.push(RemoteSep::new(info)).is_err() {
                self.remote_seps.clear();
                return self.protocol_failure(ProtocolError::BadState);
            }
        }
        let count = self.remote_seps.len() as u8;
        let mut endpoints = [(0, MediaType::Audio, SepType::Source, false); MAX_REMOTE_SEPS];
        for (slot, sep) in endpoints.iter_mut().zip(self.remote_seps.iter()) {
            *slot = (sep.seid, sep.media_type, sep.tsep, sep.in_use);
        }
        for (seid, media_type, tsep, in_use) in endpoints[..self.remote_seps.len()].iter().copied()
        {
            self.emit(Event::EndpointDiscovered {
                seid,
                media_type,
                tsep,
                in_use,
            });
        }
        self.emit(Event::DiscoveryComplete { count });
        debug!("avdtp", "discovery complete", u8("endpoints", count));
        Ok(())
    }

    fn handle_capabilities_response(&mut self, seid: u8, bytes: &[u8]) -> Result<(), Error> {
        let Some(index) = self.remote_seps.iter().position(|sep| sep.seid == seid) else {
            return self.protocol_failure(ProtocolError::BadAcpSeid);
        };
        if self.remote_seps[index].set_capabilities(bytes).is_err() {
            return self.protocol_failure(ProtocolError::BadPayloadFormat);
        }
        self.emit(Event::CapabilitiesReceived { seid });
        Ok(())
    }

    fn handle_open_response(&mut self, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.protocol_failure(ProtocolError::BadState);
        };
        if stream.remote_seid != seid || stream.state != StreamState::Configured {
            return self.protocol_failure(ProtocolError::BadState);
        }
        let (local_seid, remote_seid, initiator) =
            (stream.local_seid, stream.remote_seid, stream.initiator);
        if let Some(stream) = self.stream.as_mut() {
            stream.state = StreamState::Open;
        }
        if let Some(local) = self
            .local_seps
            .iter_mut()
            .find(|sep| sep.seid == local_seid)
        {
            local.state = StreamState::Open;
        }
        self.emit(Event::Opened {
            local_seid,
            remote_seid,
        });
        if initiator {
            self.open_media_outbound()
        } else {
            if let Some(stream) = self.stream.as_mut() {
                stream.media = MediaState::AwaitingInbound;
            }
            Ok(())
        }
    }

    fn handle_start_response(&mut self, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.protocol_failure(ProtocolError::BadState);
        };
        if stream.remote_seid != seid || stream.state != StreamState::Open {
            return self.protocol_failure(ProtocolError::BadState);
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        if let Some(stream) = self.stream.as_mut() {
            stream.state = StreamState::Streaming;
        }
        if let Some(local) = self
            .local_seps
            .iter_mut()
            .find(|sep| sep.seid == local_seid)
        {
            local.state = StreamState::Streaming;
        }
        self.emit(Event::Started {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    fn handle_suspend_response(&mut self, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.protocol_failure(ProtocolError::BadState);
        };
        if stream.remote_seid != seid || stream.state != StreamState::Streaming {
            return self.protocol_failure(ProtocolError::BadState);
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        if let Some(stream) = self.stream.as_mut() {
            stream.state = StreamState::Open;
        }
        if let Some(local) = self
            .local_seps
            .iter_mut()
            .find(|sep| sep.seid == local_seid)
        {
            local.state = StreamState::Open;
        }
        self.emit(Event::Suspended {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    fn handle_close_response(&mut self, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.protocol_failure(ProtocolError::BadState);
        };
        if stream.remote_seid != seid {
            return self.protocol_failure(ProtocolError::BadAcpSeid);
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        self.teardown_stream(true)?;
        self.emit(Event::Closed {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    fn open_media_outbound(&mut self) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        let Some(stream) = self.stream else {
            return Ok(());
        };
        if stream.media != MediaState::None || self.media.is_some() {
            return Ok(());
        }
        self.pending_outbound
            .push_back(PendingChannel {
                handle,
                role: ChannelRole::Media,
            })
            .map_err(|_| Error::NoResources)?;
        debug!(
            "avdtp",
            "opening media channel",
            u16("handle", handle.raw())
        );
        if let Some(stream) = self.stream.as_mut() {
            stream.media = MediaState::Connecting;
        }
        self.queue_connect(handle, self.media_params())
    }

    fn teardown_stream(&mut self, close_media: bool) -> Result<(), Error> {
        if let Some(stream) = self.stream.take() {
            debug!(
                "avdtp",
                "stream torn down",
                bool("close_media", close_media)
            );
            if let Some(local) = self
                .local_seps
                .iter_mut()
                .find(|sep| sep.seid == stream.local_seid)
            {
                local.state = StreamState::Idle;
            }
            if close_media {
                if let Some(cid) = stream.media_cid.or(self.media) {
                    self.media = None;
                    self.queue_disconnect(cid)?;
                }
            }
        }
        self.media = None;
        self.media_validated = false;
        Ok(())
    }

    fn handle_channel_closed(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        reason: Status,
    ) -> Result<(), Error> {
        if Some(cid) == self.signaling {
            let media_cid = self.media.take();
            info!(
                "avdtp",
                "signaling closed",
                u16("handle", handle.raw()),
                u8("reason", reason.raw())
            );
            self.signaling = None;
            self.signaling_connecting = false;
            self.pending_transaction = None;
            self.rx_fragment.reset();
            self.tx_queue.clear();
            self.tx_in_flight = false;
            self.stream = None;
            self.media_validated = false;
            for sep in &mut self.local_seps {
                sep.state = StreamState::Idle;
            }
            if let Some(media_cid) = media_cid {
                self.queue_disconnect(media_cid)?;
            }
            self.emit(Event::SignalingClosed { handle });
            Ok(())
        } else if Some(cid) == self.media {
            info!(
                "avdtp",
                "media closed",
                u16("cid", cid.raw()),
                u8("reason", reason.raw())
            );
            self.media = None;
            self.media_validated = false;
            if let Some(stream) = self.stream.as_mut() {
                stream.media = MediaState::None;
                stream.media_cid = None;
                stream.state = StreamState::Idle;
            }
            if let Some(stream) = self.stream.take() {
                if let Some(local) = self
                    .local_seps
                    .iter_mut()
                    .find(|sep| sep.seid == stream.local_seid)
                {
                    local.state = StreamState::Idle;
                }
            }
            self.emit(Event::MediaClosed { cid, reason });
            Ok(())
        } else {
            Ok(())
        }
    }

    fn reset_link(&mut self) {
        info!("avdtp", "link reset", text("dropping all session state"));
        self.signaling = None;
        self.signaling_connecting = false;
        self.media = None;
        self.stream = None;
        self.remote_seps.clear();
        self.pending_transaction = None;
        self.pending_outbound.clear();
        self.pending_inbound.clear();
        self.rx_fragment.reset();
        self.tx_queue.clear();
        self.tx_in_flight = false;
        self.actions.clear();
        self.action_data_len = 0;
        self.pending_sends = 0;
        self.media_rx_len = 0;
        self.media_validated = false;
        for sep in &mut self.local_seps {
            sep.state = StreamState::Idle;
        }
    }

    fn media_params(&self) -> L2capChannelParams {
        let params = match self.config.media_mode {
            L2capMode::Basic => L2capChannelParams::basic(self.config.media_mtu),
            L2capMode::EnhancedRetransmission => L2capChannelParams::enhanced_retransmission(
                self.config.media_mtu,
                self.config.media_ertm,
            ),
        };
        match self.config.media_flush_timeout {
            Some(timeout) => params.with_flush_timeout(timeout),
            None => params,
        }
    }

    fn send_accept(
        &mut self,
        transaction: u8,
        signal: SignalId,
        body: Body<'_>,
    ) -> Result<(), Error> {
        let mut buffer = [0u8; MAX_SIGNAL_MESSAGE];
        let len = signal::encode_body(&mut buffer, body)?;
        self.enqueue_message(
            transaction,
            MessageType::Accept,
            Some(signal),
            &buffer[..len],
        )?;
        self.schedule_tx()
    }

    fn send_reject(
        &mut self,
        transaction: u8,
        signal: SignalId,
        error: ProtocolError,
    ) -> Result<(), Error> {
        self.counters.rejected_commands = self.counters.rejected_commands.saturating_add(1);
        warn!(
            "avdtp",
            "command rejected",
            u8("signal", signal.as_raw()),
            u8("error", error.as_raw())
        );
        let buffer = [error.as_raw()];
        self.enqueue_message(transaction, MessageType::Reject, Some(signal), &buffer)?;
        self.schedule_tx()
    }

    fn send_general_reject(&mut self, transaction: u8, error: ProtocolError) -> Result<(), Error> {
        self.counters.rejected_commands = self.counters.rejected_commands.saturating_add(1);
        warn!("avdtp", "general reject sent", u8("error", error.as_raw()));
        let buffer = [error.as_raw()];
        self.enqueue_message(transaction, MessageType::GeneralReject, None, &buffer)?;
        self.schedule_tx()
    }

    fn queue_connect(
        &mut self,
        handle: ConnHandle,
        params: L2capChannelParams,
    ) -> Result<(), Error> {
        self.push_action(ActionMeta::Connect {
            handle,
            psm: AVDTP_PSM,
            params,
        })
    }

    fn queue_accept(&mut self, cid: ChannelId, params: L2capChannelParams) -> Result<(), Error> {
        self.push_action(ActionMeta::Accept { cid, params })
    }

    fn queue_reject(&mut self, cid: ChannelId, result: ConnectionResult) -> Result<(), Error> {
        self.push_action(ActionMeta::Reject { cid, result })
    }

    fn queue_disconnect(&mut self, cid: ChannelId) -> Result<(), Error> {
        self.push_action(ActionMeta::Disconnect { cid })
    }

    fn queue_send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        if self.pending_sends == 0 {
            self.action_data_len = 0;
        }
        if self.actions.is_full() {
            return Err(Error::WouldBlock);
        }
        let end = self.action_data_len + data.len();
        if end > ACTION_DATA_LEN {
            return Err(Error::NoResources);
        }
        self.action_data[self.action_data_len..end].copy_from_slice(data);
        let offset = self.action_data_len;
        self.action_data_len = end;
        self.actions
            .push_back(ActionMeta::Send {
                cid,
                offset,
                len: data.len(),
            })
            .map_err(|_| Error::WouldBlock)?;
        self.pending_sends = self.pending_sends.saturating_add(1);
        Ok(())
    }

    fn push_action(&mut self, action: ActionMeta) -> Result<(), Error> {
        self.actions
            .push_back(action)
            .map_err(|_| Error::WouldBlock)
    }

    fn emit(&mut self, event: Event) {
        if self.events.is_full() {
            let _ = self.events.pop_front();
            self.counters.events_dropped = self.counters.events_dropped.saturating_add(1);
        }
        let _ = self.events.push_back(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::avdtp::signal::category;
    use bt_classic_core::L2capModeMask;

    const AUDIO_CAPS: &[u8] = &[category::MEDIA_TRANSPORT, 0];

    #[test]
    fn psm_policy_follows_the_session_configuration() {
        let config = SessionConfig {
            signaling_mtu: 400,
            media_mtu: 672,
            media_mode: L2capMode::EnhancedRetransmission,
            media_flush_timeout: Some(100),
            media_ertm: ErtmParams::new(),
            ..SessionConfig::default()
        };
        let policy = config.psm_policy();
        assert_eq!(policy.mtu, 672);
        assert_eq!(policy.mode, L2capMode::EnhancedRetransmission);
        assert_eq!(policy.accept_modes, L2capModeMask::ALL);
        assert_eq!(policy.flush_timeout, Some(100));
        assert_eq!(policy.ertm, ErtmParams::new());
    }

    #[test]
    fn default_media_transport_is_basic_without_optional_options() {
        let session = Session::new(SessionConfig::default()).unwrap();
        let params = session.media_params();
        assert_eq!(params.mode, L2capMode::Basic);
        assert_eq!(params.flush_timeout, None);
    }

    #[test]
    fn invalid_config_is_rejected() {
        let config = SessionConfig {
            max_signal_packet: 3,
            ..SessionConfig::default()
        };
        assert!(matches!(Session::new(config), Err(Error::InvalidParameter)));
        let config = SessionConfig {
            response_timeout: Duration::ZERO,
            ..SessionConfig::default()
        };
        assert!(matches!(Session::new(config), Err(Error::InvalidParameter)));
    }

    #[test]
    fn audio_seids_are_allocated_lowest_first() {
        let mut session = Session::new(SessionConfig::default()).unwrap();
        assert_eq!(
            session.add_audio_sep(SepType::Source, AUDIO_CAPS).unwrap(),
            1
        );
        assert_eq!(session.add_audio_sep(SepType::Sink, AUDIO_CAPS).unwrap(), 2);
        session
            .add_local_sep(4, SepType::Source, MediaType::Audio, AUDIO_CAPS)
            .unwrap();
        assert_eq!(session.allocate_seid(), Some(3));
    }

    #[test]
    fn fragment_count_matches_the_emitted_packets() {
        assert_eq!(fragmented_packet_count(5, 8), Ok(1));
        assert_eq!(fragmented_packet_count(10, 8), Ok(2));
        assert_eq!(fragmented_packet_count(13, 8), Ok(3));
        assert_eq!(fragmented_packet_count(20, 8), Ok(4));
    }

    #[test]
    fn session_state_is_bounded() {
        let size = core::mem::size_of::<Session>();
        assert!(size <= 3072, "Session is {size} bytes");
    }

    #[test]
    fn an_inbound_signaling_channel_reports_the_peer_as_initiator() {
        let mut session = Session::new(SessionConfig::default()).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        let cid = ChannelId::new(0x40).unwrap();

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelRequest {
                    handle,
                    cid,
                    psm: AVDTP_PSM,
                },
            )
            .unwrap();
        assert!(matches!(
            session.poll_action(),
            Some(L2capAction::Accept { .. })
        ));

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelOpened {
                    handle,
                    cid,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: bt_classic_core::ChannelDirection::Inbound,
                },
            )
            .unwrap();
        assert!(matches!(
            session.poll_event(),
            Some(Event::SignalingConnected { .. })
        ));

        // The peer opened the channel, so a racing local connect must not
        // claim the initiator role or queue a second channel.
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(false));
        assert!(session.poll_action().is_none());
    }
}
