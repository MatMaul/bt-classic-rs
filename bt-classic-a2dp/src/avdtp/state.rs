//! AVDTP signaling and stream state machines.
//!
//! One [`Session`] owns the AVDTP state for one ACL link. It accepts both
//! inbound and outbound signaling channels and creates the media transport
//! channel after a stream is opened. The session never touches the transport:
//! it emits [`L2capAction`] values and consumes core
//! [`Event`](bt_classic_core::Event) values.

use bt_core::{debug, info, warn};

use bt_classic_core::{
    ChannelId, ConnectionResult, ErtmParams, Event as CoreEvent, L2capAction, L2capChannelParams,
    L2capEvent, L2capMode, LinkEvent, PsmPolicy, SecurityRequirements, SecurityState,
    SegmentedParams,
};
use bt_core::collections::{Deque, Vec};
use bt_core::{ConnHandle, Duration, Instant, Status};

use crate::avdtp::sep::{
    Capabilities, LocalSep, MAX_CAPABILITY_LEN, MAX_LOCAL_SEPS, MAX_REMOTE_SEPS, RemoteSep,
    StreamState,
};
use crate::avdtp::signal::{
    self, AVDTP_PSM, Body, Header, MAX_SIGNAL_MESSAGE, MAX_SIGNAL_PACKET, MediaType, MessageType,
    PacketType, ProtocolError, RejectBody, RejectDetail, SepInfo, SepType, SignalId, category,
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

/// Scratch capacity for queued action payloads.
const ACTION_DATA_LEN: usize = MAX_SIGNAL_PACKET;

/// The minimum L2CAP MTU an A2DP implementation shall support.
///
/// A2DP §5.2.1 requires both the signaling and media transport channels to
/// support at least 335 bytes. Sessions configured below this bound are
/// rejected by [`SessionConfig::validate`].
pub const MIN_L2CAP_MTU: u16 = 335;

/// Session timing and stream configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SessionConfig {
    /// Security requirements for stream setup.
    pub security: SecurityRequirements,
    /// Local receive MTU advertised for the signaling channel.
    ///
    /// Must be between [`MIN_L2CAP_MTU`] and [`MAX_SIGNAL_MESSAGE`].
    pub signaling_mtu: u16,
    /// Local receive MTU advertised for the media transport channel.
    ///
    /// Must be at least [`MIN_L2CAP_MTU`].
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
    /// to [`L2capMode::EnhancedRetransmission`] or [`L2capMode::Streaming`] to
    /// ask for a segmented mode with [`Self::media_segmented`]. The
    /// configuration procedure still follows a peer that requests another mode,
    /// and retreats to Basic when the peer rejects the preferred mode.
    pub media_mode: L2capMode,
    /// Segmentation parameters (MPS and FCS), used when [`Self::media_mode`] is
    /// a segmented mode.
    pub media_segmented: SegmentedParams,
    /// ERTM flow-control parameters, used when [`Self::media_mode`] is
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
            media_segmented: SegmentedParams::new(),
            media_ertm: ErtmParams::new(),
            response_timeout: Duration::from_secs(30),
            max_signal_packet: 672,
        }
    }
}

impl SessionConfig {
    /// Validates the configuration against the A2DP L2CAP MTU requirements.
    pub fn validate(&self) -> Result<(), Error> {
        if self.max_signal_packet < 4
            || usize::from(self.max_signal_packet) > MAX_SIGNAL_PACKET
            || usize::from(self.signaling_mtu) > MAX_SIGNAL_MESSAGE
            || self.signaling_mtu < MIN_L2CAP_MTU
            || self.media_mtu < MIN_L2CAP_MTU
            || self.response_timeout == Duration::ZERO
            || (self.media_mode.is_streaming()
                && !self
                    .media_flush_timeout
                    .is_some_and(|timeout| timeout != 0 && timeout != u16::MAX))
        {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }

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
        policy.segmented = self.media_segmented;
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
    /// Signaling transactions or fragmented messages that timed out.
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
        /// Closure reason.
        reason: Status,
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
        /// Number of remote endpoints stored.
        count: u8,
        /// Whether the response contained more endpoints than the cache could
        /// hold and only the first `count` were stored.
        truncated: bool,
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
        /// Peer receive MTU negotiated for the media transport channel.
        mtu: u16,
    },
    /// The media transport channel closed.
    MediaClosed {
        /// Local channel identifier.
        cid: ChannelId,
        /// Closure reason.
        reason: Status,
    },
    /// A complete media SDU was received.
    ///
    /// The session does not retain the payload; the application consumes it
    /// from the borrowed core L2CAP event (as `A2dpSink` does). `len` is the
    /// full SDU length.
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
    /// The peer accepted a Delay Report sent by this sink.
    DelayReportAccepted {
        /// Accepted delay in tenths of a millisecond.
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
        /// First failing Service Category or ACP SEID reported by the peer,
        /// when the signal's Reject body carries one.
        detail: Option<RejectDetail>,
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

/// A service-category-specific rejection returned by a capability validator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CapabilityRejection {
    /// First failing service category, or `0` when none applies.
    pub category: u8,
    /// Error code returned to the initiator.
    pub error: ProtocolError,
}

impl CapabilityRejection {
    /// Creates a rejection for `category` with `error`.
    #[must_use]
    pub const fn new(category: u8, error: ProtocolError) -> Self {
        Self { category, error }
    }
}

/// Validates a requested configuration against a local endpoint.
///
/// The session calls this for inbound Set Configuration and Reconfigure
/// before it responds, and for outbound Reconfigure before it is sent. The
/// validator receives the local SEP's advertised capability bytes, the
/// requested capability list, and whether the request is a Reconfigure. It
/// returns a [`CapabilityRejection`] to send the matching Reject response.
pub type CapabilityValidator = fn(
    local_capabilities: &[u8],
    requested: &[u8],
    reconfigure: bool,
) -> Result<(), CapabilityRejection>;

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
        previous: StreamState,
    },
    Suspend {
        seid: u8,
    },
    Abort {
        seid: u8,
        previous: Option<StreamState>,
    },
    DelayReporting {
        delay: u16,
    },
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
    /// Stream endpoint addressed by this message, when it carries one.
    seid: Option<u8>,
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
    /// L2CAP payload length of the Start packet (§8.4.5).
    packet_len: usize,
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
            packet_len: 0,
            data: Vec::new(),
            deadline: Instant::ZERO,
        }
    }

    fn reset(&mut self) {
        self.active = false;
        self.packets = 0;
        self.received = 0;
        self.packet_len = 0;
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
    media_peer_mtu: Option<u16>,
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
    /// The ACL link `security` belongs to. It is kept separately from `handle`
    /// because the security state can arrive before the session binds a channel.
    security_handle: Option<ConnHandle>,
    counters: Counters,
    next_label: u8,
    last_delay: u16,
    media_validated: bool,
    capability_validator: Option<CapabilityValidator>,
}

mod actions;
mod api;
mod ingress;
mod signaling;
mod stream;
mod tx;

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
        assert_eq!(policy.segmented, SegmentedParams::new());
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
        let config = SessionConfig {
            signaling_mtu: (MAX_SIGNAL_MESSAGE + 1) as u16,
            ..SessionConfig::default()
        };
        assert!(matches!(Session::new(config), Err(Error::InvalidParameter)));
        let config = SessionConfig {
            signaling_mtu: MIN_L2CAP_MTU - 1,
            ..SessionConfig::default()
        };
        assert!(matches!(Session::new(config), Err(Error::InvalidParameter)));
        let config = SessionConfig {
            media_mtu: MIN_L2CAP_MTU - 1,
            ..SessionConfig::default()
        };
        assert!(matches!(Session::new(config), Err(Error::InvalidParameter)));
        let config = SessionConfig {
            signaling_mtu: MIN_L2CAP_MTU,
            media_mtu: MIN_L2CAP_MTU,
            ..SessionConfig::default()
        };
        assert!(Session::new(config).is_ok());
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
        // Capability lists and signaling messages are sized for one full
        // default L2CAP MTU (672 bytes); the static session stays bounded.
        let size = core::mem::size_of::<Session>();
        assert!(size <= 16384, "Session is {size} bytes");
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

    #[test]
    fn security_state_is_filtered_by_handle_and_reset() {
        use bt_classic_core::EncryptionEnabled;

        let config = SessionConfig {
            security: SecurityRequirements::encrypted(),
            ..SessionConfig::default()
        };
        let mut session = Session::new(config).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        let other = ConnHandle::new(2).unwrap();
        let encrypted = SecurityState {
            authenticated: true,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: 16,
            ..SecurityState::NONE
        };

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::EncryptionChanged {
                    handle: other,
                    status: Status::SUCCESS,
                    encryption: EncryptionEnabled::OnAesCcm,
                    key_size: Some(16),
                    security: encrypted,
                },
            )
            .unwrap();
        assert_eq!(
            session.connect_signaling(Instant::ZERO, handle),
            Err(Error::InsufficientSecurity)
        );

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::EncryptionChanged {
                    handle,
                    status: Status::SUCCESS,
                    encryption: EncryptionEnabled::OnAesCcm,
                    key_size: Some(16),
                    security: encrypted,
                },
            )
            .unwrap();
        assert_eq!(session.connect_signaling(Instant::ZERO, handle), Ok(true));

        session.disconnect().unwrap();
        while session.poll_action().is_some() {}
        assert_eq!(
            session.connect_signaling(Instant::ZERO, handle),
            Err(Error::InsufficientSecurity)
        );
    }

    #[test]
    fn signaling_close_clears_pending_channels_and_detaches_the_link() {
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
        while session.poll_action().is_some() {}
        while session.poll_event().is_some() {}
        let _ = session.pending_outbound.push_back(PendingChannel {
            handle,
            role: ChannelRole::Media,
        });
        let _ = session.pending_inbound.push(PendingInbound {
            cid: ChannelId::new(0x41).unwrap(),
            role: ChannelRole::Media,
        });

        session
            .handle_core_event(
                Instant::ZERO,
                &CoreEvent::L2capChannelClosed {
                    handle,
                    cid,
                    psm: AVDTP_PSM,
                    direction: bt_classic_core::ChannelDirection::Inbound,
                    reason: Status::SUCCESS,
                },
            )
            .unwrap();
        assert!(session.signaling_cid().is_none());
        assert!(session.pending_outbound.is_empty());
        assert!(session.pending_inbound.is_empty());
        assert!(session.handle.is_none());
        assert!(matches!(
            session.poll_event(),
            Some(Event::SignalingClosed { handle: closed, .. }) if closed == handle
        ));
    }
}
