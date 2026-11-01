//! Headset Profile 1.2.
//!
//! HSP uses RFCOMM for a small AT-command channel and SCO for mono speech
//! audio. It has two roles:
//!
//! - a **Headset** connects to the Audio Gateway's RFCOMM server channel found
//!   through SDP, sends `AT+CKPD` and `AT+VGS`/`AT+VGM`, and accepts the
//!   gateway's `RING`, `+VGS`, and `+VGM`;
//! - an **Audio Gateway** listens on an RFCOMM server channel, sends `RING`
//!   and `+VGS`/`+VGM`, responds to headset commands, and owns the SCO setup
//!   for an active call.
//!
//! # Driving the profile
//!
//! The application forwards core events through [`HspInput`] and applies the
//! returned [`HspAction`] values to the core. The profile queues SDP, RFCOMM,
//! and SCO operations in the order they must be applied.
//!
//! Role-specific methods (`connect`, `listen`, `ring`, `answer`, `hang_up`, and
//! the gain setters) are inherent on [`HspHeadset`] and [`HspAudioGateway`].
//! Shared methods (`poll_action`, `poll_event`, `handle_core_event`,
//! `handle_timeout`, `next_deadline`, PCM access, and `disconnect`) live on the
//! [`HspFacade`] trait, which the application must import.
//!
//! PCM is 8 kHz, 8-bit mono. A Headset or Audio Gateway consumes captured
//! samples with [`HspFacade::write_pcm`] and reads received samples with
//! [`HspFacade::read_pcm`]. The controller performs CVSD coding; the profile
//! only buffers and paces the HCI payload.

use bt_classic_core::{
    BdAddr, ConnHandle, DefaultStack, Error as CoreError, Event, Instant, L2capAction,
    PendingActions, ScoParams, SecurityRequirements, Status,
};
use bt_classic_rfcomm::RfcommConfig;

use crate::error::Error;

pub mod at;
pub mod audio_gateway;
pub mod headset;
pub(crate) mod queue;
pub mod sdp;
pub(crate) mod session;

pub use audio_gateway::{DefaultHspAudioGateway, HspAudioGateway};
pub use headset::{DefaultHspHeadset, HspHeadset};
pub use sdp::RecordInfo;

/// Recommended capacity of the caller-provided PCM rings, in samples.
///
/// The rings are bounded by the slices passed to the facade, so this is only a
/// suggested length: 1024 samples is 128 ms of 8 kHz audio.
pub const DEFAULT_PCM_SAMPLES: usize = 1024;

/// Default number of samples carried by one SCO packet.
///
/// Sixty samples are 7.5 ms at 8 kHz, which matches the common HV3 payload
/// size. The profile clamps this to the PCM ring and to the
/// `SCO_PACKET` capacity of the facade.
pub const DEFAULT_SCO_PACKET: usize = 60;

/// Default application event queue capacity.
pub const DEFAULT_MAX_EVENTS: usize = 16;

/// Capacity of the pending AT-response buffer.
pub const AT_TX_CAPACITY: usize = 128;

/// Number of pending SCO control actions.
pub(crate) const CONTROL_ACTIONS: usize = 4;

/// The local HSP role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum HspRole {
    /// Headset role.
    Headset,
    /// Audio Gateway role.
    AudioGateway,
}

/// The profile state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum HspState {
    /// No link or service connection is active.
    Idle,
    /// `connect` or `listen` was requested and the ACL handle is unknown.
    WaitingForLink,
    /// The link must satisfy the configured security policy first.
    WaitingForSecurity,
    /// SDP discovery is in progress.
    Discovering,
    /// The RFCOMM multiplexer and DLC are opening.
    Connecting,
    /// The Audio Gateway is waiting for an inbound RFCOMM connection.
    Listening,
    /// The RFCOMM AT channel is open.
    Connected,
    /// The RFCOMM AT channel and the SCO audio link are open.
    Audio,
    /// The profile is tearing down.
    Disconnecting,
}

/// HSP configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct HspConfig {
    /// RFCOMM multiplexer, frame, credit, and timer configuration.
    pub rfcomm: RfcommConfig,
    /// SCO/eSCO parameters used for outbound and accepted audio links.
    pub sco: ScoParams,
    /// Link security required before SDP or RFCOMM starts.
    pub security: Option<SecurityRequirements>,
    /// RFCOMM server channel advertised by an Audio Gateway (1 through 30).
    pub server_channel: u8,
    /// Initial local speaker gain (0 through 15).
    pub speaker_gain: u8,
    /// Initial local microphone gain (0 through 15).
    pub microphone_gain: u8,
    /// Accept inbound SCO/eSCO requests automatically.
    pub accept_sco: bool,
    /// Samples carried by one SCO packet. The profile clamps this to the
    /// facade's `SCO_PACKET` capacity.
    pub sco_packet_len: u16,
    /// Maximum SDP response size requested during discovery.
    pub sdp_max_bytes: u16,
}

impl Default for HspConfig {
    fn default() -> Self {
        Self {
            rfcomm: RfcommConfig::default(),
            sco: ScoParams::cvsd(),
            security: None,
            server_channel: 3,
            speaker_gain: 8,
            microphone_gain: 8,
            accept_sco: true,
            sco_packet_len: DEFAULT_SCO_PACKET as u16,
            sdp_max_bytes: 672,
        }
    }
}

impl HspConfig {
    /// Creates a Headset configuration.
    pub fn headset() -> Self {
        Self {
            rfcomm: RfcommConfig {
                auto_accept: false,
                ..RfcommConfig::default()
            },
            ..Self::default()
        }
    }

    /// Creates an Audio Gateway configuration on `server_channel`.
    pub fn audio_gateway(server_channel: u8) -> Self {
        Self {
            rfcomm: RfcommConfig {
                auto_accept: true,
                ..RfcommConfig::default()
            },
            server_channel,
            ..Self::default()
        }
    }

    /// Validates the configuration.
    pub fn validate(&self) -> Result<(), Error> {
        self.rfcomm.validate()?;
        if self.speaker_gain > 15
            || self.microphone_gain > 15
            || self.sco_packet_len == 0
            || self.sdp_max_bytes < 32
            || !bt_classic_rfcomm::frame::is_server_channel(self.server_channel)
        {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

/// An action the application must apply to the core stack.
///
/// [`L2cap`](Self::L2cap) carries the SDP and L2CAP operations, including the
/// RFCOMM multiplexer's frames.
///
/// [`SetupSco`](Self::SetupSco), [`AcceptSco`](Self::AcceptSco), and
/// [`RejectSco`](Self::RejectSco) carry the ACL connection handle.
/// [`SendSco`](Self::SendSco) and [`DisconnectSco`](Self::DisconnectSco) carry
/// the SCO/eSCO connection handle reported by
/// [`HspInput::ScoConnected`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HspAction<'a> {
    /// Apply an SDP or L2CAP operation.
    L2cap(L2capAction<'a>),
    /// Set up a synchronous audio link on the ACL connection.
    SetupSco {
        /// ACL connection handle.
        handle: ConnHandle,
        /// SCO/eSCO parameters.
        params: ScoParams,
    },
    /// Accept an inbound synchronous connection request.
    AcceptSco {
        /// ACL connection handle.
        handle: ConnHandle,
        /// SCO/eSCO parameters.
        params: ScoParams,
    },
    /// Reject an inbound synchronous connection request.
    RejectSco {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Rejection status.
        reason: Status,
    },
    /// Send one synchronous audio packet.
    ///
    /// The payload is removed from the transmit PCM ring when the action is
    /// produced. If the core rejects it (for example because the SCO transmit
    /// queue is full), the samples are lost; the application should drain
    /// `poll_sco` before asking the profile for another packet.
    SendSco {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// Audio payload.
        data: &'a [u8],
    },
    /// Disconnect the synchronous audio link.
    DisconnectSco {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
    },
}

impl<'a> HspAction<'a> {
    /// Applies this action to the core stack.
    ///
    /// Operations that return `WouldBlock` are queued in `pending` and must be
    /// retried with [`PendingActions::retry`] on a later service pass.
    pub fn apply(
        self,
        stack: &mut DefaultStack,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        match self {
            Self::L2cap(action) => action.apply(stack, now, pending),
            Self::SetupSco { handle, params } => stack.setup_sco(now, handle, params),
            Self::AcceptSco { handle, params } => stack.accept_sco(now, handle, params),
            Self::RejectSco { handle, reason } => stack.reject_sco(handle, reason),
            Self::SendSco { handle, data } => pending.sco.send(stack, handle, data),
            Self::DisconnectSco { handle } => stack.disconnect_sco(handle),
        }
    }
}

/// An application-visible HSP event.
///
/// Unless noted otherwise, `handle` is the ACL connection handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HspEvent {
    /// The RFCOMM AT channel is open.
    ServiceLevelConnection {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The Audio Gateway sent `RING`.
    Ring {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The Audio Gateway received `AT+CKPD`.
    ButtonPressed {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Key-press duration in milliseconds.
        duration: u8,
    },
    /// The peer requested a local gain change.
    Volume {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Requested speaker gain (0 through 15).
        speaker: u8,
        /// Requested microphone gain (0 through 15).
        microphone: u8,
    },
    /// The SCO/eSCO audio link is up.
    AudioConnected {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The SCO/eSCO audio link is down.
    AudioDisconnected {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The transmit PCM ring was empty when an audio packet was due.
    PcmUnderrun {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing samples.
        frames: usize,
    },
    /// PCM was dropped because a ring was full.
    PcmOverrun {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Dropped samples.
        frames: usize,
    },
    /// The link does not satisfy the configured security policy.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// The profile session ended.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// A recoverable or terminal profile error.
    Error(Error),
}

/// A normalized core event the application forwards to an HSP facade.
#[derive(Clone, Copy, Debug)]
pub enum HspInput<'a> {
    /// An ACL link was established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Peer address.
        addr: BdAddr,
    },
    /// The ACL link disconnected.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// The peer requested an inbound L2CAP channel.
    L2capChannelRequest {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: bt_classic_core::ChannelId,
        /// Requested PSM.
        psm: u16,
    },
    /// An L2CAP channel completed configuration.
    L2capChannelOpened {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: bt_classic_core::ChannelId,
        /// Channel PSM.
        psm: u16,
        /// Peer receive MTU.
        mtu: u16,
        /// Whether the local stack opened the channel or accepted it.
        direction: bt_classic_core::ChannelDirection,
    },
    /// A complete L2CAP SDU was received.
    L2capData {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: bt_classic_core::ChannelId,
        /// SDU bytes.
        data: &'a [u8],
    },
    /// An L2CAP channel closed.
    L2capChannelClosed {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: bt_classic_core::ChannelId,
        /// Closure reason.
        reason: Status,
    },
    /// An L2CAP channel's transmit buffer is free again.
    L2capTxReady {
        /// Local channel identifier.
        cid: bt_classic_core::ChannelId,
    },
    /// The core reported the current link security state.
    SecurityState {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Current security properties.
        state: bt_classic_core::SecurityState,
    },
    /// The core reported that security is insufficient.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// A service record returned by SDP.
    SdpServiceRecord {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Service record handle.
        record_handle: u32,
        /// Attribute pairs.
        attributes: bt_classic_core::AttributeList<'a>,
    },
    /// An SDP transaction completed.
    SdpComplete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Total number of records reported.
        total_records: u16,
    },
    /// An SDP response is partial.
    SdpMore {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// An SDP transaction failed.
    SdpError {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Failure reason.
        error: bt_classic_core::SdpError,
    },
    /// The peer requested a synchronous audio link.
    ScoConnectionRequest {
        /// Peer address.
        addr: BdAddr,
        /// Requested SCO or eSCO link type.
        link_type: bt_classic_core::ScoLinkType,
    },
    /// A synchronous audio link is up.
    ScoConnected {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// Owning ACL connection handle.
        acl_handle: ConnHandle,
        /// Peer address.
        addr: BdAddr,
        /// SCO or eSCO link type.
        link_type: bt_classic_core::ScoLinkType,
    },
    /// A synchronous setup failed.
    ScoConnectionFailed {
        /// Peer address.
        addr: BdAddr,
        /// Failure status.
        status: Status,
    },
    /// A synchronous audio link is down.
    ScoDisconnected {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// A synchronous audio packet was received.
    ScoData {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// HCI received packet status.
        packet_status: u8,
        /// Audio payload.
        data: &'a [u8],
    },
    /// A synchronous audio packet credit is free again.
    ScoTxReady {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
    },
}

impl<'a> HspInput<'a> {
    /// Maps a core event to the HSP facade input it affects.
    ///
    /// Events that no HSP role consumes return `None`.
    pub fn from_event(event: &Event<'a>) -> Option<Self> {
        Some(match event {
            Event::Connected { handle, addr, .. } => Self::Connected {
                handle: *handle,
                addr: *addr,
            },
            Event::Disconnected { handle, reason, .. } => Self::Disconnected {
                handle: *handle,
                reason: *reason,
            },
            Event::L2capChannelRequest { handle, cid, psm } => Self::L2capChannelRequest {
                handle: *handle,
                cid: *cid,
                psm: *psm,
            },
            Event::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => Self::L2capChannelOpened {
                handle: *handle,
                cid: *cid,
                psm: *psm,
                mtu: *mtu,
                direction: *direction,
            },
            Event::L2capData { handle, cid, data } => Self::L2capData {
                handle: *handle,
                cid: *cid,
                data,
            },
            Event::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => Self::L2capChannelClosed {
                handle: *handle,
                cid: *cid,
                reason: *reason,
            },
            Event::L2capTxReady { cid } => Self::L2capTxReady { cid: *cid },
            Event::SecurityRequired {
                handle,
                requirements,
                ..
            } => Self::SecurityRequired {
                handle: *handle,
                requirements: *requirements,
            },
            Event::SdpServiceRecord {
                handle,
                record_handle,
                attributes,
            } => Self::SdpServiceRecord {
                handle: *handle,
                record_handle: *record_handle,
                attributes: *attributes,
            },
            Event::SdpComplete {
                handle,
                total_records,
            } => Self::SdpComplete {
                handle: *handle,
                total_records: *total_records,
            },
            Event::SdpMore { handle } => Self::SdpMore { handle: *handle },
            Event::SdpError { handle, error } => Self::SdpError {
                handle: *handle,
                error: *error,
            },
            Event::ScoConnectionRequest { addr, link_type } => Self::ScoConnectionRequest {
                addr: *addr,
                link_type: *link_type,
            },
            Event::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            } => Self::ScoConnected {
                handle: *handle,
                acl_handle: *acl_handle,
                addr: *addr,
                link_type: *link_type,
            },
            Event::ScoConnectionFailed { addr, status } => Self::ScoConnectionFailed {
                addr: *addr,
                status: *status,
            },
            Event::ScoDisconnected { handle, reason } => Self::ScoDisconnected {
                handle: *handle,
                reason: *reason,
            },
            Event::ScoData {
                handle,
                packet_status,
                data,
            } => Self::ScoData {
                handle: *handle,
                packet_status: *packet_status,
                data,
            },
            Event::ScoTxReady { handle } => Self::ScoTxReady { handle: *handle },
            _ => return None,
        })
    }
}

impl<'a> HspInput<'a> {
    /// Converts the input into an RFCOMM session input, if it applies.
    pub(crate) fn rfcomm(self) -> Option<bt_classic_rfcomm::RfcommInput<'a>> {
        Some(match self {
            Self::L2capChannelRequest { handle, cid, psm } => {
                bt_classic_rfcomm::RfcommInput::L2capChannelRequest { handle, cid, psm }
            }
            Self::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => bt_classic_rfcomm::RfcommInput::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            },
            Self::L2capData { handle, cid, data } => {
                bt_classic_rfcomm::RfcommInput::L2capData { handle, cid, data }
            }
            Self::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => bt_classic_rfcomm::RfcommInput::L2capChannelClosed {
                handle,
                cid,
                reason,
            },
            Self::L2capTxReady { cid } => bt_classic_rfcomm::RfcommInput::L2capTxReady { cid },
            Self::Connected { .. }
            | Self::Disconnected { .. }
            | Self::SecurityState { .. }
            | Self::SecurityRequired { .. }
            | Self::SdpServiceRecord { .. }
            | Self::SdpComplete { .. }
            | Self::SdpMore { .. }
            | Self::SdpError { .. }
            | Self::ScoConnectionRequest { .. }
            | Self::ScoConnected { .. }
            | Self::ScoConnectionFailed { .. }
            | Self::ScoDisconnected { .. }
            | Self::ScoData { .. }
            | Self::ScoTxReady { .. } => return None,
        })
    }
}

/// Common interface implemented by [`HspHeadset`] and [`HspAudioGateway`].
pub trait HspFacade {
    /// Returns the local role.
    fn role(&self) -> HspRole;

    /// Returns the configuration.
    fn config(&self) -> HspConfig;

    /// Returns the current state.
    fn state(&self) -> HspState;

    /// Returns the bound ACL connection handle.
    fn handle(&self) -> Option<ConnHandle>;

    /// Returns the open RFCOMM DLCI.
    fn dlci(&self) -> Option<u8>;

    /// Returns whether the RFCOMM AT channel is open.
    fn is_connected(&self) -> bool;

    /// Returns whether the SCO audio link is up.
    fn is_audio_active(&self) -> bool;

    /// Returns the local speaker gain.
    fn speaker_gain(&self) -> u8;

    /// Returns the local microphone gain.
    fn microphone_gain(&self) -> u8;

    /// Returns the most recent gain requested by the peer.
    fn peer_gains(&self) -> (u8, u8);

    /// Copies 8 kHz, 8-bit mono PCM samples into the transmit ring.
    ///
    /// Returns the number of samples accepted. The remainder is dropped and
    /// reported as [`HspEvent::PcmOverrun`].
    fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error>;

    /// Reads received 8 kHz, 8-bit mono PCM samples.
    ///
    /// Returns the number of samples read. A short read while audio is active
    /// is reported as [`HspEvent::PcmUnderrun`].
    fn read_pcm(&mut self, out: &mut [i8]) -> usize;

    /// Returns the number of samples buffered for transmission.
    fn buffered_samples(&self) -> usize;

    /// Returns the next queued action.
    fn poll_action(&mut self) -> Option<HspAction<'_>>;

    /// Returns the next application event.
    fn poll_event(&mut self) -> Option<HspEvent>;

    /// Returns the number of events dropped because the queue was full.
    fn events_dropped(&self) -> u32;

    /// Returns the number of malformed AT lines observed.
    fn protocol_errors(&self) -> u32;

    /// Consumes one normalized core event.
    fn handle_core_event(&mut self, now: Instant, input: HspInput<'_>) -> Result<(), Error>;

    /// Expires timers and retries deferred operations.
    fn handle_timeout(&mut self, now: Instant);

    /// Returns the next profile deadline.
    fn next_deadline(&self) -> Option<Instant>;

    /// Tears down the profile session.
    fn disconnect(&mut self, now: Instant) -> Result<(), Error>;
}

macro_rules! impl_hsp_facade {
    ($type:ident) => {
        impl<'a, const SCO_PACKET: usize, const EVENTS: usize> HspFacade
            for $type<'a, SCO_PACKET, EVENTS>
        {
            fn role(&self) -> HspRole {
                self.engine.role()
            }

            fn config(&self) -> HspConfig {
                self.engine.config()
            }

            fn state(&self) -> HspState {
                self.engine.state()
            }

            fn handle(&self) -> Option<ConnHandle> {
                self.engine.handle()
            }

            fn dlci(&self) -> Option<u8> {
                self.engine.dlci()
            }

            fn is_connected(&self) -> bool {
                self.engine.is_connected()
            }

            fn is_audio_active(&self) -> bool {
                self.engine.is_audio_active()
            }

            fn speaker_gain(&self) -> u8 {
                self.engine.speaker_gain()
            }

            fn microphone_gain(&self) -> u8 {
                self.engine.microphone_gain()
            }

            fn peer_gains(&self) -> (u8, u8) {
                self.engine.peer_gains()
            }

            fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error> {
                self.engine.write_pcm(samples)
            }

            fn read_pcm(&mut self, out: &mut [i8]) -> usize {
                self.engine.read_pcm(out)
            }

            fn buffered_samples(&self) -> usize {
                self.engine.buffered_samples()
            }

            fn poll_action(&mut self) -> Option<HspAction<'_>> {
                self.engine.poll_action(&mut self.rfcomm)
            }

            fn poll_event(&mut self) -> Option<HspEvent> {
                self.engine.poll_event()
            }

            fn events_dropped(&self) -> u32 {
                self.engine.events_dropped()
            }

            fn protocol_errors(&self) -> u32 {
                self.engine.protocol_errors()
            }

            fn handle_core_event(
                &mut self,
                now: Instant,
                input: HspInput<'_>,
            ) -> Result<(), Error> {
                if let Some(rfcomm_input) = input.rfcomm() {
                    let result = self.rfcomm.handle_core_event(now, rfcomm_input);
                    if matches!(input, HspInput::Disconnected { .. }) {
                        self.engine.drain_rfcomm_quiet(&mut self.rfcomm);
                    } else {
                        self.engine.drain_rfcomm(now, &mut self.rfcomm);
                    }
                    if let Err(error) = result {
                        self.engine.emit_rfcomm_error(error);
                        return Err(Error::Rfcomm(error));
                    }
                }
                self.engine
                    .handle_core_event(now, input, &mut self.rfcomm)?;
                self.engine.flush_at(&mut self.rfcomm);
                Ok(())
            }

            fn handle_timeout(&mut self, now: Instant) {
                self.rfcomm.handle_timeout(now);
                self.engine.drain_rfcomm(now, &mut self.rfcomm);
                self.engine.flush_at(&mut self.rfcomm);
                self.engine.handle_timeout(now);
            }

            fn next_deadline(&self) -> Option<Instant> {
                let mut deadline = self.rfcomm.next_deadline();
                if let Some(profile) = self.engine.next_deadline() {
                    deadline = Some(match deadline {
                        Some(current) if Instant::reached(profile, current) => current,
                        _ => profile,
                    });
                }
                deadline
            }

            fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
                self.engine.disconnect(now, &mut self.rfcomm)
            }
        }
    };
}

impl_hsp_facade!(HspHeadset);
impl_hsp_facade!(HspAudioGateway);
