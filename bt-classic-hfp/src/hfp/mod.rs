//! Hands-Free Profile.
//!
//! HFP uses RFCOMM for an AT-command channel (the Service Level Connection, or
//! SLC) and SCO/eSCO for speech. It has two roles:
//!
//! - a **Hands-Free unit** connects to the Audio Gateway's RFCOMM server
//!   channel found through SDP, runs the SLC setup sequence, and sends call
//!   control and volume commands;
//! - an **Audio Gateway** listens on an RFCOMM server channel, answers the SLC
//!   setup, publishes indicators and call state, and owns SCO setup.
//!
//! # Driving the profile
//!
//! The application forwards core events through [`HfpInput`] and applies the
//! returned [`HfpAction`] values to the core. The profile queues SDP, RFCOMM,
//! and SCO operations in the order they must be applied.
//!
//! Role-specific methods live on [`HfpHandsFree`] and [`HfpAudioGateway`].
//! Shared methods (`poll_action`, `poll_event`, `handle_core_event`,
//! `handle_timeout`, `next_deadline`, PCM access, and `disconnect`) live on the
//! [`HfpFacade`] trait, which the application must import.
//!
//! # PCM
//!
//! PCM is application-owned. The profile stores 16-bit samples in bounded
//! rings. Narrowband CVSD uses 8 kHz samples and the controller performs the
//! codec; wideband mSBC uses 16 kHz samples and the profile runs the
//! [`bt_classic_sbc::msbc`] encoder and decoder in the host.
//!
//! - [`HfpFacade::write_pcm`] and [`HfpFacade::read_pcm`] use 8-bit samples.
//! - [`HfpFacade::write_pcm_i16`] and [`HfpFacade::read_pcm_i16`] use 16-bit
//!   samples and are the natural choice for mSBC.
//!
//! The profile reports underrun, overrun, and audio-link state changes. It owns
//! no clock and performs no I/O.

use bt_classic_core::{
    BdAddr, ConnHandle, DefaultStack, Error as CoreError, Event, Instant, L2capAction,
    PendingActions, ScoParams, SecurityRequirements, Status,
};
use bt_classic_rfcomm::RfcommConfig;

use crate::error::Error;

pub mod at;
pub mod audio_gateway;
pub mod hands_free;
pub mod sdp;
pub(crate) mod session;

pub use at::PhoneNumber;
pub use audio_gateway::{DefaultHfpAudioGateway, HfpAudioGateway};
pub use hands_free::{DefaultHfpHandsFree, HfpHandsFree};
pub use sdp::RecordInfo;

/// Recommended capacity of the caller-provided PCM rings, in samples.
///
/// The rings are bounded by the slices passed to the facade, so this is only a
/// suggested length: 1024 samples is 128 ms of 8 kHz narrowband audio or 64 ms
/// of 16 kHz wideband audio.
pub const DEFAULT_PCM_SAMPLES: usize = 1024;

/// Default number of samples carried by one narrowband SCO packet.
pub const DEFAULT_SCO_PACKET: usize = 60;

/// Default application event queue capacity.
pub const DEFAULT_MAX_EVENTS: usize = 16;

/// RFCOMM information-field size used by HFP.
///
/// HFP needs to carry the `+CIND` indicator list, which exceeds the generic
/// 127-byte RFCOMM default. The Hands-Free Profile requires at least 290
/// bytes; 512 also leaves room for `+CLIP` and inventory responses.
pub const HFP_RFCOMM_FRAME_SIZE: u16 = 512;

/// Capacity of the pending AT-response buffer.
pub const AT_TX_CAPACITY: usize = 512;

/// Number of pending SCO control actions.
pub(crate) const CONTROL_ACTIONS: usize = 4;

/// The local HFP role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum HfpRole {
    /// Hands-Free unit role.
    HandsFree,
    /// Audio Gateway role.
    AudioGateway,
}

/// The profile state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum HfpState {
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
    /// The SLC is established.
    Connected,
    /// The RFCOMM AT channel and the SCO audio link are open.
    Audio,
    /// The profile is tearing down.
    Disconnecting,
}

/// An HFP speech codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AudioCodec {
    /// Narrowband CVSD, coded by the controller.
    Cvsd,
    /// Wideband mSBC, coded by the host.
    Msbc,
}

impl AudioCodec {
    /// The HFP codec identifier carried by `AT+BAC` and `AT+BCS`.
    pub const fn id(self) -> u8 {
        match self {
            Self::Cvsd => 1,
            Self::Msbc => 2,
        }
    }

    /// Decodes an HFP codec identifier.
    pub const fn from_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Cvsd),
            2 => Some(Self::Msbc),
            _ => None,
        }
    }

    /// The codec sample rate in hertz.
    pub const fn sample_rate(self) -> u32 {
        match self {
            Self::Cvsd => 8_000,
            Self::Msbc => 16_000,
        }
    }

    /// The number of samples carried by one 7.5 ms packet.
    pub const fn packet_samples(self) -> usize {
        match self {
            Self::Cvsd => 60,
            Self::Msbc => bt_classic_sbc::msbc::MSBC_PCM_SAMPLES,
        }
    }
}

/// The codecs a configuration offers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CodecSet {
    /// CVSD is available. HFP requires it.
    pub cvsd: bool,
    /// mSBC wideband speech is available.
    pub msbc: bool,
}

impl CodecSet {
    /// Narrowband CVSD only.
    pub const fn cvsd() -> Self {
        Self {
            cvsd: true,
            msbc: false,
        }
    }

    /// CVSD plus mSBC wideband speech.
    pub const fn wideband() -> Self {
        Self {
            cvsd: true,
            msbc: true,
        }
    }

    /// Returns whether `codec` is offered.
    pub const fn supports(self, codec: AudioCodec) -> bool {
        match codec {
            AudioCodec::Cvsd => self.cvsd,
            AudioCodec::Msbc => self.msbc,
        }
    }

    /// The `AT+BAC` codec bitmask.
    pub const fn mask(self) -> u16 {
        let mut mask = 0;
        if self.cvsd {
            mask |= 1 << 1;
        }
        if self.msbc {
            mask |= 1 << 2;
        }
        mask
    }
}

impl Default for CodecSet {
    fn default() -> Self {
        Self::cvsd()
    }
}

/// Capabilities that shape the negotiated feature masks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct HfpFeatureConfig {
    /// Echo cancellation and/or noise reduction.
    pub echo_cancel_noise_reduction: bool,
    /// Voice recognition.
    pub voice_recognition: bool,
    /// Call waiting and three-way calling.
    pub call_waiting: bool,
    /// Calling line identification.
    pub caller_id: bool,
    /// Remote volume control.
    pub remote_volume_control: bool,
    /// Enhanced call status.
    pub enhanced_call_status: bool,
    /// Enhanced call control.
    pub enhanced_call_control: bool,
    /// In-band ring tone.
    pub in_band_ring: bool,
    /// Reject an incoming call.
    pub reject_call: bool,
    /// Extended error result codes.
    pub extended_errors: bool,
}

impl Default for HfpFeatureConfig {
    fn default() -> Self {
        Self {
            echo_cancel_noise_reduction: true,
            voice_recognition: false,
            call_waiting: true,
            caller_id: true,
            remote_volume_control: true,
            enhanced_call_status: true,
            enhanced_call_control: true,
            in_band_ring: true,
            reject_call: true,
            extended_errors: true,
        }
    }
}

/// HFP configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct HfpConfig {
    /// RFCOMM multiplexer, frame, credit, and timer configuration.
    pub rfcomm: RfcommConfig,
    /// SCO parameters used for a CVSD audio link.
    pub sco_cvsd: ScoParams,
    /// SCO/eSCO parameters used for an mSBC audio link.
    pub sco_msbc: ScoParams,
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
    /// Samples carried by one narrowband SCO packet.
    pub sco_packet_len: u16,
    /// Maximum SDP response size requested during discovery.
    pub sdp_max_bytes: u16,
    /// Offered speech codecs.
    pub codecs: CodecSet,
    /// Capabilities used to build the feature masks.
    pub features: HfpFeatureConfig,
}

impl Default for HfpConfig {
    fn default() -> Self {
        Self {
            rfcomm: RfcommConfig {
                max_frame_size: HFP_RFCOMM_FRAME_SIZE,
                ..RfcommConfig::default()
            },
            sco_cvsd: ScoParams::cvsd(),
            // The kernel's T2 transparent block through `Enhanced Setup
            // Synchronous Connection`, which is the command BlueZ uses when
            // the controller advertises it. Controllers that reject the
            // enhanced parameters fall back to the legacy command inside the
            // engine.
            sco_msbc: ScoParams::transparent_esco(bt_classic_core::EscoParams::transparent(
                8_000, 60, 13, 0x02,
            )),
            security: None,
            server_channel: 3,
            speaker_gain: 8,
            microphone_gain: 8,
            accept_sco: true,
            sco_packet_len: DEFAULT_SCO_PACKET as u16,
            sdp_max_bytes: 672,
            codecs: CodecSet::cvsd(),
            features: HfpFeatureConfig::default(),
        }
    }
}

impl HfpConfig {
    /// Creates a Hands-Free unit configuration.
    pub fn hands_free() -> Self {
        Self {
            rfcomm: RfcommConfig {
                auto_accept: false,
                max_frame_size: HFP_RFCOMM_FRAME_SIZE,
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
                max_frame_size: HFP_RFCOMM_FRAME_SIZE,
                ..RfcommConfig::default()
            },
            server_channel,
            ..Self::default()
        }
    }

    /// Enables or disables wideband mSBC speech.
    pub const fn with_wideband(mut self, enabled: bool) -> Self {
        self.codecs = if enabled {
            CodecSet::wideband()
        } else {
            CodecSet::cvsd()
        };
        self
    }

    /// The advertised profile version.
    pub const fn profile_version(&self) -> u16 {
        if self.codecs.msbc {
            sdp::HFP_VERSION_WIDEBAND
        } else {
            sdp::HFP_VERSION_CVSD
        }
    }

    /// The Hands-Free feature mask.
    pub const fn hf_features(&self) -> u16 {
        let features = self.features;
        let mut mask = 0;
        if features.echo_cancel_noise_reduction {
            mask |= 1 << 0;
        }
        if features.call_waiting {
            mask |= 1 << 1;
        }
        if features.caller_id {
            mask |= 1 << 2;
        }
        if features.voice_recognition {
            mask |= 1 << 3;
        }
        if features.remote_volume_control {
            mask |= 1 << 4;
        }
        if features.enhanced_call_status {
            mask |= 1 << 5;
        }
        if features.enhanced_call_control {
            mask |= 1 << 6;
        }
        if self.codecs.msbc {
            mask |= (1 << 7) | (1 << 9);
        }
        mask
    }

    /// The Audio Gateway feature mask.
    pub const fn ag_features(&self) -> u16 {
        let features = self.features;
        let mut mask = 0;
        if features.call_waiting {
            mask |= 1 << 0;
        }
        if features.echo_cancel_noise_reduction {
            mask |= 1 << 1;
        }
        if features.voice_recognition {
            mask |= (1 << 2) | (1 << 4);
        }
        if features.in_band_ring {
            mask |= 1 << 3;
        }
        if features.reject_call {
            mask |= 1 << 5;
        }
        if features.enhanced_call_status {
            mask |= 1 << 6;
        }
        if features.enhanced_call_control {
            mask |= 1 << 7;
        }
        if features.extended_errors {
            mask |= 1 << 8;
        }
        if self.codecs.msbc {
            mask |= (1 << 9) | (1 << 11);
        }
        mask
    }

    /// Validates the configuration.
    pub fn validate(&self) -> Result<(), Error> {
        self.rfcomm.validate()?;
        if self.speaker_gain > 15
            || self.microphone_gain > 15
            || !self.codecs.cvsd
            || self.sco_packet_len == 0
            || self.sdp_max_bytes < 32
            || !bt_classic_rfcomm::frame::is_server_channel(self.server_channel)
        {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

/// The HFP indicators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Indicators {
    /// Network service availability (`0` through `1`).
    pub service: u8,
    /// Call indicator (`0` through `1`).
    pub call: u8,
    /// Call setup state (`0` through `3`).
    pub call_setup: u8,
    /// Call held state (`0` through `2`).
    pub call_held: u8,
    /// Signal strength (`0` through `5`).
    pub signal: u8,
    /// Roaming state (`0` through `1`).
    pub roam: u8,
    /// Battery charge (`0` through `5`).
    pub battery: u8,
}

impl Indicators {
    /// The default Audio Gateway indicators.
    pub const DEFAULT: Self = Self {
        service: 1,
        call: 0,
        call_setup: 0,
        call_held: 0,
        signal: 5,
        roam: 0,
        battery: 5,
    };
}

impl Default for Indicators {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The call state derived from the HFP indicators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CallState {
    /// No call is present.
    Idle,
    /// An incoming call is ringing.
    Incoming,
    /// An outgoing call is being dialled.
    Dialing,
    /// An outgoing call is alerting.
    Alerting,
    /// A call is active.
    Active,
    /// A call is on hold and no call is active.
    Held,
    /// One call is active and another is held.
    ActiveAndHeld,
}

impl CallState {
    /// Derives the call state from HFP indicator values.
    pub const fn from_indicators(indicators: Indicators) -> Self {
        match indicators.call_setup {
            1 => Self::Incoming,
            2 => Self::Dialing,
            3 => Self::Alerting,
            _ => match (indicators.call, indicators.call_held) {
                (0, _) => Self::Idle,
                (_, 1) => Self::Held,
                (_, 2) => Self::ActiveAndHeld,
                _ => Self::Active,
            },
        }
    }

    /// Returns the indicator values for this state, preserving service, signal,
    /// roaming, and battery.
    pub const fn apply(self, mut indicators: Indicators) -> Indicators {
        match self {
            Self::Idle => {
                indicators.call = 0;
                indicators.call_setup = 0;
                indicators.call_held = 0;
            }
            Self::Incoming => {
                indicators.call = 0;
                indicators.call_setup = 1;
                indicators.call_held = 0;
            }
            Self::Dialing => {
                indicators.call = 0;
                indicators.call_setup = 2;
                indicators.call_held = 0;
            }
            Self::Alerting => {
                indicators.call = 0;
                indicators.call_setup = 3;
                indicators.call_held = 0;
            }
            Self::Active => {
                indicators.call = 1;
                indicators.call_setup = 0;
                indicators.call_held = 0;
            }
            Self::Held => {
                indicators.call = 1;
                indicators.call_setup = 0;
                indicators.call_held = 1;
            }
            Self::ActiveAndHeld => {
                indicators.call = 1;
                indicators.call_setup = 0;
                indicators.call_held = 2;
            }
        }
        indicators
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
/// [`HfpInput::ScoConnected`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HfpAction<'a> {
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

impl<'a> HfpAction<'a> {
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

/// An application-visible HFP event.
///
/// Unless noted otherwise, `handle` is the ACL connection handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HfpEvent {
    /// The Service Level Connection is established.
    ServiceLevelConnection {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The SCO/eSCO audio link is up.
    AudioConnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Negotiated speech codec.
        codec: AudioCodec,
    },
    /// The SCO/eSCO audio link is down.
    AudioDisconnected {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The peer's indicators changed.
    Indicators {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Current indicator values.
        indicators: Indicators,
    },
    /// The call state derived from the indicators changed.
    CallState {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Current call state.
        state: CallState,
    },
    /// The peer changed a volume setting.
    Volume {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Requested speaker gain (0 through 15).
        speaker: u8,
        /// Requested microphone gain (0 through 15).
        microphone: u8,
    },
    /// The Audio Gateway sent `RING`.
    Ring {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The Audio Gateway reported a calling line identity.
    Clip {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Calling number.
        number: PhoneNumber,
    },
    /// The Hands-Free unit dialled a number.
    Dial {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Dialled number.
        number: PhoneNumber,
    },
    /// The Hands-Free unit requested a redial.
    Redial {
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

/// A normalized core event the application forwards to an HFP facade.
#[derive(Clone, Copy, Debug)]
pub enum HfpInput<'a> {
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

impl<'a> HfpInput<'a> {
    /// Maps a core event to the HFP facade input it affects.
    ///
    /// Events that no HFP role consumes return `None`.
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

impl<'a> HfpInput<'a> {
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

/// Common interface implemented by [`HfpHandsFree`] and [`HfpAudioGateway`].
pub trait HfpFacade {
    /// Returns the local role.
    fn role(&self) -> HfpRole;

    /// Returns the configuration.
    fn config(&self) -> HfpConfig;

    /// Returns the current state.
    fn state(&self) -> HfpState;

    /// Returns the bound ACL connection handle.
    fn handle(&self) -> Option<ConnHandle>;

    /// Returns the open RFCOMM DLCI.
    fn dlci(&self) -> Option<u8>;

    /// Returns whether the Service Level Connection is open.
    fn is_connected(&self) -> bool;

    /// Returns whether the SCO audio link is up.
    fn is_audio_active(&self) -> bool;

    /// Returns the negotiated speech codec.
    fn codec(&self) -> AudioCodec;

    /// Returns the local speaker gain.
    fn speaker_gain(&self) -> u8;

    /// Returns the local microphone gain.
    fn microphone_gain(&self) -> u8;

    /// Returns the most recent gains requested by the peer.
    fn peer_gains(&self) -> (u8, u8);

    /// Returns the peer feature mask from `AT+BRSF` or `+BRSF`.
    fn peer_features(&self) -> u32;

    /// Returns the current call state.
    fn call_state(&self) -> CallState;

    /// Returns the current indicator values.
    fn indicators(&self) -> Indicators;

    /// Copies 8-bit PCM samples into the transmit ring.
    ///
    /// The samples are interpreted as 8 kHz narrowband samples. Returns the
    /// number accepted; the remainder is dropped and reported as
    /// [`HfpEvent::PcmOverrun`].
    fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error>;

    /// Copies 16-bit PCM samples into the transmit ring.
    fn write_pcm_i16(&mut self, samples: &[i16]) -> Result<usize, Error>;

    /// Reads 8-bit PCM samples from the receive ring.
    fn read_pcm(&mut self, out: &mut [i8]) -> usize;

    /// Reads 16-bit PCM samples from the receive ring.
    fn read_pcm_i16(&mut self, out: &mut [i16]) -> usize;

    /// Returns the number of samples buffered for transmission.
    fn buffered_samples(&self) -> usize;

    /// Returns the next queued action.
    fn poll_action(&mut self) -> Option<HfpAction<'_>>;

    /// Returns the next application event.
    fn poll_event(&mut self) -> Option<HfpEvent>;

    /// Returns the number of events dropped because the queue was full.
    fn events_dropped(&self) -> u32;

    /// Returns the number of malformed AT lines observed.
    fn protocol_errors(&self) -> u32;

    /// Consumes one normalized core event.
    fn handle_core_event(&mut self, now: Instant, input: HfpInput<'_>) -> Result<(), Error>;

    /// Expires timers and retries deferred operations.
    fn handle_timeout(&mut self, now: Instant);

    /// Returns the next profile deadline.
    fn next_deadline(&self) -> Option<Instant>;

    /// Tears down the profile session.
    fn disconnect(&mut self, now: Instant) -> Result<(), Error>;
}

macro_rules! impl_hfp_facade {
    ($type:ident) => {
        impl<'a, const SCO_PACKET: usize, const EVENTS: usize> HfpFacade
            for $type<'a, SCO_PACKET, EVENTS>
        {
            fn role(&self) -> HfpRole {
                self.engine.role()
            }

            fn config(&self) -> HfpConfig {
                self.engine.config()
            }

            fn state(&self) -> HfpState {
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

            fn codec(&self) -> AudioCodec {
                self.engine.codec()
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

            fn peer_features(&self) -> u32 {
                self.engine.peer_features()
            }

            fn call_state(&self) -> CallState {
                self.engine.call_state()
            }

            fn indicators(&self) -> Indicators {
                self.engine.indicators()
            }

            fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error> {
                self.engine.write_pcm(samples)
            }

            fn write_pcm_i16(&mut self, samples: &[i16]) -> Result<usize, Error> {
                self.engine.write_pcm_i16(samples)
            }

            fn read_pcm(&mut self, out: &mut [i8]) -> usize {
                self.engine.read_pcm(out)
            }

            fn read_pcm_i16(&mut self, out: &mut [i16]) -> usize {
                self.engine.read_pcm_i16(out)
            }

            fn buffered_samples(&self) -> usize {
                self.engine.buffered_samples()
            }

            fn poll_action(&mut self) -> Option<HfpAction<'_>> {
                self.engine.poll_action(&mut self.rfcomm)
            }

            fn poll_event(&mut self) -> Option<HfpEvent> {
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
                input: HfpInput<'_>,
            ) -> Result<(), Error> {
                if let Some(rfcomm_input) = input.rfcomm() {
                    let result = self.rfcomm.handle_core_event(now, rfcomm_input);
                    if matches!(input, HfpInput::Disconnected { .. }) {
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

impl_hfp_facade!(HfpHandsFree);
impl_hfp_facade!(HfpAudioGateway);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_masks_match_the_hfp_bits() {
        let config = HfpConfig::hands_free();
        assert_eq!(config.hf_features(), 0x0077);
        assert_eq!(config.ag_features(), 0x01eb);
        assert_eq!(config.profile_version(), sdp::HFP_VERSION_CVSD);

        let config = HfpConfig::hands_free().with_wideband(true);
        assert_eq!(config.hf_features(), 0x02f7);
        assert_eq!(config.ag_features(), 0x0beb);
        assert_eq!(config.profile_version(), sdp::HFP_VERSION_WIDEBAND);
        assert_eq!(config.codecs.mask(), 0b110);
    }

    #[test]
    fn codec_ids_and_rates_match_hfp() {
        assert_eq!(AudioCodec::Cvsd.id(), 1);
        assert_eq!(AudioCodec::Msbc.id(), 2);
        assert_eq!(AudioCodec::from_id(1), Some(AudioCodec::Cvsd));
        assert_eq!(AudioCodec::from_id(2), Some(AudioCodec::Msbc));
        assert_eq!(AudioCodec::from_id(3), None);
        assert_eq!(AudioCodec::Cvsd.sample_rate(), 8_000);
        assert_eq!(AudioCodec::Msbc.sample_rate(), 16_000);
        assert_eq!(AudioCodec::Cvsd.packet_samples(), 60);
        assert_eq!(AudioCodec::Msbc.packet_samples(), 120);
    }

    #[test]
    fn call_state_round_trips_through_the_indicators() {
        for state in [
            CallState::Idle,
            CallState::Incoming,
            CallState::Dialing,
            CallState::Alerting,
            CallState::Active,
            CallState::Held,
            CallState::ActiveAndHeld,
        ] {
            assert_eq!(
                CallState::from_indicators(state.apply(Indicators::DEFAULT)),
                state
            );
        }
    }
}
