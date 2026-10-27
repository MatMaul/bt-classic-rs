//! Shared AVRCP profile types and the normalised core input.
//!
//! The controller and target facades consume [`AvrcpInput`] and emit
//! [`AvrcpAction`] values that the application applies to the core `Stack`.

use bt_classic_core::{
    AttributeList, AttributeRange, ChannelDirection, ChannelId, ConnHandle, ConnectionResult,
    DEFAULT_MTU, DefaultStack, Duration, Error as CoreError, Event, Instant, L2capChannelParams,
    PendingActions, PsmPolicy, SdpError, SecurityRequirements, SecurityState, Status, Uuid,
};

use crate::error::Error;
use crate::pdu::{AvrcpStatus, NotificationEvent, PlayStatus};

/// Maximum number of queued application events.
pub const MAX_EVENTS: usize = 16;

/// Maximum number of metadata blocks kept for borrowed `Metadata` events.
pub const MAX_METADATA_BLOCKS: usize = 2;

/// Maximum encoded metadata block.
pub const MAX_METADATA: usize = 512;

/// The largest AVRCP PDU accepted on the control channel.
pub const MAX_CONTROL_MESSAGE: usize = 512;

/// The largest AVRCP PDU accepted on the browsing channel.
pub const MAX_BROWSING_MESSAGE: usize = 512;

/// The default transaction timeout.
pub const DEFAULT_TRANSACTION_TIMEOUT: Duration = Duration::from_millis(2_000);

/// The default maximum SDP response size.
pub const DEFAULT_SDP_MAX_BYTES: u16 = 512;

/// The local AVRCP role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AvrcpRole {
    /// A/V Remote Control Controller (CT).
    Controller,
    /// A/V Remote Control Target (TG).
    Target,
}

/// The kind of image transferred over the AVRCP 1.6 cover-art channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CoverArtKind {
    /// An image-properties document (`x-bt/img-properties`).
    Properties,
    /// A full image (`x-bt/img-img`).
    Image,
    /// A linked thumbnail (`x-bt/img-thm`).
    Thumbnail,
}

impl CoverArtKind {
    /// Returns the BIP object type.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Properties => bt_classic_obex::IMAGE_PROPERTIES_TYPE,
            Self::Image => bt_classic_obex::IMAGE_TYPE,
            Self::Thumbnail => bt_classic_obex::LINKED_THUMBNAIL_TYPE,
        }
    }

    pub(crate) const fn from_object(object: bt_classic_obex::BipObjectType) -> Self {
        match object {
            bt_classic_obex::BipObjectType::ImageProperties => Self::Properties,
            bt_classic_obex::BipObjectType::Image => Self::Image,
            bt_classic_obex::BipObjectType::LinkedThumbnail => Self::Thumbnail,
        }
    }
}

/// The profile state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AvrcpState {
    /// No link or AVRCP channel is active.
    Idle,
    /// `connect` was requested and the ACL handle is unknown.
    WaitingForLink,
    /// The link must satisfy the configured security policy first.
    WaitingForSecurity,
    /// SDP discovery is in progress.
    Discovering,
    /// The AVCTP control channel is opening.
    Connecting,
    /// A target is waiting for an inbound AVCTP channel.
    Listening,
    /// The AVCTP control channel is open.
    Connected,
    /// The AVCTP browsing channel is opening.
    BrowsingConnecting,
    /// Both the control and browsing channels are open.
    Browsing,
}

/// An AVRCP passthrough operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PassthroughOperation {
    /// Select.
    Select,
    /// Up.
    Up,
    /// Down.
    Down,
    /// Left.
    Left,
    /// Right.
    Right,
    /// Root menu.
    RootMenu,
    /// Setup menu.
    SetupMenu,
    /// Contents menu.
    ContentsMenu,
    /// Favorite menu.
    FavoriteMenu,
    /// Exit.
    Exit,
    /// Volume up.
    VolumeUp,
    /// Volume down.
    VolumeDown,
    /// Mute.
    Mute,
    /// Play.
    Play,
    /// Stop.
    Stop,
    /// Pause.
    Pause,
    /// Record.
    Record,
    /// Rewind.
    Rewind,
    /// Fast forward.
    FastForward,
    /// Eject.
    Eject,
    /// Forward.
    Forward,
    /// Backward.
    Backward,
    /// An operation this revision does not name.
    Unknown(u8),
}

impl PassthroughOperation {
    /// Decodes a passthrough operation identifier.
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x7f {
            0x00 => Self::Select,
            0x01 => Self::Up,
            0x02 => Self::Down,
            0x03 => Self::Left,
            0x04 => Self::Right,
            0x09 => Self::RootMenu,
            0x0a => Self::SetupMenu,
            0x0b => Self::ContentsMenu,
            0x0c => Self::FavoriteMenu,
            0x0d => Self::Exit,
            0x41 => Self::VolumeUp,
            0x42 => Self::VolumeDown,
            0x43 => Self::Mute,
            0x44 => Self::Play,
            0x45 => Self::Stop,
            0x46 => Self::Pause,
            0x47 => Self::Record,
            0x48 => Self::Rewind,
            0x49 => Self::FastForward,
            0x4a => Self::Eject,
            0x4b => Self::Forward,
            0x4c => Self::Backward,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire value.
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Select => 0x00,
            Self::Up => 0x01,
            Self::Down => 0x02,
            Self::Left => 0x03,
            Self::Right => 0x04,
            Self::RootMenu => 0x09,
            Self::SetupMenu => 0x0a,
            Self::ContentsMenu => 0x0b,
            Self::FavoriteMenu => 0x0c,
            Self::Exit => 0x0d,
            Self::VolumeUp => 0x41,
            Self::VolumeDown => 0x42,
            Self::Mute => 0x43,
            Self::Play => 0x44,
            Self::Stop => 0x45,
            Self::Pause => 0x46,
            Self::Record => 0x47,
            Self::Rewind => 0x48,
            Self::FastForward => 0x49,
            Self::Eject => 0x4a,
            Self::Forward => 0x4b,
            Self::Backward => 0x4c,
            Self::Unknown(raw) => raw,
        }
    }
}

/// The metadata a target reports from `GetElementAttributes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct MetadataConfig {
    /// Track title.
    pub title: &'static [u8],
    /// Track artist.
    pub artist: &'static [u8],
    /// Track album.
    pub album: &'static [u8],
    /// Track genre.
    pub genre: &'static [u8],
    /// Track number.
    pub track_number: u16,
    /// Total number of tracks.
    pub total_tracks: u16,
}

impl MetadataConfig {
    /// Empty metadata.
    pub const EMPTY: Self = Self {
        title: &[],
        artist: &[],
        album: &[],
        genre: &[],
        track_number: 0,
        total_tracks: 0,
    };
}

impl Default for MetadataConfig {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// The default target behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct TargetConfig {
    /// Currently playing metadata.
    pub metadata: MetadataConfig,
    /// Playback status.
    pub play_status: PlayStatus,
    /// Track length in milliseconds.
    pub track_length_ms: u32,
    /// Current playback position in milliseconds.
    pub track_position_ms: u32,
    /// Absolute volume, 0 through 127.
    pub volume: u8,
    /// Addressed player identifier.
    pub player_id: u16,
    /// Browsed player identifier.
    pub browsed_player_id: u16,
    /// UID counter reported during browsing.
    pub uid_counter: u16,
    /// Number of items in the browsed folder.
    pub total_items: u32,
    /// Supported notification events, indexed by event identifier.
    pub supported_events: u16,
    /// Image handle returned for `DefaultCoverArt`.
    ///
    /// Empty disables the attribute. AVRCP 1.6 uses a seven-character ASCII
    /// handle; applications normally set this to the handle advertised by
    /// their BIP Imaging Responder.
    pub default_cover_art: &'static [u8],
}

impl TargetConfig {
    /// A target with a stopped player and no metadata.
    pub const DEFAULT: Self = Self {
        metadata: MetadataConfig::EMPTY,
        play_status: PlayStatus::Stopped,
        track_length_ms: 0,
        track_position_ms: 0,
        volume: 0x40,
        player_id: 1,
        browsed_player_id: 1,
        uid_counter: 1,
        total_items: 0,
        supported_events: 0x3ffe,
        default_cover_art: &[],
    };

    /// Returns whether `event` is advertised.
    pub const fn supports(&self, event: NotificationEvent) -> bool {
        let raw = event.as_raw();
        raw < 16 && self.supported_events & (1 << raw) != 0
    }
}

impl Default for TargetConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// AVRCP 1.6 cover-art transport configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct CoverArtConfig {
    /// Whether the controller/target exposes BIP Image Pull cover art.
    ///
    /// The target must also advertise the AVRCP `COVER_ART` feature and a BIP
    /// Imaging Responder SDP record. The controller must have the matching
    /// `GET_IMAGE_PROPERTIES`, `GET_IMAGE`, and `GET_LINKED_THUMBNAIL` bits.
    pub enabled: bool,
    /// L2CAP parameters for the cover-art OBEX channel.
    pub params: L2capChannelParams,
    /// Maximum SDP response size used during BIP discovery.
    pub sdp_max_bytes: u16,
    /// Maximum OBEX packet size advertised and generated.
    pub max_packet: u16,
    /// Request single-response mode for cover-art transfers.
    pub srm: bool,
    /// Time to wait for an OBEX response.
    pub response_timeout: Duration,
}

impl CoverArtConfig {
    /// Cover art disabled with defaults ready for the OBEX transport.
    pub const DEFAULT: Self = Self {
        enabled: false,
        params: L2capChannelParams::basic(DEFAULT_MTU),
        sdp_max_bytes: DEFAULT_SDP_MAX_BYTES,
        max_packet: 512,
        srm: true,
        response_timeout: Duration::from_secs(20),
    };
}

impl Default for CoverArtConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// AVRCP configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct AvrcpConfig {
    /// Optional security requirements for the ACL link.
    pub security: Option<SecurityRequirements>,
    /// Whether the optional browsing channel is opened.
    pub browsing: bool,
    /// Fall back to the well-known AVCTP control PSM when SDP discovery fails.
    ///
    /// Consumer sinks always keep AVCTP on PSM `0x0017`, and some do not publish
    /// a usable AVRCP SDP record. When this is set, a controller that fails to
    /// discover the target reports [`AvrcpEvent::DiscoveryFallback`] and opens
    /// the control channel on the well-known PSM instead of failing.
    pub control_psm_fallback: bool,
    /// L2CAP parameters used for the AVCTP control channel.
    ///
    /// The default asks for Basic mode but accepts either mode, so a peer that
    /// requests Enhanced Retransmission mode (CSR-based sinks such as Bose
    /// speakers, for example) is followed and the channel settles on ERTM. Set
    /// [`bt_classic_core::L2capChannelParams::mode`] to ERTM to ask for it
    /// first, or narrow
    /// [`bt_classic_core::L2capChannelParams::accept_modes`] to enforce a mode.
    pub control_params: L2capChannelParams,
    /// L2CAP parameters used for the browsing channel.
    ///
    /// The default asks for Basic mode and accepts either mode, which covers
    /// peers that require Enhanced Retransmission mode (BlueKitchen BTstack,
    /// for example) and peers that use Basic mode.
    pub browsing_params: L2capChannelParams,
    /// Maximum SDP response size.
    pub sdp_max_bytes: u16,
    /// Transaction timeout.
    pub transaction_timeout: Duration,
    /// AVRCP 1.6 cover art over OBEX/BIP Image Pull.
    pub cover_art: CoverArtConfig,
    /// Default target state and behaviour.
    pub target: TargetConfig,
}

impl AvrcpConfig {
    /// The default configuration.
    pub const DEFAULT: Self = Self {
        security: None,
        browsing: true,
        control_psm_fallback: true,
        control_params: L2capChannelParams::basic(DEFAULT_MTU),
        browsing_params: L2capChannelParams::basic(DEFAULT_MTU),
        sdp_max_bytes: DEFAULT_SDP_MAX_BYTES,
        transaction_timeout: DEFAULT_TRANSACTION_TIMEOUT,
        cover_art: CoverArtConfig::DEFAULT,
        target: TargetConfig::DEFAULT,
    };

    /// Returns the PSM policy for inbound AVCTP control channels.
    pub const fn control_psm_policy(&self) -> PsmPolicy {
        let mut policy = PsmPolicy::from_channel_params(self.control_params);
        if let Some(security) = self.security {
            policy.security = security;
        }
        policy
    }

    /// Returns the PSM policy for inbound AVCTP browsing channels.
    pub const fn browsing_psm_policy(&self) -> PsmPolicy {
        let mut policy = PsmPolicy::from_channel_params(self.browsing_params);
        if let Some(security) = self.security {
            policy.security = security;
        }
        policy
    }

    /// Returns the PSM policy for the cover-art OBEX channel.
    pub const fn cover_art_psm_policy(&self) -> PsmPolicy {
        let mut policy = PsmPolicy::from_channel_params(self.cover_art.params);
        if let Some(security) = self.security {
            policy.security = security;
        }
        policy
    }
}

impl Default for AvrcpConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An action the application must apply to the core stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvrcpAction<'a> {
    /// Open an SDP channel to the peer.
    SdpConnect {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Issue a combined service search and attribute request.
    SdpSearch {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Service search pattern.
        pattern: &'a [Uuid],
        /// Attribute ranges to request.
        attributes: &'a [AttributeRange],
        /// Maximum response size.
        max_bytes: u16,
    },
    /// Continue an SDP transaction after a partial response.
    SdpContinue {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Close the SDP channel.
    SdpDisconnect {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Open an outbound L2CAP channel.
    L2capConnect {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Destination PSM.
        psm: u16,
        /// Channel parameters.
        params: L2capChannelParams,
    },
    /// Accept an inbound L2CAP channel.
    L2capAccept {
        /// Local channel identifier.
        cid: ChannelId,
        /// Channel parameters.
        params: L2capChannelParams,
    },
    /// Reject an inbound L2CAP channel.
    L2capReject {
        /// Local channel identifier.
        cid: ChannelId,
        /// Rejection result.
        result: ConnectionResult,
    },
    /// Send one complete L2CAP SDU on a channel.
    L2capSend {
        /// Local channel identifier.
        cid: ChannelId,
        /// SDU bytes.
        data: &'a [u8],
    },
    /// Close an L2CAP channel.
    L2capDisconnect {
        /// Local channel identifier.
        cid: ChannelId,
    },
}

impl<'a> AvrcpAction<'a> {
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
            Self::SdpConnect { handle } => pending.sdp.connect(stack, now, handle),
            Self::SdpSearch {
                handle,
                pattern,
                attributes,
                max_bytes,
            } => stack.sdp_search_attributes(handle, pattern, attributes, max_bytes),
            Self::SdpContinue { handle } => stack.sdp_continue(handle),
            Self::SdpDisconnect { handle } => pending.sdp.disconnect(stack, handle),
            Self::L2capConnect {
                handle,
                psm,
                params,
            } => pending.l2cap.connect(stack, now, handle, psm, params),
            Self::L2capAccept { cid, params } => {
                match stack.l2cap_accept_with_params(cid, params) {
                    Ok(()) | Err(CoreError::NotFound) => Ok(()),
                    Err(error) => Err(error),
                }
            }
            Self::L2capReject { cid, result } => match stack.l2cap_reject(cid, result) {
                Ok(()) | Err(CoreError::NotFound) => Ok(()),
                Err(error) => Err(error),
            },
            Self::L2capSend { cid, data } => pending.l2cap.send(stack, cid, data),
            Self::L2capDisconnect { cid } => pending.l2cap.disconnect(stack, cid),
        }
    }
}

/// An application-visible AVRCP event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvrcpEvent<'a> {
    /// The AVCTP control channel opened.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local role.
        role: AvrcpRole,
    },
    /// The AVCTP browsing channel opened.
    BrowsingConnected {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The AVCTP browsing channel closed.
    BrowsingDisconnected {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// A passthrough operation was received or acknowledged.
    Passthrough {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Operation.
        operation: PassthroughOperation,
        /// Whether the button is pressed.
        pressed: bool,
    },
    /// A registered notification changed.
    Notification {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Notification event.
        event: NotificationEvent,
    },
    /// The absolute volume changed.
    Volume {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Absolute volume, 0 through 127.
        absolute: u8,
    },
    /// The cover-art OBEX/BIP connection is established.
    CoverArtConnected {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// A target received a BIP Image Pull request.
    ///
    /// The application answers with
    /// [`crate::AvrcpTarget::respond_cover_art`] or
    /// [`crate::AvrcpTarget::respond_cover_art_error`].
    CoverArtRequest {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The requested object type, when recognised.
        kind: Option<CoverArtKind>,
        /// The requested image handle, when supplied.
        image_handle: Option<bt_classic_obex::ImageHandle>,
        /// Whether the peer requested single-response mode.
        srm: bool,
    },
    /// A target should continue streaming the current cover-art object.
    CoverArtContinue {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object being transferred.
        kind: CoverArtKind,
    },
    /// A cover-art body chunk was received.
    CoverArtData {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object being transferred.
        kind: CoverArtKind,
        /// Chunk bytes. Valid until the next ingress call.
        data: &'a [u8],
        /// Whether this chunk ended the object.
        end: bool,
    },
    /// A cover-art transfer completed.
    CoverArtComplete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object that was transferred, when known.
        kind: Option<CoverArtKind>,
        /// Final OBEX response code.
        response: bt_classic_obex::ResponseCode,
    },
    /// A cover-art response header arrived before its body.
    CoverArtResponse {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object being transferred, when known.
        kind: Option<CoverArtKind>,
        /// OBEX response code.
        response: bt_classic_obex::ResponseCode,
        /// The `Length` header, when supplied.
        length: Option<u32>,
    },
    /// The cover-art OBEX connection closed.
    CoverArtDisconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason or local termination status.
        reason: Status,
    },
    /// The target returned its media attributes.
    ///
    /// `attributes` is the encoded `GetElementAttributes` response parameter
    /// list: an attribute count followed by `id`, character set, length, and
    /// value entries. It remains valid until the next ingress call. Use
    /// [`crate::pdu::ElementAttributes::parse`] to decode it.
    Metadata {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Encoded element attribute list.
        attributes: &'a [u8],
    },
    /// The target returned its play status.
    PlayStatus {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Playback status.
        status: PlayStatus,
    },
    /// The target returned its capabilities.
    Capabilities {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Capability identifier.
        capability: u8,
        /// Capability bytes (event identifiers or 24-bit company identifiers).
        data: [u8; 24],
        /// Number of valid bytes in `data`.
        len: u8,
    },
    /// The target returned unit information.
    UnitInfo {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Unit type.
        unit_type: u8,
        /// Company identifier.
        company_id: u32,
        /// Unit unique identifier.
        unit_id: [u8; 8],
    },
    /// The target returned subunit information.
    SubunitInfo {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Subunit page.
        page: u8,
        /// Packed subunit types.
        data: [u8; 4],
    },
    /// A browsing command completed.
    BrowsingResponse {
        /// ACL connection handle.
        handle: ConnHandle,
        /// PDU identifier.
        pdu: u8,
        /// Response status.
        status: AvrcpStatus,
        /// UID counter, when the PDU reports one.
        uid_counter: u16,
        /// Item count, when the PDU reports one.
        item_count: u32,
    },
    /// The ACL link disconnected.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// The link does not satisfy the configured security policy.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// SDP discovery failed and the controller is trying the well-known
    /// AVCTP control PSM instead.
    DiscoveryFallback {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The discovery error that triggered the fallback.
        error: Error,
    },
    /// A recoverable or terminal profile error.
    Error(Error),
}

/// A normalised core event the application forwards to the profile.
#[derive(Clone, Copy, Debug)]
pub enum AvrcpInput<'a> {
    /// An ACL link was established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Peer address.
        addr: bt_classic_core::BdAddr,
    },
    /// The peer requested an inbound L2CAP channel.
    L2capChannelRequest {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Requested PSM.
        psm: u16,
    },
    /// An L2CAP channel completed configuration.
    L2capChannelOpened {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Channel PSM.
        psm: u16,
        /// Peer receive MTU.
        mtu: u16,
        /// Whether the local stack opened the channel or accepted it from the
        /// peer.
        direction: ChannelDirection,
    },
    /// A complete L2CAP SDU was received.
    L2capData {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// SDU bytes.
        data: &'a [u8],
    },
    /// An L2CAP channel closed.
    L2capChannelClosed {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// An L2CAP channel has room for another SDU.
    L2capTxReady {
        /// Local channel identifier.
        cid: ChannelId,
    },
    /// The link security changed.
    SecurityState {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Current security state.
        state: SecurityState,
    },
    /// The core blocked a channel until the link is secured.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// The ACL link disconnected.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// An SDP service record was returned.
    SdpServiceRecord {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Record handle.
        record_handle: u32,
        /// Decoded attributes.
        attributes: AttributeList<'a>,
    },
    /// The SDP transaction completed.
    SdpComplete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Total number of records.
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
        error: SdpError,
    },
}

impl<'a> AvrcpInput<'a> {
    /// Maps a core event to the AVRCP facade input it affects.
    ///
    /// Events that no AVRCP role consumes return `None`.
    pub fn from_event(event: &Event<'a>) -> Option<Self> {
        Some(match event {
            Event::Connected { handle, addr, .. } => Self::Connected {
                handle: *handle,
                addr: *addr,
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
            Event::Disconnected { handle, reason, .. } => Self::Disconnected {
                handle: *handle,
                reason: *reason,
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
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::{ErtmParams, L2capMode, L2capModeMask};

    #[test]
    fn control_psm_policy_follows_the_control_params() {
        let config = AvrcpConfig {
            control_params: L2capChannelParams::enhanced_retransmission(400, ErtmParams::new())
                .with_accept_modes(L2capModeMask::ENHANCED_RETRANSMISSION),
            ..AvrcpConfig::default()
        };
        let policy = config.control_psm_policy();
        assert_eq!(policy.mtu, 400);
        assert_eq!(policy.mode, L2capMode::EnhancedRetransmission);
        assert_eq!(policy.accept_modes, L2capModeMask::ENHANCED_RETRANSMISSION);
        assert!(!policy.auto_accept);
    }
}
