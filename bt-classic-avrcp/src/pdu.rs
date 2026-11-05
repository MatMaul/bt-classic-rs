//! AVRCP PDU coding for the control and browsing channels.
//!
//! Control PDUs travel inside an AV/C vendor-dependent frame. Browsing PDUs
//! travel directly after the AVCTP profile identifier, with a 16-bit parameter
//! length. Both directions are codec-only: no buffer is allocated.

use bt_classic_core::wire::{Reader, Writer};

/// Get the target's supported capabilities.
pub const PDU_GET_CAPABILITIES: u8 = 0x10;
/// List player application setting attributes.
pub const PDU_LIST_PLAYER_APPLICATION_SETTING_ATTRIBUTES: u8 = 0x11;
/// List the values of a player application setting.
pub const PDU_LIST_PLAYER_APPLICATION_SETTING_VALUES: u8 = 0x12;
/// Read the current player application settings.
pub const PDU_GET_CURRENT_PLAYER_APPLICATION_SETTING_VALUE: u8 = 0x13;
/// Write player application settings.
pub const PDU_SET_PLAYER_APPLICATION_SETTING_VALUE: u8 = 0x14;
/// Read player application setting attribute display text.
pub const PDU_GET_PLAYER_APPLICATION_SETTING_ATTRIBUTE_TEXT: u8 = 0x15;
/// Read player application setting value display text.
pub const PDU_GET_PLAYER_APPLICATION_SETTING_VALUE_TEXT: u8 = 0x16;
/// Inform the target of the displayable character set.
pub const PDU_INFORM_DISPLAYABLE_CHARACTER_SET: u8 = 0x17;
/// Inform the target of the controller's battery status.
pub const PDU_INFORM_BATTERY_STATUS_OF_CT: u8 = 0x18;
/// Read the currently playing item attributes.
pub const PDU_GET_ELEMENT_ATTRIBUTES: u8 = 0x20;
/// Read the play status.
pub const PDU_GET_PLAY_STATUS: u8 = 0x30;
/// Register for a notification.
pub const PDU_REGISTER_NOTIFICATION: u8 = 0x31;
/// Request the rest of a fragmented response.
pub const PDU_REQUEST_CONTINUING_RESPONSE: u8 = 0x40;
/// Abort a continuing response.
pub const PDU_ABORT_CONTINUING_RESPONSE: u8 = 0x41;
/// Set the absolute volume.
pub const PDU_SET_ABSOLUTE_VOLUME: u8 = 0x50;
/// Select the addressed player.
pub const PDU_SET_ADDRESSED_PLAYER: u8 = 0x60;
/// Select the browsed player.
pub const PDU_SET_BROWSED_PLAYER: u8 = 0x70;
/// List folder items.
pub const PDU_GET_FOLDER_ITEMS: u8 = 0x71;
/// Change the browsed folder.
pub const PDU_CHANGE_PATH: u8 = 0x72;
/// Read item attributes during browsing.
pub const PDU_GET_ITEM_ATTRIBUTES: u8 = 0x73;
/// Read the number of items in a scope.
pub const PDU_GET_TOTAL_NUMBER_OF_ITEMS: u8 = 0x75;
/// Search the browsed media player.
pub const PDU_SEARCH: u8 = 0x80;
/// A generic rejection.
pub const PDU_GENERAL_REJECT: u8 = 0xa0;

/// The `MediaPlayer` browsing scope.
pub const SCOPE_MEDIA_PLAYER: u8 = 0x00;
/// The `Filesystem` browsing scope.
pub const SCOPE_FILESYSTEM: u8 = 0x01;
/// The `NowPlaying` browsing scope.
pub const SCOPE_NOW_PLAYING: u8 = 0x02;
/// The `Search` browsing scope.
pub const SCOPE_SEARCH: u8 = 0x03;
/// The root folder UID.
pub const ROOT_FOLDER_UID: [u8; 8] = [0; 8];

/// The `All` media attribute selector.
pub const MEDIA_ATTRIBUTE_ALL: u32 = 0x0000_0000;
/// The `None` media attribute selector.
pub const MEDIA_ATTRIBUTE_NONE: u32 = 0xffff_ffff;
/// The title media attribute.
pub const MEDIA_ATTRIBUTE_TITLE: u32 = 0x0000_0001;
/// The artist media attribute.
pub const MEDIA_ATTRIBUTE_ARTIST: u32 = 0x0000_0002;
/// The album media attribute.
pub const MEDIA_ATTRIBUTE_ALBUM: u32 = 0x0000_0003;
/// The track-number media attribute.
pub const MEDIA_ATTRIBUTE_TRACK: u32 = 0x0000_0004;
/// The total-number-of-tracks media attribute.
pub const MEDIA_ATTRIBUTE_TOTAL_TRACKS: u32 = 0x0000_0005;
/// The genre media attribute.
pub const MEDIA_ATTRIBUTE_GENRE: u32 = 0x0000_0006;
/// The song-length media attribute.
pub const MEDIA_ATTRIBUTE_SONG_LENGTH: u32 = 0x0000_0007;
/// The default cover-art media attribute.
pub const MEDIA_ATTRIBUTE_DEFAULT_COVER_ART: u32 = 0x0000_0008;

/// An error produced while coding an AVRCP PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PduError {
    /// The parameter list is shorter or longer than the PDU requires.
    #[display("malformed AVRCP PDU")]
    Malformed,
    /// The output buffer cannot hold the encoded PDU.
    #[display("AVRCP output buffer too small")]
    BufferTooSmall,
    /// The PDU identifier is not implemented.
    #[display("unsupported AVRCP PDU")]
    Unsupported,
    /// A parameter value is outside its protocol-defined range.
    #[display("invalid AVRCP parameter")]
    InvalidParameter,
}

/// An AVRCP status code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AvrcpStatus {
    /// The operation succeeded.
    Success,
    /// The target did not understand the PDU.
    InvalidCommand,
    /// A parameter identifier is unknown or missing.
    InvalidParameter,
    /// The parameter content is invalid.
    ParameterContentError,
    /// An internal target error occurred.
    InternalError,
    /// The UIDs changed.
    UidChanged,
    /// The direction is invalid.
    InvalidDirection,
    /// The UID does not refer to a directory.
    NotADirectory,
    /// The UID does not exist.
    DoesNotExist,
    /// The scope is invalid.
    InvalidScope,
    /// The requested range is out of bounds.
    RangeOutOfBounds,
    /// The UID refers to a directory.
    UidIsADirectory,
    /// The media is in use.
    MediaInUse,
    /// The now-playing list is full.
    NowPlayingListFull,
    /// Search is not supported.
    SearchNotSupported,
    /// A search is already in progress.
    SearchInProgress,
    /// The player identifier is invalid.
    InvalidPlayerId,
    /// The player is not browsable.
    PlayerNotBrowsable,
    /// The player is not addressed.
    PlayerNotAddressed,
    /// There are no valid search results.
    NoValidSearchResults,
    /// No players are available.
    NoAvailablePlayers,
    /// The addressed player changed.
    AddressedPlayerChanged,
    /// A status code this revision does not define.
    Reserved(u8),
}

impl AvrcpStatus {
    /// Decodes a status code.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x00 => Self::InvalidCommand,
            0x01 => Self::InvalidParameter,
            0x02 => Self::ParameterContentError,
            0x03 => Self::InternalError,
            0x04 => Self::Success,
            0x05 => Self::UidChanged,
            0x06 => Self::Reserved(0x06),
            0x07 => Self::InvalidDirection,
            0x08 => Self::NotADirectory,
            0x09 => Self::DoesNotExist,
            0x0a => Self::InvalidScope,
            0x0b => Self::RangeOutOfBounds,
            0x0c => Self::UidIsADirectory,
            0x0d => Self::MediaInUse,
            0x0e => Self::NowPlayingListFull,
            0x0f => Self::SearchNotSupported,
            0x10 => Self::SearchInProgress,
            0x11 => Self::InvalidPlayerId,
            0x12 => Self::PlayerNotBrowsable,
            0x13 => Self::PlayerNotAddressed,
            0x14 => Self::NoValidSearchResults,
            0x15 => Self::NoAvailablePlayers,
            0x16 => Self::AddressedPlayerChanged,
            other => Self::Reserved(other),
        }
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::InvalidCommand => 0x00,
            Self::InvalidParameter => 0x01,
            Self::ParameterContentError => 0x02,
            Self::InternalError => 0x03,
            Self::Success => 0x04,
            Self::UidChanged => 0x05,
            Self::InvalidDirection => 0x07,
            Self::NotADirectory => 0x08,
            Self::DoesNotExist => 0x09,
            Self::InvalidScope => 0x0a,
            Self::RangeOutOfBounds => 0x0b,
            Self::UidIsADirectory => 0x0c,
            Self::MediaInUse => 0x0d,
            Self::NowPlayingListFull => 0x0e,
            Self::SearchNotSupported => 0x0f,
            Self::SearchInProgress => 0x10,
            Self::InvalidPlayerId => 0x11,
            Self::PlayerNotBrowsable => 0x12,
            Self::PlayerNotAddressed => 0x13,
            Self::NoValidSearchResults => 0x14,
            Self::NoAvailablePlayers => 0x15,
            Self::AddressedPlayerChanged => 0x16,
            Self::Reserved(raw) => raw,
        }
    }

    /// Returns whether the operation succeeded.
    #[must_use]
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }
}

/// A capability identifier used by `GetCapabilities`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CapabilityId {
    /// Company identifiers.
    CompanyId,
    /// Supported notification events.
    Events,
    /// A capability this revision does not define.
    Unknown(u8),
}

impl CapabilityId {
    /// Decodes a capability identifier.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x02 => Self::CompanyId,
            0x03 => Self::Events,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::CompanyId => 0x02,
            Self::Events => 0x03,
            Self::Unknown(raw) => raw,
        }
    }
}

/// An AVRCP notification event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum NotificationEvent {
    /// Playback status changed.
    PlaybackStatusChanged,
    /// The current track changed.
    TrackChanged,
    /// The current track reached its end.
    TrackReachedEnd,
    /// The current track reached its start.
    TrackReachedStart,
    /// The playback position changed.
    PlaybackPositionChanged,
    /// The battery status changed.
    BatteryStatusChanged,
    /// The system status changed.
    SystemStatusChanged,
    /// A player application setting changed.
    PlayerApplicationSettingChanged,
    /// The now-playing content changed.
    NowPlayingContentChanged,
    /// The available players changed.
    AvailablePlayersChanged,
    /// The addressed player changed.
    AddressedPlayerChanged,
    /// The UIDs changed.
    UidsChanged,
    /// The absolute volume changed.
    VolumeChanged,
    /// An event this revision does not define.
    Unknown(u8),
}

impl NotificationEvent {
    /// Decodes an event identifier.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x01 => Self::PlaybackStatusChanged,
            0x02 => Self::TrackChanged,
            0x03 => Self::TrackReachedEnd,
            0x04 => Self::TrackReachedStart,
            0x05 => Self::PlaybackPositionChanged,
            0x06 => Self::BatteryStatusChanged,
            0x07 => Self::SystemStatusChanged,
            0x08 => Self::PlayerApplicationSettingChanged,
            0x09 => Self::NowPlayingContentChanged,
            0x0a => Self::AvailablePlayersChanged,
            0x0b => Self::AddressedPlayerChanged,
            0x0c => Self::UidsChanged,
            0x0d => Self::VolumeChanged,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::PlaybackStatusChanged => 0x01,
            Self::TrackChanged => 0x02,
            Self::TrackReachedEnd => 0x03,
            Self::TrackReachedStart => 0x04,
            Self::PlaybackPositionChanged => 0x05,
            Self::BatteryStatusChanged => 0x06,
            Self::SystemStatusChanged => 0x07,
            Self::PlayerApplicationSettingChanged => 0x08,
            Self::NowPlayingContentChanged => 0x09,
            Self::AvailablePlayersChanged => 0x0a,
            Self::AddressedPlayerChanged => 0x0b,
            Self::UidsChanged => 0x0c,
            Self::VolumeChanged => 0x0d,
            Self::Unknown(raw) => raw,
        }
    }

    /// Returns whether this is a known event.
    #[must_use]
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

/// A playback status value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PlayStatus {
    /// Playback is stopped.
    Stopped,
    /// Playback is playing.
    Playing,
    /// Playback is paused.
    Paused,
    /// The player is seeking forward.
    ForwardSeek,
    /// The player is seeking backward.
    ReverseSeek,
    /// The player reported an error.
    Error,
    /// A status this revision does not define.
    Unknown(u8),
}

impl PlayStatus {
    /// Decodes a play status.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x00 => Self::Stopped,
            0x01 => Self::Playing,
            0x02 => Self::Paused,
            0x03 => Self::ForwardSeek,
            0x04 => Self::ReverseSeek,
            0xff => Self::Error,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Stopped => 0x00,
            Self::Playing => 0x01,
            Self::Paused => 0x02,
            Self::ForwardSeek => 0x03,
            Self::ReverseSeek => 0x04,
            Self::Error => 0xff,
            Self::Unknown(raw) => raw,
        }
    }
}

/// A battery status value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum BatteryStatus {
    /// Battery is normal.
    Normal,
    /// Battery is low.
    Warning,
    /// Battery is critical.
    Critical,
    /// Battery status is unknown.
    Unknown(u8),
}

impl BatteryStatus {
    /// Decodes a battery status.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x00 => Self::Normal,
            0x01 => Self::Warning,
            0x02 => Self::Critical,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Normal => 0x00,
            Self::Warning => 0x01,
            Self::Critical => 0x02,
            Self::Unknown(raw) => raw,
        }
    }
}

/// A system status value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SystemStatus {
    /// The system is powered on.
    PoweredOn,
    /// The system is powered off.
    PoweredOff,
    /// The system is unplugged.
    Unplugged,
    /// A status this revision does not define.
    Unknown(u8),
}

impl SystemStatus {
    /// Decodes a system status.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x00 => Self::PoweredOn,
            0x01 => Self::PoweredOff,
            0x02 => Self::Unplugged,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::PoweredOn => 0x00,
            Self::PoweredOff => 0x01,
            Self::Unplugged => 0x02,
            Self::Unknown(raw) => raw,
        }
    }
}

/// A bounded iterator over 32-bit media attribute identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttributeIds<'a> {
    reader: Reader<'a>,
}

impl<'a> AttributeIds<'a> {
    /// Creates an iterator over big-endian 32-bit identifiers.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(data),
        }
    }

    /// Returns the number of identifiers.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.reader.remaining() / 4
    }

    /// Returns whether the iterator is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.reader.is_empty()
    }

    /// Returns the raw identifier bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.reader.as_slice()
    }
}

impl Iterator for AttributeIds<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        match self.reader.be_u32() {
            Ok(value) => Some(value),
            Err(_) => {
                self.reader = Reader::new(&[]);
                None
            }
        }
    }
}

/// One element attribute returned by `GetElementAttributes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElementAttribute<'a> {
    /// Attribute identifier.
    pub id: u32,
    /// Attribute value bytes. AVRCP defines these as UTF-8 text.
    pub value: &'a [u8],
}

impl<'a> ElementAttribute<'a> {
    /// Returns the value as UTF-8 text, if it is valid.
    pub fn as_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.value).ok()
    }
}

/// A bounded iterator over element attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElementAttributes<'a> {
    data: &'a [u8],
    count: u8,
    index: u8,
}

impl<'a> ElementAttributes<'a> {
    /// Parses an element-attribute list.
    ///
    /// The list starts with a one-octet attribute count, followed by
    /// `count` entries of `id (4), character set (2), length (2), value`.
    pub fn parse(data: &'a [u8]) -> Result<Self, PduError> {
        let mut reader = Reader::new(data);
        let count = reader.u8().map_err(|_| PduError::Malformed)?;
        for _ in 0..count {
            reader.be_u32().map_err(|_| PduError::Malformed)?;
            reader.be_u16().map_err(|_| PduError::Malformed)?;
            let length = reader.be_u16().map_err(|_| PduError::Malformed)? as usize;
            reader.take(length).map_err(|_| PduError::Malformed)?;
        }
        if !reader.is_empty() {
            return Err(PduError::Malformed);
        }
        Ok(Self {
            data: &data[1..],
            count,
            index: 0,
        })
    }

    /// Returns the number of attributes.
    #[must_use]
    pub const fn count(&self) -> u8 {
        self.count
    }
}

impl<'a> Iterator for ElementAttributes<'a> {
    type Item = ElementAttribute<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.count || self.data.len() < 8 {
            return None;
        }
        let mut reader = Reader::new(self.data);
        let id = reader.be_u32().ok()?;
        reader.be_u16().ok()?;
        let length = reader.be_u16().ok()? as usize;
        let value = reader.take(length).ok()?;
        self.data = reader.rest();
        self.index += 1;
        Some(ElementAttribute { id, value })
    }
}

/// Encodes an element-attribute list.
pub fn encode_element_attributes(
    attributes: &[ElementAttribute<'_>],
    out: &mut [u8],
) -> Result<usize, PduError> {
    if attributes.len() > usize::from(u8::MAX) {
        return Err(PduError::InvalidParameter);
    }
    let mut writer = Writer::new(out);
    writer
        .u8(attributes.len() as u8)
        .map_err(|_| PduError::BufferTooSmall)?;
    for attribute in attributes {
        let needed = 8 + attribute.value.len();
        if needed > writer.remaining() {
            return Err(PduError::BufferTooSmall);
        }
        if attribute.value.len() > usize::from(u16::MAX) {
            return Err(PduError::InvalidParameter);
        }
        writer
            .be_u32(attribute.id)
            .map_err(|_| PduError::BufferTooSmall)?;
        writer
            .be_u16(0x006a)
            .map_err(|_| PduError::BufferTooSmall)?;
        writer
            .be_u16(attribute.value.len() as u16)
            .map_err(|_| PduError::BufferTooSmall)?;
        writer
            .bytes(attribute.value)
            .map_err(|_| PduError::BufferTooSmall)?;
    }
    Ok(writer.written())
}

/// An AVRCP command PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    /// Get the target's supported capabilities.
    GetCapabilities {
        /// Capability identifier.
        capability: CapabilityId,
    },
    /// List player application setting attributes.
    ListPlayerApplicationSettingAttributes,
    /// List the values of one player application setting.
    ListPlayerApplicationSettingValues {
        /// Attribute identifier.
        attribute: u8,
    },
    /// Read the current player application settings.
    GetCurrentPlayerApplicationSettingValue {
        /// Requested attribute identifiers.
        attributes: AttributeIds<'a>,
    },
    /// Write player application settings. The slice contains `count` pairs of
    /// `(attribute, value)` octets.
    SetPlayerApplicationSettingValue {
        /// Attribute/value pairs, including the leading count.
        values: &'a [u8],
    },
    /// Read attribute display text.
    GetPlayerApplicationSettingAttributeText {
        /// Requested attribute identifiers.
        attributes: AttributeIds<'a>,
    },
    /// Read value display text.
    GetPlayerApplicationSettingValueText {
        /// Attribute identifier.
        attribute: u8,
        /// Requested value identifiers.
        values: &'a [u8],
    },
    /// Inform the target of the displayable character set.
    InformDisplayableCharacterSet {
        /// Character set identifier.
        character_set: u16,
    },
    /// Inform the target of the controller's battery status.
    InformBatteryStatusOfCt {
        /// Battery status.
        status: BatteryStatus,
    },
    /// Read the currently playing item attributes.
    GetElementAttributes {
        /// The playing item UID, or zero for the current item.
        identifier: u64,
        /// Requested attribute identifiers.
        attributes: AttributeIds<'a>,
    },
    /// Read the play status.
    GetPlayStatus,
    /// Register for a notification.
    RegisterNotification {
        /// Notification event.
        event: NotificationEvent,
        /// Playback-position notification interval in seconds.
        interval: u32,
    },
    /// Request the rest of a fragmented response.
    RequestContinuingResponse {
        /// PDU identifier whose response should continue.
        pdu: u8,
    },
    /// Abort a continuing response.
    AbortContinuingResponse {
        /// PDU identifier whose response should be aborted.
        pdu: u8,
    },
    /// Set the absolute volume.
    SetAbsoluteVolume {
        /// Volume, 0 through 127.
        volume: u8,
    },
    /// Select the addressed player.
    SetAddressedPlayer {
        /// Player identifier.
        player_id: u16,
    },
    /// A PDU this revision does not decode.
    Unknown {
        /// PDU identifier.
        pdu: u8,
        /// Raw parameters.
        params: &'a [u8],
    },
}

impl<'a> Command<'a> {
    /// Parses command parameters for `pdu`.
    pub fn parse(pdu: u8, params: &'a [u8]) -> Result<Self, PduError> {
        match pdu {
            PDU_GET_CAPABILITIES => {
                let [capability] = params else {
                    return Err(PduError::Malformed);
                };
                Ok(Self::GetCapabilities {
                    capability: CapabilityId::from_raw(*capability),
                })
            }
            PDU_LIST_PLAYER_APPLICATION_SETTING_ATTRIBUTES => {
                if !params.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::ListPlayerApplicationSettingAttributes)
            }
            PDU_LIST_PLAYER_APPLICATION_SETTING_VALUES => {
                let [attribute] = params else {
                    return Err(PduError::Malformed);
                };
                Ok(Self::ListPlayerApplicationSettingValues {
                    attribute: *attribute,
                })
            }
            PDU_GET_CURRENT_PLAYER_APPLICATION_SETTING_VALUE => {
                let attributes = count_and_ids(params)?;
                Ok(Self::GetCurrentPlayerApplicationSettingValue { attributes })
            }
            PDU_SET_PLAYER_APPLICATION_SETTING_VALUE => {
                let count = *params.first().ok_or(PduError::Malformed)? as usize;
                if params.len() != 1 + count * 2 {
                    return Err(PduError::Malformed);
                }
                Ok(Self::SetPlayerApplicationSettingValue { values: params })
            }
            PDU_GET_PLAYER_APPLICATION_SETTING_ATTRIBUTE_TEXT => {
                let attributes = count_and_ids(params)?;
                Ok(Self::GetPlayerApplicationSettingAttributeText { attributes })
            }
            PDU_GET_PLAYER_APPLICATION_SETTING_VALUE_TEXT => {
                let mut reader = Reader::new(params);
                let attribute = reader.u8().map_err(|_| PduError::Malformed)?;
                let count = reader.u8().map_err(|_| PduError::Malformed)? as usize;
                let values = reader.rest();
                if values.len() != count {
                    return Err(PduError::Malformed);
                }
                Ok(Self::GetPlayerApplicationSettingValueText { attribute, values })
            }
            PDU_INFORM_DISPLAYABLE_CHARACTER_SET => {
                let mut reader = Reader::new(params);
                let character_set = reader.be_u16().map_err(|_| PduError::Malformed)?;
                if !reader.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::InformDisplayableCharacterSet { character_set })
            }
            PDU_INFORM_BATTERY_STATUS_OF_CT => {
                let [status] = params else {
                    return Err(PduError::Malformed);
                };
                Ok(Self::InformBatteryStatusOfCt {
                    status: BatteryStatus::from_raw(*status),
                })
            }
            PDU_GET_ELEMENT_ATTRIBUTES => {
                let mut reader = Reader::new(params);
                let identifier = reader.be_u64().map_err(|_| PduError::Malformed)?;
                let count = reader.u8().map_err(|_| PduError::Malformed)? as usize;
                let remaining = reader.rest();
                if remaining.len() != count * 4 {
                    return Err(PduError::Malformed);
                }
                Ok(Self::GetElementAttributes {
                    identifier,
                    attributes: AttributeIds::new(remaining),
                })
            }
            PDU_GET_PLAY_STATUS => {
                if !params.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::GetPlayStatus)
            }
            PDU_REGISTER_NOTIFICATION => {
                // Event ID (1) + playback interval (4). The interval is only
                // meaningful for EVENT_PLAYBACK_POS_CHANGED, and some
                // controllers omit it for the other events.
                let mut reader = Reader::new(params);
                let event = reader.u8().map_err(|_| PduError::Malformed)?;
                let interval = match reader.remaining() {
                    0 => 0,
                    len if len >= 4 => reader.be_u32().map_err(|_| PduError::Malformed)?,
                    _ => return Err(PduError::Malformed),
                };
                Ok(Self::RegisterNotification {
                    event: NotificationEvent::from_raw(event),
                    interval,
                })
            }
            PDU_REQUEST_CONTINUING_RESPONSE => {
                let [pdu] = params else {
                    return Err(PduError::Malformed);
                };
                Ok(Self::RequestContinuingResponse { pdu: *pdu })
            }
            PDU_ABORT_CONTINUING_RESPONSE => {
                let [pdu] = params else {
                    return Err(PduError::Malformed);
                };
                Ok(Self::AbortContinuingResponse { pdu: *pdu })
            }
            PDU_SET_ABSOLUTE_VOLUME => {
                let [volume] = params else {
                    return Err(PduError::Malformed);
                };
                if *volume > 0x7f {
                    return Err(PduError::InvalidParameter);
                }
                Ok(Self::SetAbsoluteVolume { volume: *volume })
            }
            PDU_SET_ADDRESSED_PLAYER => {
                let mut reader = Reader::new(params);
                let player_id = reader.be_u16().map_err(|_| PduError::Malformed)?;
                if !reader.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::SetAddressedPlayer { player_id })
            }
            other => Ok(Self::Unknown { pdu: other, params }),
        }
    }

    /// Returns the PDU identifier.
    #[must_use]
    pub const fn pdu_id(&self) -> u8 {
        match self {
            Self::GetCapabilities { .. } => PDU_GET_CAPABILITIES,
            Self::ListPlayerApplicationSettingAttributes => {
                PDU_LIST_PLAYER_APPLICATION_SETTING_ATTRIBUTES
            }
            Self::ListPlayerApplicationSettingValues { .. } => {
                PDU_LIST_PLAYER_APPLICATION_SETTING_VALUES
            }
            Self::GetCurrentPlayerApplicationSettingValue { .. } => {
                PDU_GET_CURRENT_PLAYER_APPLICATION_SETTING_VALUE
            }
            Self::SetPlayerApplicationSettingValue { .. } => {
                PDU_SET_PLAYER_APPLICATION_SETTING_VALUE
            }
            Self::GetPlayerApplicationSettingAttributeText { .. } => {
                PDU_GET_PLAYER_APPLICATION_SETTING_ATTRIBUTE_TEXT
            }
            Self::GetPlayerApplicationSettingValueText { .. } => {
                PDU_GET_PLAYER_APPLICATION_SETTING_VALUE_TEXT
            }
            Self::InformDisplayableCharacterSet { .. } => PDU_INFORM_DISPLAYABLE_CHARACTER_SET,
            Self::InformBatteryStatusOfCt { .. } => PDU_INFORM_BATTERY_STATUS_OF_CT,
            Self::GetElementAttributes { .. } => PDU_GET_ELEMENT_ATTRIBUTES,
            Self::GetPlayStatus => PDU_GET_PLAY_STATUS,
            Self::RegisterNotification { .. } => PDU_REGISTER_NOTIFICATION,
            Self::RequestContinuingResponse { .. } => PDU_REQUEST_CONTINUING_RESPONSE,
            Self::AbortContinuingResponse { .. } => PDU_ABORT_CONTINUING_RESPONSE,
            Self::SetAbsoluteVolume { .. } => PDU_SET_ABSOLUTE_VOLUME,
            Self::SetAddressedPlayer { .. } => PDU_SET_ADDRESSED_PLAYER,
            Self::Unknown { pdu, .. } => *pdu,
        }
    }

    /// Encodes the command parameters.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, PduError> {
        match self {
            Self::GetCapabilities { capability } => put(out, &[capability.as_raw()]),
            Self::ListPlayerApplicationSettingAttributes => put(out, &[]),
            Self::ListPlayerApplicationSettingValues { attribute } => put(out, &[*attribute]),
            Self::GetCurrentPlayerApplicationSettingValue { attributes } => {
                encode_count_ids(attributes.as_bytes(), out)
            }
            Self::SetPlayerApplicationSettingValue { values } => put(out, values),
            Self::GetPlayerApplicationSettingAttributeText { attributes } => {
                encode_count_ids(attributes.as_bytes(), out)
            }
            Self::GetPlayerApplicationSettingValueText { attribute, values } => {
                if values.len() > usize::from(u8::MAX) {
                    return Err(PduError::InvalidParameter);
                }
                let mut writer = Writer::new(out);
                writer
                    .u8(*attribute)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .u8(values.len() as u8)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer.bytes(values).map_err(|_| PduError::BufferTooSmall)?;
                Ok(writer.written())
            }
            Self::InformDisplayableCharacterSet { character_set } => {
                put(out, &character_set.to_be_bytes())
            }
            Self::InformBatteryStatusOfCt { status } => put(out, &[status.as_raw()]),
            Self::GetElementAttributes {
                identifier,
                attributes,
            } => {
                if attributes.len() > usize::from(u8::MAX) {
                    return Err(PduError::InvalidParameter);
                }
                let mut writer = Writer::new(out);
                writer
                    .be_u64(*identifier)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .u8(attributes.len() as u8)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .bytes(attributes.as_bytes())
                    .map_err(|_| PduError::BufferTooSmall)?;
                Ok(writer.written())
            }
            Self::GetPlayStatus => put(out, &[]),
            Self::RegisterNotification { event, interval } => {
                let mut writer = Writer::new(out);
                writer
                    .u8(event.as_raw())
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .be_u32(*interval)
                    .map_err(|_| PduError::BufferTooSmall)?;
                Ok(writer.written())
            }
            Self::RequestContinuingResponse { pdu } | Self::AbortContinuingResponse { pdu } => {
                put(out, &[*pdu])
            }
            Self::SetAbsoluteVolume { volume } => {
                if *volume > 0x7f {
                    return Err(PduError::InvalidParameter);
                }
                put(out, &[*volume])
            }
            Self::SetAddressedPlayer { player_id } => put(out, &player_id.to_be_bytes()),
            Self::Unknown { params, .. } => put(out, params),
        }
    }
}

fn put(out: &mut [u8], data: &[u8]) -> Result<usize, PduError> {
    let mut writer = Writer::new(out);
    writer.bytes(data).map_err(|_| PduError::BufferTooSmall)?;
    Ok(writer.written())
}

fn count_and_ids(params: &[u8]) -> Result<AttributeIds<'_>, PduError> {
    let count = *params.first().ok_or(PduError::Malformed)? as usize;
    if params.len() != 1 + count * 4 {
        return Err(PduError::Malformed);
    }
    Ok(AttributeIds::new(&params[1..]))
}

fn encode_count_ids(ids: &[u8], out: &mut [u8]) -> Result<usize, PduError> {
    if !ids.len().is_multiple_of(4) || ids.len() / 4 > usize::from(u8::MAX) {
        return Err(PduError::InvalidParameter);
    }
    let mut writer = Writer::new(out);
    writer
        .u8((ids.len() / 4) as u8)
        .map_err(|_| PduError::BufferTooSmall)?;
    writer.bytes(ids).map_err(|_| PduError::BufferTooSmall)?;
    Ok(writer.written())
}

/// The current play status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlayStatusInfo {
    /// Track length in milliseconds.
    pub duration_ms: u32,
    /// Current position in milliseconds.
    pub position_ms: u32,
    /// Playback status.
    pub status: PlayStatus,
}

/// The value carried by a notification response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationValue<'a> {
    /// Playback status.
    PlaybackStatus(PlayStatus),
    /// Current track UID.
    TrackChanged(u64),
    /// The track reached its end.
    TrackReachedEnd,
    /// The track reached its start.
    TrackReachedStart,
    /// Playback position in milliseconds.
    PlaybackPosition(u32),
    /// Battery status.
    Battery(BatteryStatus),
    /// System status.
    System(SystemStatus),
    /// Player application settings, encoded as `count` followed by pairs.
    PlayerApplicationSettingChanged {
        /// Attribute/value pairs, including the leading count.
        pairs: &'a [u8],
    },
    /// The now-playing content changed.
    NowPlayingContentChanged,
    /// The available players changed.
    AvailablePlayersChanged,
    /// The addressed player and UID counter.
    AddressedPlayerChanged {
        /// Player identifier.
        player_id: u16,
        /// UID counter.
        uid_counter: u16,
    },
    /// The UID counter changed.
    UidsChanged(u16),
    /// Absolute volume.
    Volume(u8),
    /// A value this revision does not decode.
    Unknown {
        /// Event identifier.
        event: u8,
        /// Raw parameters.
        params: &'a [u8],
    },
}

impl<'a> NotificationValue<'a> {
    /// Parses notification parameters for `event`.
    pub fn parse(event: NotificationEvent, params: &'a [u8]) -> Result<Self, PduError> {
        match event {
            NotificationEvent::PlaybackStatusChanged => {
                let [status] = params else {
                    return Err(PduError::Malformed);
                };
                Ok(Self::PlaybackStatus(PlayStatus::from_raw(*status)))
            }
            NotificationEvent::TrackChanged => {
                let mut reader = Reader::new(params);
                let uid = reader.be_u64().map_err(|_| PduError::Malformed)?;
                if !reader.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::TrackChanged(uid))
            }
            NotificationEvent::TrackReachedEnd => {
                if !params.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::TrackReachedEnd)
            }
            NotificationEvent::TrackReachedStart => {
                if !params.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::TrackReachedStart)
            }
            NotificationEvent::PlaybackPositionChanged => {
                let mut reader = Reader::new(params);
                let position = reader.be_u32().map_err(|_| PduError::Malformed)?;
                if !reader.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::PlaybackPosition(position))
            }
            NotificationEvent::BatteryStatusChanged => {
                let [status] = params else {
                    return Err(PduError::Malformed);
                };
                Ok(Self::Battery(BatteryStatus::from_raw(*status)))
            }
            NotificationEvent::SystemStatusChanged => {
                let [status] = params else {
                    return Err(PduError::Malformed);
                };
                Ok(Self::System(SystemStatus::from_raw(*status)))
            }
            NotificationEvent::PlayerApplicationSettingChanged => {
                let count = *params.first().ok_or(PduError::Malformed)? as usize;
                if params.len() != 1 + count * 2 {
                    return Err(PduError::Malformed);
                }
                Ok(Self::PlayerApplicationSettingChanged { pairs: params })
            }
            NotificationEvent::NowPlayingContentChanged => {
                if !params.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::NowPlayingContentChanged)
            }
            NotificationEvent::AvailablePlayersChanged => {
                if !params.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::AvailablePlayersChanged)
            }
            NotificationEvent::AddressedPlayerChanged => {
                let mut reader = Reader::new(params);
                let player_id = reader.be_u16().map_err(|_| PduError::Malformed)?;
                let uid_counter = reader.be_u16().map_err(|_| PduError::Malformed)?;
                if !reader.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::AddressedPlayerChanged {
                    player_id,
                    uid_counter,
                })
            }
            NotificationEvent::UidsChanged => {
                let mut reader = Reader::new(params);
                let uid_counter = reader.be_u16().map_err(|_| PduError::Malformed)?;
                if !reader.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::UidsChanged(uid_counter))
            }
            NotificationEvent::VolumeChanged => {
                let [volume] = params else {
                    return Err(PduError::Malformed);
                };
                Ok(Self::Volume(*volume & 0x7f))
            }
            NotificationEvent::Unknown(event) => Ok(Self::Unknown { event, params }),
        }
    }

    /// Encodes the notification value.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, PduError> {
        match self {
            Self::PlaybackStatus(status) => put(out, &[status.as_raw()]),
            Self::TrackChanged(uid) => put(out, &uid.to_be_bytes()),
            Self::TrackReachedEnd | Self::TrackReachedStart => put(out, &[]),
            Self::PlaybackPosition(position) => put(out, &position.to_be_bytes()),
            Self::Battery(status) => put(out, &[status.as_raw()]),
            Self::System(status) => put(out, &[status.as_raw()]),
            Self::PlayerApplicationSettingChanged { pairs } => put(out, pairs),
            Self::NowPlayingContentChanged | Self::AvailablePlayersChanged => put(out, &[]),
            Self::AddressedPlayerChanged {
                player_id,
                uid_counter,
            } => {
                let mut writer = Writer::new(out);
                writer
                    .be_u16(*player_id)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .be_u16(*uid_counter)
                    .map_err(|_| PduError::BufferTooSmall)?;
                Ok(writer.written())
            }
            Self::UidsChanged(counter) => put(out, &counter.to_be_bytes()),
            Self::Volume(volume) => {
                if *volume > 0x7f {
                    return Err(PduError::InvalidParameter);
                }
                put(out, &[*volume])
            }
            Self::Unknown { params, .. } => put(out, params),
        }
    }
}

/// Parses a `GetCapabilities` response.
///
/// Returns the capability identifier and the capability bytes (one-byte event
/// identifiers or 24-bit company identifiers).
///
/// The count field is advisory in practice: some targets omit it or publish a
/// count that does not match the payload. Clamp it to the bytes that are
/// actually present instead of rejecting the response, matching the tolerant
/// parsing used by the reference stacks.
pub fn parse_capabilities(params: &[u8]) -> Result<(CapabilityId, &[u8]), PduError> {
    let mut reader = Reader::new(params);
    let raw = reader.u8().map_err(|_| PduError::Malformed)?;
    let capability = CapabilityId::from_raw(raw);
    let count = reader.u8().unwrap_or(0) as usize;
    let rest = reader.rest();
    let entry_len = if capability == CapabilityId::CompanyId {
        3
    } else {
        1
    };
    let count = count.min(rest.len() / entry_len);
    Ok((capability, &rest[..count * entry_len]))
}

/// Encodes a `GetCapabilities` response.
pub fn encode_capabilities_response(
    capability: CapabilityId,
    data: &[u8],
    out: &mut [u8],
) -> Result<usize, PduError> {
    let count = match capability {
        CapabilityId::CompanyId => data.len() / 3,
        _ => data.len(),
    };
    if count > usize::from(u8::MAX) {
        return Err(PduError::InvalidParameter);
    }
    let mut writer = Writer::new(out);
    writer
        .u8(capability.as_raw())
        .map_err(|_| PduError::BufferTooSmall)?;
    writer
        .u8(count as u8)
        .map_err(|_| PduError::BufferTooSmall)?;
    writer.bytes(data).map_err(|_| PduError::BufferTooSmall)?;
    Ok(writer.written())
}

/// Parses a `GetPlayStatus` response.
pub fn parse_play_status(params: &[u8]) -> Result<PlayStatusInfo, PduError> {
    let mut reader = Reader::new(params);
    let duration_ms = reader.be_u32().map_err(|_| PduError::Malformed)?;
    let position_ms = reader.be_u32().map_err(|_| PduError::Malformed)?;
    let status = PlayStatus::from_raw(reader.u8().map_err(|_| PduError::Malformed)?);
    if !reader.is_empty() {
        return Err(PduError::Malformed);
    }
    Ok(PlayStatusInfo {
        duration_ms,
        position_ms,
        status,
    })
}

/// Encodes a `GetPlayStatus` response.
pub fn encode_play_status_response(
    info: PlayStatusInfo,
    out: &mut [u8],
) -> Result<usize, PduError> {
    let mut writer = Writer::new(out);
    writer
        .be_u32(info.duration_ms)
        .map_err(|_| PduError::BufferTooSmall)?;
    writer
        .be_u32(info.position_ms)
        .map_err(|_| PduError::BufferTooSmall)?;
    writer
        .u8(info.status.as_raw())
        .map_err(|_| PduError::BufferTooSmall)?;
    Ok(writer.written())
}

/// Parses a `GetElementAttributes` response.
pub fn parse_element_attributes(params: &[u8]) -> Result<ElementAttributes<'_>, PduError> {
    ElementAttributes::parse(params)
}

/// Encodes a `GetElementAttributes` response.
pub fn encode_element_attributes_response(
    attributes: &[ElementAttribute<'_>],
    out: &mut [u8],
) -> Result<usize, PduError> {
    encode_element_attributes(attributes, out)
}

/// Parses a `RegisterNotification` response.
pub fn parse_notification(
    event: NotificationEvent,
    params: &[u8],
) -> Result<NotificationValue<'_>, PduError> {
    // A RegisterNotification response repeats the event identifier before the
    // value. Accept both the full response parameters and a bare value so the
    // decoder is usable from both sides of the profile.
    let mut reader = Reader::new(params);
    let value = match reader.u8() {
        Ok(raw) if raw == event.as_raw() => reader.rest(),
        _ => params,
    };
    NotificationValue::parse(event, value)
}

/// Encodes a `RegisterNotification` response.
pub fn encode_notification_response(
    value: NotificationValue<'_>,
    out: &mut [u8],
) -> Result<usize, PduError> {
    value.encode(out)
}

/// Parses a `SetAbsoluteVolume` response.
pub fn parse_absolute_volume(params: &[u8]) -> Result<u8, PduError> {
    let [volume] = params else {
        return Err(PduError::Malformed);
    };
    Ok(*volume & 0x7f)
}

/// Encodes a `SetAbsoluteVolume` response.
pub fn encode_absolute_volume_response(volume: u8, out: &mut [u8]) -> Result<usize, PduError> {
    if volume > 0x7f {
        return Err(PduError::InvalidParameter);
    }
    put(out, &[volume])
}

/// Parses a one-octet status response used by several player-setting PDUs.
pub fn parse_status(params: &[u8]) -> Result<AvrcpStatus, PduError> {
    let [status] = params else {
        return Err(PduError::Malformed);
    };
    Ok(AvrcpStatus::from_raw(*status))
}

/// Encodes a one-octet status response.
pub fn encode_status_response(status: AvrcpStatus, out: &mut [u8]) -> Result<usize, PduError> {
    put(out, &[status.as_raw()])
}

/// A decoded browsing PDU envelope (PDU identifier and parameters).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowsingFrame<'a> {
    /// PDU identifier.
    pub pdu: u8,
    /// PDU parameters.
    pub params: &'a [u8],
}

/// Parses the envelope of a browsing PDU.
pub fn parse_browsing_frame(data: &[u8]) -> Result<BrowsingFrame<'_>, PduError> {
    let mut reader = Reader::new(data);
    let pdu = reader.u8().map_err(|_| PduError::Malformed)?;
    let length = reader.be_u16().map_err(|_| PduError::Malformed)? as usize;
    let params = reader.rest();
    if params.len() != length {
        return Err(PduError::Malformed);
    }
    Ok(BrowsingFrame { pdu, params })
}

/// Encodes the envelope of a browsing PDU.
pub fn encode_browsing_frame(pdu: u8, params: &[u8], out: &mut [u8]) -> Result<usize, PduError> {
    if params.len() > usize::from(u16::MAX) {
        return Err(PduError::InvalidParameter);
    }
    let mut writer = Writer::new(out);
    writer.u8(pdu).map_err(|_| PduError::BufferTooSmall)?;
    writer
        .be_u16(params.len() as u16)
        .map_err(|_| PduError::BufferTooSmall)?;
    writer.bytes(params).map_err(|_| PduError::BufferTooSmall)?;
    Ok(writer.written())
}

/// A decoded browsing response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowsingResponse<'a> {
    /// PDU identifier.
    pub pdu: u8,
    /// Response status.
    pub status: AvrcpStatus,
    /// Response parameters after the status octet.
    pub body: &'a [u8],
}

/// Parses a browsing response envelope.
pub fn parse_browsing_response(data: &[u8]) -> Result<BrowsingResponse<'_>, PduError> {
    let frame = parse_browsing_frame(data)?;
    let mut reader = Reader::new(frame.params);
    let status = reader.u8().map_err(|_| PduError::Malformed)?;
    Ok(BrowsingResponse {
        pdu: frame.pdu,
        status: AvrcpStatus::from_raw(status),
        body: reader.rest(),
    })
}

/// Encodes a browsing response.
pub fn encode_browsing_response(
    pdu: u8,
    status: AvrcpStatus,
    body: &[u8],
    out: &mut [u8],
) -> Result<usize, PduError> {
    if body.len() + 1 > usize::from(u16::MAX) {
        return Err(PduError::InvalidParameter);
    }
    let mut writer = Writer::new(out);
    writer.u8(pdu).map_err(|_| PduError::BufferTooSmall)?;
    writer
        .be_u16((body.len() + 1) as u16)
        .map_err(|_| PduError::BufferTooSmall)?;
    writer
        .u8(status.as_raw())
        .map_err(|_| PduError::BufferTooSmall)?;
    writer.bytes(body).map_err(|_| PduError::BufferTooSmall)?;
    Ok(writer.written())
}

/// A browsing command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowsingCommand<'a> {
    /// Select the browsed player.
    SetBrowsedPlayer {
        /// Player identifier.
        player_id: u16,
    },
    /// List the items in a folder or scope.
    GetFolderItems {
        /// Browsing scope.
        scope: u8,
        /// First item index.
        start: u32,
        /// Last item index.
        end: u32,
        /// Requested media attribute identifiers.
        attributes: AttributeIds<'a>,
    },
    /// Change the browsed folder.
    ChangePath {
        /// UID counter.
        uid_counter: u16,
        /// `0` for up, `1` for down.
        direction: u8,
        /// Target folder UID.
        folder_uid: [u8; 8],
    },
    /// Read item attributes during browsing.
    GetItemAttributes {
        /// Browsing scope.
        scope: u8,
        /// Item UID.
        uid: [u8; 8],
        /// UID counter.
        uid_counter: u16,
        /// Requested media attribute identifiers.
        attributes: AttributeIds<'a>,
    },
    /// Read the number of items in a scope.
    GetTotalNumberOfItems {
        /// Browsing scope.
        scope: u8,
    },
    /// Search the browsed media player.
    Search {
        /// Character set identifier.
        character_set: u16,
        /// Search text.
        text: &'a [u8],
    },
    /// A PDU this revision does not decode.
    Unknown {
        /// PDU identifier.
        pdu: u8,
        /// Raw parameters.
        params: &'a [u8],
    },
}

impl<'a> BrowsingCommand<'a> {
    /// Parses browsing command parameters.
    pub fn parse(pdu: u8, params: &'a [u8]) -> Result<Self, PduError> {
        match pdu {
            PDU_SET_BROWSED_PLAYER => {
                let mut reader = Reader::new(params);
                let player_id = reader.be_u16().map_err(|_| PduError::Malformed)?;
                if !reader.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::SetBrowsedPlayer { player_id })
            }
            PDU_GET_FOLDER_ITEMS => {
                let mut reader = Reader::new(params);
                let scope = reader.u8().map_err(|_| PduError::Malformed)?;
                let start = reader.be_u32().map_err(|_| PduError::Malformed)?;
                let end = reader.be_u32().map_err(|_| PduError::Malformed)?;
                let count = reader.u8().map_err(|_| PduError::Malformed)? as usize;
                let attributes = reader.rest();
                if attributes.len() != count * 4 {
                    return Err(PduError::Malformed);
                }
                Ok(Self::GetFolderItems {
                    scope,
                    start,
                    end,
                    attributes: AttributeIds::new(attributes),
                })
            }
            PDU_CHANGE_PATH => {
                let mut reader = Reader::new(params);
                let uid_counter = reader.be_u16().map_err(|_| PduError::Malformed)?;
                let direction = reader.u8().map_err(|_| PduError::Malformed)?;
                let folder_uid = reader.array::<8>().map_err(|_| PduError::Malformed)?;
                if !reader.is_empty() {
                    return Err(PduError::Malformed);
                }
                Ok(Self::ChangePath {
                    uid_counter,
                    direction,
                    folder_uid,
                })
            }
            PDU_GET_ITEM_ATTRIBUTES => {
                let mut reader = Reader::new(params);
                let scope = reader.u8().map_err(|_| PduError::Malformed)?;
                let uid = reader.array::<8>().map_err(|_| PduError::Malformed)?;
                let uid_counter = reader.be_u16().map_err(|_| PduError::Malformed)?;
                let count = reader.u8().map_err(|_| PduError::Malformed)? as usize;
                let attributes = reader.rest();
                if attributes.len() != count * 4 {
                    return Err(PduError::Malformed);
                }
                Ok(Self::GetItemAttributes {
                    scope,
                    uid,
                    uid_counter,
                    attributes: AttributeIds::new(attributes),
                })
            }
            PDU_GET_TOTAL_NUMBER_OF_ITEMS => {
                let [scope] = params else {
                    return Err(PduError::Malformed);
                };
                Ok(Self::GetTotalNumberOfItems { scope: *scope })
            }
            PDU_SEARCH => {
                let mut reader = Reader::new(params);
                let character_set = reader.be_u16().map_err(|_| PduError::Malformed)?;
                let length = reader.be_u16().map_err(|_| PduError::Malformed)? as usize;
                let text = reader.rest();
                if text.len() != length {
                    return Err(PduError::Malformed);
                }
                Ok(Self::Search {
                    character_set,
                    text,
                })
            }
            other => Ok(Self::Unknown { pdu: other, params }),
        }
    }

    /// Returns the PDU identifier.
    #[must_use]
    pub const fn pdu_id(&self) -> u8 {
        match self {
            Self::SetBrowsedPlayer { .. } => PDU_SET_BROWSED_PLAYER,
            Self::GetFolderItems { .. } => PDU_GET_FOLDER_ITEMS,
            Self::ChangePath { .. } => PDU_CHANGE_PATH,
            Self::GetItemAttributes { .. } => PDU_GET_ITEM_ATTRIBUTES,
            Self::GetTotalNumberOfItems { .. } => PDU_GET_TOTAL_NUMBER_OF_ITEMS,
            Self::Search { .. } => PDU_SEARCH,
            Self::Unknown { pdu, .. } => *pdu,
        }
    }

    /// Encodes the command parameters.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, PduError> {
        match self {
            Self::SetBrowsedPlayer { player_id } => put(out, &player_id.to_be_bytes()),
            Self::GetFolderItems {
                scope,
                start,
                end,
                attributes,
            } => {
                if attributes.len() > usize::from(u8::MAX) {
                    return Err(PduError::InvalidParameter);
                }
                let mut writer = Writer::new(out);
                writer.u8(*scope).map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .be_u32(*start)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer.be_u32(*end).map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .u8(attributes.len() as u8)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .bytes(attributes.as_bytes())
                    .map_err(|_| PduError::BufferTooSmall)?;
                Ok(writer.written())
            }
            Self::ChangePath {
                uid_counter,
                direction,
                folder_uid,
            } => {
                let mut writer = Writer::new(out);
                writer
                    .be_u16(*uid_counter)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .u8(*direction)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .bytes(folder_uid)
                    .map_err(|_| PduError::BufferTooSmall)?;
                Ok(writer.written())
            }
            Self::GetItemAttributes {
                scope,
                uid,
                uid_counter,
                attributes,
            } => {
                if attributes.len() > usize::from(u8::MAX) {
                    return Err(PduError::InvalidParameter);
                }
                let mut writer = Writer::new(out);
                writer.u8(*scope).map_err(|_| PduError::BufferTooSmall)?;
                writer.bytes(uid).map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .be_u16(*uid_counter)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .u8(attributes.len() as u8)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .bytes(attributes.as_bytes())
                    .map_err(|_| PduError::BufferTooSmall)?;
                Ok(writer.written())
            }
            Self::GetTotalNumberOfItems { scope } => put(out, &[*scope]),
            Self::Search {
                character_set,
                text,
            } => {
                if text.len() > usize::from(u16::MAX) {
                    return Err(PduError::InvalidParameter);
                }
                let mut writer = Writer::new(out);
                writer
                    .be_u16(*character_set)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer
                    .be_u16(text.len() as u16)
                    .map_err(|_| PduError::BufferTooSmall)?;
                writer.bytes(text).map_err(|_| PduError::BufferTooSmall)?;
                Ok(writer.written())
            }
            Self::Unknown { params, .. } => put(out, params),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_notification_round_trips() {
        let command = Command::RegisterNotification {
            event: NotificationEvent::PlaybackStatusChanged,
            interval: 1,
        };
        let mut encoded = [0u8; 8];
        assert_eq!(command.encode(&mut encoded).unwrap(), 5);
        assert_eq!(&encoded[..5], &[0x01, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(
            Command::parse(PDU_REGISTER_NOTIFICATION, &encoded[..5]).unwrap(),
            command
        );
    }

    #[test]
    fn register_notification_without_an_interval_is_accepted() {
        // The playback interval is only meaningful for the playback-position
        // event; some controllers send the event identifier alone.
        assert_eq!(
            Command::parse(PDU_REGISTER_NOTIFICATION, &[0x01]).unwrap(),
            Command::RegisterNotification {
                event: NotificationEvent::PlaybackStatusChanged,
                interval: 0,
            }
        );
        assert_eq!(
            Command::parse(PDU_REGISTER_NOTIFICATION, &[0x05, 0, 0, 0, 7]).unwrap(),
            Command::RegisterNotification {
                event: NotificationEvent::PlaybackPositionChanged,
                interval: 7,
            }
        );
        // A truncated interval is still malformed.
        assert_eq!(
            Command::parse(PDU_REGISTER_NOTIFICATION, &[0x01, 0, 0]),
            Err(PduError::Malformed)
        );
    }

    #[test]
    fn set_absolute_volume_round_trips() {
        let command = Command::SetAbsoluteVolume { volume: 0x42 };
        let mut encoded = [0u8; 2];
        assert_eq!(command.encode(&mut encoded).unwrap(), 1);
        assert_eq!(
            Command::parse(PDU_SET_ABSOLUTE_VOLUME, &encoded[..1]).unwrap(),
            command
        );
        assert_eq!(
            Command::parse(PDU_SET_ABSOLUTE_VOLUME, &[0x80]),
            Err(PduError::InvalidParameter)
        );
    }

    #[test]
    fn element_attributes_round_trip() {
        let attributes = [
            ElementAttribute {
                id: MEDIA_ATTRIBUTE_TITLE,
                value: b"Song",
            },
            ElementAttribute {
                id: MEDIA_ATTRIBUTE_ARTIST,
                value: b"Artist",
            },
        ];
        let mut encoded = [0u8; 64];
        let len = encode_element_attributes_response(&attributes, &mut encoded).unwrap();
        let mut parsed = parse_element_attributes(&encoded[..len]).unwrap();
        assert_eq!(parsed.count(), 2);
        assert_eq!(parsed.next(), Some(attributes[0]));
        assert_eq!(parsed.next(), Some(attributes[1]));
        assert_eq!(parsed.next(), None);
    }

    #[test]
    fn notification_value_round_trips() {
        let mut encoded = [0u8; 8];
        let len =
            encode_notification_response(NotificationValue::Volume(0x20), &mut encoded).unwrap();
        assert_eq!(
            parse_notification(NotificationEvent::VolumeChanged, &encoded[..len]).unwrap(),
            NotificationValue::Volume(0x20)
        );
    }

    #[test]
    fn browsing_frame_round_trips() {
        let command = BrowsingCommand::GetTotalNumberOfItems {
            scope: SCOPE_MEDIA_PLAYER,
        };
        let mut params = [0u8; 8];
        let params_len = command.encode(&mut params).unwrap();
        let mut frame = [0u8; 16];
        let len =
            encode_browsing_frame(command.pdu_id(), &params[..params_len], &mut frame).unwrap();
        let parsed = parse_browsing_frame(&frame[..len]).unwrap();
        assert_eq!(parsed.pdu, PDU_GET_TOTAL_NUMBER_OF_ITEMS);
        assert_eq!(
            BrowsingCommand::parse(parsed.pdu, parsed.params).unwrap(),
            command
        );
    }

    #[test]
    fn browsing_response_round_trips() {
        let body = [0x00, 0x01, 0x00, 0x00, 0x00, 0x2a];
        let mut encoded = [0u8; 16];
        let len = encode_browsing_response(PDU_SEARCH, AvrcpStatus::Success, &body, &mut encoded)
            .unwrap();
        let parsed = parse_browsing_response(&encoded[..len]).unwrap();
        assert_eq!(parsed.pdu, PDU_SEARCH);
        assert_eq!(parsed.status, AvrcpStatus::Success);
        assert_eq!(parsed.body, body);
    }

    #[test]
    fn malformed_element_attributes_are_rejected() {
        assert_eq!(
            parse_element_attributes(&[1, 0, 0, 0, 1, 0x00, 0x6a, 0x00, 0x10]),
            Err(PduError::Malformed)
        );
    }

    #[test]
    fn get_element_attributes_round_trips() {
        let mut raw = [0u8; 8];
        raw[..4].copy_from_slice(&MEDIA_ATTRIBUTE_TITLE.to_be_bytes());
        raw[4..].copy_from_slice(&MEDIA_ATTRIBUTE_ARTIST.to_be_bytes());
        let command = Command::GetElementAttributes {
            identifier: 0x0102_0304_0506_0708,
            attributes: AttributeIds::new(&raw),
        };
        let mut encoded = [0u8; 32];
        let len = command.encode(&mut encoded).unwrap();
        assert_eq!(encoded[8], 2);
        assert_eq!(&encoded[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        let parsed = Command::parse(PDU_GET_ELEMENT_ATTRIBUTES, &encoded[..len]).unwrap();
        assert_eq!(parsed, command);
    }

    #[test]
    fn capabilities_response_round_trips() {
        let data = [1, 2, 5, 0x0d];
        let mut encoded = [0u8; 16];
        let len = encode_capabilities_response(CapabilityId::Events, &data, &mut encoded).unwrap();
        assert_eq!(&encoded[..len], &[0x03, 4, 1, 2, 5, 0x0d]);
        let (capability, parsed) = parse_capabilities(&encoded[..len]).unwrap();
        assert_eq!(capability, CapabilityId::Events);
        assert_eq!(parsed, data);
    }

    #[test]
    fn capabilities_response_tolerates_a_bad_count() {
        // A count larger than the payload is clamped to the entries present.
        let (capability, parsed) = parse_capabilities(&[0x03, 9, 1, 2]).unwrap();
        assert_eq!(capability, CapabilityId::Events);
        assert_eq!(parsed, &[1, 2]);
        // A missing count byte yields no entries.
        let (capability, parsed) = parse_capabilities(&[0x02]).unwrap();
        assert_eq!(capability, CapabilityId::CompanyId);
        assert_eq!(parsed, &[]);
        // Company identifiers are three octets wide; a trailing partial entry
        // is dropped.
        let (_, parsed) = parse_capabilities(&[0x02, 2, 0, 0x19, 0x58, 0x00]).unwrap();
        assert_eq!(parsed, &[0, 0x19, 0x58]);
    }

    #[test]
    fn play_status_round_trips() {
        let info = PlayStatusInfo {
            duration_ms: 123_000,
            position_ms: 4_000,
            status: PlayStatus::Playing,
        };
        let mut encoded = [0u8; 16];
        let len = encode_play_status_response(info, &mut encoded).unwrap();
        assert_eq!(parse_play_status(&encoded[..len]).unwrap(), info);
    }

    #[test]
    fn browsing_get_folder_items_round_trips() {
        let mut raw = [0u8; 8];
        raw[..4].copy_from_slice(&MEDIA_ATTRIBUTE_TITLE.to_be_bytes());
        raw[4..].copy_from_slice(&MEDIA_ATTRIBUTE_ALBUM.to_be_bytes());
        let command = BrowsingCommand::GetFolderItems {
            scope: SCOPE_MEDIA_PLAYER,
            start: 0,
            end: 4,
            attributes: AttributeIds::new(&raw),
        };
        let mut encoded = [0u8; 32];
        let len = command.encode(&mut encoded).unwrap();
        assert_eq!(&encoded[..10], &[0, 0, 0, 0, 0, 0, 0, 0, 4, 2]);
        assert_eq!(
            BrowsingCommand::parse(PDU_GET_FOLDER_ITEMS, &encoded[..len]).unwrap(),
            command
        );
    }

    #[test]
    fn browsing_search_round_trips() {
        let command = BrowsingCommand::Search {
            character_set: 0x006a,
            text: b"album",
        };
        let mut encoded = [0u8; 16];
        let len = command.encode(&mut encoded).unwrap();
        assert_eq!(&encoded[..4], &[0x00, 0x6a, 0x00, 0x05]);
        assert_eq!(
            BrowsingCommand::parse(PDU_SEARCH, &encoded[..len]).unwrap(),
            command
        );
    }
}
