//! MAP constants and the public profile types shared by the client and server.
//!
//! The Message Access Profile defines two services and four roles:
//!
//! - the Message Access Server (MAS) exposes the mailbox;
//! - the Message Notification Server (MNS) receives event reports;
//! - the Message Client Equipment (MCE) drives MAS and hosts MNS;
//! - the Message Server Equipment (MSE) hosts MAS and drives MNS.
//!
//! The crate exposes the MAS client/server facades in [`crate::MapClient`] and
//! [`crate::MapServer`], and the MNS client/server facades in
//! [`crate::MapNotificationClient`] and [`crate::MapNotificationServer`].

use bt_classic_core::{L2capChannelParams, Psm, SecurityRequirements};
use bt_classic_obex::{Bytes, ObexOperation, ResponseCode};
use bt_classic_rfcomm::ServerChannel;
use bt_core::{ConnHandle, Status, Uuid, well_known};

use crate::params::ApplicationParameters;

/// The Message Access Server (MAS) service class (`0x1132`).
pub const MAS: Uuid = well_known::MESSAGE_ACCESS_SERVER;
/// The Message Notification Server (MNS) service class (`0x1133`).
pub const MNS: Uuid = well_known::MESSAGE_NOTIFICATION_SERVER;
/// The Message Access Profile service class (`0x1134`).
pub const MAP: Uuid = well_known::MESSAGE_ACCESS_PROFILE;

/// The OBEX target UUID used by MAS.
pub const MAS_TARGET: [u8; 16] = [
    0xbb, 0x58, 0x2b, 0x40, 0x42, 0x0c, 0x11, 0xdb, 0xb0, 0xde, 0x08, 0x00, 0x20, 0x0c, 0x9a, 0x66,
];

/// The OBEX target UUID used by MNS.
pub const MNS_TARGET: [u8; 16] = [
    0xbb, 0x58, 0x2b, 0x41, 0x42, 0x0c, 0x11, 0xdb, 0xb0, 0xde, 0x08, 0x00, 0x20, 0x0c, 0x9a, 0x66,
];

/// The default OBEX over L2CAP PSM used by MAS.
pub const PSM: u16 = bt_classic_core::OBEX_PSM;

/// The default RFCOMM server channel advertised by a MAS.
pub const DEFAULT_MAS_RFCOMM_SERVER_CHANNEL: u8 = 7;
/// The default RFCOMM server channel advertised by an MNS.
pub const DEFAULT_MNS_RFCOMM_SERVER_CHANNEL: u8 = 8;
/// The default OBEX over L2CAP PSM used by MNS.
pub const MNS_PSM: u16 = 0x1003;
const _: () = assert!(PSM == Psm::OBEX.get());
const _: () = assert!(MNS_PSM == Psm::MAP_NOTIFICATION.get());

/// The MAP profile version advertised in service records (1.4).
pub const PROFILE_VERSION: u16 = 0x0104;
/// The OBEX protocol version advertised in service records.
pub const OBEX_VERSION: u16 = 0x0100;

/// The `MASInstanceID` SDP attribute ID.
pub const MAS_INSTANCE_ID_ATTRIBUTE: u16 = 0x0315;
/// The `SupportedMessageTypes` SDP attribute ID.
pub const SUPPORTED_MESSAGE_TYPES_ATTRIBUTE: u16 = 0x0316;
/// The `MAPSupportedFeatures` SDP attribute ID.
pub const SUPPORTED_FEATURES_ATTRIBUTE: u16 = 0x0317;
/// The `GoepL2capPsm` SDP attribute ID.
pub const GOEP_L2CAP_PSM_ATTRIBUTE: u16 = bt_classic_core::sdp::GOEP_L2CAP_PSM;

/// Maximum bytes in a MAP folder path.
pub const MAX_PATH: usize = 128;
/// Maximum bytes in one folder path element.
pub const MAX_PATH_ELEMENT: usize = 64;
/// Maximum bytes in a message handle or object name.
pub const MAX_HANDLE: usize = 64;

/// The SETPATH "do not create directory" flag.
pub const SETPATH_DONT_CREATE: u8 = 0x02;
/// The SETPATH "go up one level" flag.
pub const SETPATH_DIR_UP: u8 = 0x01;

/// MAP object types carried in the OBEX `Type` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ObjectType {
    /// `x-bt/message`: one message, either a bMessage or a plain body.
    Message,
    /// `x-bt/MAP-msg-listing`: a message listing.
    MessageListing,
    /// `x-obex/folder-listing`: a folder listing.
    FolderListing,
    /// `x-bt/messageStatus`: a message status update.
    MessageStatus,
    /// `x-bt/MAP-NotificationRegistration`: notification registration.
    NotificationRegistration,
    /// `x-bt/MAP-messageUpdate`: update the inbox.
    MessageUpdate,
    /// `x-bt/MASInstanceInformation`: MAS instance information.
    MasInstanceInformation,
    /// `x-bt/MAP-event-report`: an MNS event report.
    EventReport,
    /// `x-bt/ownerStatus`: owner presence and chat state.
    OwnerStatus,
    /// `x-bt/MAP-convo-listing`: a conversation listing.
    ConversationListing,
    /// `x-bt/MAP-notification-filter`: a notification filter.
    NotificationFilter,
}

impl ObjectType {
    /// Returns the OBEX `Type` string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Message => "x-bt/message",
            Self::MessageListing => "x-bt/MAP-msg-listing",
            Self::FolderListing => "x-obex/folder-listing",
            Self::MessageStatus => "x-bt/messageStatus",
            Self::NotificationRegistration => "x-bt/MAP-NotificationRegistration",
            Self::MessageUpdate => "x-bt/MAP-messageUpdate",
            Self::MasInstanceInformation => "x-bt/MASInstanceInformation",
            Self::EventReport => "x-bt/MAP-event-report",
            Self::OwnerStatus => "x-bt/ownerStatus",
            Self::ConversationListing => "x-bt/MAP-convo-listing",
            Self::NotificationFilter => "x-bt/MAP-notification-filter",
        }
    }

    /// Returns the OBEX `Type` bytes.
    #[must_use]
    pub const fn as_bytes(self) -> &'static [u8] {
        self.as_str().as_bytes()
    }

    /// Matches an OBEX `Type` value, ignoring a trailing NUL.
    #[must_use]
    pub fn from_obex_type(value: &[u8]) -> Option<Self> {
        let value = match value.last() {
            Some(0) => &value[..value.len() - 1],
            _ => value,
        };
        [
            Self::Message,
            Self::MessageListing,
            Self::FolderListing,
            Self::MessageStatus,
            Self::NotificationRegistration,
            Self::MessageUpdate,
            Self::MasInstanceInformation,
            Self::EventReport,
            Self::OwnerStatus,
            Self::ConversationListing,
            Self::NotificationFilter,
        ]
        .into_iter()
        .find(|object| object.as_bytes() == value)
    }
}

/// A standard MAP mailbox folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Folder {
    /// `telecom/msg/inbox`.
    Inbox,
    /// `telecom/msg/outbox`.
    Outbox,
    /// `telecom/msg/sent`.
    Sent,
    /// `telecom/msg/deleted`.
    Deleted,
    /// `telecom/msg/draft`.
    Draft,
    /// `telecom/msg`, the parent of the standard folders.
    Message,
}

impl Folder {
    /// Returns the folder name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Inbox => "inbox",
            Self::Outbox => "outbox",
            Self::Sent => "sent",
            Self::Deleted => "deleted",
            Self::Draft => "draft",
            Self::Message => "msg",
        }
    }

    /// Writes the absolute folder path into `out`, for example
    /// `/telecom/msg/inbox`.
    pub fn path(self, out: &mut [u8; MAX_PATH]) -> Result<&[u8], crate::Error> {
        let suffix = self.name();
        let needed = if self == Self::Message {
            "/telecom/msg".len()
        } else {
            "/telecom/msg/".len() + suffix.len()
        };
        if needed > out.len() {
            return Err(crate::Error::NoResources);
        }
        let mut index = 0;
        for byte in b"/telecom/msg" {
            out[index] = *byte;
            index += 1;
        }
        if self != Self::Message {
            out[index] = b'/';
            index += 1;
            out[index..index + suffix.len()].copy_from_slice(suffix.as_bytes());
            index += suffix.len();
        }
        Ok(&out[..index])
    }
}

/// The MAP `SupportedFeatures` bitmask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SupportedFeatures(pub u32);

impl SupportedFeatures {
    /// No optional feature.
    pub const NONE: Self = Self(0);
    /// Notification registration (`x-bt/MAP-NotificationRegistration`).
    pub const NOTIFICATION_REGISTRATION: Self = Self(1 << 0);
    /// Message notifications over MNS.
    pub const NOTIFICATION: Self = Self(1 << 1);
    /// Browsing with folder and message listings.
    pub const BROWSING: Self = Self(1 << 2);
    /// Uploading messages with `PUT`.
    pub const UPLOADING: Self = Self(1 << 3);
    /// Deleting messages with `x-bt/messageStatus`.
    pub const DELETE: Self = Self(1 << 4);
    /// MAS instance information.
    pub const INSTANCE_INFORMATION: Self = Self(1 << 5);
    /// Extended event report version 1.1.
    pub const EXTENDED_EVENT_REPORT_1_1: Self = Self(1 << 6);
    /// Extended event report version 1.2.
    pub const EXTENDED_EVENT_REPORT_1_2: Self = Self(1 << 7);
    /// Message format version 1.1.
    pub const MESSAGE_FORMAT_1_1: Self = Self(1 << 8);
    /// Message listing format version 1.1.
    pub const MESSAGE_LISTING_FORMAT_1_1: Self = Self(1 << 9);
    /// Persistent message handles.
    pub const PERSISTENT_MESSAGE_HANDLES: Self = Self(1 << 10);
    /// Database identifiers.
    pub const DATABASE_IDENTIFIER: Self = Self(1 << 11);
    /// Folder version counters.
    pub const FOLDER_VERSION_COUNTERS: Self = Self(1 << 12);
    /// Conversation version counters.
    pub const CONVERSATION_VERSION_COUNTERS: Self = Self(1 << 13);
    /// Participant presence change notifications.
    pub const PARTICIPANT_PRESENCE_CHANGE: Self = Self(1 << 14);
    /// Participant chat state change notifications.
    pub const PARTICIPANT_CHAT_STATE_CHANGE: Self = Self(1 << 15);
    /// PBAP contact cross-reference.
    pub const PBAP_CONTACT_CROSS_REFERENCE: Self = Self(1 << 16);
    /// Notification filtering.
    pub const NOTIFICATION_FILTERING: Self = Self(1 << 17);
    /// UTC-offset timestamp format.
    pub const UTC_OFFSET_TIMESTAMP: Self = Self(1 << 18);
    /// MAP supported features in the CONNECT request.
    pub const FEATURES_IN_CONNECT: Self = Self(1 << 19);
    /// Conversation listings.
    pub const CONVERSATION_LISTING: Self = Self(1 << 20);
    /// Owner status.
    pub const OWNER_STATUS: Self = Self(1 << 21);
    /// Message forwarding.
    pub const MESSAGE_FORWARDING: Self = Self(1 << 22);
    /// Features required by every MAP implementation.
    pub const MANDATORY: Self = Self(0x0000_001f);
    /// Every feature this crate names.
    pub const ALL: Self = Self(0x007f_ffff);

    /// Creates a bitmask from raw bits.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the raw bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns whether every bit in `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns whether no bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// The `SupportedMessageTypes` SDP bitmask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SupportedMessageType(pub u8);

impl SupportedMessageType {
    /// No message type.
    pub const NONE: Self = Self(0);
    /// Email.
    pub const EMAIL: Self = Self(1 << 0);
    /// GSM SMS.
    pub const SMS_GSM: Self = Self(1 << 1);
    /// CDMA SMS.
    pub const SMS_CDMA: Self = Self(1 << 2);
    /// MMS.
    pub const MMS: Self = Self(1 << 3);
    /// Instant messaging.
    pub const IM: Self = Self(1 << 4);
    /// Every message type this crate names.
    pub const ALL: Self = Self(0x1f);

    /// Creates a bitmask from raw bits.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the raw bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns whether every bit in `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// The `FilterMessageType` application parameter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct FilterMessageType(pub u8);

impl FilterMessageType {
    /// No filtering.
    pub const NONE: Self = Self(0);
    /// GSM SMS.
    pub const SMS_GSM: Self = Self(1 << 0);
    /// CDMA SMS.
    pub const SMS_CDMA: Self = Self(1 << 1);
    /// Email.
    pub const EMAIL: Self = Self(1 << 2);
    /// MMS.
    pub const MMS: Self = Self(1 << 3);
    /// Instant messaging.
    pub const IM: Self = Self(1 << 4);

    /// Creates a mask from raw bits.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// Returns the raw bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }
}

/// The `ParameterMask` application parameter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ParameterMask(pub u32);

impl ParameterMask {
    /// `Subject`.
    pub const SUBJECT: Self = Self(1 << 0);
    /// `Datetime`.
    pub const DATETIME: Self = Self(1 << 1);
    /// `SenderName`.
    pub const SENDER_NAME: Self = Self(1 << 2);
    /// `SenderAddressing`.
    pub const SENDER_ADDRESSING: Self = Self(1 << 3);
    /// `RecipientName`.
    pub const RECIPIENT_NAME: Self = Self(1 << 4);
    /// `RecipientAddressing`.
    pub const RECIPIENT_ADDRESSING: Self = Self(1 << 5);
    /// `Type`.
    pub const TYPE: Self = Self(1 << 6);
    /// `Size`.
    pub const SIZE: Self = Self(1 << 7);
    /// `ReceptionStatus`.
    pub const RECEPTION_STATUS: Self = Self(1 << 8);
    /// `Text`.
    pub const TEXT: Self = Self(1 << 9);
    /// `AttachmentSize`.
    pub const ATTACHMENT_SIZE: Self = Self(1 << 10);
    /// `Priority`.
    pub const PRIORITY: Self = Self(1 << 11);
    /// `Read`.
    pub const READ: Self = Self(1 << 12);
    /// `Sent`.
    pub const SENT: Self = Self(1 << 13);
    /// `Protected`.
    pub const PROTECTED: Self = Self(1 << 14);
    /// `ReplyToAddressing`.
    pub const REPLY_TO_ADDRESSING: Self = Self(1 << 15);
    /// `DeliveryStatus`.
    pub const DELIVERY_STATUS: Self = Self(1 << 16);
    /// `ConversationId`.
    pub const CONVERSATION_ID: Self = Self(1 << 17);
    /// `ConversationName`.
    pub const CONVERSATION_NAME: Self = Self(1 << 18);
    /// `Direction`.
    pub const DIRECTION: Self = Self(1 << 19);
    /// `AttachmentMime`.
    pub const ATTACHMENT_MIME: Self = Self(1 << 20);

    /// Creates a mask from raw bits.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the raw bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns whether no attribute is selected.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// The `ConversationParameterMask` application parameter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ConversationParameterMask(pub u32);

impl ConversationParameterMask {
    /// `ConversationName`.
    pub const CONVERSATION_NAME: Self = Self(1 << 0);
    /// `ConversationLastActivity`.
    pub const LAST_ACTIVITY: Self = Self(1 << 1);
    /// `ReadStatus`.
    pub const READ_STATUS: Self = Self(1 << 2);
    /// `VersionCounter`.
    pub const VERSION_COUNTER: Self = Self(1 << 3);
    /// `Summary`.
    pub const SUMMARY: Self = Self(1 << 4);
    /// `Participants`.
    pub const PARTICIPANTS: Self = Self(1 << 5);
    /// `ParticipantUci`.
    pub const PARTICIPANT_UCI: Self = Self(1 << 6);
    /// `ParticipantDisplayName`.
    pub const PARTICIPANT_DISPLAY_NAME: Self = Self(1 << 7);
    /// `ParticipantChatState`.
    pub const PARTICIPANT_CHAT_STATE: Self = Self(1 << 8);
    /// `ParticipantLastActivity`.
    pub const PARTICIPANT_LAST_ACTIVITY: Self = Self(1 << 9);
    /// `ParticipantX-BT-UID`.
    pub const PARTICIPANT_X_BT_UID: Self = Self(1 << 10);
    /// `ParticipantName`.
    pub const PARTICIPANT_NAME: Self = Self(1 << 11);
    /// `ParticipantPresenceAvailability`.
    pub const PARTICIPANT_PRESENCE_AVAILABILITY: Self = Self(1 << 12);
    /// `ParticipantPresenceText`.
    pub const PARTICIPANT_PRESENCE_TEXT: Self = Self(1 << 13);
    /// `ParticipantPriority`.
    pub const PARTICIPANT_PRIORITY: Self = Self(1 << 14);

    /// Creates a mask from raw bits.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the raw bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// The `NotificationFilterMask` application parameter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NotificationFilterMask(pub u32);

impl NotificationFilterMask {
    /// `NewMessage`.
    pub const NEW_MESSAGE: Self = Self(1 << 0);
    /// `MessageDeleted`.
    pub const MESSAGE_DELETED: Self = Self(1 << 1);
    /// `MessageShift`.
    pub const MESSAGE_SHIFT: Self = Self(1 << 2);
    /// `SendingSuccess`.
    pub const SENDING_SUCCESS: Self = Self(1 << 3);
    /// `SendingFailure`.
    pub const SENDING_FAILURE: Self = Self(1 << 4);
    /// `DeliverySuccess`.
    pub const DELIVERY_SUCCESS: Self = Self(1 << 5);
    /// `DeliveryFailure`.
    pub const DELIVERY_FAILURE: Self = Self(1 << 6);
    /// `MemoryFull`.
    pub const MEMORY_FULL: Self = Self(1 << 7);
    /// `MemoryAvailable`.
    pub const MEMORY_AVAILABLE: Self = Self(1 << 8);
    /// `ReadStatusChanged`.
    pub const READ_STATUS_CHANGED: Self = Self(1 << 9);
    /// `ConversationChanged`.
    pub const CONVERSATION_CHANGED: Self = Self(1 << 10);
    /// `ParticipantPresenceChanged`.
    pub const PARTICIPANT_PRESENCE_CHANGED: Self = Self(1 << 11);
    /// `ParticipantChatStateChanged`.
    pub const PARTICIPANT_CHAT_STATE_CHANGED: Self = Self(1 << 12);
    /// `MessageExtendedDataChanged`.
    pub const MESSAGE_EXTENDED_DATA_CHANGED: Self = Self(1 << 13);
    /// `MessageRemoved`.
    pub const MESSAGE_REMOVED: Self = Self(1 << 14);

    /// Creates a mask from raw bits.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the raw bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// The `FilterReadStatus` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ReadStatus {
    /// No filtering.
    #[default]
    NoFiltering,
    /// Unread messages only.
    Unread,
    /// Read messages only.
    Read,
}

impl ReadStatus {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::NoFiltering),
            1 => Some(Self::Unread),
            2 => Some(Self::Read),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::NoFiltering => 0,
            Self::Unread => 1,
            Self::Read => 2,
        }
    }
}

/// The `FilterPriority` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Priority {
    /// No filtering.
    #[default]
    NoFiltering,
    /// High-priority messages only.
    High,
    /// Messages that are not high priority.
    NonHigh,
}

impl Priority {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::NoFiltering),
            1 => Some(Self::High),
            2 => Some(Self::NonHigh),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::NoFiltering => 0,
            Self::High => 1,
            Self::NonHigh => 2,
        }
    }
}

/// The `Charset` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Charset {
    /// The native character set.
    #[default]
    Native,
    /// UTF-8.
    Utf8,
}

impl Charset {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Native),
            1 => Some(Self::Utf8),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Native => 0,
            Self::Utf8 => 1,
        }
    }
}

/// The `NotificationStatus` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum NotificationStatus {
    /// Notifications are disabled.
    #[default]
    Off,
    /// Notifications are enabled.
    On,
}

impl NotificationStatus {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Off),
            1 => Some(Self::On),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::On => 1,
        }
    }

    /// Returns whether notifications are enabled.
    #[must_use]
    pub const fn is_on(self) -> bool {
        matches!(self, Self::On)
    }
}

/// The `FractionRequest` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum FractionRequest {
    /// Request the first fraction.
    #[default]
    First,
    /// Request the next fraction.
    Next,
}

impl FractionRequest {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::First),
            1 => Some(Self::Next),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::First => 0,
            Self::Next => 1,
        }
    }
}

/// The `FractionDeliver` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum FractionDeliver {
    /// More fractions follow.
    #[default]
    More,
    /// This is the last fraction.
    Last,
}

impl FractionDeliver {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::More),
            1 => Some(Self::Last),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::More => 0,
            Self::Last => 1,
        }
    }
}

/// The `StatusIndicator` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum StatusIndicator {
    /// Change the read status.
    #[default]
    Read,
    /// Change the deleted status.
    Deleted,
    /// Set extended data.
    ExtendedData,
}

impl StatusIndicator {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Read),
            1 => Some(Self::Deleted),
            2 => Some(Self::ExtendedData),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Read => 0,
            Self::Deleted => 1,
            Self::ExtendedData => 2,
        }
    }
}

/// The `PresenceAvailability` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PresenceAvailability {
    /// Unknown.
    #[default]
    Unknown,
    /// Offline.
    Offline,
    /// Online.
    Online,
    /// Away.
    Away,
    /// Do not disturb.
    DoNotDisturb,
    /// Busy.
    Busy,
    /// In a meeting.
    InAMeeting,
}

impl PresenceAvailability {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Unknown),
            1 => Some(Self::Offline),
            2 => Some(Self::Online),
            3 => Some(Self::Away),
            4 => Some(Self::DoNotDisturb),
            5 => Some(Self::Busy),
            6 => Some(Self::InAMeeting),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Offline => 1,
            Self::Online => 2,
            Self::Away => 3,
            Self::DoNotDisturb => 4,
            Self::Busy => 5,
            Self::InAMeeting => 6,
        }
    }
}

/// The `ChatState` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ChatState {
    /// Unknown.
    #[default]
    Unknown,
    /// Inactive.
    Inactive,
    /// Active.
    Active,
    /// Composing.
    Composing,
    /// Paused composing.
    PausedComposing,
    /// Gone.
    Gone,
}

impl ChatState {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Unknown),
            1 => Some(Self::Inactive),
            2 => Some(Self::Active),
            3 => Some(Self::Composing),
            4 => Some(Self::PausedComposing),
            5 => Some(Self::Gone),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Inactive => 1,
            Self::Active => 2,
            Self::Composing => 3,
            Self::PausedComposing => 4,
            Self::Gone => 5,
        }
    }
}

/// The `ModifyText` value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ModifyText {
    /// Replace the text.
    #[default]
    Replace,
    /// Prepend to the text.
    Prepend,
}

impl ModifyText {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Replace),
            1 => Some(Self::Prepend),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Replace => 0,
            Self::Prepend => 1,
        }
    }
}

/// The public state of a MAP MAS client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ClientState {
    /// No link or discovery is active.
    Idle,
    /// Discovering the peer's MAS record over SDP.
    Discovering,
    /// Opening the OBEX channel or negotiating `CONNECT`.
    Connecting,
    /// The OBEX connection is established and idle.
    Connected,
    /// A `GET`, `PUT`, `SETPATH`, or `ABORT` operation is in progress.
    Transferring,
    /// A `DISCONNECT` request is in progress.
    Disconnecting,
    /// Waiting for the configured link security.
    WaitingForSecurity,
}

/// A normalized MAP MAS request received by a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct MapRequest {
    /// The OBEX operation.
    pub operation: ObexOperation,
    /// The requested object type, when recognized.
    pub object_type: Option<ObjectType>,
    /// The `Name` header, without its trailing NUL.
    pub name: Option<Bytes<{ bt_classic_obex::MAX_NAME }>>,
    /// The decoded application parameters.
    pub parameters: ApplicationParameters,
    /// Whether the application-parameter header was present but malformed.
    pub malformed_parameters: bool,
    /// `ConnectionId`, when supplied.
    pub connection_id: Option<u32>,
    /// `Length`, when supplied.
    pub length: Option<u32>,
    /// Whether the peer requested single-response mode.
    pub srm: bool,
    /// The client's `SingleResponseModeParameters` value.
    pub srmp: Option<u8>,
}

impl MapRequest {
    /// Returns whether this request is a continuation packet.
    #[must_use]
    pub fn is_continuation(&self) -> bool {
        match self.operation {
            ObexOperation::Get { .. } | ObexOperation::Put { .. } => {
                self.object_type.is_none() && self.name.is_none()
            }
            _ => false,
        }
    }

    /// Returns whether this request is a `GET`.
    #[must_use]
    pub const fn is_get(&self) -> bool {
        matches!(self.operation, ObexOperation::Get { .. })
    }

    /// Returns whether this request is a `PUT`.
    #[must_use]
    pub const fn is_put(&self) -> bool {
        matches!(self.operation, ObexOperation::Put { .. })
    }

    /// Returns whether this request asks only for a listing size.
    #[must_use]
    pub fn is_size_request(&self) -> bool {
        self.parameters.max_list_count == Some(0)
    }
}

/// An application-visible MAP MAS client event.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientEvent<'a> {
    /// The OBEX connection is established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// OBEX connection identifier.
        connection_id: u32,
    },
    /// The peer answered a request.
    Response {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object being requested, when known.
        object: Option<ObjectType>,
        /// The response code.
        code: ResponseCode,
        /// The `Length` header, when supplied.
        length: Option<u32>,
        /// The decoded application parameters, when supplied.
        parameters: Option<ApplicationParameters>,
    },
    /// A body chunk was received.
    Data {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object being transferred.
        object: ObjectType,
        /// Chunk bytes.
        data: &'a [u8],
        /// Whether this chunk ended the object.
        end: bool,
    },
    /// A client operation completed.
    Complete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object that was requested, or `None` for `SETPATH` or `ABORT`.
        object: Option<ObjectType>,
        /// The final response code.
        response: ResponseCode,
    },
    /// The connection closed.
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
    /// A recoverable or terminal profile error.
    Error(crate::Error),
}

/// An application-visible MAP MAS server event.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerEvent<'a> {
    /// The OBEX connection is established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// OBEX connection identifier.
        connection_id: u32,
    },
    /// The peer sent a request.
    Request {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The normalized request.
        request: MapRequest,
    },
    /// A `PUT` body chunk was received.
    Data {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Chunk bytes.
        data: &'a [u8],
        /// Whether this chunk ended the object.
        end: bool,
    },
    /// A non-`GET` operation completed.
    Complete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The response code sent or received.
        response: ResponseCode,
    },
    /// The connection closed.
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
    /// A recoverable or terminal profile error.
    Error(crate::Error),
}

/// The MAP L2CAP channel parameters.
#[must_use]
pub const fn channel_params() -> L2capChannelParams {
    L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU)
}

/// MAP bearer and service configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapConfig {
    /// Bearer-neutral OBEX policy.
    pub obex: bt_classic_obex::ObexConfig,
    /// Required link security, or `None` to accept any link.
    pub security: Option<SecurityRequirements>,
    /// L2CAP parameters for the OBEX channel.
    pub l2cap_params: L2capChannelParams,
    /// Maximum SDP response size.
    pub sdp_max_bytes: u16,
    /// Local L2CAP PSM advertised and used by MAS.
    pub mas_psm: Psm,
    /// Local L2CAP PSM advertised and used by MNS.
    pub mns_psm: Psm,
    /// Local RFCOMM server channel used by a MAS server.
    pub mas_rfcomm_server_channel: ServerChannel,
    /// Local RFCOMM server channel used by an MNS server.
    pub mns_rfcomm_server_channel: ServerChannel,
    /// Bearer selection policy for a client.
    pub preference: bt_classic_obex::sdp::BearerPreference,
}

impl MapConfig {
    /// The default configuration.
    pub const DEFAULT: Self = Self {
        obex: bt_classic_obex::ObexConfig::DEFAULT,
        security: Some(SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: false,
            authorization: false,
            level: bt_classic_core::SecurityLevel::Level0,
        }),
        l2cap_params: channel_params(),
        sdp_max_bytes: 512,
        mas_psm: Psm::OBEX,
        mns_psm: Psm::from_static(MNS_PSM),
        mas_rfcomm_server_channel: ServerChannel::new(DEFAULT_MAS_RFCOMM_SERVER_CHANNEL).unwrap(),
        mns_rfcomm_server_channel: ServerChannel::new(DEFAULT_MNS_RFCOMM_SERVER_CHANNEL).unwrap(),
        preference: bt_classic_obex::sdp::BearerPreference::PreferL2cap,
    };
}

impl Default for MapConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}
