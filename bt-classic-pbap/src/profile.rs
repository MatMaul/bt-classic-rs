//! PBAP constants and the public profile types shared by the client and server.

use bt_classic_core::{L2capChannelParams, Psm, SecurityRequirements};
use bt_classic_obex::{ObexOperation, ResponseCode};
use bt_classic_rfcomm::ServerChannel;
use bt_core::{ConnHandle, Status, Uuid, well_known};

use crate::params::ApplicationParameters;

/// The PBAP client equipment (PCE) service class.
pub const PCE: Uuid = well_known::PHONEBOOK_ACCESS_PCE;
/// The PBAP server equipment (PSE) service class.
pub const PSE: Uuid = well_known::PHONEBOOK_ACCESS_PSE;
/// The Phonebook Access Profile service class.
pub const PBAP: Uuid = well_known::PHONEBOOK_ACCESS;

/// The OBEX target UUID used by PBAP.
pub const TARGET: [u8; 16] = [
    0x79, 0x61, 0x35, 0xf0, 0xf0, 0xc5, 0x11, 0xd8, 0x09, 0x66, 0x08, 0x00, 0x20, 0x0c, 0x9a, 0x66,
];

/// The PBAP `x-bt/phonebook` object type.
pub const PHONEBOOK_TYPE: &str = "x-bt/phonebook";
/// The PBAP `x-bt/vcard-listing` object type.
pub const VCARD_LISTING_TYPE: &str = "x-bt/vcard-listing";
/// The PBAP `x-bt/vcard` object type.
pub const VCARD_TYPE: &str = "x-bt/vcard";

/// The L2CAP PSM used by OBEX, including PBAP.
pub const PSM: u16 = bt_classic_core::OBEX_PSM;

/// The default RFCOMM server channel advertised by a PSE.
pub const DEFAULT_RFCOMM_SERVER_CHANNEL: u8 = 6;
const _: () = assert!(PSM == Psm::OBEX.get());

/// The PBAP profile version advertised in service records (1.2).
pub const PROFILE_VERSION: u16 = 0x0102;
/// The OBEX protocol version advertised in service records.
pub const OBEX_VERSION: u16 = 0x0100;

/// The `SupportedFeatures` SDP attribute ID.
pub const SUPPORTED_FEATURES_ATTRIBUTE: u16 = 0x0317;
/// The `GoepL2capPsm` SDP attribute ID.
pub const GOEP_L2CAP_PSM_ATTRIBUTE: u16 = bt_classic_core::sdp::GOEP_L2CAP_PSM;

/// Maximum bytes in a PBAP folder path.
pub const MAX_PATH: usize = 128;
/// Maximum bytes in one folder path element.
pub const MAX_PATH_ELEMENT: usize = 64;
/// Maximum bytes in a vCard handle.
pub const MAX_HANDLE: usize = 16;
/// Maximum bytes in a vCard listing display name.
pub const MAX_CARD_NAME: usize = 64;

/// The SETPATH "do not create directory" flag.
pub const SETPATH_DONT_CREATE: u8 = 0x02;
/// The SETPATH "go up one level" flag.
pub const SETPATH_DIR_UP: u8 = 0x01;

/// The PBAP object requested by a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ObjectType {
    /// `x-bt/phonebook`.
    Phonebook,
    /// `x-bt/vcard-listing`.
    VCardListing,
    /// `x-bt/vcard`.
    VCard,
}

impl ObjectType {
    /// Returns the OBEX `Type` string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Phonebook => PHONEBOOK_TYPE,
            Self::VCardListing => VCARD_LISTING_TYPE,
            Self::VCard => VCARD_TYPE,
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
        if value == PHONEBOOK_TYPE.as_bytes() {
            Some(Self::Phonebook)
        } else if value == VCARD_LISTING_TYPE.as_bytes() {
            Some(Self::VCardListing)
        } else if value == VCARD_TYPE.as_bytes() {
            Some(Self::VCard)
        } else {
            None
        }
    }
}

/// A PBAP repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Repository {
    /// The device's own phonebook store.
    Telecom,
    /// The SIM card store.
    Sim1,
}

impl Repository {
    /// Returns the repository folder name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Telecom => "telecom",
            Self::Sim1 => "sim1",
        }
    }

    /// Returns the path prefix that contains the phonebook folders.
    ///
    /// The SIM repository is nested under both `sim1` and `telecom`, so its
    /// paths look like `/sim1/telecom/pb.vcf`.
    #[must_use]
    pub const fn path_prefix(self) -> &'static str {
        match self {
            Self::Telecom => "telecom",
            Self::Sim1 => "sim1/telecom",
        }
    }
}

/// A phonebook in a repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Phonebook {
    /// The main phonebook.
    Phonebook,
    /// Incoming call history.
    IncomingCalls,
    /// Outgoing call history.
    OutgoingCalls,
    /// Missed call history.
    MissedCalls,
    /// Combined call history.
    CombinedCalls,
    /// Speed-dial entries.
    SpeedDial,
    /// Favourite contacts.
    Favorite,
}

impl Phonebook {
    /// Returns the folder name.
    #[must_use]
    pub const fn folder(self) -> &'static str {
        match self {
            Self::Phonebook => "pb",
            Self::IncomingCalls => "ich",
            Self::OutgoingCalls => "och",
            Self::MissedCalls => "mch",
            Self::CombinedCalls => "cch",
            Self::SpeedDial => "spd",
            Self::Favorite => "fav",
        }
    }

    /// Returns the vCard file name inside the folder.
    #[must_use]
    pub const fn file(self) -> &'static str {
        match self {
            Self::Phonebook => "pb.vcf",
            Self::IncomingCalls => "ich.vcf",
            Self::OutgoingCalls => "och.vcf",
            Self::MissedCalls => "mch.vcf",
            Self::CombinedCalls => "cch.vcf",
            Self::SpeedDial => "spd.vcf",
            Self::Favorite => "fav.vcf",
        }
    }

    /// Writes the absolute PullPhoneBook path into `out`.
    ///
    /// The returned slice starts with `/`, for example `/telecom/pb.vcf`.
    pub fn path(
        self,
        repository: Repository,
        out: &mut [u8; MAX_PATH],
    ) -> Result<&[u8], crate::Error> {
        let repository = repository.path_prefix();
        let file = self.file();
        // The aggregate vCard file sits next to the entry folder:
        // /telecom/pb.vcf and /telecom/ich.vcf, not /telecom/pb/pb.vcf.
        let needed = repository.len() + file.len() + 2;
        if needed > out.len() {
            return Err(crate::Error::NoResources);
        }
        let mut index = 0;
        out[index] = b'/';
        index += 1;
        out[index..index + repository.len()].copy_from_slice(repository.as_bytes());
        index += repository.len();
        out[index] = b'/';
        index += 1;
        out[index..index + file.len()].copy_from_slice(file.as_bytes());
        index += file.len();
        Ok(&out[..index])
    }

    /// Writes the folder path without the vCard file into `out`.
    pub fn folder_path(
        self,
        repository: Repository,
        out: &mut [u8; MAX_PATH],
    ) -> Result<&[u8], crate::Error> {
        let repository = repository.path_prefix();
        let folder = self.folder();
        let needed = repository.len() + folder.len() + 2;
        if needed > out.len() {
            return Err(crate::Error::NoResources);
        }
        let mut index = 0;
        out[index] = b'/';
        index += 1;
        out[index..index + repository.len()].copy_from_slice(repository.as_bytes());
        index += repository.len();
        out[index] = b'/';
        index += 1;
        out[index..index + folder.len()].copy_from_slice(folder.as_bytes());
        index += folder.len();
        Ok(&out[..index])
    }
}

/// The vCard format requested from the server.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum VCardFormat {
    /// vCard 2.1.
    #[default]
    VCard21,
    /// vCard 3.0.
    VCard30,
}

impl VCardFormat {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::VCard21),
            1 => Some(Self::VCard30),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::VCard21 => 0,
            Self::VCard30 => 1,
        }
    }
}

/// The order of a vCard listing or phonebook.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Order {
    /// Indexed order.
    #[default]
    Indexed,
    /// Alphanumeric order.
    Alphanumeric,
    /// Phonetic order.
    Phonetic,
}

impl Order {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Indexed),
            1 => Some(Self::Alphanumeric),
            2 => Some(Self::Phonetic),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Indexed => 0,
            Self::Alphanumeric => 1,
            Self::Phonetic => 2,
        }
    }
}

/// The attribute used for a vCard-listing search.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SearchProperty {
    /// Search the name.
    #[default]
    Name,
    /// Search telephone numbers.
    Number,
    /// Search the pronunciation/sound property.
    Sound,
}

impl SearchProperty {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Name),
            1 => Some(Self::Number),
            2 => Some(Self::Sound),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Name => 0,
            Self::Number => 1,
            Self::Sound => 2,
        }
    }
}

/// The vCard selector combination operator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum VCardSelectorOperator {
    /// Match any selected property.
    #[default]
    Or,
    /// Match every selected property.
    And,
}

impl VCardSelectorOperator {
    /// Decodes the application-parameter value.
    #[must_use]
    pub const fn from_raw(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Or),
            1 => Some(Self::And),
            _ => None,
        }
    }

    /// Returns the application-parameter value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Or => 0,
            Self::And => 1,
        }
    }
}

/// The PBAP `SupportedFeatures` bitmask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SupportedFeatures(pub u32);

impl SupportedFeatures {
    /// No optional feature.
    pub const NONE: Self = Self(0);
    /// Download of phonebooks and vCards.
    pub const DOWNLOAD: Self = Self(1 << 0);
    /// Browsing with vCard listings.
    pub const BROWSING: Self = Self(1 << 1);
    /// Database identifiers.
    pub const DATABASE_IDENTIFIER: Self = Self(1 << 2);
    /// Folder version counters.
    pub const FOLDER_VERSION_COUNTERS: Self = Self(1 << 3);
    /// vCard property selection.
    pub const VCARD_SELECTING: Self = Self(1 << 4);
    /// Enhanced missed-call information.
    pub const ENHANCED_MISSED_CALLS: Self = Self(1 << 5);
    /// The `X-BT-UCI` vCard property.
    pub const X_BT_UCI: Self = Self(1 << 6);
    /// The `X-BT-UID` vCard property.
    pub const X_BT_UID: Self = Self(1 << 7);
    /// Contact referencing.
    pub const CONTACT_REFERENCING: Self = Self(1 << 8);
    /// Default contact image format.
    pub const DEFAULT_CONTACT_IMAGE_FORMAT: Self = Self(1 << 9);
    /// Every feature this crate names.
    pub const ALL: Self = Self(0x03ff);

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

/// A PBAP vCard property bitmask.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PropertyMask(pub u64);

impl PropertyMask {
    /// No property selected.
    pub const NONE: Self = Self(0);
    /// `VERSION`.
    pub const VERSION: Self = Self(1 << 0);
    /// `FN`.
    pub const FN: Self = Self(1 << 1);
    /// `N`.
    pub const N: Self = Self(1 << 2);
    /// `PHOTO`.
    pub const PHOTO: Self = Self(1 << 3);
    /// `BDAY`.
    pub const BDAY: Self = Self(1 << 4);
    /// `ADR`.
    pub const ADR: Self = Self(1 << 5);
    /// `LABEL`.
    pub const LABEL: Self = Self(1 << 6);
    /// `TEL`.
    pub const TEL: Self = Self(1 << 7);
    /// `EMAIL`.
    pub const EMAIL: Self = Self(1 << 8);
    /// `MAILER`.
    pub const MAILER: Self = Self(1 << 9);
    /// `TZ`.
    pub const TZ: Self = Self(1 << 10);
    /// `GEO`.
    pub const GEO: Self = Self(1 << 11);
    /// `TITLE`.
    pub const TITLE: Self = Self(1 << 12);
    /// `ROLE`.
    pub const ROLE: Self = Self(1 << 13);
    /// `LOGO`.
    pub const LOGO: Self = Self(1 << 14);
    /// `AGENT`.
    pub const AGENT: Self = Self(1 << 15);
    /// `ORG`.
    pub const ORG: Self = Self(1 << 16);
    /// `NOTE`.
    pub const NOTE: Self = Self(1 << 17);
    /// `REV`.
    pub const REV: Self = Self(1 << 18);
    /// `SOUND`.
    pub const SOUND: Self = Self(1 << 19);
    /// `URL`.
    pub const URL: Self = Self(1 << 20);
    /// `UID`.
    pub const UID: Self = Self(1 << 21);
    /// `KEY`.
    pub const KEY: Self = Self(1 << 22);
    /// `NICKNAME`.
    pub const NICKNAME: Self = Self(1 << 23);
    /// `CATEGORIES`.
    pub const CATEGORIES: Self = Self(1 << 24);
    /// `PROID`.
    pub const PROID: Self = Self(1 << 25);
    /// `CLASS`.
    pub const CLASS: Self = Self(1 << 26);
    /// `SORT-STRING`.
    pub const SORT_STRING: Self = Self(1 << 27);
    /// `X-IRMC-CALL-DATETIME`.
    pub const X_IRMC_CALL_DATETIME: Self = Self(1 << 28);
    /// `X-BT-SPEEDDIALKEY`.
    pub const X_BT_SPEEDDIALKEY: Self = Self(1 << 29);
    /// `X-BT-UCI`.
    pub const X_BT_UCI: Self = Self(1 << 30);
    /// `X-BT-UID`.
    pub const X_BT_UID: Self = Self(1 << 31);

    /// Creates a bitmask from raw bits.
    #[must_use]
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// Returns the raw bits.
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Returns whether no property is selected.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// The public state of a PBAP client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ClientState {
    /// No link or discovery is active.
    Idle,
    /// Discovering the peer's PSE record over SDP.
    Discovering,
    /// Opening the OBEX channel or negotiating `CONNECT`.
    Connecting,
    /// The OBEX connection is established and idle.
    Connected,
    /// A `GET`, `SETPATH`, or `ABORT` operation is in progress.
    Transferring,
    /// A `DISCONNECT` request is in progress.
    Disconnecting,
    /// Waiting for the configured link security.
    WaitingForSecurity,
}

/// A normalized PBAP request received by a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PbapRequest {
    /// The OBEX operation.
    pub operation: ObexOperation,
    /// The requested object type, when recognized.
    pub object_type: Option<ObjectType>,
    /// The `Name` header, without its trailing NUL.
    pub name: Option<bt_classic_obex::Bytes<{ bt_classic_obex::MAX_NAME }>>,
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

impl PbapRequest {
    /// Returns whether this request asks only for the number of entries.
    #[must_use]
    pub fn is_size_request(&self) -> bool {
        self.parameters.max_list_count == Some(0)
    }

    /// Returns whether this request is a `GET` continuation.
    #[must_use]
    pub fn is_continuation(&self) -> bool {
        matches!(self.operation, ObexOperation::Get { .. })
            && self.object_type.is_none()
            && self.name.is_none()
    }
}

/// An application-visible PBAP client event.
///
/// The response variant carries decoded application parameters inline. The
/// enum is returned by value, so this is a single stack-sized event rather than
/// a heap allocation.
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
        /// The object that was requested, or `None` for a `SETPATH` or `ABORT`.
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

/// An application-visible PBAP server event.
///
/// The request variant carries the decoded parameters inline so the event
/// remains allocation-free.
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
        request: PbapRequest,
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

/// The PBAP L2CAP channel parameters.
#[must_use]
pub const fn channel_params() -> L2capChannelParams {
    L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU)
}

/// PBAP bearer configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PbapConfig {
    /// Bearer-neutral OBEX policy.
    pub obex: bt_classic_obex::ObexConfig,
    /// Required link security, or `None` to accept any link.
    pub security: Option<SecurityRequirements>,
    /// L2CAP parameters for the OBEX channel.
    pub l2cap_params: L2capChannelParams,
    /// Maximum SDP response size.
    pub sdp_max_bytes: u16,
    /// Local RFCOMM server channel used by a PSE.
    pub rfcomm_server_channel: ServerChannel,
    /// Bearer selection policy for a client.
    pub preference: bt_classic_obex::sdp::BearerPreference,
}

impl PbapConfig {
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
        rfcomm_server_channel: ServerChannel::new(DEFAULT_RFCOMM_SERVER_CHANNEL).unwrap(),
        preference: bt_classic_obex::sdp::BearerPreference::PreferL2cap,
    };
}

impl Default for PbapConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}
