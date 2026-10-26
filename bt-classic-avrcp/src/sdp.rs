//! AVRCP service records and controller-side discovery.
//!
//! Both roles advertise the A/V Remote Control profile UUID (`0x110E`) in
//! `BluetoothProfileDescriptorList`, with AVCTP over L2CAP PSM `0x0017` in the
//! protocol descriptor list. AVRCP 1.4+ browsing uses an additional protocol
//! descriptor list with PSM `0x001B`.
//!
//! A controller uses the A/V Remote Control and A/V Remote Control Controller
//! service classes (`0x110E` and `0x110F`); a target uses A/V Remote Control
//! Target (`0x110C`).

use heapless::Deque;

use bt_classic_core::{
    AttributeList, AttributeRange, ChannelDirection, ConnHandle, Uuid,
    sdp::{SDP_PSM, well_known},
};

use super::profile::AvrcpInput;
use crate::error::Error;

pub use bt_classic_core::sdp::{
    ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, Attribute, BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
    BROWSE_GROUP_LIST, PROTOCOL_DESCRIPTOR_LIST, SERVICE_CLASS_ID_LIST, SERVICE_RECORD_HANDLE,
    ServiceRecord, Value, well_known as sdp_well_known,
};

/// The AVRCP profile UUID.
pub const AVRCP_PROFILE: Uuid = well_known::AVRCP;

/// The A/V Remote Control Target service class.
pub const AVRCP_TARGET: Uuid = well_known::AVRCP_TARGET;

/// The A/V Remote Control Controller service class.
pub const AVRCP_CONTROLLER: Uuid = well_known::AVRCP_CONTROLLER;

/// The `SupportedFeatures` attribute ID.
pub const SUPPORTED_FEATURES: u16 = 0x0311;

/// The `ServiceName` attribute ID.
pub const SERVICE_NAME: u16 = 0x0100;

/// The AVCTP protocol version advertised in service records.
pub const AVCTP_VERSION: u16 = 0x0104;

/// AVRCP 1.0.
pub const AVRCP_VERSION_1_0: u16 = 0x0100;
/// AVRCP 1.3.
pub const AVRCP_VERSION_1_3: u16 = 0x0103;
/// AVRCP 1.4.
pub const AVRCP_VERSION_1_4: u16 = 0x0104;
/// AVRCP 1.5.
pub const AVRCP_VERSION_1_5: u16 = 0x0105;
/// AVRCP 1.6.
pub const AVRCP_VERSION_1_6: u16 = 0x0106;

/// The default AVRCP version advertised by this implementation.
pub const AVRCP_PROFILE_VERSION: u16 = AVRCP_VERSION_1_6;

/// The L2CAP PSM used by the AVCTP control channel.
pub const CONTROL_PSM: u16 = super::avctp::CONTROL_PSM;

/// The L2CAP PSM used by the AVCTP browsing channel.
pub const BROWSING_PSM: u16 = super::avctp::BROWSING_PSM;

/// The L2CAP PSM used by AVRCP 1.6 cover art (BIP Image Pull over OBEX).
///
/// A target advertising the [`target_features::COVER_ART`] feature includes
/// this PSM in the additional protocol descriptor list of its AVRCP record,
/// alongside the OBEX protocol. This is how controllers that do not perform a
/// separate BIP service search (for example BlueKitchen BTstack and Zephyr)
/// discover the cover-art channel.
pub const COVER_ART_PSM: u16 = bt_classic_core::OBEX_PSM;

/// Record handle of the AVRCP controller service record.
pub const CONTROLLER_HANDLE: u32 = bt_classic_core::AVRCP_HANDLE_RANGE.0;

/// Record handle of the AVRCP target service record.
pub const TARGET_HANDLE: u32 = bt_classic_core::AVRCP_HANDLE_RANGE.0 + 1;

/// Controller feature bits.
pub mod controller_features {
    /// Category 1: player or recorder.
    pub const CATEGORY_PLAYER_OR_RECORDER: u16 = 1 << 0;
    /// Category 2: monitor or amplifier.
    pub const CATEGORY_MONITOR_OR_AMPLIFIER: u16 = 1 << 1;
    /// Category 3: tuner.
    pub const CATEGORY_TUNER: u16 = 1 << 2;
    /// Category 4: menu.
    pub const CATEGORY_MENU: u16 = 1 << 3;
    /// Player application settings.
    pub const PLAYER_APPLICATION_SETTINGS: u16 = 1 << 4;
    /// Browsing.
    pub const BROWSING: u16 = 1 << 6;
    /// Multiple media players.
    pub const MULTIPLE_MEDIA_PLAYERS: u16 = 1 << 7;
    /// `GetImageProperties` (AVRCP 1.6 cover art).
    pub const GET_IMAGE_PROPERTIES: u16 = 1 << 8;
    /// `GetImage` (AVRCP 1.6 cover art).
    pub const GET_IMAGE: u16 = 1 << 9;
    /// `GetLinkedThumbnail` (AVRCP 1.6 cover art).
    pub const GET_LINKED_THUMBNAIL: u16 = 1 << 10;

    /// The default controller feature mask.
    pub const DEFAULT: u16 = CATEGORY_PLAYER_OR_RECORDER | PLAYER_APPLICATION_SETTINGS | BROWSING;

    /// The cover-art feature mask (AVRCP 1.6).
    pub const COVER_ART: u16 = GET_IMAGE_PROPERTIES | GET_IMAGE | GET_LINKED_THUMBNAIL;
}

/// Target feature bits.
pub mod target_features {
    /// Category 1: player or recorder.
    pub const CATEGORY_PLAYER_OR_RECORDER: u16 = 1 << 0;
    /// Category 2: monitor or amplifier.
    pub const CATEGORY_MONITOR_OR_AMPLIFIER: u16 = 1 << 1;
    /// Category 3: tuner.
    pub const CATEGORY_TUNER: u16 = 1 << 2;
    /// Category 4: menu.
    pub const CATEGORY_MENU: u16 = 1 << 3;
    /// Player application settings.
    pub const PLAYER_APPLICATION_SETTINGS: u16 = 1 << 4;
    /// Group navigation.
    pub const GROUP_NAVIGATION: u16 = 1 << 5;
    /// Browsing.
    pub const BROWSING: u16 = 1 << 6;
    /// Multiple media players.
    pub const MULTIPLE_MEDIA_PLAYERS: u16 = 1 << 7;
    /// Cover art (AVRCP 1.6).
    pub const COVER_ART: u16 = 1 << 8;

    /// The default target feature mask.
    pub const DEFAULT: u16 = CATEGORY_PLAYER_OR_RECORDER | PLAYER_APPLICATION_SETTINGS | BROWSING;
}

/// Builds an AVRCP controller service record.
///
/// `features` is the controller feature mask and `version` the advertised
/// AVRCP version. The macro expands to a `&'static [ServiceRecord; 1]` and can
/// initialize a `static`.
#[macro_export]
macro_rules! avrcp_controller_record {
    ($features:expr, $version:expr) => {{
        const FEATURES: u16 = $features;
        const VERSION: u16 = $version;
        static L2CAP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
            $crate::sdp::Value::Uint16($crate::sdp::CONTROL_PSM),
        ];
        static AVCTP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
            $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
        ];
        static PROTOCOLS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Sequence(&L2CAP),
            $crate::sdp::Value::Sequence(&AVCTP),
        ];
        static BROWSE_L2CAP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
            $crate::sdp::Value::Uint16($crate::sdp::BROWSING_PSM),
        ];
        static BROWSE_AVCTP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
            $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
        ];
        static BROWSE_PROTOCOLS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Sequence(&BROWSE_L2CAP),
            $crate::sdp::Value::Sequence(&BROWSE_AVCTP),
        ];
        static ADDITIONAL: [$crate::sdp::Value<'static>; 1] =
            [$crate::sdp::Value::Sequence(&BROWSE_PROTOCOLS)];
        static CLASS_IDS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVRCP),
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVRCP_CONTROLLER),
        ];
        static BROWSE: [$crate::sdp::Value<'static>; 1] = [$crate::sdp::Value::Uuid(
            $crate::sdp::sdp_well_known::PUBLIC_BROWSE_GROUP,
        )];
        static PROFILE: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::AVRCP_PROFILE),
            $crate::sdp::Value::Uint16(VERSION),
        ];
        static PROFILES: [$crate::sdp::Value<'static>; 1] =
            [$crate::sdp::Value::Sequence(&PROFILE)];
        static ATTRIBUTES: [$crate::sdp::Attribute; 8] = [
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_RECORD_HANDLE,
                value: $crate::sdp::Value::Uint($crate::sdp::CONTROLLER_HANDLE as u64),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_CLASS_ID_LIST,
                value: $crate::sdp::Value::Sequence(&CLASS_IDS),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(&PROTOCOLS),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::BROWSE_GROUP_LIST,
                value: $crate::sdp::Value::Sequence(&BROWSE),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(&PROFILES),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(&ADDITIONAL),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_NAME,
                value: $crate::sdp::Value::Text(b"AVRCP Controller"),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SUPPORTED_FEATURES,
                value: $crate::sdp::Value::Uint16(FEATURES),
            },
        ];
        static RECORDS: [$crate::sdp::ServiceRecord; 1] = [$crate::sdp::ServiceRecord {
            handle: $crate::sdp::CONTROLLER_HANDLE,
            attributes: &ATTRIBUTES,
        }];
        &RECORDS
    }};
}

/// Builds an AVRCP target service record.
///
/// `features` is the target feature mask and `version` the advertised AVRCP
/// version. The macro expands to a `&'static [ServiceRecord; 1]`.
#[macro_export]
macro_rules! avrcp_target_record {
    ($features:expr, $version:expr) => {{
        const FEATURES: u16 = $features;
        const VERSION: u16 = $version;
        static L2CAP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
            $crate::sdp::Value::Uint16($crate::sdp::CONTROL_PSM),
        ];
        static AVCTP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
            $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
        ];
        static PROTOCOLS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Sequence(&L2CAP),
            $crate::sdp::Value::Sequence(&AVCTP),
        ];
        static BROWSE_L2CAP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
            $crate::sdp::Value::Uint16($crate::sdp::BROWSING_PSM),
        ];
        static BROWSE_AVCTP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
            $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
        ];
        static BROWSE_PROTOCOLS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Sequence(&BROWSE_L2CAP),
            $crate::sdp::Value::Sequence(&BROWSE_AVCTP),
        ];
        static ADDITIONAL: [$crate::sdp::Value<'static>; 1] =
            [$crate::sdp::Value::Sequence(&BROWSE_PROTOCOLS)];
        static CLASS_IDS: [$crate::sdp::Value<'static>; 1] = [$crate::sdp::Value::Uuid(
            $crate::sdp::sdp_well_known::AVRCP_TARGET,
        )];
        static BROWSE: [$crate::sdp::Value<'static>; 1] = [$crate::sdp::Value::Uuid(
            $crate::sdp::sdp_well_known::PUBLIC_BROWSE_GROUP,
        )];
        static PROFILE: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::AVRCP_PROFILE),
            $crate::sdp::Value::Uint16(VERSION),
        ];
        static PROFILES: [$crate::sdp::Value<'static>; 1] =
            [$crate::sdp::Value::Sequence(&PROFILE)];
        static ATTRIBUTES: [$crate::sdp::Attribute; 8] = [
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_RECORD_HANDLE,
                value: $crate::sdp::Value::Uint($crate::sdp::TARGET_HANDLE as u64),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_CLASS_ID_LIST,
                value: $crate::sdp::Value::Sequence(&CLASS_IDS),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(&PROTOCOLS),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::BROWSE_GROUP_LIST,
                value: $crate::sdp::Value::Sequence(&BROWSE),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(&PROFILES),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(&ADDITIONAL),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_NAME,
                value: $crate::sdp::Value::Text(b"AVRCP Target"),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SUPPORTED_FEATURES,
                value: $crate::sdp::Value::Uint16(FEATURES),
            },
        ];
        static RECORDS: [$crate::sdp::ServiceRecord; 1] = [$crate::sdp::ServiceRecord {
            handle: $crate::sdp::TARGET_HANDLE,
            attributes: &ATTRIBUTES,
        }];
        &RECORDS
    }};
}

/// Builds an AVRCP target record that also advertises AVRCP 1.6 cover art.
///
/// The additional protocol descriptor list carries the browsing transport
/// first and the cover-art OBEX transport second. `$psm` is normally
/// [`COVER_ART_PSM`]. Controllers such as BlueKitchen BTstack and Zephyr read
/// the cover-art channel from this list instead of performing a separate BIP
/// service search.
///
/// The record still needs the `COVER_ART` target feature and a BIP Imaging
/// Responder implementation on `$psm`; the macro only advertises the transport.
#[macro_export]
macro_rules! avrcp_target_record_with_cover_art {
    ($features:expr, $version:expr, $psm:expr) => {{
        const FEATURES: u16 = $features;
        const VERSION: u16 = $version;
        const COVER_ART_PSM_VALUE: u16 = $psm;
        static L2CAP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
            $crate::sdp::Value::Uint16($crate::sdp::CONTROL_PSM),
        ];
        static AVCTP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
            $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
        ];
        static PROTOCOLS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Sequence(&L2CAP),
            $crate::sdp::Value::Sequence(&AVCTP),
        ];
        static BROWSE_L2CAP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
            $crate::sdp::Value::Uint16($crate::sdp::BROWSING_PSM),
        ];
        static BROWSE_AVCTP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
            $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
        ];
        static BROWSE_PROTOCOLS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Sequence(&BROWSE_L2CAP),
            $crate::sdp::Value::Sequence(&BROWSE_AVCTP),
        ];
        static COVER_ART_L2CAP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
            $crate::sdp::Value::Uint16(COVER_ART_PSM_VALUE),
        ];
        static COVER_ART_OBEX: [$crate::sdp::Value<'static>; 1] =
            [$crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX)];
        static COVER_ART_PROTOCOLS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Sequence(&COVER_ART_L2CAP),
            $crate::sdp::Value::Sequence(&COVER_ART_OBEX),
        ];
        static ADDITIONAL: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Sequence(&BROWSE_PROTOCOLS),
            $crate::sdp::Value::Sequence(&COVER_ART_PROTOCOLS),
        ];
        static CLASS_IDS: [$crate::sdp::Value<'static>; 1] = [$crate::sdp::Value::Uuid(
            $crate::sdp::sdp_well_known::AVRCP_TARGET,
        )];
        static BROWSE: [$crate::sdp::Value<'static>; 1] = [$crate::sdp::Value::Uuid(
            $crate::sdp::sdp_well_known::PUBLIC_BROWSE_GROUP,
        )];
        static PROFILE: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::AVRCP_PROFILE),
            $crate::sdp::Value::Uint16(VERSION),
        ];
        static PROFILES: [$crate::sdp::Value<'static>; 1] =
            [$crate::sdp::Value::Sequence(&PROFILE)];
        static ATTRIBUTES: [$crate::sdp::Attribute; 8] = [
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_RECORD_HANDLE,
                value: $crate::sdp::Value::Uint($crate::sdp::TARGET_HANDLE as u64),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_CLASS_ID_LIST,
                value: $crate::sdp::Value::Sequence(&CLASS_IDS),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(&PROTOCOLS),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::BROWSE_GROUP_LIST,
                value: $crate::sdp::Value::Sequence(&BROWSE),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(&PROFILES),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(&ADDITIONAL),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_NAME,
                value: $crate::sdp::Value::Text(b"AVRCP Target"),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SUPPORTED_FEATURES,
                value: $crate::sdp::Value::Uint16(FEATURES),
            },
        ];
        static RECORDS: [$crate::sdp::ServiceRecord; 1] = [$crate::sdp::ServiceRecord {
            handle: $crate::sdp::TARGET_HANDLE,
            attributes: &ATTRIBUTES,
        }];
        &RECORDS
    }};
}

/// Builds both AVRCP service records.
#[macro_export]
macro_rules! avrcp_records {
    ($controller_features:expr, $target_features:expr, $version:expr) => {{
        static CONTROLLER_RECORDS: [$crate::sdp::ServiceRecord; 1] =
            *$crate::avrcp_controller_record!($controller_features, $version);
        static TARGET_RECORDS: [$crate::sdp::ServiceRecord; 1] =
            *$crate::avrcp_target_record!($target_features, $version);
        static RECORDS: [$crate::sdp::ServiceRecord; 2] =
            [CONTROLLER_RECORDS[0], TARGET_RECORDS[0]];
        &RECORDS
    }};
}

/// A validated summary of an AVRCP service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The record advertises the A/V Remote Control Controller class.
    pub controller: bool,
    /// The record advertises the A/V Remote Control Target class.
    pub target: bool,
    /// The AVCTP control PSM.
    pub control_psm: Option<u16>,
    /// The AVCTP browsing PSM from the additional protocol descriptor list.
    pub browsing_psm: Option<u16>,
    /// The cover-art OBEX PSM from the second additional protocol descriptor
    /// list, when the target advertises AVRCP 1.6 cover art.
    pub cover_art_psm: Option<u16>,
    /// The advertised AVRCP version.
    pub profile_version: u16,
    /// The `SupportedFeatures` mask.
    pub features: u32,
}

impl RecordInfo {
    /// Returns whether the record can be used by a controller.
    pub const fn usable_for_controller(&self) -> bool {
        self.target && self.control_psm.is_some()
    }
}

fn protocol_psm(element: bt_classic_core::Element<'_>) -> Option<u16> {
    for protocol in element.sequence()? {
        let mut fields = protocol.sequence()?;
        let uuid = fields.next()?.as_uuid()?;
        if uuid.matches(well_known::L2CAP) {
            let value = fields.next()?.as_uint()?;
            return u16::try_from(value).ok();
        }
    }
    None
}

/// Parses a decoded AVRCP attribute list.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let mut info = RecordInfo::default();

    if let Some(element) = attributes.get(SERVICE_CLASS_ID_LIST) {
        if let Some(classes) = element.sequence() {
            for class in classes {
                if let Some(uuid) = class.as_uuid() {
                    info.controller |= uuid.matches(well_known::AVRCP_CONTROLLER);
                    info.target |= uuid.matches(well_known::AVRCP_TARGET);
                }
            }
        }
    }

    info.control_psm = attributes
        .get(PROTOCOL_DESCRIPTOR_LIST)
        .and_then(protocol_psm);

    if let Some(element) = attributes.get(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST) {
        if let Some(lists) = element.sequence() {
            for list in lists {
                let Some(psm) = protocol_psm(list) else {
                    continue;
                };
                // AVRCP 1.6 appends the cover-art transport after the browsing
                // transport. Keep the reads positional so a record with only
                // one additional list still reports browsing.
                if info.browsing_psm.is_none() {
                    info.browsing_psm = Some(psm);
                } else if info.cover_art_psm.is_none() {
                    info.cover_art_psm = Some(psm);
                }
            }
        }
    }

    if let Some(element) = attributes.get(SUPPORTED_FEATURES) {
        info.features = element.as_uint().map(|value| value as u32).unwrap_or(0);
    }

    if let Some(element) = attributes.get(BLUETOOTH_PROFILE_DESCRIPTOR_LIST) {
        if let Some(profiles) = element.sequence() {
            for profile in profiles {
                let Some(mut fields) = profile.sequence() else {
                    continue;
                };
                let Some(uuid) = fields.next().and_then(|value| value.as_uuid()) else {
                    continue;
                };
                if uuid.matches(AVRCP_PROFILE) {
                    info.profile_version =
                        fields.next().and_then(|value| value.as_uint()).unwrap_or(0) as u16;
                }
            }
        }
    }

    if info.control_psm.is_none() {
        return Err(Error::NotFound);
    }
    Ok(info)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SdpAction {
    Connect(ConnHandle),
    Search(ConnHandle),
    Continue(ConnHandle),
    Disconnect(ConnHandle),
}

const MAX_SDP_ACTIONS: usize = 4;

static DISCOVERY_PATTERN: [Uuid; 1] = [well_known::AVRCP_TARGET];

static DISCOVERY_ATTRIBUTES: [AttributeRange; 5] = [
    AttributeRange::single(SERVICE_CLASS_ID_LIST),
    AttributeRange::single(PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(BLUETOOTH_PROFILE_DESCRIPTOR_LIST),
    AttributeRange::single(SUPPORTED_FEATURES),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Connecting,
    Searching,
}

/// The controller-side SDP discovery state machine.
pub(crate) struct Discovery {
    phase: Phase,
    cid: Option<bt_classic_core::ChannelId>,
    info: Option<RecordInfo>,
    error: Option<Error>,
    pending: Deque<SdpAction, MAX_SDP_ACTIONS>,
}

impl Discovery {
    pub(crate) const fn new() -> Self {
        Self {
            phase: Phase::Idle,
            cid: None,
            info: None,
            error: None,
            pending: Deque::new(),
        }
    }

    pub(crate) fn start(&mut self, handle: ConnHandle) -> Result<(), Error> {
        if self.phase != Phase::Idle {
            return Err(Error::UnexpectedState);
        }
        self.phase = Phase::Connecting;
        self.cid = None;
        self.info = None;
        self.error = None;
        self.pending.clear();
        self.pending
            .push_back(SdpAction::Connect(handle))
            .map_err(|_| Error::NoResources)
    }

    pub(crate) const fn is_active(&self) -> bool {
        !matches!(self.phase, Phase::Idle)
    }

    pub(crate) fn abort(&mut self, handle: ConnHandle) {
        if self.is_active() {
            self.phase = Phase::Idle;
            self.cid = None;
            let _ = self.pending.push_back(SdpAction::Disconnect(handle));
        }
    }

    pub(crate) fn reset(&mut self) {
        self.phase = Phase::Idle;
        self.cid = None;
        self.info = None;
        self.error = None;
        self.pending.clear();
    }

    pub(crate) fn handle_input(
        &mut self,
        input: AvrcpInput<'_>,
    ) -> Result<Option<RecordInfo>, Error> {
        match input {
            AvrcpInput::L2capChannelOpened {
                handle,
                cid,
                psm,
                direction: ChannelDirection::Outbound,
                ..
            } if psm == SDP_PSM => {
                if self.is_active() {
                    self.cid = Some(cid);
                    if self.phase == Phase::Connecting {
                        self.phase = Phase::Searching;
                        let _ = self.pending.push_back(SdpAction::Search(handle));
                    }
                }
                Ok(None)
            }
            AvrcpInput::L2capChannelClosed { cid, .. } if self.cid == Some(cid) => {
                self.cid = None;
                if self.is_active() {
                    self.phase = Phase::Idle;
                    return Err(Error::NotFound);
                }
                Ok(None)
            }
            AvrcpInput::SdpServiceRecord { attributes, .. } => {
                if !self.is_active() {
                    return Ok(None);
                }
                match parse_record(attributes) {
                    Ok(info) if info.usable_for_controller() => self.info = Some(info),
                    Ok(_) => {}
                    Err(error) => self.error = Some(error),
                }
                Ok(None)
            }
            AvrcpInput::SdpComplete { handle, .. } => {
                if !self.is_active() {
                    return Ok(None);
                }
                self.phase = Phase::Idle;
                self.cid = None;
                let _ = self.pending.push_back(SdpAction::Disconnect(handle));
                match self.info.take() {
                    Some(info) => Ok(Some(info)),
                    None => Err(self.error.take().unwrap_or(Error::NotFound)),
                }
            }
            AvrcpInput::SdpMore { handle } => {
                if self.is_active() {
                    let _ = self.pending.push_back(SdpAction::Continue(handle));
                }
                Ok(None)
            }
            AvrcpInput::SdpError { handle, error } => {
                if !self.is_active() {
                    return Ok(None);
                }
                // Release the SDP channel. The core keeps the SDP client
                // registered until the channel closes, so without this a
                // later discovery on the same link (A2DP, for example) would
                // be blocked with `WouldBlock` forever.
                self.abort(handle);
                Err(Error::Sdp(error))
            }
            _ => Ok(None),
        }
    }

    pub(crate) fn pop_action(&mut self) -> Option<SdpAction> {
        self.pending.pop_front()
    }

    pub(crate) fn pattern(&self) -> &'static [Uuid] {
        &DISCOVERY_PATTERN
    }

    pub(crate) fn attributes(&self) -> &'static [AttributeRange] {
        &DISCOVERY_ATTRIBUTES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HANDLE: ConnHandle = ConnHandle::new(0x0001).unwrap();

    #[test]
    fn failed_discovery_releases_the_sdp_channel() {
        let mut discovery = Discovery::new();
        discovery.start(HANDLE).unwrap();
        assert_eq!(discovery.pop_action(), Some(SdpAction::Connect(HANDLE)));

        let error = discovery
            .handle_input(AvrcpInput::SdpError {
                handle: HANDLE,
                error: bt_classic_core::SdpError::Malformed,
            })
            .unwrap_err();
        assert!(matches!(
            error,
            Error::Sdp(bt_classic_core::SdpError::Malformed)
        ));
        assert!(!discovery.is_active());
        assert_eq!(
            discovery.pop_action(),
            Some(SdpAction::Disconnect(HANDLE)),
            "a failed discovery must release the SDP channel"
        );
    }

    #[test]
    fn records_have_the_expected_shape() {
        static CONTROLLER_RECORDS: [ServiceRecord; 1] =
            *crate::avrcp_controller_record!(0x0051, AVRCP_VERSION_1_5);
        static TARGET_RECORDS: [ServiceRecord; 1] =
            *crate::avrcp_target_record!(0x0071, AVRCP_VERSION_1_5);
        let controller = &CONTROLLER_RECORDS[0];
        let target = &TARGET_RECORDS[0];

        assert_eq!(controller.handle, CONTROLLER_HANDLE);
        assert_eq!(target.handle, TARGET_HANDLE);
        assert_eq!(
            controller.attribute(SUPPORTED_FEATURES),
            Some(&Attribute {
                id: SUPPORTED_FEATURES,
                value: Value::Uint16(0x0051),
            })
        );
        assert!(
            controller
                .service_class_ids()
                .any(|uuid| uuid.matches(well_known::AVRCP_CONTROLLER))
        );
        assert!(
            target
                .service_class_ids()
                .any(|uuid| uuid.matches(well_known::AVRCP_TARGET))
        );

        let mut encoded = [0u8; 256];
        let len = controller.attributes[2].value.encode(&mut encoded).unwrap();
        let (element, _) = bt_classic_core::Element::decode(&encoded[..len]).unwrap();
        assert_eq!(protocol_psm(element), Some(CONTROL_PSM));

        let len = controller.attributes[5].value.encode(&mut encoded).unwrap();
        let (element, _) = bt_classic_core::Element::decode(&encoded[..len]).unwrap();
        let mut lists = element.sequence().unwrap();
        assert_eq!(protocol_psm(lists.next().unwrap()), Some(BROWSING_PSM));
    }

    #[test]
    fn cover_art_features_and_version_are_advertised() {
        static CONTROLLER_RECORDS: [ServiceRecord; 1] =
            *crate::avrcp_controller_record!(controller_features::COVER_ART, AVRCP_VERSION_1_6);
        static TARGET_RECORDS: [ServiceRecord; 1] = *crate::avrcp_target_record_with_cover_art!(
            target_features::COVER_ART,
            AVRCP_VERSION_1_6,
            COVER_ART_PSM
        );

        assert_eq!(AVRCP_PROFILE_VERSION, AVRCP_VERSION_1_6);
        assert_eq!(controller_features::COVER_ART, 0x0700);
        assert_eq!(target_features::COVER_ART, 0x0100);
        assert_eq!(
            CONTROLLER_RECORDS[0].attribute(SUPPORTED_FEATURES),
            Some(&Attribute {
                id: SUPPORTED_FEATURES,
                value: Value::Uint16(controller_features::COVER_ART),
            })
        );
        assert_eq!(
            TARGET_RECORDS[0].attribute(SUPPORTED_FEATURES),
            Some(&Attribute {
                id: SUPPORTED_FEATURES,
                value: Value::Uint16(target_features::COVER_ART),
            })
        );

        let mut encoded = [0u8; 128];
        let len = TARGET_RECORDS[0].attributes[4]
            .value
            .encode(&mut encoded)
            .unwrap();
        let (element, _) = bt_classic_core::Element::decode(&encoded[..len]).unwrap();
        let mut profiles = element.sequence().unwrap();
        let mut profile = profiles.next().unwrap().sequence().unwrap();
        assert!(
            profile
                .next()
                .unwrap()
                .as_uuid()
                .unwrap()
                .matches(AVRCP_PROFILE)
        );
        assert_eq!(
            profile.next().unwrap().as_uint(),
            Some(u64::from(AVRCP_VERSION_1_6))
        );

        // The cover-art feature adds a second additional protocol descriptor
        // list carrying the OBEX PSM, which is how BTstack and Zephyr discover
        // the cover-art channel.
        let len = TARGET_RECORDS[0].attributes[5]
            .value
            .encode(&mut encoded)
            .unwrap();
        let (element, _) = bt_classic_core::Element::decode(&encoded[..len]).unwrap();
        let mut lists = element.sequence().unwrap();
        assert_eq!(protocol_psm(lists.next().unwrap()), Some(BROWSING_PSM));
        assert_eq!(protocol_psm(lists.next().unwrap()), Some(COVER_ART_PSM));
        assert!(lists.next().is_none());
    }

    #[test]
    fn cover_art_psm_is_parsed_from_the_additional_lists() {
        let class_ids = [Value::Uuid(well_known::AVRCP_TARGET)];
        let control = [Value::Uuid(well_known::L2CAP), Value::Uint16(CONTROL_PSM)];
        let browsing = [Value::Uuid(well_known::L2CAP), Value::Uint16(BROWSING_PSM)];
        let cover_art = [Value::Uuid(well_known::L2CAP), Value::Uint16(COVER_ART_PSM)];
        let protocols = [Value::Sequence(&control)];
        let additional = [
            Value::Sequence(&[Value::Sequence(&browsing)]),
            Value::Sequence(&[Value::Sequence(&cover_art)]),
        ];

        let mut buffer = [0u8; 128];
        let mut len = 0;
        for (id, value) in [
            (SERVICE_CLASS_ID_LIST, Value::Sequence(&class_ids)),
            (PROTOCOL_DESCRIPTOR_LIST, Value::Sequence(&protocols)),
            (
                ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST,
                Value::Sequence(&additional),
            ),
        ] {
            buffer[len] = 0x09;
            buffer[len + 1..len + 3].copy_from_slice(&id.to_be_bytes());
            len += 3;
            len += value.encode(&mut buffer[len..]).unwrap();
        }

        let info = parse_record(AttributeList::new(&buffer[..len])).unwrap();
        assert_eq!(info.browsing_psm, Some(BROWSING_PSM));
        assert_eq!(info.cover_art_psm, Some(COVER_ART_PSM));
    }

    #[test]
    fn protocol_parser_requires_l2cap() {
        static RFCOMM: [Value<'static>; 2] = [Value::Uuid(well_known::RFCOMM), Value::Uint(3)];
        static PROTOCOLS: [Value<'static>; 1] = [Value::Sequence(&RFCOMM)];
        let mut encoded = [0u8; 32];
        let len = Value::Sequence(&PROTOCOLS).encode(&mut encoded).unwrap();
        let (element, _) = bt_classic_core::Element::decode(&encoded[..len]).unwrap();
        assert_eq!(protocol_psm(element), None);
    }
}
