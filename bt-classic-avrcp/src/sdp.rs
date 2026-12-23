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

use bt_classic_core::{
    AttributeList, Event, L2capEvent, SdpEvent, sdp::Discovery as CoreDiscovery,
    sdp::DiscoveryError, sdp::RecordView, sdp::protocol_psm,
};
use bt_core::{Uuid, well_known};

use crate::error::Error;

pub use bt_classic_core::{
    sdp::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, sdp::Attribute,
    sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST, sdp::BROWSE_GROUP_LIST, sdp::PROTOCOL_DESCRIPTOR_LIST,
    sdp::SERVICE_CLASS_ID_LIST, sdp::SERVICE_NAME, sdp::SERVICE_RECORD_HANDLE,
    sdp::SUPPORTED_FEATURES, sdp::Service, sdp::ServiceRecord, sdp::Value,
};
pub use bt_core::well_known as sdp_well_known;

/// The AVRCP profile UUID.
pub const AVRCP_PROFILE: Uuid = well_known::AVRCP;

/// The A/V Remote Control Target service class.
pub const AVRCP_TARGET: Uuid = well_known::AVRCP_TARGET;

/// The A/V Remote Control Controller service class.
pub const AVRCP_CONTROLLER: Uuid = well_known::AVRCP_CONTROLLER;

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
/// AVRCP version. The macro expands to a [`ServiceRecord`] value, so it can be
/// passed directly to `sdp_services_from_records!`; use `avrcp_controller_records!` for the
/// array form. Pass `name: b"..."` to override the default service name.
#[macro_export]
macro_rules! avrcp_controller_record {
    (name: $name:expr, $features:expr, $version:expr $(,)?) => {
        $crate::__avrcp_controller_record!($name, $features, $version)
    };
    ($features:expr, $version:expr $(,)?) => {
        $crate::__avrcp_controller_record!(b"AVRCP Controller", $features, $version)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __avrcp_controller_record {
    ($name:expr, $features:expr, $version:expr) => {{
        $crate::sdp_record_value! {
            handle: $crate::sdp::CONTROLLER_HANDLE,
            classes: [
                $crate::sdp::sdp_well_known::AVRCP,
                $crate::sdp::sdp_well_known::AVRCP_CONTROLLER,
            ],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                    $crate::sdp::Value::Uint16($crate::sdp::CONTROL_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
                    $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
                ],
            ],
            profile: [
                $crate::sdp::AVRCP_PROFILE,
                $crate::sdp::Value::Uint16($version),
            ],
            name: $name,
            additional: [
                [
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                        $crate::sdp::Value::Uint16($crate::sdp::BROWSING_PSM),
                    ],
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
                        $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
                    ],
                ],
            ],
            attributes: [
                (
                    $crate::sdp::SUPPORTED_FEATURES,
                    $crate::sdp::Value::Uint16($features),
                ),
            ],
        }
    }};
}

/// Builds an AVRCP target service record.
///
/// `features` is the target feature mask and `version` the advertised AVRCP
/// version. The macro expands to a [`ServiceRecord`] value; use
/// `avrcp_target_records!` for the array form. Pass `name: b"..."` to override
/// the default service name.
#[macro_export]
macro_rules! avrcp_target_record {
    (name: $name:expr, $features:expr, $version:expr $(,)?) => {
        $crate::__avrcp_target_record!($name, $features, $version)
    };
    ($features:expr, $version:expr $(,)?) => {
        $crate::__avrcp_target_record!(b"AVRCP Target", $features, $version)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __avrcp_target_record {
    ($name:expr, $features:expr, $version:expr) => {{
        $crate::sdp_record_value! {
            handle: $crate::sdp::TARGET_HANDLE,
            classes: [$crate::sdp::sdp_well_known::AVRCP_TARGET],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                    $crate::sdp::Value::Uint16($crate::sdp::CONTROL_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
                    $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
                ],
            ],
            profile: [
                $crate::sdp::AVRCP_PROFILE,
                $crate::sdp::Value::Uint16($version),
            ],
            name: $name,
            additional: [
                [
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                        $crate::sdp::Value::Uint16($crate::sdp::BROWSING_PSM),
                    ],
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
                        $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
                    ],
                ],
            ],
            attributes: [
                (
                    $crate::sdp::SUPPORTED_FEATURES,
                    $crate::sdp::Value::Uint16($features),
                ),
            ],
        }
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
/// Pass `name: b"..."` to override the default service name.
#[macro_export]
macro_rules! avrcp_target_record_with_cover_art {
    (name: $name:expr, $features:expr, $version:expr, $psm:expr $(,)?) => {
        $crate::__avrcp_target_record_with_cover_art!($name, $features, $version, $psm)
    };
    ($features:expr, $version:expr, $psm:expr $(,)?) => {
        $crate::__avrcp_target_record_with_cover_art!(b"AVRCP Target", $features, $version, $psm)
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __avrcp_target_record_with_cover_art {
    ($name:expr, $features:expr, $version:expr, $psm:expr) => {{
        const COVER_ART_PSM_VALUE: u16 = $psm;
        $crate::sdp_record_value! {
            handle: $crate::sdp::TARGET_HANDLE,
            classes: [$crate::sdp::sdp_well_known::AVRCP_TARGET],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                    $crate::sdp::Value::Uint16($crate::sdp::CONTROL_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
                    $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
                ],
            ],
            profile: [
                $crate::sdp::AVRCP_PROFILE,
                $crate::sdp::Value::Uint16($version),
            ],
            name: $name,
            additional: [
                [
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                        $crate::sdp::Value::Uint16($crate::sdp::BROWSING_PSM),
                    ],
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::AVCTP),
                        $crate::sdp::Value::Uint16($crate::sdp::AVCTP_VERSION),
                    ],
                ],
                [
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                        $crate::sdp::Value::Uint16(COVER_ART_PSM_VALUE),
                    ],
                    [$crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX)],
                ],
            ],
            attributes: [
                (
                    $crate::sdp::SUPPORTED_FEATURES,
                    $crate::sdp::Value::Uint16($features),
                ),
            ],
        }
    }};
}

/// Builds the AVRCP controller record as a single-element array.
#[macro_export]
macro_rules! avrcp_controller_records {
    ($features:expr, $version:expr) => {{
        static RECORDS: [$crate::sdp::ServiceRecord; 1] =
            [$crate::avrcp_controller_record!($features, $version)];
        &RECORDS
    }};
}

/// Builds the AVRCP target record as a single-element array.
#[macro_export]
macro_rules! avrcp_target_records {
    ($features:expr, $version:expr) => {{
        static RECORDS: [$crate::sdp::ServiceRecord; 1] =
            [$crate::avrcp_target_record!($features, $version)];
        &RECORDS
    }};
}

/// Builds the AVRCP 1.6 cover-art target record as a single-element array.
#[macro_export]
macro_rules! avrcp_target_records_with_cover_art {
    ($features:expr, $version:expr, $psm:expr) => {{
        static RECORDS: [$crate::sdp::ServiceRecord; 1] =
            [$crate::avrcp_target_record_with_cover_art!(
                $features, $version, $psm
            )];
        &RECORDS
    }};
}

/// Builds both AVRCP service records.
#[macro_export]
macro_rules! avrcp_records {
    ($controller_features:expr, $target_features:expr, $version:expr) => {{
        static RECORDS: [$crate::sdp::ServiceRecord; 2] = [
            $crate::avrcp_controller_record!($controller_features, $version),
            $crate::avrcp_target_record!($target_features, $version),
        ];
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
    #[must_use]
    pub const fn usable_for_controller(&self) -> bool {
        self.target && self.control_psm.is_some()
    }
}

/// Parses a decoded AVRCP attribute list.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let view = RecordView::new(attributes);
    let mut info = RecordInfo::default();

    for uuid in view.classes() {
        info.controller |= uuid.matches(well_known::AVRCP_CONTROLLER);
        info.target |= uuid.matches(well_known::AVRCP_TARGET);
    }

    info.control_psm = view.l2cap_psm();

    if let Some(element) = view.attribute(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST)
        && let Some(lists) = element.sequence()
    {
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

    info.features = view.uint32(SUPPORTED_FEATURES).unwrap_or(0);
    info.profile_version = view.profile_version(AVRCP_PROFILE).unwrap_or(0);

    if info.control_psm.is_none() {
        return Err(Error::NotFound);
    }
    Ok(info)
}

/// The profile's specialization of the shared SDP discovery machine.
pub(crate) type Discovery = CoreDiscovery<RecordInfo>;

pub(crate) use bt_classic_core::sdp::DiscoveryAction as SdpAction;

/// Creates an idle controller-side discovery.
#[must_use]
pub(crate) const fn discovery() -> Discovery {
    Discovery::new(
        well_known::AVRCP_TARGET,
        bt_classic_core::sdp_discovery_attributes![bt_classic_core::sdp::AttributeRange::single(
            ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST
        ),],
    )
}

/// Feeds one core event to `discovery`.
pub(crate) fn handle_input(
    discovery: &mut Discovery,
    event: &Event<'_>,
) -> Result<Option<RecordInfo>, Error> {
    if let Some(l2cap) = event.l2cap() {
        return match l2cap {
            L2capEvent::Opened {
                handle,
                cid,
                psm,
                direction,
                ..
            } => {
                discovery.on_channel_opened(handle, cid, psm, direction);
                Ok(None)
            }
            L2capEvent::Closed {
                handle,
                cid,
                psm,
                direction,
                ..
            } => {
                discovery.on_channel_closed(handle, cid, psm, direction)?;
                Ok(None)
            }
            _ => Ok(None),
        };
    }
    let Some(sdp) = event.sdp() else {
        return Ok(None);
    };
    let handle = match sdp {
        SdpEvent::ServiceRecord { handle, .. }
        | SdpEvent::Complete { handle, .. }
        | SdpEvent::More { handle }
        | SdpEvent::Error { handle, .. } => handle,
    };
    if !discovery.owns_transaction(handle) {
        return Ok(None);
    }
    match sdp {
        SdpEvent::ServiceRecord { attributes, .. } => {
            discovery.on_record(
                parse_record(attributes)
                    .map(|info| info.usable_for_controller().then_some(info))
                    .map_err(|_| DiscoveryError::NotFound),
            );
            Ok(None)
        }
        SdpEvent::Complete { handle, .. } => {
            discovery.on_complete(handle).map(Some).map_err(Error::from)
        }
        SdpEvent::More { handle } => {
            discovery.on_more(handle);
            Ok(None)
        }
        SdpEvent::Error { handle, error } => Err(Error::from(discovery.on_error(handle, error))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::ConnHandle;

    const HANDLE: ConnHandle = ConnHandle::new(0x0001).unwrap();

    #[test]
    fn failed_discovery_releases_the_sdp_channel() {
        let mut machine = discovery();
        machine.start(HANDLE).unwrap();
        assert_eq!(machine.pop_action(), Some(SdpAction::Connect(HANDLE)));
        handle_input(
            &mut machine,
            &Event::L2capChannelOpened {
                handle: HANDLE,
                cid: bt_classic_core::ChannelId::new(0x40).unwrap(),
                psm: bt_classic_core::sdp::SDP_PSM,
                mtu: 672,
                direction: bt_classic_core::ChannelDirection::Outbound,
            },
        )
        .unwrap();
        assert_eq!(machine.pop_action(), Some(SdpAction::Search(HANDLE)));

        let error = handle_input(
            &mut machine,
            &Event::SdpError {
                handle: HANDLE,
                error: bt_classic_core::SdpError::Malformed,
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            Error::Sdp(bt_classic_core::SdpError::Malformed)
        ));
        assert!(!machine.is_active());
        assert_eq!(
            machine.pop_action(),
            Some(SdpAction::Disconnect(HANDLE)),
            "a failed discovery must release the SDP channel"
        );
    }

    #[test]
    fn records_have_the_expected_shape() {
        static CONTROLLER: ServiceRecord =
            crate::avrcp_controller_record!(0x0051, AVRCP_VERSION_1_5);
        static TARGET: ServiceRecord = crate::avrcp_target_record!(0x0071, AVRCP_VERSION_1_5);
        let controller = &CONTROLLER;
        let target = &TARGET;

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
        let len = controller
            .attribute(PROTOCOL_DESCRIPTOR_LIST)
            .unwrap()
            .value
            .encode(&mut encoded)
            .unwrap();
        let (element, _) = bt_classic_core::Element::decode(&encoded[..len]).unwrap();
        assert_eq!(protocol_psm(element), Some(CONTROL_PSM));

        let len = controller
            .attribute(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST)
            .unwrap()
            .value
            .encode(&mut encoded)
            .unwrap();
        let (element, _) = bt_classic_core::Element::decode(&encoded[..len]).unwrap();
        let mut lists = element.sequence().unwrap();
        assert_eq!(protocol_psm(lists.next().unwrap()), Some(BROWSING_PSM));
    }

    #[test]
    fn cover_art_features_and_version_are_advertised() {
        static CONTROLLER: ServiceRecord =
            crate::avrcp_controller_record!(controller_features::COVER_ART, AVRCP_VERSION_1_6);
        static TARGET: ServiceRecord = crate::avrcp_target_record_with_cover_art!(
            target_features::COVER_ART,
            AVRCP_VERSION_1_6,
            COVER_ART_PSM
        );

        assert_eq!(AVRCP_PROFILE_VERSION, AVRCP_VERSION_1_6);
        assert_eq!(controller_features::COVER_ART, 0x0700);
        assert_eq!(target_features::COVER_ART, 0x0100);
        assert_eq!(
            CONTROLLER.attribute(SUPPORTED_FEATURES),
            Some(&Attribute {
                id: SUPPORTED_FEATURES,
                value: Value::Uint16(controller_features::COVER_ART),
            })
        );
        assert_eq!(
            TARGET.attribute(SUPPORTED_FEATURES),
            Some(&Attribute {
                id: SUPPORTED_FEATURES,
                value: Value::Uint16(target_features::COVER_ART),
            })
        );

        let mut encoded = [0u8; 128];
        let len = TARGET
            .attribute(BLUETOOTH_PROFILE_DESCRIPTOR_LIST)
            .unwrap()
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
        let len = TARGET
            .attribute(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST)
            .unwrap()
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
