//! MAP service records and client-side SDP discovery.
//!
//! MAS and MNS advertise their service classes, L2CAP or RFCOMM bearer, the
//! OBEX protocol, the MAP profile version, and the MAS instance, message-type,
//! and supported-feature attributes. The records use the MAP record-handle
//! range so they compose with the other profiles.

use bt_classic_core::{
    AttributeList, AttributeRange, Uuid,
    sdp::{Discovery as CoreDiscovery, profile_version, service_class_ids},
};
use bt_classic_obex::sdp::{Bearer, BearerInfo, BearerPreference};

pub use crate::profile::{
    GOEP_L2CAP_PSM_ATTRIBUTE, MAP, MAS, MAS_INSTANCE_ID_ATTRIBUTE, MNS, OBEX_VERSION,
    PROFILE_VERSION, SUPPORTED_FEATURES_ATTRIBUTE, SUPPORTED_MESSAGE_TYPES_ATTRIBUTE,
    SupportedFeatures, SupportedMessageType,
};

use crate::Error;
pub use crate::profile::PSM;

pub use bt_classic_core::sdp::{
    ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, Attribute, BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
    BROWSE_GROUP_LIST, PROTOCOL_DESCRIPTOR_LIST, SERVICE_CLASS_ID_LIST, SERVICE_RECORD_HANDLE,
    ServiceRecord, Value, well_known as sdp_well_known,
};

/// The default feature set advertised by a MAP service record.
pub const DEFAULT_FEATURES: SupportedFeatures = SupportedFeatures::MANDATORY;
/// The default supported message types advertised by a MAS record.
pub const DEFAULT_MESSAGE_TYPES: SupportedMessageType = SupportedMessageType::ALL;
/// The default MAS instance identifier.
pub const DEFAULT_MAS_INSTANCE_ID: u8 = 0;

/// The L2CAP PSM used by the RFCOMM multiplexer.
pub const RFCOMM_PSM: u16 = bt_classic_rfcomm::PSM;

/// Record handle of the Message Access Server service record.
pub const MAS_HANDLE: u32 = bt_classic_core::MAP_HANDLE_RANGE.0;
/// Record handle of the Message Notification Server service record.
pub const MNS_HANDLE: u32 = bt_classic_core::MAP_HANDLE_RANGE.0 + 1;

/// Builds a Message Access Server service record over L2CAP.
///
/// The macro expands to a `&'static [ServiceRecord; 1]` and can initialize a
/// `static`.
#[macro_export]
macro_rules! mas_record {
    ($psm:expr, $instance:expr, $message_types:expr, $features:expr) => {{
        const RECORD_PSM: u16 = $psm;
        const RECORD_INSTANCE: u8 = $instance;
        const RECORD_MESSAGE_TYPES: u8 = ($message_types).bits();
        const RECORD_FEATURES: u32 = ($features).bits();
        $crate::sdp_record! {
            handle: $crate::sdp::MAS_HANDLE,
            classes: [
                $crate::sdp::MAS,
            ],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                    $crate::sdp::Value::Uint16(RECORD_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX),
                    $crate::sdp::Value::Uint16($crate::sdp::OBEX_VERSION),
                ],
            ],
            profile: [
                $crate::sdp::MAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Message Access Server",
            attributes: [
                (
                    $crate::sdp::GOEP_L2CAP_PSM_ATTRIBUTE,
                    $crate::sdp::Value::Uint16(RECORD_PSM),
                ),
                (
                    $crate::sdp::MAS_INSTANCE_ID_ATTRIBUTE,
                    $crate::sdp::Value::Uint(RECORD_INSTANCE as u64),
                ),
                (
                    $crate::sdp::SUPPORTED_MESSAGE_TYPES_ATTRIBUTE,
                    $crate::sdp::Value::Uint(RECORD_MESSAGE_TYPES as u64),
                ),
                (
                    $crate::sdp::SUPPORTED_FEATURES_ATTRIBUTE,
                    $crate::sdp::Value::Uint32(RECORD_FEATURES),
                ),
            ],
        }
    }};
}

/// Builds a Message Access Server service record over RFCOMM.
#[macro_export]
macro_rules! mas_rfcomm_record {
    ($channel:expr, $instance:expr, $message_types:expr, $features:expr) => {{
        const RECORD_CHANNEL: u8 = $channel;
        const RECORD_INSTANCE: u8 = $instance;
        const RECORD_MESSAGE_TYPES: u8 = ($message_types).bits();
        const RECORD_FEATURES: u32 = ($features).bits();
        $crate::sdp_record! {
            handle: $crate::sdp::MAS_HANDLE,
            classes: [
                $crate::sdp::MAS,
            ],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                    $crate::sdp::Value::Uint16($crate::sdp::RFCOMM_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::RFCOMM),
                    $crate::sdp::Value::Uint(RECORD_CHANNEL as u64),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX),
                    $crate::sdp::Value::Uint16($crate::sdp::OBEX_VERSION),
                ],
            ],
            profile: [
                $crate::sdp::MAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Message Access Server",
            attributes: [
                (
                    $crate::sdp::MAS_INSTANCE_ID_ATTRIBUTE,
                    $crate::sdp::Value::Uint(RECORD_INSTANCE as u64),
                ),
                (
                    $crate::sdp::SUPPORTED_MESSAGE_TYPES_ATTRIBUTE,
                    $crate::sdp::Value::Uint(RECORD_MESSAGE_TYPES as u64),
                ),
                (
                    $crate::sdp::SUPPORTED_FEATURES_ATTRIBUTE,
                    $crate::sdp::Value::Uint32(RECORD_FEATURES),
                ),
            ],
        }
    }};
}

/// Builds a dual-bearer Message Access Server service record.
#[macro_export]
macro_rules! mas_dual_record {
    ($psm:expr, $channel:expr, $instance:expr, $message_types:expr, $features:expr) => {{
        const RECORD_PSM: u16 = $psm;
        const RECORD_CHANNEL: u8 = $channel;
        const RECORD_INSTANCE: u8 = $instance;
        const RECORD_MESSAGE_TYPES: u8 = ($message_types).bits();
        const RECORD_FEATURES: u32 = ($features).bits();
        $crate::sdp_record! {
            handle: $crate::sdp::MAS_HANDLE,
            classes: [
                $crate::sdp::MAS,
            ],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                    $crate::sdp::Value::Uint16(RECORD_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX),
                    $crate::sdp::Value::Uint16($crate::sdp::OBEX_VERSION),
                ],
            ],
            profile: [
                $crate::sdp::MAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Message Access Server",
            additional: [
                [
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                        $crate::sdp::Value::Uint16($crate::sdp::RFCOMM_PSM),
                    ],
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::RFCOMM),
                        $crate::sdp::Value::Uint(RECORD_CHANNEL as u64),
                    ],
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX),
                        $crate::sdp::Value::Uint16($crate::sdp::OBEX_VERSION),
                    ],
                ],
            ],
            attributes: [
                (
                    $crate::sdp::GOEP_L2CAP_PSM_ATTRIBUTE,
                    $crate::sdp::Value::Uint16(RECORD_PSM),
                ),
                (
                    $crate::sdp::MAS_INSTANCE_ID_ATTRIBUTE,
                    $crate::sdp::Value::Uint(RECORD_INSTANCE as u64),
                ),
                (
                    $crate::sdp::SUPPORTED_MESSAGE_TYPES_ATTRIBUTE,
                    $crate::sdp::Value::Uint(RECORD_MESSAGE_TYPES as u64),
                ),
                (
                    $crate::sdp::SUPPORTED_FEATURES_ATTRIBUTE,
                    $crate::sdp::Value::Uint32(RECORD_FEATURES),
                ),
            ],
        }
    }};
}

/// Builds a Message Notification Server service record over L2CAP.
#[macro_export]
macro_rules! mns_record {
    ($psm:expr, $features:expr) => {{
        const RECORD_PSM: u16 = $psm;
        const RECORD_FEATURES: u32 = ($features).bits();
        $crate::sdp_record! {
            handle: $crate::sdp::MNS_HANDLE,
            classes: [
                $crate::sdp::MNS,
            ],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                    $crate::sdp::Value::Uint16(RECORD_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX),
                    $crate::sdp::Value::Uint16($crate::sdp::OBEX_VERSION),
                ],
            ],
            profile: [
                $crate::sdp::MAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Message Notification Server",
            attributes: [
                (
                    $crate::sdp::GOEP_L2CAP_PSM_ATTRIBUTE,
                    $crate::sdp::Value::Uint16(RECORD_PSM),
                ),
                (
                    $crate::sdp::SUPPORTED_FEATURES_ATTRIBUTE,
                    $crate::sdp::Value::Uint32(RECORD_FEATURES),
                ),
            ],
        }
    }};
}

/// Builds a Message Notification Server service record over RFCOMM.
#[macro_export]
macro_rules! mns_rfcomm_record {
    ($channel:expr, $features:expr) => {{
        const RECORD_CHANNEL: u8 = $channel;
        const RECORD_FEATURES: u32 = ($features).bits();
        $crate::sdp_record! {
            handle: $crate::sdp::MNS_HANDLE,
            classes: [
                $crate::sdp::MNS,
            ],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                    $crate::sdp::Value::Uint16($crate::sdp::RFCOMM_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::RFCOMM),
                    $crate::sdp::Value::Uint(RECORD_CHANNEL as u64),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX),
                    $crate::sdp::Value::Uint16($crate::sdp::OBEX_VERSION),
                ],
            ],
            profile: [
                $crate::sdp::MAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Message Notification Server",
            attributes: [
                (
                    $crate::sdp::SUPPORTED_FEATURES_ATTRIBUTE,
                    $crate::sdp::Value::Uint32(RECORD_FEATURES),
                ),
            ],
        }
    }};
}

/// Builds a dual-bearer Message Notification Server service record.
#[macro_export]
macro_rules! mns_dual_record {
    ($psm:expr, $channel:expr, $features:expr) => {{
        const RECORD_PSM: u16 = $psm;
        const RECORD_CHANNEL: u8 = $channel;
        const RECORD_FEATURES: u32 = ($features).bits();
        $crate::sdp_record! {
            handle: $crate::sdp::MNS_HANDLE,
            classes: [
                $crate::sdp::MNS,
            ],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                    $crate::sdp::Value::Uint16(RECORD_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX),
                    $crate::sdp::Value::Uint16($crate::sdp::OBEX_VERSION),
                ],
            ],
            profile: [
                $crate::sdp::MAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Message Notification Server",
            additional: [
                [
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
                        $crate::sdp::Value::Uint16($crate::sdp::RFCOMM_PSM),
                    ],
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::RFCOMM),
                        $crate::sdp::Value::Uint(RECORD_CHANNEL as u64),
                    ],
                    [
                        $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX),
                        $crate::sdp::Value::Uint16($crate::sdp::OBEX_VERSION),
                    ],
                ],
            ],
            attributes: [
                (
                    $crate::sdp::GOEP_L2CAP_PSM_ATTRIBUTE,
                    $crate::sdp::Value::Uint16(RECORD_PSM),
                ),
                (
                    $crate::sdp::SUPPORTED_FEATURES_ATTRIBUTE,
                    $crate::sdp::Value::Uint32(RECORD_FEATURES),
                ),
            ],
        }
    }};
}

/// The default Message Access Server service record on the OBEX PSM.
pub static MAS_RECORD: &[ServiceRecord] = mas_record!(
    PSM,
    DEFAULT_MAS_INSTANCE_ID,
    DEFAULT_MESSAGE_TYPES,
    DEFAULT_FEATURES
);

/// The default Message Notification Server service record on the MNS PSM.
pub static MNS_RECORD: &[ServiceRecord] = mns_record!(crate::profile::MNS_PSM, DEFAULT_FEATURES);

/// A validated summary of a MAP service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The selected OBEX bearer.
    pub bearer: Option<Bearer>,
    /// The OBEX L2CAP PSM, when advertised.
    pub l2cap_psm: Option<u16>,
    /// The RFCOMM server channel, when advertised.
    pub rfcomm_channel: Option<u8>,
    /// The advertised MAP profile version.
    pub profile_version: u16,
    /// The advertised optional features.
    pub supported_features: SupportedFeatures,
    /// The advertised supported message types.
    pub supported_message_types: SupportedMessageType,
    /// The MAS instance identifier, when advertised.
    pub mas_instance_id: Option<u8>,
    /// The record advertises the Message Access Server class.
    pub mas: bool,
    /// The record advertises the Message Notification Server class.
    pub mns: bool,
}

impl RecordInfo {
    /// Returns whether the record can be used for MAS client operations.
    #[must_use]
    pub const fn usable_for_client(&self) -> bool {
        self.mas && self.bearer.is_some()
    }

    /// Returns whether the record can be used for MNS event reports.
    #[must_use]
    pub const fn usable_for_notification(&self) -> bool {
        self.mns && self.bearer.is_some()
    }

    /// Returns the MAS instance identifier, when advertised.
    #[must_use]
    pub const fn instance_id(&self) -> Option<u8> {
        self.mas_instance_id
    }
}

/// Parses a decoded MAP attribute list with the default L2CAP-first preference.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    parse_record_with_preference(attributes, BearerPreference::PreferL2cap)
}

/// Parses a decoded MAP attribute list with an explicit bearer preference.
pub fn parse_record_with_preference(
    attributes: AttributeList<'_>,
    preference: BearerPreference,
) -> Result<RecordInfo, Error> {
    let mut info = RecordInfo::default();

    for uuid in service_class_ids(attributes) {
        info.mas |= uuid.matches(MAS);
        info.mns |= uuid.matches(MNS);
    }

    let BearerInfo {
        l2cap_psm,
        rfcomm_channel,
    } = bt_classic_obex::sdp::bearer_info(attributes);
    info.l2cap_psm = l2cap_psm;
    info.rfcomm_channel = rfcomm_channel;
    info.bearer = preference.choose(l2cap_psm, rfcomm_channel);

    info.profile_version = profile_version(attributes, MAP).unwrap_or(0);
    info.mas_instance_id = attributes
        .get(MAS_INSTANCE_ID_ATTRIBUTE)
        .and_then(|element| element.as_uint())
        .and_then(|value| u8::try_from(value).ok());
    info.supported_message_types = attributes
        .get(SUPPORTED_MESSAGE_TYPES_ATTRIBUTE)
        .and_then(|element| element.as_uint())
        .and_then(|value| u8::try_from(value).ok())
        .map(SupportedMessageType::from_bits)
        .unwrap_or(SupportedMessageType::NONE);
    info.supported_features = attributes
        .get(SUPPORTED_FEATURES_ATTRIBUTE)
        .and_then(|element| element.as_uint())
        .and_then(|value| u32::try_from(value).ok())
        .map(SupportedFeatures::from_bits)
        .unwrap_or(SupportedFeatures::NONE);

    if info.bearer.is_none() {
        return Err(Error::NotFound);
    }
    Ok(info)
}

/// The profile's specialization of the shared SDP discovery machine.
pub(crate) type Discovery = CoreDiscovery<RecordInfo>;

pub(crate) use bt_classic_core::sdp::DiscoveryAction as SdpAction;
pub(crate) use bt_classic_core::sdp::DiscoveryError;

static DISCOVERY_ATTRIBUTES_WITH_FEATURES: [AttributeRange; 8] = [
    AttributeRange::single(SERVICE_CLASS_ID_LIST),
    AttributeRange::single(PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(BLUETOOTH_PROFILE_DESCRIPTOR_LIST),
    AttributeRange::single(GOEP_L2CAP_PSM_ATTRIBUTE),
    AttributeRange::single(MAS_INSTANCE_ID_ATTRIBUTE),
    AttributeRange::single(SUPPORTED_MESSAGE_TYPES_ATTRIBUTE),
    AttributeRange::single(SUPPORTED_FEATURES_ATTRIBUTE),
];

/// Creates an idle MAS client discovery.
#[must_use]
pub(crate) const fn mas_discovery() -> Discovery {
    Discovery::new(MAS, &DISCOVERY_ATTRIBUTES_WITH_FEATURES)
}

/// Creates an idle MNS client discovery.
#[must_use]
pub(crate) const fn mns_discovery() -> Discovery {
    Discovery::new(MNS, &DISCOVERY_ATTRIBUTES_WITH_FEATURES)
}

/// Returns the SDP UUID searched for a MAS client.
#[must_use]
pub const fn service_uuid() -> Uuid {
    MAS
}

/// Returns the SDP UUID searched for an MNS client.
#[must_use]
pub const fn notification_service_uuid() -> Uuid {
    MNS
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::sdp::server;
    use bt_classic_core::{ConnHandle, Uuid};

    fn parse(record: &ServiceRecord, preference: BearerPreference) -> Result<RecordInfo, Error> {
        let mut encoded = [0u8; 512];
        let mut len = 0;
        for attribute in record.attributes {
            len += Value::Uint16(attribute.id)
                .encode(&mut encoded[len..])
                .unwrap();
            len += attribute.value.encode(&mut encoded[len..]).unwrap();
        }
        parse_record_with_preference(AttributeList::new(&encoded[..len]), preference)
    }

    #[test]
    fn mas_record_is_valid_and_advertises_map() {
        server::validate_records(MAS_RECORD).unwrap();
        let record = &MAS_RECORD[0];
        assert_eq!(record.handle, MAS_HANDLE);
        let mut previous: Option<u16> = None;
        for attribute in record.attributes {
            if let Some(previous) = previous {
                assert!(attribute.id > previous, "attribute IDs must ascend");
            }
            previous = Some(attribute.id);
        }
        let info = parse(record, BearerPreference::PreferL2cap).unwrap();
        assert!(info.mas);
        assert!(!info.mns);
        assert_eq!(info.bearer, Some(Bearer::L2cap { psm: PSM }));
        assert_eq!(info.mas_instance_id, Some(DEFAULT_MAS_INSTANCE_ID));
        assert_eq!(info.supported_message_types, SupportedMessageType::ALL);
    }

    #[test]
    fn mns_record_is_valid_and_advertises_notification() {
        server::validate_records(MNS_RECORD).unwrap();
        assert_eq!(MNS_RECORD[0].handle, MNS_HANDLE);
        let info = parse(&MNS_RECORD[0], BearerPreference::PreferL2cap).unwrap();
        assert!(info.mns);
        assert!(!info.mas);
        assert!(info.usable_for_notification());
    }

    #[test]
    fn rfcomm_mas_record_advertises_its_server_channel() {
        static RECORD: &[ServiceRecord] = crate::mas_rfcomm_record!(
            5,
            2,
            SupportedMessageType::SMS_GSM,
            SupportedFeatures::MANDATORY
        );
        server::validate_records(RECORD).unwrap();
        let info = parse(&RECORD[0], BearerPreference::RfcommOnly).unwrap();
        assert_eq!(info.bearer, Some(Bearer::Rfcomm { server_channel: 5 }));
        assert_eq!(info.mas_instance_id, Some(2));
        assert!(
            info.supported_message_types
                .contains(SupportedMessageType::SMS_GSM)
        );
        assert!(info.usable_for_client());
    }

    #[test]
    fn dual_mas_record_advertises_both_bearers() {
        static RECORD: &[ServiceRecord] = crate::mas_dual_record!(
            0x1001,
            7,
            1,
            SupportedMessageType::ALL,
            SupportedFeatures::ALL
        );
        server::validate_records(RECORD).unwrap();
        let l2cap = parse(&RECORD[0], BearerPreference::PreferL2cap).unwrap();
        assert_eq!(l2cap.bearer, Some(Bearer::L2cap { psm: 0x1001 }));
        assert_eq!(l2cap.rfcomm_channel, Some(7));
        let rfcomm = parse(&RECORD[0], BearerPreference::PreferRfcomm).unwrap();
        assert_eq!(rfcomm.bearer, Some(Bearer::Rfcomm { server_channel: 7 }));
        assert_eq!(rfcomm.l2cap_psm, Some(0x1001));
    }

    #[test]
    fn bearer_specific_preferences_reject_the_other_bearer() {
        static RFCOMM: &[ServiceRecord] = crate::mas_rfcomm_record!(
            3,
            0,
            SupportedMessageType::ALL,
            SupportedFeatures::MANDATORY
        );
        assert_eq!(
            parse(&RFCOMM[0], BearerPreference::L2capOnly),
            Err(Error::NotFound)
        );
        assert_eq!(
            parse(&MAS_RECORD[0], BearerPreference::RfcommOnly),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn discovery_uses_the_service_uuids() {
        assert_eq!(mas_discovery().pattern(), &[MAS]);
        assert_eq!(mns_discovery().pattern(), &[MNS]);
        assert!(MAS.matches(Uuid::Uuid16(0x1132)));
        assert!(MNS.matches(Uuid::Uuid16(0x1133)));
        assert!(MAP.matches(Uuid::Uuid16(0x1134)));
    }

    #[test]
    fn failed_discovery_releases_the_sdp_channel() {
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut discovery = mas_discovery();
        discovery.start(handle).unwrap();
        assert_eq!(discovery.pop_action(), Some(SdpAction::Connect(handle)));
        discovery.abort(handle);
        assert_eq!(
            discovery.pop_action(),
            Some(SdpAction::Disconnect(handle)),
            "a failed discovery must release the SDP channel"
        );
    }
}
