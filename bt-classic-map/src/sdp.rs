//! MAP service records and client-side SDP discovery.
//!
//! MAS and MNS advertise their service classes, L2CAP or RFCOMM bearer, the
//! OBEX protocol, the MAP profile version, and the MAS instance, message-type,
//! and supported-feature attributes. The records use the MAP record-handle
//! range so they compose with the other profiles.

use bt_classic_core::{
    AttributeList, AttributeRange, sdp::DiscoveryError, sdp::RecordView, sdp::SdpProbe,
    sdp::SdpProbeDescriptor,
};
use bt_classic_obex::sdp::{Bearer, BearerInfo, BearerPreference};
use bt_classic_rfcomm::ServerChannel;
use bt_core::Uuid;

pub use crate::profile::{
    GOEP_L2CAP_PSM_ATTRIBUTE, MAP, MAS, MAS_INSTANCE_ID_ATTRIBUTE, MNS, OBEX_VERSION,
    PROFILE_VERSION, SUPPORTED_FEATURES_ATTRIBUTE, SUPPORTED_MESSAGE_TYPES_ATTRIBUTE,
    SupportedFeatures, SupportedMessageType,
};

use crate::Error;
pub use crate::profile::PSM;

pub use bt_classic_core::{
    sdp::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, sdp::Attribute,
    sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST, sdp::BROWSE_GROUP_LIST, sdp::PROTOCOL_DESCRIPTOR_LIST,
    sdp::SERVICE_CLASS_ID_LIST, sdp::SERVICE_RECORD_HANDLE, sdp::Service, sdp::ServiceRecord,
    sdp::Value,
};
pub use bt_core::well_known as sdp_well_known;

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

/// Builds a Message Access Server service record for the given bearer.
///
/// `bearer` is `l2cap(psm)`, `rfcomm(channel)`, or `dual(psm, channel)`.
/// The macro expands to a [`ServiceRecord`] value and composes with
/// `sdp_services_from_records!`. Pass `name: b"..."` to override the default service name.
#[macro_export]
macro_rules! mas_record {
    {
        name: $name:expr,
        bearer: $bearer:ident $(($($bearer_arg:expr),* $(,)?))?,
        instance: $instance:expr,
        message_types: $message_types:expr,
        features: $features:expr $(,)?
    } => {
        $crate::__mas_record!(
            $name,
            $bearer $(($($bearer_arg),*))?,
            $instance,
            $message_types,
            $features
        )
    };
    {
        bearer: $bearer:ident $(($($bearer_arg:expr),* $(,)?))?,
        instance: $instance:expr,
        message_types: $message_types:expr,
        features: $features:expr $(,)?
    } => {
        $crate::__mas_record!(
            b"Message Access Server",
            $bearer $(($($bearer_arg),*))?,
            $instance,
            $message_types,
            $features
        )
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __mas_record {
    (
        $name:expr,
        $bearer:ident $(($($bearer_arg:expr),* $(,)?))?,
        $instance:expr,
        $message_types:expr,
        $features:expr
    ) => {{
        $crate::sdp_obex_record! {
            handle: $crate::sdp::MAS_HANDLE,
            classes: [$crate::sdp::MAS],
            profile: [
                $crate::sdp::MAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: $name,
            obex_version: $crate::sdp::OBEX_VERSION,
            bearer: $bearer $(($($bearer_arg),*))?,
            attributes: [
                (
                    $crate::sdp::MAS_INSTANCE_ID_ATTRIBUTE,
                    $crate::sdp::Value::Uint(($instance) as u64),
                ),
                (
                    $crate::sdp::SUPPORTED_MESSAGE_TYPES_ATTRIBUTE,
                    $crate::sdp::Value::Uint(($message_types).bits() as u64),
                ),
                (
                    $crate::sdp::SUPPORTED_FEATURES_ATTRIBUTE,
                    $crate::sdp::Value::Uint32(($features).bits()),
                ),
            ],
        }
    }};
}

/// Builds a Message Notification Server service record for the given bearer.
///
/// `bearer` is `l2cap(psm)`, `rfcomm(channel)`, or `dual(psm, channel)`.
/// The macro expands to a [`ServiceRecord`] value and composes with
/// `sdp_services_from_records!`. Pass `name: b"..."` to override the default service name.
#[macro_export]
macro_rules! mns_record {
    {
        name: $name:expr,
        bearer: $bearer:ident $(($($bearer_arg:expr),* $(,)?))?,
        features: $features:expr $(,)?
    } => {
        $crate::__mns_record!(
            $name,
            $bearer $(($($bearer_arg),*))?,
            $features
        )
    };
    {
        bearer: $bearer:ident $(($($bearer_arg:expr),* $(,)?))?,
        features: $features:expr $(,)?
    } => {
        $crate::__mns_record!(
            b"Message Notification Server",
            $bearer $(($($bearer_arg),*))?,
            $features
        )
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __mns_record {
    (
        $name:expr,
        $bearer:ident $(($($bearer_arg:expr),* $(,)?))?,
        $features:expr
    ) => {{
        $crate::sdp_obex_record! {
            handle: $crate::sdp::MNS_HANDLE,
            classes: [$crate::sdp::MNS],
            profile: [
                $crate::sdp::MAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: $name,
            obex_version: $crate::sdp::OBEX_VERSION,
            bearer: $bearer $(($($bearer_arg),*))?,
            attributes: [
                (
                    $crate::sdp::SUPPORTED_FEATURES_ATTRIBUTE,
                    $crate::sdp::Value::Uint32(($features).bits()),
                ),
            ],
        }
    }};
}

/// The default Message Access Server service record on both OBEX bearers.
pub static MAS_RECORD: &[ServiceRecord] = &[mas_record! {
    bearer: dual(PSM, crate::profile::DEFAULT_MAS_RFCOMM_SERVER_CHANNEL),
    instance: DEFAULT_MAS_INSTANCE_ID,
    message_types: DEFAULT_MESSAGE_TYPES,
    features: DEFAULT_FEATURES,
}];

/// The default Message Notification Server service record on both bearers.
pub static MNS_RECORD: &[ServiceRecord] = &[mns_record! {
    bearer: dual(
        crate::profile::MNS_PSM,
        crate::profile::DEFAULT_MNS_RFCOMM_SERVER_CHANNEL
    ),
    features: DEFAULT_FEATURES,
}];

/// The default Message Access Server service.
pub static MAS_SERVICE: Service = Service::new(&MAS_RECORD[0]);

/// The default Message Notification Server service.
pub static MNS_SERVICE: Service = Service::new(&MNS_RECORD[0]);

/// A validated summary of a MAP service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The selected OBEX bearer.
    pub bearer: Option<Bearer>,
    /// The OBEX L2CAP PSM, when advertised.
    pub l2cap_psm: Option<u16>,
    /// The RFCOMM server channel, when advertised.
    pub rfcomm_channel: Option<ServerChannel>,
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
    let view = RecordView::new(attributes);
    let mut info = RecordInfo::default();

    for uuid in view.classes() {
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

    info.profile_version = view.profile_version(MAP).unwrap_or(0);
    info.mas_instance_id = view
        .uint16(MAS_INSTANCE_ID_ATTRIBUTE)
        .and_then(|value| u8::try_from(value).ok());
    info.supported_message_types = view
        .uint16(SUPPORTED_MESSAGE_TYPES_ATTRIBUTE)
        .and_then(|value| u8::try_from(value).ok())
        .map(SupportedMessageType::from_bits)
        .unwrap_or(SupportedMessageType::NONE);
    info.supported_features = view
        .uint32(SUPPORTED_FEATURES_ATTRIBUTE)
        .map(SupportedFeatures::from_bits)
        .unwrap_or(SupportedFeatures::NONE);

    if info.bearer.is_none() {
        return Err(Error::NotFound);
    }
    Ok(info)
}

/// The profile's specialization of the shared core SDP probe.
pub(crate) type Discovery = SdpProbe<RecordInfo, BearerPreference>;

static DISCOVERY_ATTRIBUTES_WITH_FEATURES: &[AttributeRange] = bt_classic_core::sdp_discovery_attributes![
    AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(GOEP_L2CAP_PSM_ATTRIBUTE),
    AttributeRange::single(MAS_INSTANCE_ID_ATTRIBUTE),
    AttributeRange::single(SUPPORTED_MESSAGE_TYPES_ATTRIBUTE),
    AttributeRange::single(SUPPORTED_FEATURES_ATTRIBUTE),
];

fn decode_mas(
    attributes: AttributeList<'_>,
    preference: &BearerPreference,
) -> Result<Option<RecordInfo>, DiscoveryError> {
    parse_record_with_preference(attributes, *preference)
        .map(|info| info.usable_for_client().then_some(info))
        .map_err(|_| DiscoveryError::NotFound)
}

fn decode_mns(
    attributes: AttributeList<'_>,
    preference: &BearerPreference,
) -> Result<Option<RecordInfo>, DiscoveryError> {
    parse_record_with_preference(attributes, *preference)
        .map(|info| info.usable_for_notification().then_some(info))
        .map_err(|_| DiscoveryError::NotFound)
}

/// Declarative MAS client-side SDP probe descriptor.
pub(crate) const MAS_DISCOVERY_DESCRIPTOR: SdpProbeDescriptor<RecordInfo, BearerPreference> =
    SdpProbeDescriptor::new(&[MAS], DISCOVERY_ATTRIBUTES_WITH_FEATURES, 512, decode_mas);

/// Declarative MNS client-side SDP probe descriptor.
pub(crate) const MNS_DISCOVERY_DESCRIPTOR: SdpProbeDescriptor<RecordInfo, BearerPreference> =
    SdpProbeDescriptor::new(&[MNS], DISCOVERY_ATTRIBUTES_WITH_FEATURES, 512, decode_mns);

/// Creates an idle MAS client discovery probe.
#[must_use]
pub(crate) const fn mas_discovery(max_bytes: u16, preference: BearerPreference) -> Discovery {
    SdpProbe::with_context(MAS_DISCOVERY_DESCRIPTOR, preference).with_max_bytes(max_bytes)
}

/// Creates an idle MNS client discovery probe.
#[must_use]
pub(crate) const fn mns_discovery(max_bytes: u16, preference: BearerPreference) -> Discovery {
    SdpProbe::with_context(MNS_DISCOVERY_DESCRIPTOR, preference).with_max_bytes(max_bytes)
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
    use bt_core::{ConnHandle, Uuid};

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
        static RECORD: &[ServiceRecord] = &[crate::mas_record! {
            bearer: rfcomm(5),
            instance: 2,
            message_types: SupportedMessageType::SMS_GSM,
            features: SupportedFeatures::MANDATORY,
        }];
        server::validate_records(RECORD).unwrap();
        let info = parse(&RECORD[0], BearerPreference::RfcommOnly).unwrap();
        assert_eq!(
            info.bearer,
            Some(Bearer::Rfcomm {
                server_channel: ServerChannel::new(5).unwrap()
            })
        );
        assert_eq!(info.mas_instance_id, Some(2));
        assert!(
            info.supported_message_types
                .contains(SupportedMessageType::SMS_GSM)
        );
        assert!(info.usable_for_client());
    }

    #[test]
    fn dual_mas_record_advertises_both_bearers() {
        static RECORD: &[ServiceRecord] = &[crate::mas_record! {
            bearer: dual(0x1001, 7),
            instance: 1,
            message_types: SupportedMessageType::ALL,
            features: SupportedFeatures::ALL,
        }];
        server::validate_records(RECORD).unwrap();
        let l2cap = parse(&RECORD[0], BearerPreference::PreferL2cap).unwrap();
        assert_eq!(l2cap.bearer, Some(Bearer::L2cap { psm: 0x1001 }));
        assert_eq!(l2cap.rfcomm_channel, Some(ServerChannel::new(7).unwrap()));
        let rfcomm = parse(&RECORD[0], BearerPreference::PreferRfcomm).unwrap();
        assert_eq!(
            rfcomm.bearer,
            Some(Bearer::Rfcomm {
                server_channel: ServerChannel::new(7).unwrap()
            })
        );
        assert_eq!(rfcomm.l2cap_psm, Some(0x1001));
    }

    #[test]
    fn bearer_specific_preferences_reject_the_other_bearer() {
        static RFCOMM: &[ServiceRecord] = &[crate::mas_record! {
            bearer: rfcomm(3),
            instance: 0,
            message_types: SupportedMessageType::ALL,
            features: SupportedFeatures::MANDATORY,
        }];
        assert_eq!(
            parse(&RFCOMM[0], BearerPreference::L2capOnly),
            Err(Error::NotFound)
        );
        static L2CAP: &[ServiceRecord] = &[crate::mas_record! {
            bearer: l2cap(PSM),
            instance: 0,
            message_types: SupportedMessageType::ALL,
            features: SupportedFeatures::MANDATORY,
        }];
        assert_eq!(
            parse(&L2CAP[0], BearerPreference::RfcommOnly),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn custom_service_name_overrides_the_default() {
        static RECORD: &[ServiceRecord] = &[crate::mas_record! {
            name: b"Alice's MAS",
            bearer: l2cap(PSM),
            instance: 0,
            message_types: SupportedMessageType::ALL,
            features: SupportedFeatures::MANDATORY,
        }];
        server::validate_records(RECORD).unwrap();
        assert_eq!(
            RECORD[0].attribute(bt_classic_core::sdp::SERVICE_NAME),
            Some(&Attribute {
                id: bt_classic_core::sdp::SERVICE_NAME,
                value: Value::Text(b"Alice's MAS"),
            })
        );
        assert_eq!(
            MAS_RECORD[0].attribute(bt_classic_core::sdp::SERVICE_NAME),
            Some(&Attribute {
                id: bt_classic_core::sdp::SERVICE_NAME,
                value: Value::Text(b"Message Access Server"),
            }),
            "the default service name must be preserved"
        );
    }

    #[test]
    fn discovery_uses_the_service_uuids() {
        assert_eq!(
            mas_discovery(512, BearerPreference::PreferL2cap).pattern(),
            &[MAS]
        );
        assert_eq!(
            mns_discovery(512, BearerPreference::PreferL2cap).pattern(),
            &[MNS]
        );
        assert!(MAS.matches(Uuid::Uuid16(0x1132)));
        assert!(MNS.matches(Uuid::Uuid16(0x1133)));
        assert!(MAP.matches(Uuid::Uuid16(0x1134)));
    }

    #[test]
    fn failed_discovery_releases_the_sdp_channel() {
        use bt_classic_core::L2capAction;

        let handle = ConnHandle::new(0x0001).unwrap();
        let mut discovery = mas_discovery(512, BearerPreference::PreferL2cap);
        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(L2capAction::SdpConnect { handle })
        );
        discovery.abort(handle);
        assert_eq!(
            discovery.pop_action(),
            Some(L2capAction::SdpDisconnect { handle }),
            "a failed discovery must release the SDP channel"
        );
    }
}
