//! PBAP service records and client-side SDP discovery.
//!
//! A Phonebook Access Server advertises the PSE and PBAP service classes,
//! L2CAP with the OBEX PSM, the OBEX protocol, the PBAP profile version, and the
//! `SupportedFeatures` attribute. The records use the PBAP record-handle range
//! so they compose with the other profiles.

use bt_classic_core::{
    AttributeList, AttributeRange, Uuid,
    sdp::{Discovery as CoreDiscovery, profile_version, service_class_ids, well_known},
};
use bt_classic_obex::sdp::{Bearer, BearerInfo, BearerPreference};

pub use crate::profile::{
    GOEP_L2CAP_PSM_ATTRIBUTE, OBEX_VERSION, PBAP, PCE, PROFILE_VERSION, PSE,
    SUPPORTED_FEATURES_ATTRIBUTE, SupportedFeatures,
};

use crate::Error;
pub use crate::profile::PSM;

pub use bt_classic_core::sdp::{
    ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, Attribute, BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
    BROWSE_GROUP_LIST, PROTOCOL_DESCRIPTOR_LIST, SERVICE_CLASS_ID_LIST, SERVICE_RECORD_HANDLE,
    ServiceRecord, Value, well_known as sdp_well_known,
};

/// The default feature set advertised by the PSE record.
pub const DEFAULT_FEATURES: SupportedFeatures = SupportedFeatures::ALL;

/// The L2CAP PSM used by the RFCOMM multiplexer.
pub const RFCOMM_PSM: u16 = bt_classic_rfcomm::PSM;

/// Record handle of the Phonebook Access PSE service record.
pub const PSE_HANDLE: u32 = bt_classic_core::PBAP_HANDLE_RANGE.0;
/// Record handle of the Phonebook Access PCE service record.
pub const PCE_HANDLE: u32 = bt_classic_core::PBAP_HANDLE_RANGE.0 + 1;

/// Builds a Phonebook Access PSE service record for `psm` and `features`.
///
/// The macro expands to a `&'static [ServiceRecord; 1]` and can initialize a
/// `static`.
#[macro_export]
macro_rules! pbap_pse_record {
    ($psm:expr, $features:expr) => {{
        const RECORD_PSM: u16 = $psm;
        const RECORD_FEATURES: u32 = ($features).bits();
        $crate::sdp_record! {
            handle: $crate::sdp::PSE_HANDLE,
            classes: [
                $crate::sdp::PSE,
                $crate::sdp::PBAP,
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
                $crate::sdp::PBAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Phonebook Access PSE",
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

/// Builds a Phonebook Access PSE service record over RFCOMM.
#[macro_export]
macro_rules! pbap_pse_rfcomm_record {
    ($channel:expr, $features:expr) => {{
        const RECORD_CHANNEL: u8 = $channel;
        const RECORD_FEATURES: u32 = ($features).bits();
        $crate::sdp_record! {
            handle: $crate::sdp::PSE_HANDLE,
            classes: [
                $crate::sdp::PSE,
                $crate::sdp::PBAP,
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
                $crate::sdp::PBAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Phonebook Access PSE",
            attributes: [
                (
                    $crate::sdp::SUPPORTED_FEATURES_ATTRIBUTE,
                    $crate::sdp::Value::Uint32(RECORD_FEATURES),
                ),
            ],
        }
    }};
}

/// Builds a dual-bearer Phonebook Access PSE service record.
///
/// The primary protocol descriptor list advertises L2CAP + OBEX and the
/// additional list advertises RFCOMM + OBEX, matching records used by phones
/// that expose both bearers.
#[macro_export]
macro_rules! pbap_pse_dual_record {
    ($psm:expr, $channel:expr, $features:expr) => {{
        const RECORD_PSM: u16 = $psm;
        const RECORD_CHANNEL: u8 = $channel;
        const RECORD_FEATURES: u32 = ($features).bits();
        $crate::sdp_record! {
            handle: $crate::sdp::PSE_HANDLE,
            classes: [
                $crate::sdp::PSE,
                $crate::sdp::PBAP,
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
                $crate::sdp::PBAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Phonebook Access PSE",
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

/// Builds a Phonebook Access PCE service record over RFCOMM.
#[macro_export]
macro_rules! pbap_pce_rfcomm_record {
    ($channel:expr) => {{
        const RECORD_CHANNEL: u8 = $channel;
        $crate::sdp_record! {
            handle: $crate::sdp::PCE_HANDLE,
            classes: [
                $crate::sdp::PCE,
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
            ],
            profile: [
                $crate::sdp::PBAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Phonebook Access PCE",
            attributes: [],
        }
    }};
}

/// Builds a dual-bearer Phonebook Access PCE service record.
#[macro_export]
macro_rules! pbap_pce_dual_record {
    ($psm:expr, $channel:expr) => {{
        const RECORD_PSM: u16 = $psm;
        const RECORD_CHANNEL: u8 = $channel;
        $crate::sdp_record! {
            handle: $crate::sdp::PCE_HANDLE,
            classes: [
                $crate::sdp::PCE,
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
                $crate::sdp::PBAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Phonebook Access PCE",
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
                ],
            ],
            attributes: [],
        }
    }};
}

/// Builds a Phonebook Access PCE service record.
#[macro_export]
macro_rules! pbap_pce_record {
    () => {{
        $crate::sdp_record! {
            handle: $crate::sdp::PCE_HANDLE,
            classes: [
                $crate::sdp::PCE,
            ],
            protocols: [],
            profile: [
                $crate::sdp::PBAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: b"Phonebook Access PCE",
            attributes: [],
        }
    }};
}

/// The default Phonebook Access PSE service record on the OBEX PSM.
pub static PSE_RECORD: &[ServiceRecord] = pbap_pse_record!(PSM, DEFAULT_FEATURES);

/// The Phonebook Access PCE service record.
pub static PCE_RECORD: &[ServiceRecord] = pbap_pce_record!();

/// A validated summary of a PBAP PSE service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The selected OBEX bearer.
    pub bearer: Option<Bearer>,
    /// The OBEX L2CAP PSM, when advertised.
    pub l2cap_psm: Option<u16>,
    /// The RFCOMM server channel, when advertised.
    pub rfcomm_channel: Option<u8>,
    /// The advertised PBAP profile version.
    pub profile_version: u16,
    /// The advertised optional features.
    pub supported_features: SupportedFeatures,
    /// The record advertises the Phonebook Access Server class.
    pub pse: bool,
}

impl RecordInfo {
    /// Returns whether the record can be used for PBAP client operations.
    #[must_use]
    pub const fn usable_for_client(&self) -> bool {
        self.pse && self.bearer.is_some()
    }
}

/// Parses a decoded PBAP attribute list with the default L2CAP-first preference.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    parse_record_with_preference(attributes, BearerPreference::PreferL2cap)
}

/// Parses a decoded PBAP attribute list with an explicit bearer preference.
pub fn parse_record_with_preference(
    attributes: AttributeList<'_>,
    preference: BearerPreference,
) -> Result<RecordInfo, Error> {
    let mut info = RecordInfo::default();

    for uuid in service_class_ids(attributes) {
        info.pse |= uuid.matches(PSE) || uuid.matches(PBAP);
    }

    let BearerInfo {
        l2cap_psm,
        rfcomm_channel,
    } = bt_classic_obex::sdp::bearer_info(attributes);
    info.l2cap_psm = l2cap_psm;
    info.rfcomm_channel = rfcomm_channel;
    info.bearer = preference.choose(l2cap_psm, rfcomm_channel);

    info.profile_version = profile_version(attributes, PBAP).unwrap_or(0);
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

static DISCOVERY_ATTRIBUTES: [AttributeRange; 6] = [
    AttributeRange::single(SERVICE_CLASS_ID_LIST),
    AttributeRange::single(PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(BLUETOOTH_PROFILE_DESCRIPTOR_LIST),
    AttributeRange::single(SUPPORTED_FEATURES_ATTRIBUTE),
    AttributeRange::single(GOEP_L2CAP_PSM_ATTRIBUTE),
];

/// Creates an idle PBAP client discovery.
#[must_use]
pub(crate) const fn discovery() -> Discovery {
    Discovery::new(well_known::PHONEBOOK_ACCESS_PSE, &DISCOVERY_ATTRIBUTES)
}

/// Returns the SDP UUID searched by a client.
#[must_use]
pub const fn service_uuid() -> Uuid {
    PSE
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::sdp::server;
    use bt_classic_core::{ConnHandle, Uuid};

    #[test]
    fn pse_record_is_valid_and_advertises_pbap() {
        server::validate_records(PSE_RECORD).unwrap();
        let record = &PSE_RECORD[0];
        assert_eq!(record.handle, PSE_HANDLE);
        let attributes = record.attributes;
        let mut previous: Option<u16> = None;
        for attribute in attributes {
            if let Some(previous) = previous {
                assert!(attribute.id > previous, "attribute IDs must ascend");
            }
            previous = Some(attribute.id);
        }
        assert!(
            attributes
                .iter()
                .any(|attribute| attribute.id == SUPPORTED_FEATURES_ATTRIBUTE)
        );
        assert!(
            attributes
                .iter()
                .any(|attribute| attribute.id == GOEP_L2CAP_PSM_ATTRIBUTE)
        );
    }

    #[test]
    fn pce_record_is_valid() {
        server::validate_records(PCE_RECORD).unwrap();
        assert_eq!(PCE_RECORD[0].handle, PCE_HANDLE);
    }

    #[test]
    fn discovery_uses_the_pse_uuid() {
        let machine = discovery();
        assert_eq!(machine.pattern(), &[PSE]);
        assert!(PSE.matches(Uuid::Uuid16(0x112f)));
        assert!(PCE.matches(Uuid::Uuid16(0x112e)));
        assert!(PBAP.matches(Uuid::Uuid16(0x1130)));
    }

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
    fn rfcomm_pse_record_advertises_its_server_channel() {
        static RECORD: &[ServiceRecord] = crate::pbap_pse_rfcomm_record!(5, SupportedFeatures::ALL);
        server::validate_records(RECORD).unwrap();
        let info = parse(&RECORD[0], BearerPreference::RfcommOnly).unwrap();
        assert_eq!(info.bearer, Some(Bearer::Rfcomm { server_channel: 5 }));
        assert_eq!(info.l2cap_psm, None);
        assert!(info.pse);
        assert!(
            info.supported_features
                .contains(SupportedFeatures::DOWNLOAD)
        );
    }

    #[test]
    fn dual_pse_record_advertises_both_bearers() {
        static RECORD: &[ServiceRecord] =
            crate::pbap_pse_dual_record!(0x1001, 7, SupportedFeatures::ALL);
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
        static RFCOMM: &[ServiceRecord] = crate::pbap_pse_rfcomm_record!(3, SupportedFeatures::ALL);
        assert_eq!(
            parse(&RFCOMM[0], BearerPreference::L2capOnly),
            Err(Error::NotFound)
        );
        static L2CAP: &[ServiceRecord] = PSE_RECORD;
        assert_eq!(
            parse(&L2CAP[0], BearerPreference::RfcommOnly),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn failed_discovery_releases_the_sdp_channel() {
        let handle = ConnHandle::new(0x0001).unwrap();
        let mut discovery = discovery();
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
