//! PBAP service records and client-side SDP discovery.
//!
//! A Phonebook Access Server advertises the PSE and PBAP service classes,
//! L2CAP with the OBEX PSM, the OBEX protocol, the PBAP profile version, and the
//! `SupportedFeatures` attribute. The records use the PBAP record-handle range
//! so they compose with the other profiles.

use bt_classic_core::{
    AttributeList, AttributeRange, sdp::DiscoveryError, sdp::RecordView, sdp::SdpProbe,
    sdp::SdpProbeDescriptor,
};
use bt_classic_obex::sdp::{Bearer, BearerInfo, BearerPreference};
use bt_classic_rfcomm::ServerChannel;
use bt_core::{Uuid, well_known};

pub use crate::profile::{
    GOEP_L2CAP_PSM_ATTRIBUTE, OBEX_VERSION, PBAP, PCE, PROFILE_VERSION, PSE,
    SUPPORTED_FEATURES_ATTRIBUTE, SupportedFeatures,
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

/// The default feature set advertised by the PSE record.
pub const DEFAULT_FEATURES: SupportedFeatures = SupportedFeatures::ALL;

/// The L2CAP PSM used by the RFCOMM multiplexer.
pub const RFCOMM_PSM: u16 = bt_classic_rfcomm::PSM;

/// Record handle of the Phonebook Access PSE service record.
pub const PSE_HANDLE: u32 = bt_classic_core::PBAP_HANDLE_RANGE.0;
/// Record handle of the Phonebook Access PCE service record.
pub const PCE_HANDLE: u32 = bt_classic_core::PBAP_HANDLE_RANGE.0 + 1;

/// Builds a Phonebook Access PSE service record for the given bearer.
///
/// `bearer` is `l2cap(psm)`, `rfcomm(channel)`, or `dual(psm, channel)`.
/// The macro expands to a [`ServiceRecord`] value and composes with
/// `sdp_services_from_records!`. Pass `name: b"..."` to override the default service name.
#[macro_export]
macro_rules! pbap_pse_record {
    {
        name: $name:expr,
        bearer: $bearer:ident $(($($bearer_arg:expr),* $(,)?))?,
        features: $features:expr $(,)?
    } => {
        $crate::__pbap_pse_record!(
            $name,
            $bearer $(($($bearer_arg),*))?,
            $features
        )
    };
    {
        bearer: $bearer:ident $(($($bearer_arg:expr),* $(,)?))?,
        features: $features:expr $(,)?
    } => {
        $crate::__pbap_pse_record!(
            b"Phonebook Access PSE",
            $bearer $(($($bearer_arg),*))?,
            $features
        )
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __pbap_pse_record {
    (
        $name:expr,
        $bearer:ident $(($($bearer_arg:expr),* $(,)?))?,
        $features:expr
    ) => {{
        $crate::sdp_obex_record! {
            handle: $crate::sdp::PSE_HANDLE,
            classes: [$crate::sdp::PSE, $crate::sdp::PBAP],
            profile: [
                $crate::sdp::PBAP,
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

/// Builds a Phonebook Access PCE service record for the given bearer.
///
/// `bearer` is `l2cap(psm)`, `rfcomm(channel)`, `dual(psm, channel)`, or
/// `none` (no protocol descriptor list).
/// The macro expands to a [`ServiceRecord`] value and composes with
/// `sdp_services_from_records!`. Pass `name: b"..."` to override the default service name.
#[macro_export]
macro_rules! pbap_pce_record {
    {
        name: $name:expr,
        bearer: $bearer:ident $(($($bearer_arg:expr),* $(,)?))? $(,)?
    } => {
        $crate::__pbap_pce_record!(
            $name,
            $bearer $(($($bearer_arg),*))?
        )
    };
    {
        bearer: $bearer:ident $(($($bearer_arg:expr),* $(,)?))? $(,)?
    } => {
        $crate::__pbap_pce_record!(
            b"Phonebook Access PCE",
            $bearer $(($($bearer_arg),*))?
        )
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __pbap_pce_record {
    (
        $name:expr,
        $bearer:ident $(($($bearer_arg:expr),* $(,)?))?
    ) => {{
        $crate::sdp_obex_record! {
            handle: $crate::sdp::PCE_HANDLE,
            classes: [$crate::sdp::PCE],
            profile: [
                $crate::sdp::PBAP,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: $name,
            obex_version: $crate::sdp::OBEX_VERSION,
            bearer: $bearer $(($($bearer_arg),*))?,
            attributes: [],
        }
    }};
}

/// The default Phonebook Access PSE service record on both OBEX bearers.
pub static PSE_RECORD: &[ServiceRecord] = &[pbap_pse_record! {
    bearer: dual(PSM, crate::profile::DEFAULT_RFCOMM_SERVER_CHANNEL),
    features: DEFAULT_FEATURES,
}];

/// The Phonebook Access PCE service record.
pub static PCE_RECORD: &[ServiceRecord] = &[pbap_pce_record! {
    bearer: none,
}];

/// The default Phonebook Access PSE service.
pub static PSE_SERVICE: Service = Service::new(&PSE_RECORD[0]);

/// The Phonebook Access PCE service.
pub static PCE_SERVICE: Service = Service::new(&PCE_RECORD[0]);

/// A validated summary of a PBAP PSE service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The selected OBEX bearer.
    pub bearer: Option<Bearer>,
    /// The OBEX L2CAP PSM, when advertised.
    pub l2cap_psm: Option<u16>,
    /// The RFCOMM server channel, when advertised.
    pub rfcomm_channel: Option<ServerChannel>,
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
    let view = RecordView::new(attributes);
    let mut info = RecordInfo::default();

    for uuid in view.classes() {
        info.pse |= uuid.matches(PSE) || uuid.matches(PBAP);
    }

    let BearerInfo {
        l2cap_psm,
        rfcomm_channel,
    } = bt_classic_obex::sdp::bearer_info(attributes);
    info.l2cap_psm = l2cap_psm;
    info.rfcomm_channel = rfcomm_channel;
    info.bearer = preference.choose(l2cap_psm, rfcomm_channel);

    info.profile_version = view.profile_version(PBAP).unwrap_or(0);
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

static DISCOVERY_ATTRIBUTES: &[AttributeRange] = bt_classic_core::sdp_discovery_attributes![
    AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(SUPPORTED_FEATURES_ATTRIBUTE),
    AttributeRange::single(GOEP_L2CAP_PSM_ATTRIBUTE),
];

fn decode_record(
    attributes: AttributeList<'_>,
    preference: &BearerPreference,
) -> Result<Option<RecordInfo>, DiscoveryError> {
    parse_record_with_preference(attributes, *preference)
        .map(|info| info.usable_for_client().then_some(info))
        .map_err(|_| DiscoveryError::NotFound)
}

/// Declarative PBAP client-side SDP probe descriptor.
pub(crate) const DISCOVERY_DESCRIPTOR: SdpProbeDescriptor<RecordInfo, BearerPreference> =
    SdpProbeDescriptor::new(
        &[well_known::PHONEBOOK_ACCESS_PSE],
        DISCOVERY_ATTRIBUTES,
        512,
        decode_record,
    );

/// Creates an idle PBAP client discovery probe.
#[must_use]
pub(crate) const fn discovery(max_bytes: u16, preference: BearerPreference) -> Discovery {
    SdpProbe::with_context(DISCOVERY_DESCRIPTOR, preference).with_max_bytes(max_bytes)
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
    use bt_core::Uuid;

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
        let machine = discovery(512, BearerPreference::PreferL2cap);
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
        static RECORD: &[ServiceRecord] = &[crate::pbap_pse_record! {
            bearer: rfcomm(5),
            features: SupportedFeatures::ALL,
        }];
        server::validate_records(RECORD).unwrap();
        let info = parse(&RECORD[0], BearerPreference::RfcommOnly).unwrap();
        assert_eq!(
            info.bearer,
            Some(Bearer::Rfcomm {
                server_channel: ServerChannel::new(5).unwrap()
            })
        );
        assert_eq!(info.l2cap_psm, None);
        assert!(info.pse);
        assert!(
            info.supported_features
                .contains(SupportedFeatures::DOWNLOAD)
        );
    }

    #[test]
    fn dual_pse_record_advertises_both_bearers() {
        static RECORD: &[ServiceRecord] = &[crate::pbap_pse_record! {
            bearer: dual(0x1001, 7),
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
        static RFCOMM: &[ServiceRecord] = &[crate::pbap_pse_record! {
            bearer: rfcomm(3),
            features: SupportedFeatures::ALL,
        }];
        assert_eq!(
            parse(&RFCOMM[0], BearerPreference::L2capOnly),
            Err(Error::NotFound)
        );
        static L2CAP: &[ServiceRecord] = &[crate::pbap_pse_record! {
            bearer: l2cap(PSM),
            features: SupportedFeatures::ALL,
        }];
        assert_eq!(
            parse(&L2CAP[0], BearerPreference::RfcommOnly),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn failed_discovery_releases_the_sdp_channel() {
        use bt_classic_core::L2capAction;
        use bt_core::ConnHandle;

        let handle = ConnHandle::new(0x0001).unwrap();
        let mut discovery = discovery(512, BearerPreference::PreferL2cap);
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
