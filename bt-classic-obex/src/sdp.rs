//! BIP service records and client-side SDP discovery.
//!
//! A BIP Imaging Responder advertises the Basic Imaging and Imaging Responder
//! service classes, L2CAP with the OBEX PSM, the OBEX protocol, and the
//! `GoepL2capPsm` attribute. The record uses the OBEX record-handle range so it
//! composes with A2DP, HSP, HFP, AVRCP, and RFCOMM records.

use bt_classic_core::{
    AttributeList, AttributeRange, Uuid,
    sdp::{
        Discovery as CoreDiscovery, l2cap_psm, profile_version, protocol_psm, service_class_ids,
        well_known,
    },
};

use crate::error::Error;

pub use bt_classic_core::sdp::{
    ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, Attribute, BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
    BROWSE_GROUP_LIST, PROTOCOL_DESCRIPTOR_LIST, SERVICE_CLASS_ID_LIST, SERVICE_RECORD_HANDLE,
    ServiceRecord, Value, well_known as sdp_well_known,
};

/// The `ServiceName` attribute ID.
pub const SERVICE_NAME: u16 = 0x0100;

/// The `GoepL2capPsm` attribute ID.
pub const GOEP_L2CAP_PSM: u16 = 0x0200;

/// The L2CAP PSM used by OBEX, BIP, and AVRCP cover art.
pub const PSM: u16 = bt_classic_core::OBEX_PSM;

/// Record handle of the BIP Imaging Responder service record.
pub const RESPONDER_HANDLE: u32 = bt_classic_core::OBEX_HANDLE_RANGE.0;

/// The BIP profile version advertised in service records.
pub const PROFILE_VERSION: u16 = 0x0100;

/// The OBEX protocol version advertised in service records.
pub const OBEX_VERSION: u16 = 0x0100;

/// The Basic Imaging service class.
pub const BASIC_IMAGING: Uuid = well_known::BASIC_IMAGING;

/// The Imaging Responder service class.
pub const IMAGING_RESPONDER: Uuid = well_known::IMAGING_RESPONDER;

/// Builds a BIP Imaging Responder service record for `psm`.
///
/// The macro expands to a `&'static [ServiceRecord; 1]` and can initialize a
/// `static`.
#[macro_export]
macro_rules! bip_imaging_responder_record {
    ($psm:expr) => {{
        const RECORD_PSM: u16 = $psm;
        static L2CAP: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::L2CAP),
            $crate::sdp::Value::Uint16(RECORD_PSM),
        ];
        static OBEX: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::sdp_well_known::OBEX),
            $crate::sdp::Value::Uint16($crate::sdp::OBEX_VERSION),
        ];
        static PROTOCOLS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Sequence(&L2CAP),
            $crate::sdp::Value::Sequence(&OBEX),
        ];
        static CLASS_IDS: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::BASIC_IMAGING),
            $crate::sdp::Value::Uuid($crate::sdp::IMAGING_RESPONDER),
        ];
        static BROWSE: [$crate::sdp::Value<'static>; 1] = [$crate::sdp::Value::Uuid(
            $crate::sdp::sdp_well_known::PUBLIC_BROWSE_GROUP,
        )];
        static PROFILE: [$crate::sdp::Value<'static>; 2] = [
            $crate::sdp::Value::Uuid($crate::sdp::BASIC_IMAGING),
            $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
        ];
        static PROFILES: [$crate::sdp::Value<'static>; 1] =
            [$crate::sdp::Value::Sequence(&PROFILE)];
        static ATTRIBUTES: [$crate::sdp::Attribute; 7] = [
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_RECORD_HANDLE,
                value: $crate::sdp::Value::Uint($crate::sdp::RESPONDER_HANDLE as u64),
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
                id: $crate::sdp::SERVICE_NAME,
                value: $crate::sdp::Value::Text(b"Imaging Responder"),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::GOEP_L2CAP_PSM,
                value: $crate::sdp::Value::Uint16(RECORD_PSM),
            },
        ];
        static RECORDS: [$crate::sdp::ServiceRecord; 1] = [$crate::sdp::ServiceRecord {
            handle: $crate::sdp::RESPONDER_HANDLE,
            attributes: &ATTRIBUTES,
        }];
        &RECORDS
    }};
}

/// The BIP Imaging Responder service record on the standard OBEX PSM.
pub static IMAGING_RESPONDER_RECORD: &[ServiceRecord] = bip_imaging_responder_record!(PSM);

/// Alias used by AVRCP 1.6 cover-art applications.
pub static COVER_ART_RECORD: &[ServiceRecord] = IMAGING_RESPONDER_RECORD;

/// A validated summary of a BIP service record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The OBEX L2CAP PSM.
    pub psm: Option<u16>,
    /// The advertised BIP profile version.
    pub profile_version: u16,
    /// The record advertises the Imaging Responder class.
    pub imaging_responder: bool,
}

impl RecordInfo {
    /// Returns whether the record can be used for BIP Image Pull.
    pub const fn usable_for_client(&self) -> bool {
        self.imaging_responder && self.psm.is_some()
    }
}

/// Parses a decoded BIP attribute list.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let mut info = RecordInfo::default();

    for uuid in service_class_ids(attributes) {
        info.imaging_responder |= uuid.matches(IMAGING_RESPONDER) || uuid.matches(BASIC_IMAGING);
    }

    info.psm = l2cap_psm(attributes);

    if info.psm.is_none() {
        if let Some(element) = attributes.get(GOEP_L2CAP_PSM) {
            info.psm = element
                .as_uint()
                .and_then(|value| u16::try_from(value).ok());
        }
    }

    if info.psm.is_none() {
        if let Some(element) = attributes.get(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST) {
            if let Some(lists) = element.sequence() {
                for list in lists {
                    if let Some(psm) = protocol_psm(list) {
                        info.psm = Some(psm);
                        break;
                    }
                }
            }
        }
    }

    info.profile_version = profile_version(attributes, BASIC_IMAGING)
        .or_else(|| profile_version(attributes, IMAGING_RESPONDER))
        .unwrap_or(0);

    if info.psm.is_none() {
        return Err(Error::NotFound);
    }
    Ok(info)
}

/// The profile's specialization of the shared SDP discovery machine.
pub(crate) type Discovery = CoreDiscovery<RecordInfo>;

pub(crate) use bt_classic_core::sdp::DiscoveryAction as SdpAction;
pub(crate) use bt_classic_core::sdp::DiscoveryError;

static DISCOVERY_ATTRIBUTES: [AttributeRange; 5] = [
    AttributeRange::single(SERVICE_CLASS_ID_LIST),
    AttributeRange::single(PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange::single(BLUETOOTH_PROFILE_DESCRIPTOR_LIST),
    AttributeRange::single(GOEP_L2CAP_PSM),
];

/// Creates an idle BIP client discovery.
pub(crate) const fn discovery() -> Discovery {
    Discovery::new(well_known::IMAGING_RESPONDER, &DISCOVERY_ATTRIBUTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::sdp::server;

    #[test]
    fn failed_discovery_releases_the_sdp_channel() {
        use bt_classic_core::ConnHandle;

        let handle = ConnHandle::new(0x0001).unwrap();
        let mut discovery = discovery();
        discovery
            .start_with(handle, well_known::IMAGING_RESPONDER)
            .unwrap();
        assert_eq!(discovery.pop_action(), Some(SdpAction::Connect(handle)));
        discovery.abort(handle);
        assert_eq!(
            discovery.pop_action(),
            Some(SdpAction::Disconnect(handle)),
            "a failed discovery must release the SDP channel"
        );
        discovery.abort(handle);
        assert_eq!(discovery.pop_action(), None);
    }

    #[test]
    fn record_is_valid_and_advertises_bip() {
        server::validate_records(IMAGING_RESPONDER_RECORD).unwrap();
        let record = &IMAGING_RESPONDER_RECORD[0];
        assert_eq!(record.handle, RESPONDER_HANDLE);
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
                .any(|attribute| attribute.id == GOEP_L2CAP_PSM)
        );
    }

    #[test]
    fn default_discovery_uses_the_imaging_responder_uuid() {
        let machine = discovery();
        assert_eq!(machine.pattern(), &[well_known::IMAGING_RESPONDER]);
    }
}
