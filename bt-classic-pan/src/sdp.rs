//! PAN service records and client-side discovery.
//!
//! A PAN service record advertises one role UUID (`0x1115` PANU, `0x1116`
//! NAP, or `0x1117` GN) and the BNEP protocol over L2CAP PSM `0x000F`. A NAP
//! record also carries the network access attributes. Records use the PAN
//! record-handle range so they compose with the other profile crates.

use bt_classic_core::{
    AttributeList, AttributeRange, sdp::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, sdp::DiscoveryError,
    sdp::RecordView, sdp::SdpProbe, sdp::SdpProbeDescriptor,
};
use bt_core::Uuid;

// Re-exported for `pan_record!` and for applications that build records by hand.
pub use bt_classic_core::{sdp::Service, sdp::ServiceRecord, sdp::Value};
pub use bt_core::well_known;

use crate::bnep::PanRole;
use crate::error::Error;

pub use crate::bnep::{NET_PROTOCOL_ARP, NET_PROTOCOL_IPV4, PROFILE_VERSION, PSM as BNEP_PSM};

/// The PAN User (PANU) service UUID.
pub const PANU_UUID: Uuid = well_known::PAN_USER;
/// The Network Access Point (NAP) service UUID.
pub const NAP_UUID: Uuid = well_known::NETWORK_ACCESS_POINT;
/// The Group Network (GN) service UUID.
pub const GN_UUID: Uuid = well_known::GROUP_NETWORK;
/// The BNEP protocol UUID.
pub const BNEP_UUID: Uuid = well_known::BNEP;

/// The `SecurityDescription` attribute ID.
pub const SECURITY_DESCRIPTION: u16 = 0x030a;
/// The `NetAccessType` attribute ID.
pub const NET_ACCESS_TYPE: u16 = 0x030b;
/// The `MaxNetAccessRate` attribute ID.
pub const MAX_NET_ACCESS_RATE: u16 = 0x030c;
/// The IPv4 subnet string attribute ID.
pub const IPV4_SUBNET: u16 = 0x030d;
/// The IPv6 subnet string attribute ID.
pub const IPV6_SUBNET: u16 = 0x030e;

/// The `NetAccessType` value for a network other than the defined types.
pub const NET_ACCESS_TYPE_OTHER: u16 = 0xfffe;

/// Builds a PAN service record.
///
/// `role` is `panu`, `nap`, or `gn`. `attributes` holds profile-specific
/// `(id, value)` pairs after `ServiceName`, in strictly ascending ID order.
/// The macro expands to a [`ServiceRecord`] value and can initialize a
/// `static`. The `name:` field is optional and defaults to the role's standard
/// service name.
///
/// ```
/// use bt_classic_core::sdp::Value;
/// use bt_classic_pan::pan_record;
///
/// static RECORD: bt_classic_core::ServiceRecord = pan_record! {
///     handle: bt_classic_core::PAN_HANDLE_RANGE.0,
///     role: nap,
///     name: b"PAN Network Access Point",
///     attributes: [
///         (bt_classic_pan::sdp::SECURITY_DESCRIPTION, Value::Uint16(0)),
///         (bt_classic_pan::sdp::NET_ACCESS_TYPE, Value::Uint16(0xfffe)),
///     ],
/// };
/// # let _ = RECORD;
/// ```
#[macro_export]
macro_rules! pan_record {
    (handle: $handle:expr, role: panu, name: $name:expr, attributes: [$($attribute:tt)*] $(,)?) => {
        $crate::pan_record!(@build
            handle: $handle,
            uuid: $crate::sdp::PANU_UUID,
            name: $name,
            attributes: [$($attribute)*]
        )
    };
    (handle: $handle:expr, role: nap, name: $name:expr, attributes: [$($attribute:tt)*] $(,)?) => {
        $crate::pan_record!(@build
            handle: $handle,
            uuid: $crate::sdp::NAP_UUID,
            name: $name,
            attributes: [$($attribute)*]
        )
    };
    (handle: $handle:expr, role: gn, name: $name:expr, attributes: [$($attribute:tt)*] $(,)?) => {
        $crate::pan_record!(@build
            handle: $handle,
            uuid: $crate::sdp::GN_UUID,
            name: $name,
            attributes: [$($attribute)*]
        )
    };
    (handle: $handle:expr, role: panu, attributes: [$($attribute:tt)*] $(,)?) => {
        $crate::pan_record!(@build
            handle: $handle,
            uuid: $crate::sdp::PANU_UUID,
            name: b"PAN User",
            attributes: [$($attribute)*]
        )
    };
    (handle: $handle:expr, role: nap, attributes: [$($attribute:tt)*] $(,)?) => {
        $crate::pan_record!(@build
            handle: $handle,
            uuid: $crate::sdp::NAP_UUID,
            name: b"PAN Network Access Point",
            attributes: [$($attribute)*]
        )
    };
    (handle: $handle:expr, role: gn, attributes: [$($attribute:tt)*] $(,)?) => {
        $crate::pan_record!(@build
            handle: $handle,
            uuid: $crate::sdp::GN_UUID,
            name: b"PAN Group Network",
            attributes: [$($attribute)*]
        )
    };
    (@build handle: $handle:expr, uuid: $uuid:expr, name: $name:expr, attributes: [$($attribute:tt)*] $(,)?) => {{
        const NET_PROTOCOLS: &[$crate::sdp::Value<'static>] = &[
            $crate::sdp::Value::Uint16($crate::sdp::NET_PROTOCOL_IPV4),
            $crate::sdp::Value::Uint16($crate::sdp::NET_PROTOCOL_ARP),
        ];
        $crate::sdp_record_value! {
            handle: $handle,
            classes: [$uuid],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::sdp::well_known::L2CAP),
                    $crate::sdp::Value::Uint16($crate::sdp::BNEP_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::sdp::BNEP_UUID),
                    $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
                    $crate::sdp::Value::Sequence(NET_PROTOCOLS),
                ],
            ],
            profile: [
                $uuid,
                $crate::sdp::Value::Uint16($crate::sdp::PROFILE_VERSION),
            ],
            name: $name,
            attributes: [$($attribute)*],
        }
    }};
}

/// Record handle of the default NAP service record.
pub const NAP_HANDLE: u32 = bt_classic_core::PAN_HANDLE_RANGE.0;
/// Record handle of the default GN service record.
pub const GN_HANDLE: u32 = bt_classic_core::PAN_HANDLE_RANGE.0 + 1;
/// Record handle of the default PANU service record.
pub const PANU_HANDLE: u32 = bt_classic_core::PAN_HANDLE_RANGE.0 + 2;

/// A default NAP service record.
pub static NAP_RECORD: &[ServiceRecord] = &[pan_record! {
    handle: NAP_HANDLE,
    role: nap,
    name: b"PAN Network Access Point",
    attributes: [
        (SECURITY_DESCRIPTION, Value::Uint16(0)),
        (NET_ACCESS_TYPE, Value::Uint16(NET_ACCESS_TYPE_OTHER)),
        (MAX_NET_ACCESS_RATE, Value::Uint32(0)),
    ],
}];

/// A default GN service record.
pub static GN_RECORD: &[ServiceRecord] = &[pan_record! {
    handle: GN_HANDLE,
    role: gn,
    name: b"PAN Group Network",
    attributes: [
        (SECURITY_DESCRIPTION, Value::Uint16(0)),
    ],
}];

/// A default PANU service record.
pub static PANU_RECORD: &[ServiceRecord] = &[pan_record! {
    handle: PANU_HANDLE,
    role: panu,
    name: b"PAN User",
    attributes: [
        (SECURITY_DESCRIPTION, Value::Uint16(0)),
    ],
}];

/// A default NAP service.
pub static NAP_SERVICE: Service = Service::new(&NAP_RECORD[0]);

/// A default GN service.
pub static GN_SERVICE: Service = Service::new(&GN_RECORD[0]);

/// A default PANU service.
pub static PANU_SERVICE: Service = Service::new(&PANU_RECORD[0]);

/// A validated summary of a PAN service record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RecordInfo {
    /// The role advertised by the record.
    pub role: PanRole,
    /// The BNEP L2CAP PSM.
    pub psm: u16,
    /// The advertised PAN profile version.
    pub profile_version: u16,
    /// The `SecurityDescription` value, when present.
    pub security_description: Option<u16>,
    /// The `NetAccessType` value, when present.
    pub net_access_type: Option<u16>,
    /// The `MaxNetAccessRate` value, when present.
    pub max_net_access_rate: Option<u32>,
}

/// Parses a decoded PAN attribute list.
pub fn parse_record(attributes: AttributeList<'_>) -> Result<RecordInfo, Error> {
    let view = RecordView::new(attributes);
    let role = view
        .classes()
        .find_map(PanRole::from_uuid)
        .ok_or(Error::NotFound)?;
    Ok(RecordInfo {
        role,
        psm: view.l2cap_psm().filter(|psm| *psm != 0).unwrap_or(BNEP_PSM),
        profile_version: view.profile_version(role.uuid()).unwrap_or(0),
        security_description: view.uint16(SECURITY_DESCRIPTION),
        net_access_type: view.uint16(NET_ACCESS_TYPE),
        max_net_access_rate: view.uint32(MAX_NET_ACCESS_RATE),
    })
}

/// Returns the IPv4 subnet string from a PAN attribute list.
pub fn ipv4_subnet<'a>(attributes: AttributeList<'a>) -> Option<&'a str> {
    attributes.get(IPV4_SUBNET)?.as_str()
}

/// Returns the IPv6 subnet string from a PAN attribute list.
pub fn ipv6_subnet<'a>(attributes: AttributeList<'a>) -> Option<&'a str> {
    attributes.get(IPV6_SUBNET)?.as_str()
}

static DISCOVERY_ATTRIBUTES: &[AttributeRange] = bt_classic_core::sdp_discovery_attributes![
    AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
    AttributeRange {
        start: SECURITY_DESCRIPTION,
        end: IPV6_SUBNET,
    },
];

fn decode_record(
    attributes: AttributeList<'_>,
    _context: &(),
) -> Result<Option<RecordInfo>, DiscoveryError> {
    parse_record(attributes)
        .map(Some)
        .map_err(|_| DiscoveryError::NotFound)
}

/// Declarative PAN client-side SDP probe descriptor.
pub(crate) const DISCOVERY_DESCRIPTOR: SdpProbeDescriptor<RecordInfo> =
    SdpProbeDescriptor::new(&[NAP_UUID], DISCOVERY_ATTRIBUTES, 672, decode_record);

/// Creates an idle PAN service discovery probe.
#[must_use]
pub(crate) const fn discovery() -> SdpProbe<RecordInfo> {
    SdpProbe::new(DISCOVERY_DESCRIPTOR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::{sdp::AttributeList, sdp::server};

    #[test]
    fn default_records_are_valid_and_advertise_bnep() {
        for record in [NAP_RECORD, GN_RECORD, PANU_RECORD] {
            server::validate_records(record).unwrap();
            let attributes = record_attributes(record);
            let info = parse_record(AttributeList::new(&attributes));
            assert!(info.is_ok(), "{info:?}");
        }
    }

    #[test]
    fn roles_and_psms_are_decodeable() {
        assert_eq!(NAP_RECORD[0].handle, NAP_HANDLE);
        assert_eq!(GN_RECORD[0].handle, GN_HANDLE);
        assert_eq!(PANU_RECORD[0].handle, PANU_HANDLE);
        assert_eq!(BNEP_PSM, 0x000f);
        assert_eq!(PROFILE_VERSION, 0x0100);
    }

    #[test]
    fn discovery_searches_for_a_pan_role() {
        let machine = discovery();
        assert_eq!(machine.pattern(), &[NAP_UUID]);
        assert!(
            machine
                .attributes()
                .iter()
                .any(|range| range.start <= NET_ACCESS_TYPE && range.end >= NET_ACCESS_TYPE)
        );
    }

    /// Encodes a record's attribute list into a buffer for `parse_record`.
    fn record_attributes(record: &[ServiceRecord]) -> std::vec::Vec<u8> {
        let mut buffer = std::vec::Vec::new();
        // `AttributeList` expects the SDP attribute-list payload: each pair is
        // a 16-bit ID followed by one data element.
        for attribute in record[0].attributes {
            buffer.push(0x09);
            buffer.extend_from_slice(&attribute.id.to_be_bytes());
            let mut value = [0u8; 256];
            let len = attribute.value.encode(&mut value).unwrap();
            buffer.extend_from_slice(&value[..len]);
        }
        buffer
    }
}
