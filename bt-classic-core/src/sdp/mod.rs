//! Service Discovery Protocol (SDP).
//!
//! This module implements:
//!
//! - zero-copy data-element encoding and decoding with depth and count limits,
//! - compact 16/32-bit UUIDs with expansion to the 128-bit Bluetooth base UUID,
//! - the SDP PDU codec for all request/response pairs and error responses,
//! - a bounded static service-record server on L2CAP PSM `0x0001`, and
//! - an app-driven client transaction state machine with continuation.
//!
//! The stack integrates the server automatically when
//! [`crate::HostConfig::sdp`] carries a non-empty [`ServiceSet`]. Client
//! requests are issued through the `Host::sdp_*` methods.
//!
//! # Composing a multi-profile database
//!
//! A [`Service`] wraps the record advertised to peers and exposes the local
//! L2CAP PSMs and RFCOMM channels encoded in that record. The same
//! [`ServiceSet`] can therefore drive the SDP database and the stack's bearer
//! registration. Each profile crate exports `*_SERVICE` values, and
//! [`crate::sdp_services!`] materializes the combined set in one place:
//!
//! ```
//! use bt_classic_core::{
//!     HostConfig, SdpConfig, Service, ServiceRecord, sdp_services,
//! };
//! use bt_core::well_known;
//! use bt_classic_core::{sdp::Attribute, sdp::SERVICE_CLASS_ID_LIST, sdp::Value};
//!
//! static CLASSES: &[Value<'static>] = &[Value::Uuid(well_known::SERIAL_PORT)];
//! static ATTRIBUTES: &[Attribute] = &[Attribute::new(
//!     SERVICE_CLASS_ID_LIST,
//!     Value::Sequence(CLASSES),
//! )];
//! static RECORD: ServiceRecord = ServiceRecord::new(0x000b_0001, ATTRIBUTES);
//! static SERVICE: Service = Service::new(&RECORD);
//! static DATABASE: bt_classic_core::ServiceSet = sdp_services![SERVICE];
//!
//! let config = HostConfig {
//!     sdp: SdpConfig {
//!         services: DATABASE,
//!         ..SdpConfig::default()
//!     },
//!     ..HostConfig::default()
//! };
//! # let _ = config;
//! ```
//!
//! [`crate::sdp_services_from_records!`] wraps record expressions for callers that do
//! not need the explicit [`Service`] values.
//!
//! The registry is validated when the stack is created: handles must be unique,
//! attributes must be strictly ordered by ID, and every record must carry a
//! non-empty `ServiceClassIDList` of UUIDs. A missing `ServiceRecordHandle`
//! attribute is synthesized from the record handle when the record is served.
//!
//! # Record-handle ranges
//!
//! Profile crates allocate handles from disjoint ranges so a device can serve
//! several profiles from one database without coordination:
//!
//! | Range | Owner |
//! | --- | --- |
//! | `0x0000_0000..=0x0000_ffff` | Reserved; `0x0000_0000` is the SDP Server service record |
//! | [`A2DP_HANDLE_RANGE`] | A2DP Audio Source/Sink |
//! | [`HSP_HANDLE_RANGE`] | HSP Headset/Audio Gateway |
//! | [`HFP_HANDLE_RANGE`] | HFP Hands-Free/Audio Gateway |
//! | [`AVRCP_HANDLE_RANGE`] | AVRCP Target/Controller |
//! | [`OBEX_HANDLE_RANGE`] | OBEX, BIP, and AVRCP cover art |
//! | [`RFCOMM_HANDLE_RANGE`] | RFCOMM-based serial profiles |
//! | [`HID_HANDLE_RANGE`] | HID host/device |
//! | [`PBAP_HANDLE_RANGE`] | Phonebook Access client/server |
//! | [`MAP_HANDLE_RANGE`] | Message Access client/server and notification |
//! | [`PAN_HANDLE_RANGE`] | Personal Area Networking (NAP/GN/PANU) |
//! | `0x000b_0000..=0xffff_ffff` | Future profiles and applications |
//!
//! The specification reserves handles below `0x0001_0000` for the SDP Server
//! service record and future use; profiles and applications assign handles
//! `0x0001_0000` and above. Applications outside a profile use `0x000b_0000`
//! and above. Keep a profile's records inside its own range even when only one
//! profile is compiled in, so composing databases later cannot introduce
//! duplicate handles.
//!
//! # Class of Device and EIR recommendations
//!
//! Advertise the service UUIDs in both SDP and, when the controller supports
//! `Write Extended Inquiry Response`, a complete 16-bit EIR list. The Class of
//! Device examples below combine the major service bits, the major device class,
//! and the minor device class (the minor value is shifted left by two):
//!
//! | Device | Class of Device | EIR 16-bit service UUIDs |
//! | --- | --- | --- |
//! | A2DP sink (headphones) | `0x0020_0418` | `0x110B`, `0x110D` |
//! | A2DP source (portable player) | `0x0020_041C` | `0x110A`, `0x110D` |
//! | HSP/HFP headset | `0x0020_0404` | `0x1108`, `0x111E` |
//! | HFP hands-free unit | `0x0020_0408` | `0x1108`, `0x111E` |
//! | Phone / HFP audio gateway | `0x0040_020C` | `0x111F`, `0x110E` |
//! | A/V target (set-top, display) | `0x0024_0428` | `0x110E`, `0x110C` |
//! | AVRCP controller | `0x0024_041C` | `0x110E`, `0x110F` |
//! | BIP cover-art responder | same as the phone or A/V target | `0x111A`, `0x111B` |
//!
//! The values assume the Audio (`0x0020_0000`), Telephony (`0x0040_0000`), and
//! Rendering (`0x0004_0000`) major service bits. A device that combines roles
//! (for example a phone that is also an A2DP source) should OR the service bits
//! and pick the minor class that best describes its primary function. Use an
//! incomplete UUID list only when the complete list does not fit the 240-octet
//! EIR; keep SDP authoritative in all cases.

mod attributes;
mod client;
mod discovery;
mod element;
mod error;
pub mod pdu;
mod probe;
mod record;
pub mod server;
mod service;
mod state;

use crate::l2cap::ChannelId;

pub use attributes::{
    bool_attribute, l2cap_psm, profile_version, protocol_psm, protocol_rfcomm_channel,
    rfcomm_channel, service_class_ids, service_name, uint_attribute, uint16_attribute,
    uint32_attribute,
};
pub use discovery::{Discovery, DiscoveryAction, DiscoveryError};
pub use element::{Element, ElementIter, ElementType, MAX_ELEMENT_DEPTH, MAX_ELEMENTS, Value};
pub use error::{SdpError, SdpRecordError};
pub use pdu::{
    AttributeIter, AttributeList, AttributeLists, AttributeListsIter, AttributeRange,
    AttributeRangeIter, ErrorResponse, HEADER_LEN, MAX_CONTINUATION_STATE, MAX_SERVICE_UUIDS,
    PDU_ERROR_RESPONSE, PDU_SERVICE_ATTRIBUTE_REQUEST, PDU_SERVICE_ATTRIBUTE_RESPONSE,
    PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST, PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE,
    PDU_SERVICE_SEARCH_REQUEST, PDU_SERVICE_SEARCH_RESPONSE, PduHeader, Request, Response,
    ServiceAttributeRequest, ServiceAttributeResponse, ServiceSearchAttributeRequest,
    ServiceSearchAttributeResponse, ServiceSearchRequest, ServiceSearchResponse, UuidIter,
    UuidList, normalize_attribute_ranges,
};
pub use probe::{SdpProbe, SdpProbeDecoder, SdpProbeDescriptor, SdpProbeOutcome};
pub use record::RecordView;
pub use server::{
    ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, APPLICATION_RECORD_HANDLE_MIN, Attribute,
    BLUETOOTH_PROFILE_DESCRIPTOR_LIST, BROWSE_GROUP_LIST, CLIENT_EXECUTABLE_URL, DOCUMENTATION_URL,
    ENCODING_UTF8, GOEP_L2CAP_PSM, ICON_URL, LANGUAGE_BASE_ATTRIBUTE_ID_LIST, LANGUAGE_ENGLISH,
    PROTOCOL_DESCRIPTOR_LIST, PROVIDER_NAME, RFCOMM_PSM, SDP_PSM, SDP_SERVER_RECORD_HANDLE,
    SERVICE_AVAILABILITY, SERVICE_CLASS_ID_LIST, SERVICE_ID, SERVICE_INFO_TIME_TO_LIVE,
    SERVICE_NAME, SERVICE_RECORD_HANDLE, SERVICE_RECORD_STATE, SUPPORTED_FEATURES, ServiceRecord,
    VERSION_NUMBER_LIST,
};
pub use service::{Service, ServiceSet};
pub(crate) use state::PreparedSdpRequest;
pub use state::SdpConfig;

/// The L2CAP PSM used by OBEX, including BIP and AVRCP cover art.
pub const OBEX_PSM: u16 = 0x1001;

/// Record-handle range owned by the A2DP profile.
pub const A2DP_HANDLE_RANGE: (u32, u32) = (0x0001_0000, 0x0001_00ff);
/// Record-handle range owned by the HSP profile.
pub const HSP_HANDLE_RANGE: (u32, u32) = (0x0002_0000, 0x0002_00ff);
/// Record-handle range owned by the HFP profile.
pub const HFP_HANDLE_RANGE: (u32, u32) = (0x0003_0000, 0x0003_00ff);
/// Record-handle range owned by the AVRCP profile.
pub const AVRCP_HANDLE_RANGE: (u32, u32) = (0x0004_0000, 0x0004_00ff);
/// Record-handle range owned by OBEX, BIP, and AVRCP cover art.
pub const OBEX_HANDLE_RANGE: (u32, u32) = (0x0005_0000, 0x0005_00ff);
/// Record-handle range owned by RFCOMM-based serial profiles.
pub const RFCOMM_HANDLE_RANGE: (u32, u32) = (0x0006_0000, 0x0006_00ff);
/// Record-handle range owned by the HID profile.
pub const HID_HANDLE_RANGE: (u32, u32) = (0x0007_0000, 0x0007_00ff);
/// Record-handle range owned by the Phonebook Access Profile.
pub const PBAP_HANDLE_RANGE: (u32, u32) = (0x0008_0000, 0x0008_00ff);
/// Record-handle range owned by the Message Access Profile.
pub const MAP_HANDLE_RANGE: (u32, u32) = (0x0009_0000, 0x0009_00ff);
/// Record-handle range owned by the Personal Area Networking profile.
pub const PAN_HANDLE_RANGE: (u32, u32) = (0x000a_0000, 0x000a_00ff);

/// Builds a [`ServiceSet`] from [`Service`] values supplied by multiple
/// profile crates.
///
/// Each argument is a `Service`, usually a profile's exported
/// `*_SERVICE` constant. A custom record is wrapped with [`Service::new`]. The
/// expansion is a constant expression, so it can initialize a `static` or be
/// passed directly to [`SdpConfig::services`]:
///
/// ```
/// use bt_classic_core::{Service, ServiceRecord, ServiceSet, sdp_services};
/// use bt_core::{well_known};
/// use bt_classic_core::{sdp::Attribute, sdp::SERVICE_CLASS_ID_LIST, sdp::Value};
///
/// static CLASSES: &[Value<'static>] = &[Value::Uuid(well_known::SERIAL_PORT)];
/// static ATTRIBUTES: &[Attribute] = &[Attribute::new(
///     SERVICE_CLASS_ID_LIST,
///     Value::Sequence(CLASSES),
/// )];
/// static RECORD: ServiceRecord = ServiceRecord::new(0x000b_0001, ATTRIBUTES);
/// static SERVICE: Service = Service::new(&RECORD);
/// static DATABASE: ServiceSet = sdp_services![SERVICE];
/// # let _ = DATABASE;
/// ```
#[macro_export]
macro_rules! sdp_services {
    ($($service:expr),* $(,)?) => {
        $crate::sdp::ServiceSet::new(
            const {
                &[$($service),*] as &'static [$crate::sdp::Service]
            },
        )
    };
}

/// Builds a [`ServiceSet`] from `ServiceRecord` expressions.
///
/// This is a convenience over [`crate::sdp_services`] for callers that already have
/// records rather than [`Service`] values: each record is wrapped in
/// [`Service::new`].
#[macro_export]
macro_rules! sdp_services_from_records {
    ($($record:expr),* $(,)?) => {
        $crate::sdp_services![$($crate::sdp::Service::new(&$record)),*]
    };
}

/// Builds the attribute ranges a client-side SDP discovery requests.
///
/// The expansion contains the ranges every profile needs —
/// `ServiceClassIDList`, `ProtocolDescriptorList`,
/// `BluetoothProfileDescriptorList`, `ServiceName`, and `SupportedFeatures` —
/// merged with any profile-specific ranges supplied by the caller and emitted
/// in ascending attribute-ID order. It yields a `&'static [AttributeRange]`, so
/// it can initialize a `static` or be passed directly to
/// [`sdp::Discovery::new`](crate::sdp::Discovery::new):
///
/// ```
/// use bt_classic_core::{sdp::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, sdp::AttributeRange, sdp::Discovery};
/// use bt_core::{Uuid};
/// use bt_classic_core::{sdp_discovery_attributes};
///
/// static ATTRIBUTES: &[AttributeRange] = sdp_discovery_attributes![
///     AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
/// ];
/// static DISCOVERY: Discovery<u16> = Discovery::new(Uuid::Uuid16(0x1101), ATTRIBUTES);
/// # let _ = (ATTRIBUTES, &DISCOVERY);
/// ```
#[macro_export]
macro_rules! sdp_discovery_attributes {
    ($($extra:expr),* $(,)?) => {
        const {
            &$crate::sdp::normalize_attribute_ranges([
                $crate::sdp::AttributeRange::single($crate::sdp::SERVICE_CLASS_ID_LIST),
                $crate::sdp::AttributeRange::single($crate::sdp::PROTOCOL_DESCRIPTOR_LIST),
                $crate::sdp::AttributeRange::single($crate::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST),
                $crate::sdp::AttributeRange::single($crate::sdp::SERVICE_NAME),
                $crate::sdp::AttributeRange::single($crate::sdp::SUPPORTED_FEATURES),
                $($extra),*
            ]) as &'static [$crate::sdp::AttributeRange]
        }
    };
}

/// Builds one service record as a `ServiceRecord` value.
///
/// This is the value form of `sdp_record!`, whose expansion is a
/// `&'static [ServiceRecord; 1]`. Use it when composing a database with
/// [`crate::sdp_services_from_records!`] or [`crate::sdp_services!`]:
///
/// ```
/// use bt_core::{Uuid, well_known};
/// use bt_classic_core::{
///     Service, ServiceRecord, sdp_record_value, sdp_services, sdp_services_from_records,
/// };
/// use bt_classic_core::sdp::Value;
///
/// static RECORD: ServiceRecord = sdp_record_value! {
///     handle: 0x0006_0001,
///     classes: [Uuid::Uuid16(0x1101)],
///     protocols: [
///         [Value::Uuid(well_known::L2CAP), Value::Uint16(0x0003)],
///         [Value::Uuid(well_known::RFCOMM), Value::Uint(1)],
///     ],
///     profile: [Uuid::Uuid16(0x1101), Value::Uint16(0x0102)],
///     name: b"Serial Port",
///     attributes: [],
/// };
/// static SERVICES: bt_classic_core::ServiceSet =
///     sdp_services_from_records![RECORD];
/// static EXPLICIT: Service = Service::new(&RECORD);
/// # let _ = (SERVICES, EXPLICIT);
/// ```
#[macro_export]
macro_rules! sdp_record_value {
    ($($tt:tt)*) => {{
        const __SD_RECORDS: &[$crate::sdp::ServiceRecord; 1] = $crate::sdp_record! { $($tt)* };
        __SD_RECORDS[0]
    }};
}

/// Builds one service record from the attribute set profiles share.
///
/// The macro emits the record handle, `ServiceClassIDList`,
/// `ProtocolDescriptorList` (omitted when `protocols` is empty), public `BrowseGroupList`,
/// `LanguageBaseAttributeIDList` (English, UTF-8, base `0x0100`),
/// `BluetoothProfileDescriptorList`, and `ServiceName` in the order SDP
/// requires. `protocols` contains one array expression per protocol
/// descriptor; `additional` optionally adds protocol descriptor lists after
/// the profile descriptor list. `attributes` holds profile-specific
/// `(id, value)` pairs and is appended after `ServiceName`, in the order given.
///
/// The macro expands to a `&'static [ServiceRecord; 1]`, so it can initialize a
/// `static` directly. Attribute IDs in `attributes` must stay strictly
/// ascending and above `ServiceName` (`0x0100`); the macro validates the
/// resulting record at compile time, so an out-of-order list fails to build.
///
/// ```
/// use bt_core::{Uuid};
/// use bt_classic_core::{ServiceRecord, sdp_record};
/// use bt_core::{well_known};
/// use bt_classic_core::{sdp::Value};
///
/// static RECORD: &[ServiceRecord; 1] = sdp_record! {
///     handle: 0x0006_0001,
///     classes: [Uuid::Uuid16(0x1101)],
///     protocols: [
///         [Value::Uuid(well_known::L2CAP), Value::Uint16(0x0003)],
///         [Value::Uuid(well_known::RFCOMM), Value::Uint(1)],
///     ],
///     profile: [Uuid::Uuid16(0x1101), Value::Uint16(0x0102)],
///     name: b"Serial Port",
///     attributes: [],
/// };
/// # let _ = RECORD;
/// ```
#[macro_export]
macro_rules! sdp_record {
    (
        handle: $handle:expr,
        classes: [$($class:expr),* $(,)?],
        protocols: [$($protocol:expr),* $(,)?],
        profile: [$profile_uuid:expr, $profile_version:expr $(,)?],
        name: $name:expr,
        additional: [$([$($additional_protocol:expr),* $(,)?]),* $(,)?],
        attributes: [$(($attribute_id:expr, $attribute_value:expr $(,)?)),* $(,)?] $(,)?
    ) => {{
        $crate::__sdp_record_build! {
            handle: $handle,
            classes: [$($class),*],
            protocols: [$($protocol),*],
            profile: [$profile_uuid, $profile_version],
            name: $name,
            [
                const ADDITIONAL: &[$crate::sdp::Value<'static>] = &[
                    $(
                        $crate::sdp::Value::Sequence(&[
                            $($crate::sdp::Value::Sequence(&$additional_protocol)),*
                        ])
                    ),*
                ];
            ]
            [
                $crate::sdp::Attribute {
                    id: $crate::sdp::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST,
                    value: $crate::sdp::Value::Sequence(ADDITIONAL),
                },
            ]
            attributes: [$(($attribute_id, $attribute_value)),*],
        }
    }};
    (
        handle: $handle:expr,
        classes: [$($class:expr),* $(,)?],
        protocols: [$($protocol:expr),* $(,)?],
        profile: [$profile_uuid:expr, $profile_version:expr $(,)?],
        name: $name:expr,
        attributes: [$(($attribute_id:expr, $attribute_value:expr $(,)?)),* $(,)?] $(,)?
    ) => {{
        $crate::__sdp_record_build! {
            handle: $handle,
            classes: [$($class),*],
            protocols: [$($protocol),*],
            profile: [$profile_uuid, $profile_version],
            name: $name,
            []
            []
            attributes: [$(($attribute_id, $attribute_value)),*],
        }
    }};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __sdp_record_build {
    (
        handle: $handle:expr,
        classes: [$($class:expr),* $(,)?],
        protocols: [],
        profile: [$profile_uuid:expr, $profile_version:expr $(,)?],
        name: $name:expr,
        [$($additional_const:tt)*]
        [$($additional_attribute:tt)*]
        attributes: [$(($attribute_id:expr, $attribute_value:expr $(,)?)),* $(,)?] $(,)?
    ) => {{
        const CLASS_IDS: &[$crate::sdp::Value<'static>] = &[
            $($crate::sdp::Value::Uuid($class)),*
        ];
        const PROFILE: &[$crate::sdp::Value<'static>] = &[
            $crate::sdp::Value::Uuid($profile_uuid),
            $profile_version,
        ];
        const PROFILES: &[$crate::sdp::Value<'static>] = &[
            $crate::sdp::Value::Sequence(PROFILE),
        ];
        const BROWSE: &[$crate::sdp::Value<'static>] = &[
            $crate::sdp::Value::Uuid($crate::__private::well_known::PUBLIC_BROWSE_GROUP),
        ];
        const LANGUAGE_BASE: &[$crate::sdp::Value<'static>] = &[
            $crate::sdp::Value::Uint16($crate::sdp::LANGUAGE_ENGLISH),
            $crate::sdp::Value::Uint16($crate::sdp::ENCODING_UTF8),
            $crate::sdp::Value::Uint16($crate::sdp::SERVICE_NAME),
        ];
        $($additional_const)*
        const ATTRIBUTES: &[$crate::sdp::Attribute] = &[
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_RECORD_HANDLE,
                value: $crate::sdp::Value::Uint32(($handle) as u32),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_CLASS_ID_LIST,
                value: $crate::sdp::Value::Sequence(CLASS_IDS),
            },
            // No protocols: omit ProtocolDescriptorList entirely.
            $crate::sdp::Attribute {
                id: $crate::sdp::BROWSE_GROUP_LIST,
                value: $crate::sdp::Value::Sequence(BROWSE),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::LANGUAGE_BASE_ATTRIBUTE_ID_LIST,
                value: $crate::sdp::Value::Sequence(LANGUAGE_BASE),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(PROFILES),
            },
            $($additional_attribute)*
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_NAME,
                value: $crate::sdp::Value::Text($name),
            },
            $($crate::sdp::Attribute {
                id: $attribute_id,
                value: $attribute_value,
            }),*
        ];
        const RECORDS: &[$crate::sdp::ServiceRecord; 1] = &[
            $crate::sdp::ServiceRecord {
                handle: $handle,
                attributes: ATTRIBUTES,
            },
        ];
        const _: () = $crate::sdp::server::const_validate(&RECORDS[0]);
        RECORDS
    }};
    (
        handle: $handle:expr,
        classes: [$($class:expr),* $(,)?],
        protocols: [$($protocol:expr),+ $(,)?],
        profile: [$profile_uuid:expr, $profile_version:expr $(,)?],
        name: $name:expr,
        [$($additional_const:tt)*]
        [$($additional_attribute:tt)*]
        attributes: [$(($attribute_id:expr, $attribute_value:expr $(,)?)),* $(,)?] $(,)?
    ) => {{
        const CLASS_IDS: &[$crate::sdp::Value<'static>] = &[
            $($crate::sdp::Value::Uuid($class)),*
        ];
        const PROTOCOLS: &[$crate::sdp::Value<'static>] = &[
            $($crate::sdp::Value::Sequence(&$protocol)),+
        ];
        const PROFILE: &[$crate::sdp::Value<'static>] = &[
            $crate::sdp::Value::Uuid($profile_uuid),
            $profile_version,
        ];
        const PROFILES: &[$crate::sdp::Value<'static>] = &[
            $crate::sdp::Value::Sequence(PROFILE),
        ];
        const BROWSE: &[$crate::sdp::Value<'static>] = &[
            $crate::sdp::Value::Uuid($crate::__private::well_known::PUBLIC_BROWSE_GROUP),
        ];
        const LANGUAGE_BASE: &[$crate::sdp::Value<'static>] = &[
            $crate::sdp::Value::Uint16($crate::sdp::LANGUAGE_ENGLISH),
            $crate::sdp::Value::Uint16($crate::sdp::ENCODING_UTF8),
            $crate::sdp::Value::Uint16($crate::sdp::SERVICE_NAME),
        ];
        $($additional_const)*
        const ATTRIBUTES: &[$crate::sdp::Attribute] = &[
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_RECORD_HANDLE,
                value: $crate::sdp::Value::Uint32(($handle) as u32),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_CLASS_ID_LIST,
                value: $crate::sdp::Value::Sequence(CLASS_IDS),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::PROTOCOL_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(PROTOCOLS),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::BROWSE_GROUP_LIST,
                value: $crate::sdp::Value::Sequence(BROWSE),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::LANGUAGE_BASE_ATTRIBUTE_ID_LIST,
                value: $crate::sdp::Value::Sequence(LANGUAGE_BASE),
            },
            $crate::sdp::Attribute {
                id: $crate::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                value: $crate::sdp::Value::Sequence(PROFILES),
            },
            $($additional_attribute)*
            $crate::sdp::Attribute {
                id: $crate::sdp::SERVICE_NAME,
                value: $crate::sdp::Value::Text($name),
            },
            $($crate::sdp::Attribute {
                id: $attribute_id,
                value: $attribute_value,
            }),*
        ];
        const RECORDS: &[$crate::sdp::ServiceRecord; 1] = &[
            $crate::sdp::ServiceRecord {
                handle: $handle,
                attributes: ATTRIBUTES,
            },
        ];
        const _: () = $crate::sdp::server::const_validate(&RECORDS[0]);
        RECORDS
    }};
}

/// Builds an OBEX-profile service record for a selected bearer.
///
/// `bearer` selects how the OBEX transport is advertised:
///
/// - `bearer: l2cap(psm)` — `ProtocolDescriptorList` is L2CAP + OBEX and the
///   record carries a `GoepL2capPsm` attribute.
/// - `bearer: rfcomm(channel)` — `ProtocolDescriptorList` is L2CAP (RFCOMM PSM)
///   + RFCOMM (server channel) + OBEX.
/// - `bearer: dual(psm, channel)` — the primary list is L2CAP + OBEX, the
///   additional list is the RFCOMM path, and the record carries `GoepL2capPsm`.
/// - `bearer: none` — no protocol descriptor list (client-only records).
///
/// `handle`, `classes`, `profile`, `name`, `obex_version`, and the
/// profile-specific `attributes` are shared across bearers. Profile attributes
/// follow the `GoepL2capPsm` attribute and must be strictly ascending. The macro
/// expands to a [`ServiceRecord`] value.
#[macro_export]
macro_rules! sdp_obex_record {
    (
        handle: $handle:expr,
        classes: [$($class:expr),* $(,)?],
        profile: [$profile_uuid:expr, $profile_version:expr $(,)?],
        name: $name:expr,
        obex_version: $obex_version:expr,
        bearer: l2cap($psm:expr),
        attributes: [$(($attribute_id:expr, $attribute_value:expr $(,)?)),* $(,)?] $(,)?
    ) => {{
        $crate::sdp_record_value! {
            handle: $handle,
            classes: [$($class),*],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::__private::well_known::L2CAP),
                    $crate::sdp::Value::Uint16($psm),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::__private::well_known::OBEX),
                    $crate::sdp::Value::Uint16($obex_version),
                ],
            ],
            profile: [$profile_uuid, $profile_version],
            name: $name,
            attributes: [
                (
                    $crate::sdp::GOEP_L2CAP_PSM,
                    $crate::sdp::Value::Uint16($psm),
                ),
                $(($attribute_id, $attribute_value)),*
            ],
        }
    }};
    (
        handle: $handle:expr,
        classes: [$($class:expr),* $(,)?],
        profile: [$profile_uuid:expr, $profile_version:expr $(,)?],
        name: $name:expr,
        obex_version: $obex_version:expr,
        bearer: rfcomm($channel:expr),
        attributes: [$(($attribute_id:expr, $attribute_value:expr $(,)?)),* $(,)?] $(,)?
    ) => {{
        $crate::sdp_record_value! {
            handle: $handle,
            classes: [$($class),*],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::__private::well_known::L2CAP),
                    $crate::sdp::Value::Uint16($crate::sdp::RFCOMM_PSM),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::__private::well_known::RFCOMM),
                    $crate::sdp::Value::Uint(($channel) as u64),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::__private::well_known::OBEX),
                    $crate::sdp::Value::Uint16($obex_version),
                ],
            ],
            profile: [$profile_uuid, $profile_version],
            name: $name,
            attributes: [
                $(($attribute_id, $attribute_value)),*
            ],
        }
    }};
    (
        handle: $handle:expr,
        classes: [$($class:expr),* $(,)?],
        profile: [$profile_uuid:expr, $profile_version:expr $(,)?],
        name: $name:expr,
        obex_version: $obex_version:expr,
        bearer: dual($psm:expr, $channel:expr),
        attributes: [$(($attribute_id:expr, $attribute_value:expr $(,)?)),* $(,)?] $(,)?
    ) => {{
        $crate::sdp_record_value! {
            handle: $handle,
            classes: [$($class),*],
            protocols: [
                [
                    $crate::sdp::Value::Uuid($crate::__private::well_known::L2CAP),
                    $crate::sdp::Value::Uint16($psm),
                ],
                [
                    $crate::sdp::Value::Uuid($crate::__private::well_known::OBEX),
                    $crate::sdp::Value::Uint16($obex_version),
                ],
            ],
            profile: [$profile_uuid, $profile_version],
            name: $name,
            additional: [
                [
                    [
                        $crate::sdp::Value::Uuid($crate::__private::well_known::L2CAP),
                        $crate::sdp::Value::Uint16($crate::sdp::RFCOMM_PSM),
                    ],
                    [
                        $crate::sdp::Value::Uuid($crate::__private::well_known::RFCOMM),
                        $crate::sdp::Value::Uint(($channel) as u64),
                    ],
                    [
                        $crate::sdp::Value::Uuid($crate::__private::well_known::OBEX),
                        $crate::sdp::Value::Uint16($obex_version),
                    ],
                ],
            ],
            attributes: [
                (
                    $crate::sdp::GOEP_L2CAP_PSM,
                    $crate::sdp::Value::Uint16($psm),
                ),
                $(($attribute_id, $attribute_value)),*
            ],
        }
    }};
    (
        handle: $handle:expr,
        classes: [$($class:expr),* $(,)?],
        profile: [$profile_uuid:expr, $profile_version:expr $(,)?],
        name: $name:expr,
        obex_version: $_obex_version:expr,
        bearer: none,
        attributes: [$(($attribute_id:expr, $attribute_value:expr $(,)?)),* $(,)?] $(,)?
    ) => {{
        $crate::sdp_record_value! {
            handle: $handle,
            classes: [$($class),*],
            protocols: [],
            profile: [$profile_uuid, $profile_version],
            name: $name,
            attributes: [
                $(($attribute_id, $attribute_value)),*
            ],
        }
    }};
}

pub(crate) use client::{ClientEvent, SDP_EFFECTS};
pub(crate) use state::SdpState;

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::{Uuid, well_known};

    static SIMPLE: &[ServiceRecord; 1] = sdp_record! {
        handle: 0x0006_0001,
        classes: [Uuid::Uuid16(0x1101)],
        protocols: [
            [Value::Uuid(well_known::L2CAP), Value::Uint16(0x0003)],
            [Value::Uuid(well_known::RFCOMM), Value::Uint(7)],
        ],
        profile: [Uuid::Uuid16(0x1101), Value::Uint16(0x0102)],
        name: b"Serial Port",
        attributes: [(0x0311, Value::Uint16(0x00a3))],
    };

    static NO_BEARER: ServiceRecord = sdp_record_value! {
        handle: 0x0005_0001,
        classes: [Uuid::Uuid16(0x1126)],
        protocols: [],
        profile: [Uuid::Uuid16(0x1126), Value::Uint16(0x0100)],
        name: b"Client Only",
        attributes: [],
    };

    static WITH_ADDITIONAL: &[ServiceRecord; 1] = sdp_record! {
        handle: 0x0004_0001,
        classes: [Uuid::Uuid16(0x110e)],
        protocols: [
            [Value::Uuid(well_known::L2CAP), Value::Uint16(0x0017)],
            [Value::Uuid(well_known::AVCTP), Value::Uint16(0x0103)],
        ],
        profile: [Uuid::Uuid16(0x110e), Value::Uint16(0x0105)],
        name: b"AVRCP",
        additional: [
            [
                [Value::Uuid(well_known::L2CAP), Value::Uint16(0x001b)],
                [Value::Uuid(well_known::AVCTP), Value::Uint16(0x0103)],
            ],
            [
                [Value::Uuid(well_known::L2CAP), Value::Uint16(0x1001)],
                [Value::Uuid(well_known::OBEX)],
            ],
        ],
        attributes: [(0x0311, Value::Uint16(0x0051))],
    };

    #[test]
    fn empty_protocol_list_omits_protocol_descriptor_list() {
        server::validate_records(std::slice::from_ref(&NO_BEARER)).unwrap();
        assert!(
            NO_BEARER.attribute(PROTOCOL_DESCRIPTOR_LIST).is_none(),
            "bearer: none must not advertise an empty protocol list"
        );
    }

    #[test]
    fn record_macro_emits_the_shared_attribute_set() {
        server::validate_records(SIMPLE).unwrap();
        let record = &SIMPLE[0];
        assert_eq!(record.handle, 0x0006_0001);
        let ids: std::vec::Vec<u16> = record
            .attributes
            .iter()
            .map(|attribute| attribute.id)
            .collect();
        assert_eq!(
            ids,
            [
                SERVICE_RECORD_HANDLE,
                SERVICE_CLASS_ID_LIST,
                PROTOCOL_DESCRIPTOR_LIST,
                BROWSE_GROUP_LIST,
                LANGUAGE_BASE_ATTRIBUTE_ID_LIST,
                BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
                SERVICE_NAME,
                0x0311,
            ]
        );
        assert_eq!(
            record.attribute(SERVICE_RECORD_HANDLE).unwrap().value,
            Value::Uint32(0x0006_0001),
            "ServiceRecordHandle must be a 32-bit integer element"
        );
        assert_eq!(
            record
                .attribute(LANGUAGE_BASE_ATTRIBUTE_ID_LIST)
                .unwrap()
                .value,
            Value::Sequence(&[
                Value::Uint16(LANGUAGE_ENGLISH),
                Value::Uint16(ENCODING_UTF8),
                Value::Uint16(SERVICE_NAME),
            ])
        );
        assert!(
            record
                .attribute(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST)
                .is_none()
        );
    }

    #[test]
    fn discovery_attributes_are_ascending_regardless_of_caller_order() {
        static ATTRIBUTES: &[AttributeRange] = sdp_discovery_attributes![
            AttributeRange::single(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST),
            AttributeRange::range(0x0200, 0x020e).unwrap(),
            AttributeRange::single(0x0317),
        ];
        let starts: std::vec::Vec<u16> = ATTRIBUTES.iter().map(|range| range.start).collect();
        assert_eq!(
            starts,
            [
                0x0001, 0x0004, 0x0009, 0x000d, 0x0100, 0x0200, 0x0311, 0x0317
            ]
        );
    }

    #[test]
    fn additional_lists_keep_position_and_single_element_descriptors() {
        server::validate_records(WITH_ADDITIONAL).unwrap();
        let record = &WITH_ADDITIONAL[0];
        let Some(Value::Sequence(lists)) = record
            .attribute(ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST)
            .map(|attribute| attribute.value)
        else {
            panic!("missing additional protocol descriptor list");
        };
        assert_eq!(lists.len(), 2);

        let Some(Value::Sequence(cover_art)) = lists.get(1) else {
            panic!("missing cover-art protocol list");
        };
        assert_eq!(cover_art.len(), 2);
        assert!(matches!(
            cover_art.get(1),
            Some(Value::Sequence(fields)) if fields.len() == 1
        ));
    }
}
