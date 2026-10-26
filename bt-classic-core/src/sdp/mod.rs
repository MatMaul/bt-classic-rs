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
//! [`crate::StackConfig::sdp`] contains a database. Client requests are issued
//! through the `Stack::sdp_*` methods.
//!
//! # Composing a multi-profile database
//!
//! Each profile crate exports its own static records. Stable Rust cannot build a
//! `static` slice by concatenating slices from separate crates, so the
//! `sdp_records!` macro materializes the combined array in one place:
//!
//! ```
//! use bt_classic_core::{ServiceRecord, SdpConfig, StackConfig, sdp_records};
//!
//! static RECORD_A: ServiceRecord = ServiceRecord::new(0x0002_0001, &[]);
//! static RECORD_B: ServiceRecord = ServiceRecord::new(0x0003_0001, &[]);
//! static DATABASE: &[ServiceRecord] = sdp_records![RECORD_A, RECORD_B];
//!
//! let config = StackConfig {
//!     sdp: SdpConfig {
//!         server: Some(DATABASE),
//!         ..SdpConfig::default()
//!     },
//!     ..StackConfig::default()
//! };
//! # let _ = config;
//! ```
//!
//! The database is validated when the stack is created: handles must be unique
//! and attributes must be strictly ordered by ID.
//!
//! # Record-handle ranges
//!
//! Profile crates allocate handles from disjoint 16-bit ranges so a device can
//! serve several profiles from one database without coordination:
//!
//! | Range | Owner |
//! | --- | --- |
//! | `0x0000_0000..=0x0000_ffff` | Application or core records |
//! | [`A2DP_HANDLE_RANGE`] | A2DP Audio Source/Sink |
//! | [`HSP_HANDLE_RANGE`] | HSP Headset/Audio Gateway |
//! | [`HFP_HANDLE_RANGE`] | HFP Hands-Free/Audio Gateway |
//! | [`AVRCP_HANDLE_RANGE`] | AVRCP Target/Controller |
//! | [`OBEX_HANDLE_RANGE`] | OBEX, BIP, and AVRCP cover art |
//! | [`RFCOMM_HANDLE_RANGE`] | RFCOMM-based serial profiles |
//! | [`HID_HANDLE_RANGE`] | HID host/device |
//! | `0x0009_0000..=0xffff_ffff` | Future profiles and applications |
//!
//! The low 16 bits are reserved for records within a profile. Keep a profile's
//! records inside its own range even when only one profile is compiled in, so
//! composing databases later cannot introduce duplicate handles.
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

pub mod attributes;
mod client;
pub mod discovery;
pub mod element;
pub mod error;
pub mod pdu;
pub mod server;
mod state;
pub mod uuid;

use crate::l2cap::ChannelId;

pub use attributes::{l2cap_psm, profile_version, protocol_psm, service_class_ids, uint_attribute};
pub use discovery::{Discovery, DiscoveryAction, DiscoveryError};
pub use element::{Element, ElementIter, ElementType, MAX_ELEMENT_DEPTH, MAX_ELEMENTS, Value};
pub use error::SdpError;
pub use pdu::{
    AttributeIter, AttributeList, AttributeLists, AttributeListsIter, AttributeRange,
    AttributeRangeIter, ErrorResponse, HEADER_LEN, MAX_ATTRIBUTE_RANGES, MAX_CONTINUATION_STATE,
    MAX_SERVICE_UUIDS, PDU_ERROR_RESPONSE, PDU_SERVICE_ATTRIBUTE_REQUEST,
    PDU_SERVICE_ATTRIBUTE_RESPONSE, PDU_SERVICE_SEARCH_ATTRIBUTE_REQUEST,
    PDU_SERVICE_SEARCH_ATTRIBUTE_RESPONSE, PDU_SERVICE_SEARCH_REQUEST, PDU_SERVICE_SEARCH_RESPONSE,
    PduHeader, Request, Response, ServiceAttributeRequest, ServiceAttributeResponse,
    ServiceSearchAttributeRequest, ServiceSearchAttributeResponse, ServiceSearchRequest,
    ServiceSearchResponse, UuidIter, UuidList,
};
pub use server::{
    ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, Attribute, BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
    BROWSE_GROUP_LIST, CLIENT_EXECUTABLE_URL, DOCUMENTATION_URL, ICON_URL,
    LANGUAGE_BASE_ATTRIBUTE_ID_LIST, PROTOCOL_DESCRIPTOR_LIST, SDP_PSM, SERVICE_AVAILABILITY,
    SERVICE_CLASS_ID_LIST, SERVICE_ID, SERVICE_INFO_TIME_TO_LIVE, SERVICE_RECORD_HANDLE,
    SERVICE_RECORD_STATE, ServiceRecord,
};
pub use state::SdpConfig;
pub use uuid::{BLUETOOTH_BASE_UUID, Uuid, well_known};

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

/// Builds a `&'static [ServiceRecord]` database from records supplied by
/// multiple profile crates.
///
/// The expansion is a constant expression, so it can initialize a `static` or
/// be passed directly to [`SdpConfig::server`]:
///
/// ```
/// use bt_classic_core::{ServiceRecord, sdp_records};
///
/// static A: ServiceRecord = ServiceRecord::new(0x0002_0001, &[]);
/// static B: ServiceRecord = ServiceRecord::new(0x0003_0001, &[]);
/// static DATABASE: &[ServiceRecord] = sdp_records![A, B];
/// # let _ = DATABASE;
/// ```
#[macro_export]
macro_rules! sdp_records {
    ($($record:expr),* $(,)?) => {
        const { &[$($record),*] as &'static [$crate::sdp::ServiceRecord] }
    };
}

pub(crate) use client::{ClientEvent, SDP_EFFECTS};
pub(crate) use state::SdpState;
