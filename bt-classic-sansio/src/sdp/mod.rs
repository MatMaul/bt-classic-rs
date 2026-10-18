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

mod client;
pub mod element;
pub mod error;
pub mod pdu;
pub mod server;
mod state;
pub mod uuid;

use crate::l2cap::ChannelId;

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

pub(crate) use client::{ClientEvent, SDP_EFFECTS};
pub(crate) use state::SdpState;
