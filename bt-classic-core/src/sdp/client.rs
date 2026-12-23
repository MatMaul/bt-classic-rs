//! SDP client transaction types.

use bt_core::collections::Vec;

use bt_core::addr::ConnHandle;

use crate::OwnerId;

use super::error::SdpError;
use super::{pdu::MAX_CONTINUATION_STATE, pdu::MAX_SERVICE_UUIDS};
use bt_core::Uuid;

/// Maximum number of immediate client effects returned by one ingress call.
///
/// Parsed records are not buffered here: they are pulled lazily from the
/// retained response, so this only bounds error/raw events produced inline.
pub(crate) const SDP_EFFECTS: usize = 16;

/// The kind of client request in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestKind {
    Search,
    Attribute,
    SearchAttributes,
}

/// Client request context retained for continuation.
#[derive(Clone)]
pub(crate) struct RequestContext<const L2CAP_MTU: usize> {
    pub kind: RequestKind,
    pub pattern: Vec<Uuid, MAX_SERVICE_UUIDS>,
    /// Encoded `AttributeIDList` sequence, replayed verbatim on continuation
    /// requests instead of materializing the individual ranges.
    pub attributes: Vec<u8, L2CAP_MTU>,
    pub record_handle: u32,
    pub max_records: u16,
    pub max_bytes: u16,
    pub continuation: Vec<u8, MAX_CONTINUATION_STATE>,
}

/// An event produced by the SDP client state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientEvent {
    ServiceRecord {
        handle: ConnHandle,
        owner: OwnerId,
        record_handle: u32,
        offset: usize,
        len: usize,
    },
    Complete {
        handle: ConnHandle,
        owner: OwnerId,
        total_records: u16,
    },
    More {
        handle: ConnHandle,
        owner: OwnerId,
    },
    Error {
        handle: ConnHandle,
        owner: OwnerId,
        error: SdpError,
    },
    Raw {
        handle: ConnHandle,
        owner: OwnerId,
        offset: usize,
        len: usize,
    },
}
