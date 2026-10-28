//! AVRCP action application, event mapping, and owned event snapshots.

use bt_classic_avrcp::{
    AvrcpEvent, AvrcpInput, AvrcpStatus, CoverArtKind, CoverArtResponseCode, ImageHandle,
    NotificationEvent, PassthroughOperation, PlayStatus,
};
use bt_classic_core::{AttributeList, DefaultStack, Instant, L2capAction};

use crate::support::{l2cap, pending::PendingL2cap, record::CoreRecord};

/// An owned snapshot of an [`AvrcpEvent`].
///
/// The simulated and live harnesses both record events before forwarding them,
/// and payload events borrow the facade's storage, so they share this form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    Connected,
    BrowsingConnected,
    BrowsingDisconnected,
    Passthrough {
        operation: PassthroughOperation,
        pressed: bool,
    },
    Notification(NotificationEvent),
    Volume(u8),
    Metadata(Vec<u8>),
    PlayStatus(PlayStatus),
    Capabilities {
        capability: u8,
        data: Vec<u8>,
    },
    UnitInfo {
        unit_type: u8,
        company_id: u32,
    },
    SubunitInfo {
        page: u8,
    },
    BrowsingResponse {
        pdu: u8,
        status: AvrcpStatus,
        uid_counter: u16,
        item_count: u32,
    },
    CoverArtConnected,
    CoverArtRequest {
        kind: Option<CoverArtKind>,
        image_handle: Option<ImageHandle>,
        srm: bool,
    },
    CoverArtContinue(CoverArtKind),
    CoverArtData {
        kind: CoverArtKind,
        data: Vec<u8>,
        end: bool,
    },
    CoverArtComplete {
        kind: Option<CoverArtKind>,
        response: CoverArtResponseCode,
    },
    CoverArtResponse {
        kind: Option<CoverArtKind>,
        response: CoverArtResponseCode,
        length: Option<u32>,
    },
    CoverArtDisconnected,
    Disconnected,
    Error(bt_classic_avrcp::Error),
}

/// Copies one AVRCP event into an owned snapshot.
pub fn seen(event: AvrcpEvent<'_>) -> Seen {
    match event {
        AvrcpEvent::Connected { .. } => Seen::Connected,
        AvrcpEvent::BrowsingConnected { .. } => Seen::BrowsingConnected,
        AvrcpEvent::BrowsingDisconnected { .. } => Seen::BrowsingDisconnected,
        AvrcpEvent::Passthrough {
            operation, pressed, ..
        } => Seen::Passthrough { operation, pressed },
        AvrcpEvent::Notification { event, .. } => Seen::Notification(event),
        AvrcpEvent::Volume { absolute, .. } => Seen::Volume(absolute),
        AvrcpEvent::Metadata { attributes, .. } => Seen::Metadata(attributes.to_vec()),
        AvrcpEvent::PlayStatus { status, .. } => Seen::PlayStatus(status),
        AvrcpEvent::Capabilities {
            capability,
            data,
            len,
            ..
        } => Seen::Capabilities {
            capability,
            data: data[..usize::from(len)].to_vec(),
        },
        AvrcpEvent::UnitInfo {
            unit_type,
            company_id,
            ..
        } => Seen::UnitInfo {
            unit_type,
            company_id,
        },
        AvrcpEvent::SubunitInfo { page, .. } => Seen::SubunitInfo { page },
        AvrcpEvent::BrowsingResponse {
            pdu,
            status,
            uid_counter,
            item_count,
            ..
        } => Seen::BrowsingResponse {
            pdu,
            status,
            uid_counter,
            item_count,
        },
        AvrcpEvent::CoverArtConnected { .. } => Seen::CoverArtConnected,
        AvrcpEvent::CoverArtRequest {
            kind,
            image_handle,
            srm,
            ..
        } => Seen::CoverArtRequest {
            kind,
            image_handle,
            srm,
        },
        AvrcpEvent::CoverArtContinue { kind, .. } => Seen::CoverArtContinue(kind),
        AvrcpEvent::CoverArtData {
            kind, data, end, ..
        } => Seen::CoverArtData {
            kind,
            data: data.to_vec(),
            end,
        },
        AvrcpEvent::CoverArtComplete { kind, response, .. } => {
            Seen::CoverArtComplete { kind, response }
        }
        AvrcpEvent::CoverArtResponse {
            kind,
            response,
            length,
            ..
        } => Seen::CoverArtResponse {
            kind,
            response,
            length,
        },
        AvrcpEvent::CoverArtDisconnected { .. } => Seen::CoverArtDisconnected,
        AvrcpEvent::Disconnected { .. } => Seen::Disconnected,
        AvrcpEvent::SecurityRequired { .. } => {
            Seen::Error(bt_classic_avrcp::Error::InsufficientSecurity)
        }
        AvrcpEvent::DiscoveryFallback { error, .. } => Seen::Error(error),
        AvrcpEvent::Error(error) => Seen::Error(error),
    }
}

/// Applies one AVRCP facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultStack,
    now: Instant,
    action: L2capAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    l2cap::apply_action(stack, now, action, pending)
}

/// Maps an owned core event to the AVRCP facade input.
pub fn input(record: &CoreRecord) -> Option<AvrcpInput<'_>> {
    Some(match record {
        CoreRecord::Connected { handle, addr } => AvrcpInput::Connected {
            handle: *handle,
            addr: *addr,
        },
        CoreRecord::Request { handle, cid, psm } => AvrcpInput::L2capChannelRequest {
            handle: *handle,
            cid: *cid,
            psm: *psm,
        },
        CoreRecord::Opened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        } => AvrcpInput::L2capChannelOpened {
            handle: *handle,
            cid: *cid,
            psm: *psm,
            mtu: *mtu,
            direction: *direction,
        },
        CoreRecord::Data { handle, cid, data } => AvrcpInput::L2capData {
            handle: *handle,
            cid: *cid,
            data,
        },
        CoreRecord::Closed {
            handle,
            cid,
            reason,
        } => AvrcpInput::L2capChannelClosed {
            handle: *handle,
            cid: *cid,
            reason: *reason,
        },
        CoreRecord::TxReady { cid } => AvrcpInput::L2capTxReady { cid: *cid },
        CoreRecord::SecurityRequired {
            handle,
            requirements,
        } => AvrcpInput::SecurityRequired {
            handle: *handle,
            requirements: *requirements,
        },
        CoreRecord::Disconnected { handle, reason } => AvrcpInput::Disconnected {
            handle: *handle,
            reason: *reason,
        },
        CoreRecord::SdpRecord {
            handle,
            record_handle,
            attributes,
        } => AvrcpInput::SdpServiceRecord {
            handle: *handle,
            record_handle: *record_handle,
            attributes: AttributeList::new(attributes),
        },
        CoreRecord::SdpComplete {
            handle,
            total_records,
        } => AvrcpInput::SdpComplete {
            handle: *handle,
            total_records: *total_records,
        },
        CoreRecord::SdpMore { handle } => AvrcpInput::SdpMore { handle: *handle },
        CoreRecord::SdpError { handle, error } => AvrcpInput::SdpError {
            handle: *handle,
            error: *error,
        },
        CoreRecord::ScoRequest { .. }
        | CoreRecord::ScoConnected { .. }
        | CoreRecord::ScoFailed { .. }
        | CoreRecord::ScoDisconnected { .. }
        | CoreRecord::ScoData { .. }
        | CoreRecord::ScoTxReady { .. } => return None,
    })
}
