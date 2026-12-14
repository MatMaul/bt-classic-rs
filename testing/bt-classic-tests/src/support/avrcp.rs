//! AVRCP action application, event mapping, and owned event snapshots.

use bt_classic_avrcp::{
    AvrcpCoverArtEvent, AvrcpEvent, AvrcpStatus, CoverArtKind, CoverArtResponseCode, ImageHandle,
    NotificationEvent, PassthroughOperation, PlayStatus,
};
use bt_classic_core::{DefaultHost, L2capAction};
use bt_core::Instant;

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
        AvrcpEvent::Disconnected { .. } => Seen::Disconnected,
        AvrcpEvent::SecurityRequired { .. } => {
            Seen::Error(bt_classic_avrcp::Error::InsufficientSecurity)
        }
        AvrcpEvent::DiscoveryFallback { error, .. } => Seen::Error(error),
        AvrcpEvent::Error(error) => Seen::Error(error),
    }
}

/// Copies one cover-art event into an owned snapshot.
pub fn seen_cover_art(event: AvrcpCoverArtEvent<'_>) -> Seen {
    match event {
        AvrcpCoverArtEvent::Connected { .. } => Seen::CoverArtConnected,
        AvrcpCoverArtEvent::Request {
            kind,
            image_handle,
            srm,
            ..
        } => Seen::CoverArtRequest {
            kind,
            image_handle,
            srm,
        },
        AvrcpCoverArtEvent::Continue { kind, .. } => Seen::CoverArtContinue(kind),
        AvrcpCoverArtEvent::Data {
            kind, data, end, ..
        } => Seen::CoverArtData {
            kind,
            data: data.to_vec(),
            end,
        },
        AvrcpCoverArtEvent::Complete { kind, response, .. } => {
            Seen::CoverArtComplete { kind, response }
        }
        AvrcpCoverArtEvent::Response {
            kind,
            response,
            length,
            ..
        } => Seen::CoverArtResponse {
            kind,
            response,
            length,
        },
        AvrcpCoverArtEvent::Disconnected { .. } => Seen::CoverArtDisconnected,
        AvrcpCoverArtEvent::SecurityRequired { .. } => {
            Seen::Error(bt_classic_avrcp::Error::InsufficientSecurity)
        }
        AvrcpCoverArtEvent::Error(error) => Seen::Error(error),
    }
}

/// Applies one AVRCP facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultHost,
    now: Instant,
    action: L2capAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    l2cap::apply_action(stack, now, action, pending)
}

/// Rebuilds the core event a facade consumes from an owned record.
pub fn input(record: &CoreRecord) -> Option<bt_classic_core::Event<'_>> {
    Some(record.event())
}
