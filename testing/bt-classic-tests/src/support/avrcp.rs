//! AVRCP action application and event mapping.

use bt_classic_avrcp::AvrcpInput;
use bt_classic_core::{AttributeList, DefaultStack, Instant, L2capAction};

use crate::support::{l2cap, pending::PendingL2cap, record::CoreRecord};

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
