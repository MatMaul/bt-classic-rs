//! HID action application and event mapping.

use bt_classic_core::{AttributeList, DefaultStack, Instant, L2capAction};
use bt_classic_hid::HidInput;

use crate::support::{l2cap, pending::PendingL2cap, record::CoreRecord};

/// Applies one HID facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultStack,
    now: Instant,
    action: L2capAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    l2cap::apply_action(stack, now, action, pending)
}

/// Maps an owned core event to the HID facade input.
pub fn input(record: &CoreRecord) -> Option<HidInput<'_>> {
    Some(match record {
        CoreRecord::Connected { handle, addr } => HidInput::Connected {
            handle: *handle,
            addr: *addr,
        },
        CoreRecord::Request { handle, cid, psm } => HidInput::L2capChannelRequest {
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
        } => HidInput::L2capChannelOpened {
            handle: *handle,
            cid: *cid,
            psm: *psm,
            mtu: *mtu,
            direction: *direction,
        },
        CoreRecord::Data { handle, cid, data } => HidInput::L2capData {
            handle: *handle,
            cid: *cid,
            data,
        },
        CoreRecord::Closed {
            handle,
            cid,
            reason,
        } => HidInput::L2capChannelClosed {
            handle: *handle,
            cid: *cid,
            reason: *reason,
        },
        CoreRecord::TxReady { cid } => HidInput::L2capTxReady { cid: *cid },
        CoreRecord::SecurityRequired {
            handle,
            requirements,
        } => HidInput::SecurityRequired {
            handle: *handle,
            requirements: *requirements,
        },
        CoreRecord::Disconnected { handle, reason } => HidInput::Disconnected {
            handle: *handle,
            reason: *reason,
        },
        CoreRecord::SdpRecord {
            handle,
            record_handle,
            attributes,
        } => HidInput::SdpServiceRecord {
            handle: *handle,
            record_handle: *record_handle,
            attributes: AttributeList::new(attributes),
        },
        CoreRecord::SdpComplete {
            handle,
            total_records,
        } => HidInput::SdpComplete {
            handle: *handle,
            total_records: *total_records,
        },
        CoreRecord::SdpMore { handle } => HidInput::SdpMore { handle: *handle },
        CoreRecord::SdpError { handle, error } => HidInput::SdpError {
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
