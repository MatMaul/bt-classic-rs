//! RFCOMM action application and event mapping.

use bt_classic_core::{DefaultStack, Instant, L2capAction};
use bt_classic_rfcomm::RfcommInput;

use crate::support::{l2cap, pending::PendingL2cap, record::CoreRecord};

/// Applies one RFCOMM facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultStack,
    now: Instant,
    action: L2capAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    l2cap::apply_action(stack, now, action, pending)
}

/// Maps an owned core event to the RFCOMM facade input.
pub fn input(record: &CoreRecord) -> Option<RfcommInput<'_>> {
    Some(match record {
        CoreRecord::Connected { handle, .. } => RfcommInput::Connected { handle: *handle },
        CoreRecord::Disconnected { handle, reason } => RfcommInput::Disconnected {
            handle: *handle,
            reason: *reason,
        },
        CoreRecord::Request { handle, cid, psm } => RfcommInput::L2capChannelRequest {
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
        } => RfcommInput::L2capChannelOpened {
            handle: *handle,
            cid: *cid,
            psm: *psm,
            mtu: *mtu,
            direction: *direction,
        },
        CoreRecord::Data { handle, cid, data } => RfcommInput::L2capData {
            handle: *handle,
            cid: *cid,
            data,
        },
        CoreRecord::Closed {
            handle,
            cid,
            reason,
        } => RfcommInput::L2capChannelClosed {
            handle: *handle,
            cid: *cid,
            reason: *reason,
        },
        CoreRecord::TxReady { cid } => RfcommInput::L2capTxReady { cid: *cid },
        CoreRecord::SecurityRequired { .. }
        | CoreRecord::SdpRecord { .. }
        | CoreRecord::SdpComplete { .. }
        | CoreRecord::SdpMore { .. }
        | CoreRecord::SdpError { .. }
        | CoreRecord::ScoRequest { .. }
        | CoreRecord::ScoConnected { .. }
        | CoreRecord::ScoFailed { .. }
        | CoreRecord::ScoDisconnected { .. }
        | CoreRecord::ScoData { .. }
        | CoreRecord::ScoTxReady { .. } => return None,
    })
}
