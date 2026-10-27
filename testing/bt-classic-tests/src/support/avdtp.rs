//! Raw AVDTP action application and event mapping.

use bt_classic_a2dp::avdtp::Input;
use bt_classic_core::{DefaultStack, Instant, L2capAction};

use crate::support::{l2cap, pending::PendingL2cap, record::CoreRecord};

/// Applies one raw AVDTP action to the core stack.
pub fn apply_action(
    stack: &mut DefaultStack,
    now: Instant,
    action: L2capAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    l2cap::apply_action(stack, now, action, pending)
}

/// Maps an owned core event to the raw AVDTP session input.
pub fn input(record: &CoreRecord) -> Option<Input<'_>> {
    Some(match record {
        CoreRecord::Request { handle, cid, psm } => Input::L2capChannelRequest {
            handle: *handle,
            cid: *cid,
            psm: *psm,
        },
        CoreRecord::Opened {
            handle,
            cid,
            psm,
            mtu,
            ..
        } => Input::L2capChannelOpened {
            handle: *handle,
            cid: *cid,
            psm: *psm,
            mtu: *mtu,
        },
        CoreRecord::Data { handle, cid, data } => Input::L2capData {
            handle: *handle,
            cid: *cid,
            data,
        },
        CoreRecord::Closed {
            handle,
            cid,
            reason,
        } => Input::L2capChannelClosed {
            handle: *handle,
            cid: *cid,
            reason: *reason,
        },
        CoreRecord::TxReady { cid } => Input::L2capTxReady { cid: *cid },
        CoreRecord::SecurityRequired {
            handle,
            requirements,
        } => Input::SecurityRequired {
            handle: *handle,
            requirements: *requirements,
        },
        CoreRecord::Disconnected { handle, reason } => Input::Disconnected {
            handle: *handle,
            reason: *reason,
        },
        CoreRecord::Connected { .. }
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
