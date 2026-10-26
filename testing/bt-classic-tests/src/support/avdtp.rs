//! Raw AVDTP action application and event mapping.

use bt_classic_a2dp::avdtp::{Action, Input};
use bt_classic_core::{DefaultStack, Instant};

use crate::support::{pending::PendingL2cap, record::CoreRecord};

/// Applies one raw AVDTP action to the core stack.
pub fn apply_action(
    stack: &mut DefaultStack,
    now: Instant,
    action: Action<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    match action {
        Action::L2capConnect {
            handle,
            psm,
            params,
        } => pending.connect(stack, now, handle, psm, params)?,
        Action::L2capAccept { cid, params } => {
            stack
                .l2cap_accept_with_params(cid, params)
                .map_err(|error| format!("inbound L2CAP accept failed: {error:?}"))?;
        }
        Action::L2capReject { cid, result } => {
            let _ = stack.l2cap_reject(cid, result);
        }
        Action::L2capSend { cid, data } => pending.send(stack, cid, data)?,
        Action::L2capDisconnect { cid } => pending.disconnect(stack, cid)?,
    }
    Ok(())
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
