//! RFCOMM action application and event mapping.

use bt_classic_core::{DefaultStack, Instant};
use bt_classic_rfcomm::{RfcommAction, RfcommInput};

use crate::support::{pending::PendingL2cap, record::CoreRecord};

/// Applies one RFCOMM facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultStack,
    now: Instant,
    action: RfcommAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    match action {
        RfcommAction::L2capConnect {
            handle,
            psm,
            params,
        } => pending.connect(stack, now, handle, psm, params)?,
        RfcommAction::L2capAccept { cid, params } => {
            stack
                .l2cap_accept_with_params(cid, params)
                .map_err(|error| format!("inbound L2CAP accept failed: {error:?}"))?;
        }
        RfcommAction::L2capReject { cid, result } => {
            let _ = stack.l2cap_reject(cid, result);
        }
        RfcommAction::L2capSend { cid, data } => pending.send(stack, cid, data)?,
        RfcommAction::L2capDisconnect { cid } => pending.disconnect(stack, cid)?,
    }
    Ok(())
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
