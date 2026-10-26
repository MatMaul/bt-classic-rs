//! RFCOMM action application and core-event mapping for the examples.

use bt_classic_core::{DefaultStack, Event, Instant};
use bt_classic_rfcomm::{RfcommAction, RfcommInput};

use super::pending::PendingL2cap;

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

/// Maps a core event to the RFCOMM facade input.
pub fn input<'a>(event: &Event<'a>) -> Option<RfcommInput<'a>> {
    Some(match event {
        Event::Connected { handle, .. } => RfcommInput::Connected { handle: *handle },
        Event::Disconnected { handle, reason, .. } => RfcommInput::Disconnected {
            handle: *handle,
            reason: *reason,
        },
        Event::L2capChannelRequest { handle, cid, psm } => RfcommInput::L2capChannelRequest {
            handle: *handle,
            cid: *cid,
            psm: *psm,
        },
        Event::L2capChannelOpened {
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
        Event::L2capData { handle, cid, data } => RfcommInput::L2capData {
            handle: *handle,
            cid: *cid,
            data,
        },
        Event::L2capChannelClosed {
            handle,
            cid,
            reason,
        } => RfcommInput::L2capChannelClosed {
            handle: *handle,
            cid: *cid,
            reason: *reason,
        },
        Event::L2capTxReady { cid } => RfcommInput::L2capTxReady { cid: *cid },
        _ => return None,
    })
}
