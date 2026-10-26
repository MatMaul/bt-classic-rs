//! A2DP action application and core-event mapping for the examples.

use bt_classic_a2dp::{A2dpAction, A2dpInput};
use bt_classic_core::{DefaultStack, ErtmParams, Event, Instant, L2capModeMask, PsmPolicy};

use super::pending::PendingL2cap;

/// The AVDTP PSM the example registers.
pub const PSM: u16 = bt_classic_a2dp::AVDTP_PSM;

/// The L2CAP policy the example uses for AVDTP.
pub fn policy() -> PsmPolicy {
    PsmPolicy::manual(672)
        .with_accept_modes(L2capModeMask::BASIC.union(L2capModeMask::ENHANCED_RETRANSMISSION))
        .with_ertm(ErtmParams::default())
}

/// Applies one A2DP facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultStack,
    now: Instant,
    action: A2dpAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    match action {
        A2dpAction::SdpConnect { handle } => {
            let _ = stack.sdp_connect(now, handle);
        }
        A2dpAction::SdpSearch {
            handle,
            pattern,
            attributes,
            max_bytes,
        } => {
            let _ = stack.sdp_search_attributes(handle, pattern, attributes, max_bytes);
        }
        A2dpAction::SdpContinue { handle } => {
            let _ = stack.sdp_continue(handle);
        }
        A2dpAction::SdpDisconnect { handle } => {
            let _ = stack.sdp_disconnect(handle);
        }
        A2dpAction::L2capConnect {
            handle,
            psm,
            params,
        } => pending.connect(stack, now, handle, psm, params)?,
        A2dpAction::L2capAccept { cid, params } => {
            stack
                .l2cap_accept_with_params(cid, params)
                .map_err(|error| format!("inbound L2CAP accept failed: {error:?}"))?;
        }
        A2dpAction::L2capReject { cid, result } => {
            let _ = stack.l2cap_reject(cid, result);
        }
        A2dpAction::L2capSend { cid, data } => pending.send(stack, cid, data)?,
        A2dpAction::L2capDisconnect { cid } => pending.disconnect(stack, cid)?,
    }
    Ok(())
}

/// Maps a core event to the A2DP facade input.
pub fn input<'a>(event: &Event<'a>) -> Option<A2dpInput<'a>> {
    Some(match event {
        Event::Connected { handle, addr, .. } => A2dpInput::Connected {
            handle: *handle,
            addr: *addr,
        },
        Event::L2capChannelRequest { handle, cid, psm } => A2dpInput::L2capChannelRequest {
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
        } => A2dpInput::L2capChannelOpened {
            handle: *handle,
            cid: *cid,
            psm: *psm,
            mtu: *mtu,
            direction: *direction,
        },
        Event::L2capData { handle, cid, data } => A2dpInput::L2capData {
            handle: *handle,
            cid: *cid,
            data,
        },
        Event::L2capChannelClosed {
            handle,
            cid,
            reason,
        } => A2dpInput::L2capChannelClosed {
            handle: *handle,
            cid: *cid,
            reason: *reason,
        },
        Event::L2capTxReady { cid } => A2dpInput::L2capTxReady { cid: *cid },
        Event::SecurityRequired {
            handle,
            requirements,
            ..
        } => A2dpInput::SecurityRequired {
            handle: *handle,
            requirements: *requirements,
        },
        Event::Disconnected { handle, reason, .. } => A2dpInput::Disconnected {
            handle: *handle,
            reason: *reason,
        },
        Event::SdpServiceRecord {
            handle,
            record_handle,
            attributes,
        } => A2dpInput::SdpServiceRecord {
            handle: *handle,
            record_handle: *record_handle,
            attributes: *attributes,
        },
        Event::SdpComplete {
            handle,
            total_records,
        } => A2dpInput::SdpComplete {
            handle: *handle,
            total_records: *total_records,
        },
        Event::SdpMore { handle } => A2dpInput::SdpMore { handle: *handle },
        Event::SdpError { handle, error } => A2dpInput::SdpError {
            handle: *handle,
            error: *error,
        },
        _ => return None,
    })
}
