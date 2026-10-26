//! HFP action application and core-event mapping for the examples.

use bt_classic_core::{DefaultStack, Event, Instant};
use bt_classic_hfp::{HfpInput, hfp::HfpAction};

use super::{
    pending::{PendingL2cap, PendingSco},
    rfcomm,
};

/// Applies one HFP facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultStack,
    now: Instant,
    action: HfpAction<'_>,
    pending_l2cap: &mut PendingL2cap,
    pending_sco: &mut PendingSco,
) -> Result<(), String> {
    match action {
        HfpAction::Rfcomm(action) => rfcomm::apply_action(stack, now, action, pending_l2cap)?,
        HfpAction::SdpConnect { handle } => {
            let _ = stack.sdp_connect(now, handle);
        }
        HfpAction::SdpSearch {
            handle,
            pattern,
            attributes,
            max_bytes,
        } => {
            let _ = stack.sdp_search_attributes(handle, pattern, attributes, max_bytes);
        }
        HfpAction::SdpContinue { handle } => {
            let _ = stack.sdp_continue(handle);
        }
        HfpAction::SdpDisconnect { handle } => {
            let _ = stack.sdp_disconnect(handle);
        }
        HfpAction::SetupSco { handle, params } => {
            stack
                .setup_sco(now, handle, params)
                .map_err(|error| format!("cannot set up SCO audio: {error:?}"))?;
        }
        HfpAction::AcceptSco { handle, params } => {
            stack
                .accept_sco(now, handle, params)
                .map_err(|error| format!("cannot accept SCO audio: {error:?}"))?;
        }
        HfpAction::RejectSco { handle, reason } => {
            let _ = stack.reject_sco(handle, reason);
        }
        HfpAction::SendSco { handle, data } => pending_sco.send(stack, handle, data)?,
        HfpAction::DisconnectSco { handle } => {
            let _ = stack.disconnect_sco(handle);
        }
    }
    Ok(())
}

/// Maps a core event to the HFP facade input.
pub fn input<'a>(event: &Event<'a>) -> Option<HfpInput<'a>> {
    Some(match event {
        Event::Connected { handle, addr, .. } => HfpInput::Connected {
            handle: *handle,
            addr: *addr,
        },
        Event::L2capChannelRequest { handle, cid, psm } => HfpInput::L2capChannelRequest {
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
        } => HfpInput::L2capChannelOpened {
            handle: *handle,
            cid: *cid,
            psm: *psm,
            mtu: *mtu,
            direction: *direction,
        },
        Event::L2capData { handle, cid, data } => HfpInput::L2capData {
            handle: *handle,
            cid: *cid,
            data,
        },
        Event::L2capChannelClosed {
            handle,
            cid,
            reason,
        } => HfpInput::L2capChannelClosed {
            handle: *handle,
            cid: *cid,
            reason: *reason,
        },
        Event::L2capTxReady { cid } => HfpInput::L2capTxReady { cid: *cid },
        Event::SecurityRequired {
            handle,
            requirements,
            ..
        } => HfpInput::SecurityRequired {
            handle: *handle,
            requirements: *requirements,
        },
        Event::Disconnected { handle, reason, .. } => HfpInput::Disconnected {
            handle: *handle,
            reason: *reason,
        },
        Event::SdpServiceRecord {
            handle,
            record_handle,
            attributes,
        } => HfpInput::SdpServiceRecord {
            handle: *handle,
            record_handle: *record_handle,
            attributes: *attributes,
        },
        Event::SdpComplete {
            handle,
            total_records,
        } => HfpInput::SdpComplete {
            handle: *handle,
            total_records: *total_records,
        },
        Event::SdpMore { handle } => HfpInput::SdpMore { handle: *handle },
        Event::SdpError { handle, error } => HfpInput::SdpError {
            handle: *handle,
            error: *error,
        },
        Event::ScoConnectionRequest { addr, link_type } => HfpInput::ScoConnectionRequest {
            addr: *addr,
            link_type: *link_type,
        },
        Event::ScoConnected {
            handle,
            acl_handle,
            addr,
            link_type,
        } => HfpInput::ScoConnected {
            handle: *handle,
            acl_handle: *acl_handle,
            addr: *addr,
            link_type: *link_type,
        },
        Event::ScoConnectionFailed { addr, status } => HfpInput::ScoConnectionFailed {
            addr: *addr,
            status: *status,
        },
        Event::ScoDisconnected { handle, reason } => HfpInput::ScoDisconnected {
            handle: *handle,
            reason: *reason,
        },
        Event::ScoData {
            handle,
            packet_status,
            data,
        } => HfpInput::ScoData {
            handle: *handle,
            packet_status: *packet_status,
            data,
        },
        Event::ScoTxReady { handle } => HfpInput::ScoTxReady { handle: *handle },
        _ => return None,
    })
}
