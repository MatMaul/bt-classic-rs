//! HSP action application and event mapping.

use bt_classic_core::{DefaultStack, Instant};
use bt_classic_hfp::{HspInput, hsp::HspAction};

use crate::support::{
    pending::{PendingL2cap, PendingSco},
    record::CoreRecord,
    rfcomm,
};

/// Applies one HSP facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultStack,
    now: Instant,
    action: HspAction<'_>,
    pending_l2cap: &mut PendingL2cap,
    pending_sco: &mut PendingSco,
) -> Result<(), String> {
    match action {
        HspAction::Rfcomm(action) => rfcomm::apply_action(stack, now, action, pending_l2cap)?,
        HspAction::SdpConnect { handle } => {
            let _ = stack.sdp_connect(now, handle);
        }
        HspAction::SdpSearch {
            handle,
            pattern,
            attributes,
            max_bytes,
        } => {
            let _ = stack.sdp_search_attributes(handle, pattern, attributes, max_bytes);
        }
        HspAction::SdpContinue { handle } => {
            let _ = stack.sdp_continue(handle);
        }
        HspAction::SdpDisconnect { handle } => {
            let _ = stack.sdp_disconnect(handle);
        }
        HspAction::SetupSco { handle, params } => {
            stack
                .setup_sco(now, handle, params)
                .map_err(|error| format!("cannot set up SCO audio: {error:?}"))?;
        }
        HspAction::AcceptSco { handle, params } => {
            stack
                .accept_sco(now, handle, params)
                .map_err(|error| format!("cannot accept SCO audio: {error:?}"))?;
        }
        HspAction::RejectSco { handle, reason } => {
            let _ = stack.reject_sco(handle, reason);
        }
        HspAction::SendSco { handle, data } => pending_sco.send(stack, handle, data)?,
        HspAction::DisconnectSco { handle } => {
            let _ = stack.disconnect_sco(handle);
        }
    }
    Ok(())
}

/// Maps an owned core event to the HSP facade input.
pub fn input(record: &CoreRecord) -> Option<HspInput<'_>> {
    Some(match record {
        CoreRecord::Connected { handle, addr } => HspInput::Connected {
            handle: *handle,
            addr: *addr,
        },
        CoreRecord::Request { handle, cid, psm } => HspInput::L2capChannelRequest {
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
        } => HspInput::L2capChannelOpened {
            handle: *handle,
            cid: *cid,
            psm: *psm,
            mtu: *mtu,
            direction: *direction,
        },
        CoreRecord::Data { handle, cid, data } => HspInput::L2capData {
            handle: *handle,
            cid: *cid,
            data,
        },
        CoreRecord::Closed {
            handle,
            cid,
            reason,
        } => HspInput::L2capChannelClosed {
            handle: *handle,
            cid: *cid,
            reason: *reason,
        },
        CoreRecord::TxReady { cid } => HspInput::L2capTxReady { cid: *cid },
        CoreRecord::SecurityRequired {
            handle,
            requirements,
        } => HspInput::SecurityRequired {
            handle: *handle,
            requirements: *requirements,
        },
        CoreRecord::Disconnected { handle, reason } => HspInput::Disconnected {
            handle: *handle,
            reason: *reason,
        },
        CoreRecord::SdpRecord {
            handle,
            record_handle,
            attributes,
        } => HspInput::SdpServiceRecord {
            handle: *handle,
            record_handle: *record_handle,
            attributes: bt_classic_core::AttributeList::new(attributes),
        },
        CoreRecord::SdpComplete {
            handle,
            total_records,
        } => HspInput::SdpComplete {
            handle: *handle,
            total_records: *total_records,
        },
        CoreRecord::SdpMore { handle } => HspInput::SdpMore { handle: *handle },
        CoreRecord::SdpError { handle, error } => HspInput::SdpError {
            handle: *handle,
            error: *error,
        },
        CoreRecord::ScoRequest { addr, link_type } => HspInput::ScoConnectionRequest {
            addr: *addr,
            link_type: *link_type,
        },
        CoreRecord::ScoConnected {
            handle,
            acl_handle,
            addr,
            link_type,
        } => HspInput::ScoConnected {
            handle: *handle,
            acl_handle: *acl_handle,
            addr: *addr,
            link_type: *link_type,
        },
        CoreRecord::ScoFailed { addr, status } => HspInput::ScoConnectionFailed {
            addr: *addr,
            status: *status,
        },
        CoreRecord::ScoDisconnected { handle, reason } => HspInput::ScoDisconnected {
            handle: *handle,
            reason: *reason,
        },
        CoreRecord::ScoData {
            handle,
            packet_status,
            data,
        } => HspInput::ScoData {
            handle: *handle,
            packet_status: *packet_status,
            data,
        },
        CoreRecord::ScoTxReady { handle } => HspInput::ScoTxReady { handle: *handle },
    })
}
