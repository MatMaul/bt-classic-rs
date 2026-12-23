//! Applies shared core actions in the test harnesses.
//!
//! The simulated and live harnesses use their own capture-aware retry queues
//! instead of [`bt_classic_core::PendingActions`], so they cannot call
//! [`bt_classic_core::L2capAction::apply`] directly. This module keeps the
//! mapping in one place for both harnesses.

use bt_classic_core::{DefaultHost, L2capAction, OwnerId, Psm};
use bt_core::Instant;

use super::pending::PendingL2cap;

/// Applies one shared SDP/L2CAP action to the core stack.
pub fn apply_action(
    stack: &mut DefaultHost,
    now: Instant,
    action: L2capAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    apply_action_for(stack, now, action, pending, OwnerId::UNOWNED)
}

/// Applies one shared SDP/L2CAP action on behalf of `owner`.
///
/// SDP operations keep `owner` across deferral and retry, so a harness that
/// drives several standalone facades on one link can route their SDP events
/// independently. Non-SDP L2CAP actions use the existing harness queues.
pub fn apply_action_for(
    stack: &mut DefaultHost,
    now: Instant,
    action: L2capAction<'_>,
    pending: &mut PendingL2cap,
    owner: OwnerId,
) -> Result<(), String> {
    match action {
        L2capAction::SdpConnect { handle } => {
            pending
                .sdp
                .connect_for(stack, now, handle, owner)
                .map_err(|error| format!("SDP connect failed: {error:?}"))?;
        }
        L2capAction::SdpSearch {
            handle,
            pattern,
            attributes,
            max_bytes,
        } => {
            pending
                .sdp
                .search_attributes_for(stack, now, handle, pattern, attributes, max_bytes, owner)
                .map_err(|error| format!("SDP search failed: {error:?}"))?;
        }
        L2capAction::SdpContinue { handle } => {
            pending
                .sdp
                .continue_transaction_for(stack, now, handle, owner)
                .map_err(|error| format!("SDP continue failed: {error:?}"))?;
        }
        L2capAction::SdpDisconnect { handle } => {
            pending
                .sdp
                .disconnect_for(stack, handle, owner)
                .map_err(|error| format!("SDP disconnect failed: {error:?}"))?;
        }
        L2capAction::Connect {
            handle,
            psm,
            params,
        } => {
            let psm = Psm::new(psm).ok_or_else(|| format!("invalid PSM {psm}"))?;
            pending.connect(stack, now, handle, psm, params)?;
        }
        L2capAction::Accept { cid, params } => {
            stack
                .l2cap_accept_with_params(cid, params)
                .map_err(|error| format!("inbound L2CAP accept failed: {error:?}"))?;
        }
        L2capAction::Reject { cid, result } => {
            let _ = stack.l2cap_reject(cid, result);
        }
        L2capAction::Send { cid, data } => pending.send(stack, cid, data)?,
        L2capAction::Disconnect { cid } => pending.disconnect(stack, cid)?,
    }
    Ok(())
}
