//! Applies shared core actions in the test harnesses.
//!
//! The simulated and live harnesses use their own capture-aware retry queues
//! instead of [`bt_classic_core::PendingActions`], so they cannot call
//! [`bt_classic_core::L2capAction::apply`] directly. This module keeps the
//! mapping in one place for both harnesses.

use bt_classic_core::{DefaultHost, L2capAction, Psm};
use bt_core::Instant;

use super::pending::PendingL2cap;

/// Applies one shared SDP/L2CAP action to the core stack.
pub fn apply_action(
    stack: &mut DefaultHost,
    now: Instant,
    action: L2capAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    match action {
        L2capAction::SdpConnect { handle } => {
            let _ = stack.sdp_connect(now, handle);
        }
        L2capAction::SdpSearch {
            handle,
            pattern,
            attributes,
            max_bytes,
        } => {
            let _ = stack.sdp_search_attributes(handle, pattern, attributes, max_bytes);
        }
        L2capAction::SdpContinue { handle } => {
            let _ = stack.sdp_continue(handle);
        }
        L2capAction::SdpDisconnect { handle } => {
            let _ = stack.sdp_disconnect(handle);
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
