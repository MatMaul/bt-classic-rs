//! HSP action application and event mapping.

use bt_classic_core::DefaultHost;
use bt_classic_hsp::HspAction;
use bt_core::Instant;

use crate::support::{
    l2cap,
    pending::{PendingL2cap, PendingSco},
    record::CoreRecord,
};

/// Applies one HSP facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultHost,
    now: Instant,
    action: HspAction<'_>,
    pending_l2cap: &mut PendingL2cap,
    pending_sco: &mut PendingSco,
) -> Result<(), String> {
    match action {
        HspAction::L2cap(action) => l2cap::apply_action(stack, now, action, pending_l2cap)?,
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

/// Rebuilds the core event a facade consumes from an owned record.
pub fn input(record: &CoreRecord) -> Option<bt_classic_core::Event<'_>> {
    Some(record.event())
}
