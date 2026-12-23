//! HFP action application and event mapping.

use bt_classic_core::{DefaultHost, OwnerId};
use bt_classic_hfp::HfpAction;
use bt_core::Instant;

use crate::support::{
    l2cap,
    pending::{PendingL2cap, PendingSco},
    record::CoreRecord,
};

/// Applies one HFP facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultHost,
    now: Instant,
    action: HfpAction<'_>,
    pending_l2cap: &mut PendingL2cap,
    pending_sco: &mut PendingSco,
) -> Result<(), String> {
    apply_action_for(
        stack,
        now,
        action,
        pending_l2cap,
        pending_sco,
        OwnerId::UNOWNED,
    )
}

/// Applies one HFP facade action on behalf of `owner`.
pub fn apply_action_for(
    stack: &mut DefaultHost,
    now: Instant,
    action: HfpAction<'_>,
    pending_l2cap: &mut PendingL2cap,
    pending_sco: &mut PendingSco,
    owner: OwnerId,
) -> Result<(), String> {
    match action {
        HfpAction::L2cap(action) => {
            l2cap::apply_action_for(stack, now, action, pending_l2cap, owner)?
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

/// Rebuilds the core event a facade consumes from an owned record.
pub fn input(record: &CoreRecord) -> Option<bt_classic_core::Event<'_>> {
    Some(record.event())
}
