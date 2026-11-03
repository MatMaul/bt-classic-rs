//! RFCOMM action application and event mapping.

use bt_classic_core::{DefaultStack, Instant, L2capAction};

use crate::support::{l2cap, pending::PendingL2cap, record::CoreRecord};

/// Applies one RFCOMM facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultStack,
    now: Instant,
    action: L2capAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    l2cap::apply_action(stack, now, action, pending)
}

/// Rebuilds the core event a facade consumes from an owned record.
pub fn input(record: &CoreRecord) -> Option<bt_classic_core::Event<'_>> {
    Some(record.event())
}
