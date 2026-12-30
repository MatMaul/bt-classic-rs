//! Sans-IO drivers for facades that emit [`ObexAction`] values.
//!
//! The L2CAP/SDP half of an action applies to a core stack; the RFCOMM half
//! applies to the shared [`RfcommSession`]. [`drive_obex`] applies both halves
//! in order and retries deferred L2CAP/SDP operations, so an application does
//! not have to wire the two action surfaces itself.

use bt_classic_core::{HostOps, OwnerId, PendingActions};
use bt_classic_rfcomm::RfcommSession;
use bt_core::Instant;

use crate::action::{ObexAction, ObexActionSource, RfcommObexAction};
use crate::error::Error;

/// Applies every action `facade` queued with no channel owner, then retries
/// deferred operations.
pub fn drive_obex<
    F,
    S,
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
>(
    facade: &mut F,
    rfcomm: &mut RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>,
    now: Instant,
    stack: &mut S,
    pending: &mut PendingActions,
) -> Result<(), Error>
where
    F: ObexActionSource,
    S: HostOps,
{
    drive_obex_for(facade, OwnerId::UNOWNED, rfcomm, now, stack, pending)
}

/// Applies every action `facade` queued on behalf of `owner`, then retries
/// deferred operations.
///
/// L2CAP and SDP actions are applied to `stack`; RFCOMM actions are applied to
/// the shared `rfcomm` session. An RFCOMM send that returns
/// [`bt_classic_rfcomm::Error::WouldBlock`] stays queued in the facade, and the
/// loop stops so the caller can wait for credits or transmit space before
/// trying again.
pub fn drive_obex_for<
    F,
    S,
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
>(
    facade: &mut F,
    owner: OwnerId,
    rfcomm: &mut RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>,
    now: Instant,
    stack: &mut S,
    pending: &mut PendingActions,
) -> Result<(), Error>
where
    F: ObexActionSource,
    S: HostOps,
{
    pending.retry(stack, now).map_err(Error::Core)?;
    while pending.l2cap.can_defer_send(owner)
        && let Some(action) = facade.poll_obex_action()
    {
        match action {
            ObexAction::L2cap(action) => {
                action
                    .apply_for(owner, stack, now, pending)
                    .map_err(Error::Core)?;
            }
            ObexAction::Rfcomm(RfcommObexAction::Send { dlci, data }) => {
                let result = rfcomm.send(dlci, data);
                let blocked = result == Err(bt_classic_rfcomm::Error::WouldBlock);
                facade.obex_send_complete(result);
                if blocked {
                    break;
                }
            }
            ObexAction::Rfcomm(action) => {
                action.apply(rfcomm, now).map_err(Error::Rfcomm)?;
            }
        }
    }
    pending.retry(stack, now).map_err(Error::Core)
}
