//! Small lookup and role helpers.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    pub(super) fn dlc_index(&self, dlci: u8) -> Option<usize> {
        self.dlcs.iter().position(|dlc| dlc.dlci == dlci)
    }

    /// Returns whether every DLC is taken, counting the connects that wait.
    pub(super) fn dlcs_taken(&self) -> bool {
        self.dlcs.len() + self.pending_outbound.len() >= MAX_DLCS
    }

    pub(super) fn command_bit(&self) -> bool {
        matches!(self.role, Some(RfcommRole::Initiator))
    }

    pub(super) fn response_bit(&self) -> bool {
        matches!(self.role, Some(RfcommRole::Acceptor))
    }
}
