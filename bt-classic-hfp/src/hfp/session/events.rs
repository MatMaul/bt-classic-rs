//! Event emission and control-action queueing.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn emit(&mut self, event: HfpEvent) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
            warn!(
                "hfp",
                "event queue full",
                dec("dropped", self.events_dropped)
            );
        }
    }

    pub(super) fn push_control(&mut self, action: ControlAction) -> Result<(), Error> {
        self.control
            .push_back(action)
            .map_err(|_| Error::NoResources)
    }
}
