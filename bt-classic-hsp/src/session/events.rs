//! Application event queue.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn emit(&mut self, event: HspEvent) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
            warn!(
                "hsp",
                "event queue full",
                dec("dropped", self.events_dropped)
            );
        }
    }
}
