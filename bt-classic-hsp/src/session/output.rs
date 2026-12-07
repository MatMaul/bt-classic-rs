//! Queued AT output and control actions.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn queue_at(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.at_tx.push_slice(bytes).map_err(|_| Error::NoResources)
    }

    pub(crate) fn flush_at<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        let Some(dlci) = self.dlci else {
            return;
        };
        // Emit one complete AT line per RFCOMM frame. BTstack's HSP parsers
        // read a single command or result from each packet, so appending a
        // second line behind one that is still waiting for credits makes it
        // silently ignore the second line.
        loop {
            let slice = self.at_tx.as_slice();
            if slice.is_empty() {
                break;
            }
            if !rfcomm.tx_is_empty(dlci) {
                break;
            }
            let Some(end) = slice.iter().position(|&byte| byte == b'\r') else {
                break;
            };
            let len = end + 1;
            match rfcomm.send(dlci, &slice[..len]) {
                Ok(()) => self.at_tx.remove_prefix(len),
                Err(_) => break,
            }
        }
    }

    // ---- Audio ---------------------------------------------------------

    pub(super) fn push_control(&mut self, action: ControlAction) -> Result<(), Error> {
        self.control
            .push_back(action)
            .map_err(|_| Error::NoResources)
    }
}
