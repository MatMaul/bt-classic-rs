//! Outbound RFCOMM output queueing.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn send_line(&mut self, bytes: &[u8]) -> Result<(), Error> {
        push_response_line(&mut self.at_tx, bytes).map_err(|_| Error::NoResources)?;
        Ok(())
    }

    pub(super) fn send_command(&mut self, line: &[u8], pending: HfPending) -> Result<(), Error> {
        push_line(&mut self.at_tx, line).map_err(|_| Error::NoResources)?;
        self.hf_pending = pending;
        Ok(())
    }

    pub(super) fn send_u8_command(
        &mut self,
        prefix: &[u8],
        value: u8,
        pending: HfPending,
    ) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(value))
            .map_err(|_| Error::NoResources)?;
        self.hf_pending = pending;
        self.send_built(&line)
    }

    pub(super) fn send_u32_command(
        &mut self,
        prefix: &[u8],
        value: u32,
        pending: HfPending,
    ) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(value).map_err(|_| Error::NoResources)?;
        self.hf_pending = pending;
        self.send_built(&line)
    }

    pub(super) fn send_u8_report(&mut self, prefix: &[u8], value: u8) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(value))
            .map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    pub(super) fn send_u32_report(&mut self, prefix: &[u8], value: u32) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(value).map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    pub(super) fn send_clip(&mut self, number: &PhoneNumber) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(b"+CLIP: \"").map_err(|_| Error::NoResources)?;
        line.push(number.as_bytes())
            .map_err(|_| Error::NoResources)?;
        line.push(b"\",145").map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    pub(super) fn send_cind_values(&mut self) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(b"+CIND: ").map_err(|_| Error::NoResources)?;
        let values = [
            self.indicators.service,
            self.indicators.call,
            self.indicators.call_setup,
            self.indicators.call_held,
            self.indicators.signal,
            self.indicators.roam,
            self.indicators.battery,
        ];
        let mut first = true;
        for value in values {
            if !first {
                line.push_byte(b',').map_err(|_| Error::NoResources)?;
            }
            first = false;
            line.push_decimal(u32::from(value))
                .map_err(|_| Error::NoResources)?;
        }
        self.send_built_response(&line)
    }

    pub(super) fn send_ciev(&mut self, index: u8, value: u8) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(b"+CIEV: ").map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(index))
            .map_err(|_| Error::NoResources)?;
        line.push_byte(b',').map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(value))
            .map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    pub(super) fn send_built(&mut self, line: &LineBuilder) -> Result<(), Error> {
        push_line(&mut self.at_tx, line.as_slice()).map_err(|_| Error::NoResources)?;
        Ok(())
    }

    pub(super) fn send_built_response(&mut self, line: &LineBuilder) -> Result<(), Error> {
        push_response_line(&mut self.at_tx, line.as_slice()).map_err(|_| Error::NoResources)?;
        Ok(())
    }

    pub(crate) fn flush_at<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        let Some(dlci) = self.dlci else {
            return;
        };
        // Emit one complete AT line per RFCOMM frame. Appending a second line
        // while the first is still waiting for credits makes peers that parse
        // a single command per frame (Zephyr, for example) drop the second. A
        // response is framed as `<CR><LF>line<CR><LF>`; a command ends with a
        // single `<CR>`.
        loop {
            let slice = self.at_tx.as_slice();
            if slice.is_empty() {
                break;
            }
            if !rfcomm.tx_is_empty(dlci) {
                break;
            }
            let end = if let Some(rest) = slice.strip_prefix(b"\r\n") {
                match rest.windows(2).position(|pair| pair == b"\r\n") {
                    Some(index) => 2 + index + 2,
                    None => break,
                }
            } else {
                match slice.iter().position(|&byte| byte == b'\r') {
                    Some(index) => index + 1,
                    None => break,
                }
            };
            let len = end.min(slice.len());
            match rfcomm.send(dlci, &slice[..len]) {
                Ok(()) => self.at_tx.remove_prefix(len),
                Err(_) => {
                    debug!("hfp", "at line deferred", dec("len", len as u32));
                    break;
                }
            }
        }
    }
}
