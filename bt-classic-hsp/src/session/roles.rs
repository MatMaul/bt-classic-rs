//! Role commands and call control.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(crate) fn listen<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        if !matches!(
            self.state,
            HspState::Idle
                | HspState::WaitingForLink
                | HspState::WaitingForSecurity
                | HspState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.listening = true;
        if self.handle.is_some() {
            if !self.security_satisfied() {
                self.require_security();
                return Ok(());
            }
            self.link_ready(rfcomm)?;
        } else {
            self.state = HspState::WaitingForLink;
        }
        Ok(())
    }

    /// Opens the service-level connection to the peer.
    ///
    /// A Headset discovers the Audio Gateway's record and opens the RFCOMM DLC
    /// on its server channel. An Audio Gateway discovers the peer's Headset
    /// record and opens the DLC to it, which is how a phone starts the SLC when
    /// the headset does not.
    pub(crate) fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.now = now;
        if !matches!(
            self.state,
            HspState::Idle
                | HspState::WaitingForLink
                | HspState::WaitingForSecurity
                | HspState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.addr = Some(addr);
        self.connect_requested = true;
        match self.handle {
            Some(handle) => {
                if !self.security_satisfied() {
                    self.require_security();
                    return Ok(());
                }
                self.connect_requested = false;
                self.begin_discovery(handle)
            }
            None => {
                self.state = HspState::WaitingForLink;
                Ok(())
            }
        }
    }

    pub(crate) fn ring(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != HspRole::AudioGateway || !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        self.queue_at(b"RING\r")?;
        Ok(())
    }

    pub(crate) fn press_button(&mut self, now: Instant, duration: u8) -> Result<(), Error> {
        self.now = now;
        if !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        let mut buffer = [0u8; 16];
        let len = format_ckpd(duration, &mut buffer);
        self.queue_at(&buffer[..len])?;
        Ok(())
    }

    pub(crate) fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        match self.role {
            HspRole::Headset => self.press_button(now, 200),
            HspRole::AudioGateway => self.start_audio(),
        }
    }

    pub(crate) fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role == HspRole::Headset && self.is_connected() {
            let _ = self.press_button(now, 200);
        }
        self.stop_audio()
    }

    pub(crate) fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.now = now;
        if gain > 15 || !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        self.local_speaker_gain = gain;
        let mut buffer = [0u8; 16];
        let len = match self.role {
            HspRole::Headset => format_gain(b"AT+VGS=", gain, &mut buffer),
            HspRole::AudioGateway => format_gain(b"+VGS=", gain, &mut buffer),
        };
        self.queue_at(&buffer[..len])?;
        Ok(())
    }

    pub(crate) fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.now = now;
        if gain > 15 || !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        self.local_microphone_gain = gain;
        let mut buffer = [0u8; 16];
        let len = match self.role {
            HspRole::Headset => format_gain(b"AT+VGM=", gain, &mut buffer),
            HspRole::AudioGateway => format_gain(b"+VGM=", gain, &mut buffer),
        };
        self.queue_at(&buffer[..len])?;
        Ok(())
    }

    pub(crate) fn disconnect<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        if self.sco_handle.is_some() {
            self.stop_audio()?;
        }
        let result = rfcomm.disconnect(now);
        self.dlci = None;
        if self.session_active {
            self.session_active = false;
            self.state = HspState::Disconnecting;
            if let Some(handle) = self.handle {
                self.emit(HspEvent::Disconnected {
                    handle,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                });
            }
        } else {
            self.state = HspState::Idle;
        }
        match result {
            Ok(()) => Ok(()),
            Err(bt_classic_rfcomm::Error::UnexpectedState)
            | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
            Err(error) => Err(Error::Rfcomm(error)),
        }
    }

    // ---- PCM -----------------------------------------------------------
}
