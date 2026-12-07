//! Hands-free and audio-gateway role operations.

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
            HfpState::Idle
                | HfpState::WaitingForLink
                | HfpState::WaitingForSecurity
                | HfpState::Listening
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
            self.state = HfpState::WaitingForLink;
        }
        Ok(())
    }

    /// Opens the service-level connection to the peer.
    ///
    /// A Hands-Free unit discovers the Audio Gateway's record and opens the
    /// RFCOMM DLC on its server channel. An Audio Gateway discovers the
    /// peer's Hands-Free record and opens the DLC to it, which is how a phone
    /// starts the SLC when the headset does not.
    pub(crate) fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.now = now;
        if !matches!(
            self.state,
            HfpState::Idle
                | HfpState::WaitingForLink
                | HfpState::WaitingForSecurity
                | HfpState::Listening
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
                self.state = HfpState::WaitingForLink;
                Ok(())
            }
        }
    }

    pub(crate) fn ring(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.send_line(b"RING")
    }

    pub(crate) fn incoming_call(
        &mut self,
        now: Instant,
        number: Option<PhoneNumber>,
    ) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.set_indicators(CallState::Incoming.apply(self.indicators))?;
        if self.peer_cli
            && let Some(number) = number
        {
            self.send_clip(&number)?;
        }
        self.send_line(b"RING")
    }

    pub(crate) fn clip(&mut self, now: Instant, number: PhoneNumber) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        if !self.peer_cli {
            return Err(Error::UnexpectedState);
        }
        self.send_clip(&number)
    }

    pub(crate) fn set_call_state(&mut self, now: Instant, state: CallState) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.apply_call_state(state)
    }

    pub(crate) fn set_service(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.now = now;
        self.set_indicator_field(IndicatorField::Service, value)
    }

    pub(crate) fn set_signal(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.now = now;
        self.set_indicator_field(IndicatorField::Signal, value)
    }

    pub(crate) fn set_battery(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.now = now;
        self.set_indicator_field(IndicatorField::Battery, value)
    }

    pub(crate) fn set_roam(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.now = now;
        self.set_indicator_field(IndicatorField::Roam, value)
    }

    pub(crate) fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        match self.role {
            HfpRole::HandsFree => self.send_command(b"ATA", HfPending::User),
            HfpRole::AudioGateway => self.apply_call_state(CallState::Active),
        }
    }

    pub(crate) fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        match self.role {
            HfpRole::HandsFree => self.send_command(b"AT+CHUP", HfPending::User),
            HfpRole::AudioGateway => self.apply_call_state(CallState::Idle),
        }
    }

    pub(crate) fn dial(&mut self, now: Instant, number: PhoneNumber) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::HandsFree || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        let mut line = LineBuilder::new();
        line.push(b"ATD").map_err(|_| Error::NoResources)?;
        line.push(number.as_bytes())
            .map_err(|_| Error::NoResources)?;
        line.push(b";").map_err(|_| Error::NoResources)?;
        self.hf_pending = HfPending::User;
        self.send_built(&line)
    }

    pub(crate) fn redial(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::HandsFree || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.send_command(b"AT+BLDN", HfPending::User)
    }

    pub(crate) fn hold(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::HandsFree || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.send_u8_command(b"AT+CHLD=", 2, HfPending::User)
    }

    pub(crate) fn release(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::HandsFree || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.send_u8_command(b"AT+CHLD=", 0, HfPending::User)
    }

    pub(crate) fn start_audio(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        match self.role {
            HfpRole::AudioGateway => self.start_ag_audio(),
            HfpRole::HandsFree => self.start_hf_audio(),
        }
    }

    pub(crate) fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.now = now;
        if gain > 15 || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.local_speaker_gain = gain;
        match self.role {
            HfpRole::HandsFree => self.send_u8_command(b"AT+VGS=", gain, HfPending::User),
            HfpRole::AudioGateway => self.send_u8_report(b"+VGS: ", gain),
        }
    }

    pub(crate) fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.now = now;
        if gain > 15 || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.local_microphone_gain = gain;
        match self.role {
            HfpRole::HandsFree => self.send_u8_command(b"AT+VGM=", gain, HfPending::User),
            HfpRole::AudioGateway => self.send_u8_report(b"+VGM: ", gain),
        }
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
        let _ = self.stop_audio();
        let result = rfcomm.disconnect(now);
        self.dlci = None;
        self.slc_established = false;
        if self.session_active {
            self.session_active = false;
            self.state = HfpState::Disconnecting;
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::Disconnected {
                    handle,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                });
            }
        } else {
            self.state = HfpState::Idle;
        }
        match result {
            Ok(()) => Ok(()),
            Err(bt_classic_rfcomm::Error::UnexpectedState)
            | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
            Err(error) => Err(Error::Rfcomm(error)),
        }
    }
}
