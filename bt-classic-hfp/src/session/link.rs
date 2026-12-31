//! Link and service-level connection lifecycle.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn on_connected<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        addr: BdAddr,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.handle = Some(handle);
        self.addr = Some(addr);
        // Security requested for another link does not count for this one.
        self.awaiting_security = false;
        self.session_active = false;
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.link_ready(rfcomm)
    }

    pub(super) fn on_disconnected(
        &mut self,
        handle: ConnHandle,
        reason: Status,
    ) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        let acl = self.handle.unwrap_or(handle);
        let audio = self.sco_handle.is_some();
        let session_active = self.session_active;
        if audio {
            self.emit(HfpEvent::AudioDisconnected { handle: acl });
        }
        if session_active {
            info!(
                "hfp",
                "slc closed",
                u16("handle", acl.raw()),
                u8("reason", reason.raw()),
                text("link lost")
            );
            self.emit(HfpEvent::Disconnected {
                handle: acl,
                reason,
            });
        }
        self.reset_link();
        Ok(())
    }

    pub(super) fn on_security<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        state: SecurityState,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        // The state of another link says nothing about the next one.
        if self.handle != Some(handle) {
            return Ok(());
        }
        self.security = state;
        if self.awaiting_security && self.security_satisfied() {
            self.awaiting_security = false;
            self.link_ready(rfcomm)?;
        }
        Ok(())
    }

    pub(super) fn link_ready<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        match self.role {
            HfpRole::HandsFree => {
                if self.listening {
                    rfcomm.listen(self.now, handle, self.config.server_channel)?;
                    self.state = HfpState::Listening;
                }
                if self.connect_requested {
                    self.connect_requested = false;
                    self.begin_discovery(handle)
                } else {
                    Ok(())
                }
            }
            HfpRole::AudioGateway => {
                if self.listening {
                    rfcomm.listen(self.now, handle, self.config.server_channel)?;
                    self.state = HfpState::Listening;
                }
                if self.connect_requested {
                    self.connect_requested = false;
                    self.begin_discovery(handle)
                } else {
                    Ok(())
                }
            }
        }
    }

    pub(super) fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.state = HfpState::Discovering;
        self.discovery.start(handle)?;
        Ok(())
    }

    pub(super) fn begin_rfcomm<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        channel: ServerChannel,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.state = HfpState::Connecting;
        rfcomm.connect(self.now, handle, channel)?;
        Ok(())
    }

    pub(super) fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    pub(super) fn require_security(&mut self) {
        self.state = HfpState::WaitingForSecurity;
        if self.awaiting_security {
            return;
        }
        self.awaiting_security = true;
        warn!(
            "hfp",
            "security required",
            text("deferring until satisfied")
        );
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            self.emit(HfpEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    pub(super) fn reset_link(&mut self) {
        self.discovery.reset();
        self.handle = None;
        self.addr = None;
        self.dlci = None;
        self.sco_handle = None;
        self.state = HfpState::Idle;
        self.connect_requested = false;
        self.awaiting_security = false;
        self.security = SecurityState::NONE;
        self.session_active = false;
        self.slc_established = false;
        self.peer_features = 0;
        self.peer_profile_version = 0;
        self.peer_chld = 0;
        self.peer_codecs = 1 << 1;
        self.indicator_layout = IndicatorLayout::DEFAULT;
        self.indicator_mode = false;
        self.peer_cli = false;
        self.indicators = Indicators::DEFAULT;
        self.call_state = CallState::Idle;
        self.hf_pending = HfPending::None;
        self.hf_optional_clip = false;
        self.hf_optional_ccwa = false;
        self.hf_optional_nrec = false;
        self.hf_optional_cmee = false;
        self.ag_await = AgAwait::None;
        self.selected_codec = AudioCodec::Cvsd;
        self.at.reset();
        self.at_tx.clear();
        self.tx_pcm.clear();
        self.rx_pcm.clear();
        self.encoder.reset();
        self.decoder.reset();
        self.next_audio = None;
        self.tx_underrun_reported = false;
        self.rx_underrun_reported = false;
        self.sco_pending = false;
        self.sco_setup_fallback = false;
        self.control.clear();
    }
}
