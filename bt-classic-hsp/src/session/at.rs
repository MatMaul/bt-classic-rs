//! RFCOMM dispatch and AT command handling.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn rfcomm_step(
        event: RfcommEvent<'_>,
        data: &mut [u8; MAX_DATA_EVENT],
    ) -> RfcommStep {
        match event {
            RfcommEvent::Connected { .. } => RfcommStep::None,
            RfcommEvent::Incoming { dlci, .. } => RfcommStep::Incoming(dlci),
            RfcommEvent::ChannelOpened { handle, dlci } => RfcommStep::Opened(handle, dlci),
            RfcommEvent::Data { data: bytes, .. } => {
                let len = bytes.len().min(MAX_DATA_EVENT);
                data[..len].copy_from_slice(&bytes[..len]);
                RfcommStep::Data(len)
            }
            RfcommEvent::Closed {
                handle,
                dlci,
                reason,
            } => RfcommStep::Closed(handle, dlci, reason),
            RfcommEvent::Credit { .. } => RfcommStep::None,
            RfcommEvent::Error(error) => RfcommStep::Error(error),
        }
    }

    // The explicit `loop` keeps the RFCOMM event borrow short enough to copy
    // its payload before the session is mutated again.
    #[allow(clippy::while_let_loop)]
    pub(crate) fn drain_rfcomm<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        self.now = now;
        loop {
            let Some(event) = rfcomm.poll_event() else {
                break;
            };
            let mut data = [0u8; MAX_DATA_EVENT];
            match Self::rfcomm_step(event, &mut data) {
                RfcommStep::None => {}
                RfcommStep::Incoming(dlci) => {
                    if self.role == HspRole::AudioGateway || self.listening {
                        let _ = rfcomm.accept(now, dlci);
                    }
                }
                RfcommStep::Opened(handle, dlci) => self.on_slc_opened(handle, dlci),
                RfcommStep::Data(len) => self.handle_at_bytes(&data[..len]),
                RfcommStep::Closed(handle, dlci, reason) => {
                    self.on_rfcomm_closed(handle, dlci, reason)
                }
                RfcommStep::Error(error) => self.emit(HspEvent::Error(Error::Rfcomm(error))),
            }
        }
    }

    /// Dispatches one RFCOMM event without polling the session.
    pub(crate) fn handle_rfcomm_event(&mut self, now: Instant, event: RfcommEvent<'_>) {
        self.now = now;
        let mut data = [0u8; MAX_DATA_EVENT];
        match Self::rfcomm_step(event, &mut data) {
            RfcommStep::None | RfcommStep::Incoming(_) => {}
            RfcommStep::Opened(handle, dlci) => self.on_slc_opened(handle, dlci),
            RfcommStep::Data(len) => self.handle_at_bytes(&data[..len]),
            RfcommStep::Closed(handle, dlci, reason) => self.on_rfcomm_closed(handle, dlci, reason),
            RfcommStep::Error(error) => self.emit(HspEvent::Error(Error::Rfcomm(error))),
        }
    }

    pub(super) fn on_slc_opened(&mut self, handle: ConnHandle, dlci: u8) {
        if self.handle.is_some() && self.handle != Some(handle) {
            return;
        }
        self.handle = Some(handle);
        self.dlci = Some(dlci);
        self.session_active = true;
        self.state = HspState::Connected;
        info!(
            "hsp",
            "slc established",
            u16("handle", handle.raw()),
            u8("dlci", dlci)
        );
        self.emit(HspEvent::ServiceLevelConnection { handle });
    }

    pub(super) fn on_rfcomm_closed(&mut self, handle: ConnHandle, dlci: u8, reason: Status) {
        let is_data_dlc = self.dlci == Some(dlci);
        if !is_data_dlc && dlci != 0 {
            return;
        }
        self.dlci = None;
        self.at.reset();
        self.at_tx.clear();
        self.tx_pcm.clear();
        self.rx_pcm.clear();
        self.next_audio = None;

        let audio = self.sco_handle.take();
        if let Some(sco) = audio {
            let _ = self.push_control(ControlAction::Disconnect { handle: sco });
            self.emit(HspEvent::AudioDisconnected { handle });
        }

        if self.session_active {
            info!(
                "hsp",
                "slc closed",
                u8("dlci", dlci),
                u8("reason", reason.raw())
            );
            self.emit(HspEvent::Disconnected { handle, reason });
        }
        self.session_active = false;
        self.state = if self.role == HspRole::AudioGateway && self.listening {
            HspState::Listening
        } else {
            HspState::Idle
        };
    }

    pub(super) fn handle_at_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if let Some(command) = self.at.push(byte) {
                self.handle_at_command(command);
            }
        }
    }

    pub(super) fn handle_at_command(&mut self, command: AtCommand) {
        match command {
            AtCommand::Ring => {
                if self.role == HspRole::Headset {
                    debug!("hsp", "ring", text("notifying the headset"));
                    if let Some(handle) = self.handle {
                        self.emit(HspEvent::Ring { handle });
                    }
                } else {
                    warn!("hsp", "ring ignored", text("audio gateway role"));
                }
            }
            AtCommand::Ckpd(duration) => {
                if self.role == HspRole::AudioGateway {
                    debug!("hsp", "ckpd", u8("duration", duration));
                    if let Some(handle) = self.handle {
                        self.emit(HspEvent::ButtonPressed { handle, duration });
                    }
                } else {
                    warn!("hsp", "ckpd ignored", text("headset role"));
                }
                let _ = self.queue_at(b"OK\r");
            }
            AtCommand::SpeakerGain { gain, command } => {
                self.peer_speaker_gain = gain;
                if command {
                    let _ = self.queue_at(b"OK\r");
                }
                if let Some(handle) = self.handle {
                    self.emit(HspEvent::Volume {
                        handle,
                        speaker: gain,
                        microphone: self.peer_microphone_gain,
                    });
                }
            }
            AtCommand::MicrophoneGain { gain, command } => {
                self.peer_microphone_gain = gain;
                if command {
                    let _ = self.queue_at(b"OK\r");
                }
                if let Some(handle) = self.handle {
                    self.emit(HspEvent::Volume {
                        handle,
                        speaker: self.peer_speaker_gain,
                        microphone: gain,
                    });
                }
            }
            AtCommand::Invalid => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!("hsp", "at command invalid", text("answering ERROR"));
                let _ = self.queue_at(b"ERROR\r");
            }
            AtCommand::Overflow => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!("hsp", "at line overflow");
            }
            AtCommand::Ok | AtCommand::Error | AtCommand::Unknown => {}
        }
    }
}
