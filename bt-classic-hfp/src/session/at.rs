//! RFCOMM framing and AT command/response handling.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn is_sdp_input(&self, event: &Event<'_>) -> bool {
        if let Some(l2cap) = event.l2cap() {
            return match l2cap {
                L2capEvent::Closed { psm, direction, .. } => {
                    psm == SDP_PSM && direction == ChannelDirection::Outbound
                }
                L2capEvent::Opened { psm, direction, .. } => {
                    psm == SDP_PSM && direction == ChannelDirection::Outbound
                }
                _ => false,
            };
        }
        event.sdp().is_some()
    }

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
                    if self.role == HfpRole::AudioGateway || self.listening {
                        let _ = rfcomm.accept(now, dlci);
                    }
                }
                RfcommStep::Opened(handle, dlci) => self.on_slc_opened(handle, dlci),
                RfcommStep::Data(len) => self.handle_at_bytes(&data[..len]),
                RfcommStep::Closed(handle, dlci, reason) => {
                    self.on_rfcomm_closed(handle, dlci, reason)
                }
                RfcommStep::Error(error) => self.emit(HfpEvent::Error(Error::Rfcomm(error))),
            }
        }
    }

    /// Dispatches one RFCOMM event without polling the session.
    ///
    /// A facade that owns a shared session routes events by DLCI and calls this
    /// method instead of [`Self::drain_rfcomm`].
    pub(crate) fn handle_rfcomm_event(&mut self, now: Instant, event: RfcommEvent<'_>) {
        self.now = now;
        let mut data = [0u8; MAX_DATA_EVENT];
        match Self::rfcomm_step(event, &mut data) {
            RfcommStep::None | RfcommStep::Incoming(_) => {}
            RfcommStep::Opened(handle, dlci) => self.on_slc_opened(handle, dlci),
            RfcommStep::Data(len) => self.handle_at_bytes(&data[..len]),
            RfcommStep::Closed(handle, dlci, reason) => self.on_rfcomm_closed(handle, dlci, reason),
            RfcommStep::Error(error) => self.emit(HfpEvent::Error(Error::Rfcomm(error))),
        }
    }

    pub(super) fn on_slc_opened(&mut self, handle: ConnHandle, dlci: u8) {
        if self.handle.is_some() && self.handle != Some(handle) {
            return;
        }
        self.handle = Some(handle);
        self.dlci = Some(dlci);
        self.session_active = true;
        self.state = HfpState::Connecting;
        if self.role == HfpRole::HandsFree {
            let legacy_gateway = self.peer_profile_version != 0
                && self.peer_profile_version <= sdp::HFP_VERSION_0_96;
            let result = if legacy_gateway {
                // A 0.96 gateway cannot process `AT+BRSF`; its SDP features
                // already describe the same low bits.
                debug!("hfp", "slc step", text("legacy gateway, skipping AT+BRSF"));
                if self.codec_negotiation_supported() {
                    self.send_hf_codecs()
                } else {
                    self.send_cind_test()
                }
            } else {
                self.send_brsf()
            };
            if let Err(error) = result {
                self.emit(HfpEvent::Error(error));
            }
        }
    }

    pub(super) fn on_rfcomm_closed(&mut self, handle: ConnHandle, dlci: u8, reason: Status) {
        let is_data_dlc = self.dlci == Some(dlci);
        if !is_data_dlc && dlci != 0 {
            return;
        }
        self.dlci = None;
        self.slc_established = false;
        self.hf_pending = HfPending::None;
        // These settings end with the connection, so the next one asks again.
        self.hf_optional_clip = false;
        self.hf_optional_ccwa = false;
        self.hf_optional_nrec = false;
        self.hf_optional_cmee = false;
        self.peer_cli = false;
        self.ag_await = AgAwait::None;
        self.at.reset();
        self.at_tx.clear();
        self.tx_pcm.clear();
        self.rx_pcm.clear();
        self.next_audio = None;
        self.encoder.reset();
        self.decoder.reset();

        let audio = self.sco_handle.take();
        if let Some(sco) = audio {
            let _ = self.push_control(ControlAction::Disconnect { handle: sco });
            self.emit(HfpEvent::AudioDisconnected { handle });
        }

        if self.session_active {
            info!(
                "hfp",
                "slc closed",
                u8("dlci", dlci),
                u8("reason", reason.raw())
            );
            self.emit(HfpEvent::Disconnected { handle, reason });
        }
        self.session_active = false;
        self.state = if self.role == HfpRole::AudioGateway && self.listening {
            HfpState::Listening
        } else {
            HfpState::Idle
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
            AtCommand::Invalid => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!("hfp", "at command invalid", |line| {
                    line.text(if self.role == HfpRole::AudioGateway {
                        "answering ERROR"
                    } else {
                        "ignored"
                    });
                });
                if self.role == HfpRole::AudioGateway && self.dlci.is_some() {
                    let _ = self.send_line(b"ERROR");
                }
            }
            AtCommand::Overflow => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!(
                    "hfp",
                    "at line overflow",
                    dec("errors", self.protocol_errors)
                );
            }
            _ => {}
        }

        match self.role {
            HfpRole::HandsFree => self.handle_hf_at(command),
            HfpRole::AudioGateway => self.handle_ag_at(command),
        }
    }

    pub(super) fn handle_hf_at(&mut self, command: AtCommand) {
        match command {
            AtCommand::Ok => self.on_hf_ok(),
            AtCommand::Error | AtCommand::CmeError(_) => self.on_hf_error(),
            AtCommand::BrsfReport(features) => self.peer_features = features,
            AtCommand::CindTestReport(layout) => self.indicator_layout = layout,
            AtCommand::CindValuesReport(values) => {
                let indicators = self.indicators_from_values(values);
                self.apply_indicators(indicators);
            }
            AtCommand::ChldReport(actions) => self.peer_chld = actions,
            AtCommand::Ciev(index, value) => self.apply_ciev(index, value),
            AtCommand::SpeakerGainReport(gain) => {
                self.peer_speaker_gain = gain;
                self.emit_volume();
            }
            AtCommand::MicrophoneGainReport(gain) => {
                self.peer_microphone_gain = gain;
                self.emit_volume();
            }
            AtCommand::Ring => {
                if let Some(handle) = self.handle {
                    self.emit(HfpEvent::Ring { handle });
                }
            }
            AtCommand::ClipReport(number) | AtCommand::CcwaReport(number) => {
                if let Some(handle) = self.handle {
                    self.emit(HfpEvent::Clip { handle, number });
                }
            }
            AtCommand::BacReport(mask) => self.peer_codecs = mask,
            AtCommand::BcsReport(id) => {
                let codec =
                    AudioCodec::from_id(id).filter(|codec| self.config.codecs.supports(*codec));
                if let Some(codec) = codec {
                    debug!("hfp", "codec confirmed", u8("codec", id));
                    self.select_codec_state(codec);
                    self.sco_pending = true;
                    let _ = self.send_u8_command(b"AT+BCS=", id, HfPending::User);
                } else {
                    // The Audio Gateway suggested a codec we do not support
                    // (or one this implementation does not know). Re-advertise
                    // our codec list so it can choose again.
                    warn!(
                        "hfp",
                        "codec unsupported",
                        u8("codec", id),
                        text("re-advertising")
                    );
                    if let Err(error) = self.send_hf_codecs() {
                        self.emit(HfpEvent::Error(error));
                    }
                }
            }
            // Commands an Audio Gateway may send to a Hands-Free unit.
            AtCommand::Bcc => {
                self.sco_pending = true;
                let _ = self.send_line(b"OK");
            }
            AtCommand::Bac(mask) => {
                self.peer_codecs = mask;
                let _ = self.send_line(b"OK");
            }
            AtCommand::Bcs(id) => {
                if let Some(codec) = AudioCodec::from_id(id) {
                    self.select_codec_state(codec);
                    let _ = self.send_line(b"OK");
                } else {
                    warn!(
                        "hfp",
                        "codec unsupported",
                        u8("codec", id),
                        text("answering ERROR")
                    );
                    let _ = self.send_line(b"ERROR");
                }
            }
            AtCommand::Invalid | AtCommand::Overflow => {}
            _ => {}
        }
    }

    pub(super) fn handle_ag_at(&mut self, command: AtCommand) {
        match command {
            AtCommand::Ok => self.on_ag_ok(),
            AtCommand::Error | AtCommand::CmeError(_) => self.on_ag_error(),
            AtCommand::At => {
                let _ = self.send_line(b"OK");
            }
            AtCommand::Brsf(features) => {
                self.peer_features = features;
                let ag_features = u32::from(self.config.ag_features());
                let _ = self.send_u32_report(b"+BRSF: ", ag_features);
                let _ = self.send_line(b"OK");
            }
            AtCommand::CindTest => {
                let _ = self.send_line(CIND_TEST);
                let _ = self.send_line(b"OK");
            }
            AtCommand::CindRead => {
                let _ = self.send_cind_values();
                let _ = self.send_line(b"OK");
            }
            AtCommand::Cmer { indicators } => {
                self.indicator_mode = indicators;
                let _ = self.send_line(b"OK");
                self.mark_ag_established();
            }
            AtCommand::ChldTest => {
                let _ = self.send_line(CHLD_TEST);
                let _ = self.send_line(b"OK");
            }
            AtCommand::Chld(action) => {
                let _ = self.handle_chld(action);
                let _ = self.send_line(b"OK");
            }
            AtCommand::Clip(enabled) => {
                self.peer_cli = enabled;
                let _ = self.send_line(b"OK");
            }
            AtCommand::Ccwa(_) | AtCommand::Nrec(_) | AtCommand::Cmee(_) | AtCommand::Bia => {
                let _ = self.send_line(b"OK");
            }
            AtCommand::SpeakerGain(gain) => {
                self.peer_speaker_gain = gain;
                let _ = self.send_line(b"OK");
                self.emit_volume();
            }
            AtCommand::MicrophoneGain(gain) => {
                self.peer_microphone_gain = gain;
                let _ = self.send_line(b"OK");
                self.emit_volume();
            }
            AtCommand::Chup => {
                let _ = self.send_line(b"OK");
                let _ = self.apply_call_state(CallState::Idle);
            }
            AtCommand::Answer => {
                let _ = self.send_line(b"OK");
                let _ = self.apply_call_state(CallState::Active);
            }
            AtCommand::Dial(number) => {
                let _ = self.send_line(b"OK");
                if let Some(handle) = self.handle {
                    self.emit(HfpEvent::Dial { handle, number });
                }
                let _ = self.apply_call_state(CallState::Dialing);
            }
            AtCommand::Redial => {
                let _ = self.send_line(b"OK");
                if let Some(handle) = self.handle {
                    self.emit(HfpEvent::Redial { handle });
                }
                let _ = self.apply_call_state(CallState::Dialing);
            }
            AtCommand::Bcc => {
                if self.codec_negotiation_supported() {
                    let _ = self.send_line(b"OK");
                    self.sco_pending = true;
                    let codec = self.select_codec();
                    debug!("hfp", "codec offered", u8("codec", codec.id()));
                    if let Err(error) = self.send_u8_report(b"+BCS: ", codec.id()) {
                        self.sco_pending = false;
                        self.emit(HfpEvent::Error(error));
                    } else {
                        self.ag_await = AgAwait::Bcs(codec);
                    }
                } else {
                    warn!(
                        "hfp",
                        "codec negotiation unsupported",
                        text("rejecting AT+BCC")
                    );
                    let _ = self.send_line(b"ERROR");
                }
            }
            AtCommand::Bac(mask) => {
                self.peer_codecs = mask;
                let _ = self.send_line(b"OK");
                // The Hands-Free unit rejected the suggested codec and sent
                // its own list instead. Suggest again from the new list.
                if let AgAwait::Bcs(_) = self.ag_await {
                    self.ag_await = AgAwait::None;
                    let codec = self.select_codec();
                    self.sco_pending = true;
                    if let Err(error) = self.send_u8_report(b"+BCS: ", codec.id()) {
                        self.sco_pending = false;
                        self.emit(HfpEvent::Error(error));
                    } else {
                        self.ag_await = AgAwait::Bcs(codec);
                    }
                }
            }
            AtCommand::Bcs(id) => self.on_hf_confirmed_codec(id),
            AtCommand::Invalid | AtCommand::Overflow => {}
            AtCommand::Unsupported => {
                warn!("hfp", "at command unsupported", text("answering ERROR"));
                let _ = self.send_line(b"ERROR");
            }
            _ => {
                let _ = self.send_line(b"OK");
            }
        }
    }
}
