//! Deadline, timeout, action, and event polling.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(crate) fn poll_action<
        'b,
        const D: usize,
        const T: usize,
        const R: usize,
        const E: usize,
    >(
        &'b mut self,
        rfcomm: &'b mut RfcommSession<D, T, R, E>,
    ) -> Option<HfpAction<'b>> {
        match self.next_action_kind(rfcomm)? {
            ActionKind::Control => {
                let action = self.control.pop_front()?;
                Some(match action {
                    ControlAction::Setup { handle, params } => {
                        HfpAction::SetupSco { handle, params }
                    }
                    ControlAction::Accept { handle, params } => {
                        HfpAction::AcceptSco { handle, params }
                    }
                    ControlAction::Reject { handle, reason } => {
                        HfpAction::RejectSco { handle, reason }
                    }
                    ControlAction::Disconnect { handle } => HfpAction::DisconnectSco { handle },
                })
            }
            ActionKind::Discovery => {
                let action = self.discovery.pop_action()?;
                Some(HfpAction::L2cap(match action {
                    SdpAction::Connect(handle) => L2capAction::SdpConnect { handle },
                    SdpAction::Search(handle) => L2capAction::SdpSearch {
                        handle,
                        pattern: self.discovery.pattern(),
                        attributes: self.discovery.attributes(),
                        max_bytes: self.config.sdp_max_bytes,
                    },
                    SdpAction::Continue(handle) => L2capAction::SdpContinue { handle },
                    SdpAction::Disconnect(handle) => L2capAction::SdpDisconnect { handle },
                }))
            }
            ActionKind::Audio => self.take_audio(),
            ActionKind::Rfcomm => rfcomm.poll_action().map(HfpAction::L2cap),
        }
    }

    /// Returns whether [`Self::poll_action`] would produce an action.
    ///
    /// Like `poll_action`, this flushes queued AT output and reports a pending
    /// audio underrun. It exists so a caller multiplexing two engines over one
    /// shared session can pick the engine to poll without borrowing the
    /// session twice.
    #[allow(dead_code)]
    #[must_use]
    pub(crate) fn has_action<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> bool {
        self.next_action_kind(rfcomm).is_some()
    }

    /// Classifies the next action without consuming it.
    ///
    /// This is the single source of truth shared by [`Self::poll_action`] and
    /// [`Self::has_action`], including the pacing underrun side effect.
    pub(super) fn next_action_kind<
        const D: usize,
        const T: usize,
        const R: usize,
        const E: usize,
    >(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Option<ActionKind> {
        self.flush_at(rfcomm);

        if !self.control.is_empty() {
            return Some(ActionKind::Control);
        }
        if self.discovery.has_action() {
            return Some(ActionKind::Discovery);
        }
        if self.audio_due() {
            if !self.tx_pcm.is_empty() {
                return Some(ActionKind::Audio);
            }
            self.note_audio_underrun();
        }
        if rfcomm.has_action() {
            Some(ActionKind::Rfcomm)
        } else {
            None
        }
    }

    pub(crate) fn poll_event(&mut self) -> Option<HfpEvent> {
        self.events.pop_front()
    }

    pub(crate) fn emit_rfcomm_error(&mut self, error: bt_classic_rfcomm::Error) {
        self.emit(HfpEvent::Error(Error::Rfcomm(error)));
    }

    pub(crate) fn handle_core_event<
        const D: usize,
        const T: usize,
        const R: usize,
        const E: usize,
    >(
        &mut self,
        now: Instant,
        event: &Event<'_>,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        if let Some(link) = event.link() {
            return match link {
                LinkEvent::Connected { handle, addr } => self.on_connected(handle, addr, rfcomm),
                LinkEvent::Disconnected { handle, reason } => self.on_disconnected(handle, reason),
                LinkEvent::SecurityState { handle, state } => {
                    self.on_security(handle, state, rfcomm)
                }
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    self.awaiting_security = true;
                    self.emit(HfpEvent::SecurityRequired {
                        handle,
                        requirements,
                    });
                    Ok(())
                }
            };
        }
        match event {
            Event::ScoConnectionRequest { addr, link_type } => {
                return self.on_sco_request(*addr, *link_type);
            }
            Event::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            } => {
                self.on_sco_connected(*handle, *acl_handle, *addr, *link_type);
                return Ok(());
            }
            Event::ScoConnectionFailed { addr, status } => {
                self.on_sco_failed(*addr, *status);
                return Ok(());
            }
            Event::ScoDisconnected { handle, reason } => {
                self.on_sco_disconnected(*handle, *reason);
                return Ok(());
            }
            Event::ScoData {
                handle,
                packet_status,
                data,
            } => {
                self.on_sco_data(*handle, *packet_status, data);
                return Ok(());
            }
            Event::ScoTxReady { .. } => return Ok(()),
            _ => {}
        }
        if self.is_sdp_input(event) {
            match sdp::handle_input(&mut self.discovery, event, self.role) {
                Ok(Some(info)) => {
                    if self.role == HfpRole::HandsFree {
                        self.peer_profile_version = info.profile_version;
                        self.peer_features = info.features;
                        if info.profile_version != 0
                            && info.profile_version <= sdp::HFP_VERSION_0_96
                        {
                            // HFP 0.96 gateways carry the AG features in
                            // SDP only; they cannot process `AT+BRSF`.
                            // A missing version is not enough to skip the
                            // exchange: some records use the AG service
                            // UUID in the profile descriptor list, and a
                            // gateway that rejects `AT+BRSF` is handled by
                            // the fallback in `on_hf_error`.
                            self.peer_features &= 0x1f;
                            debug!(
                                "hfp",
                                "sdp features masked",
                                dec("version", u32::from(info.profile_version)),
                                dec("features", self.peer_features)
                            );
                        }
                    }
                    if let Some(handle) = self.handle
                        && self.dlci.is_none()
                    {
                        let channel = info.server_channel.unwrap_or(self.config.server_channel);
                        self.begin_rfcomm(handle, channel, rfcomm)?;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    self.emit(HfpEvent::Error(error));
                    return Err(error);
                }
            }
            return Ok(());
        }

        Ok(())
    }

    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        if self.sco_handle.is_some() {
            self.next_audio
        } else {
            None
        }
    }
}
