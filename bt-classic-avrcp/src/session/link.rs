//! Link/channel lifecycle and L2CAP action handling.

use super::*;

impl<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
    const BROWSING_PACKET: usize,
> Engine<CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS, BROWSING_PACKET>
{
    pub(super) fn on_connected(&mut self, handle: ConnHandle, addr: BdAddr) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.handle = Some(handle);
        self.addr = Some(addr);
        self.session_active = false;
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.link_ready()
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
        let active = self.session_active;
        if active {
            info!(
                "avrcp",
                "session down",
                u16("handle", acl.raw()),
                text("link disconnected")
            );
        }
        self.discovery.reset();
        self.control.close();
        self.browsing.close();
        self.actions.clear();
        self.clear_transactions();
        self.reset_registrations();
        if active {
            self.emit(QueuedEvent::Disconnected {
                handle: acl,
                reason,
            });
        }
        self.reset_link();
        Ok(())
    }

    pub(super) fn on_security(
        &mut self,
        handle: ConnHandle,
        state: SecurityState,
    ) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.security = state;
        if self.awaiting_security && self.security_satisfied() {
            self.awaiting_security = false;
            self.link_ready()?;
        }
        Ok(())
    }

    pub(super) fn link_ready(&mut self) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        match self.role {
            AvrcpRole::Controller => {
                if self.connect_requested {
                    self.connect_requested = false;
                    self.begin_discovery(handle)?;
                }
            }
            AvrcpRole::Target => {
                if self.listening {
                    self.state = AvrcpState::Listening;
                }
            }
        }
        Ok(())
    }

    pub(super) fn on_channel_request(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    ) -> Result<(), Error> {
        if psm != CONTROL_PSM && psm != BROWSING_PSM {
            // Cover art runs on its own OBEX facade; other PSMs belong to
            // another profile.
            return Ok(());
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.handle = Some(handle);

        if self.role != AvrcpRole::Target || !self.listening {
            warn!(
                "avrcp",
                "channel rejected",
                u16("psm", psm),
                text("not listening")
            );
            return self.push_action(ControlAction::Reject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }
        if psm == BROWSING_PSM && !self.config.browsing {
            warn!(
                "avrcp",
                "channel rejected",
                u16("psm", psm),
                text("browsing disabled")
            );
            return self.push_action(ControlAction::Reject {
                cid,
                result: ConnectionResult::PsmNotSupported,
            });
        }
        let duplicate = if psm == CONTROL_PSM {
            self.control.is_open()
        } else {
            self.browsing.is_open()
        };
        if duplicate {
            warn!(
                "avrcp",
                "channel rejected",
                u16("psm", psm),
                text("channel already open")
            );
            return self.push_action(ControlAction::Reject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }

        debug!("avrcp", "channel accepted", |line| {
            line.u16("psm", psm);
            line.text(if psm == BROWSING_PSM {
                "browsing"
            } else {
                "control"
            });
        });
        self.state = AvrcpState::Connecting;
        let params = if psm == BROWSING_PSM {
            self.config.browsing_params
        } else {
            self.config.control_params
        };
        self.push_action(ControlAction::Accept { cid, params })
    }

    pub(super) fn on_channel_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    ) -> Result<(), Error> {
        if psm == SDP_PSM {
            if self.role != AvrcpRole::Controller {
                return Ok(());
            }
            let event = Event::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            };
            return match sdp::handle_input(&mut self.discovery, &event) {
                Ok(_) => Ok(()),
                Err(error) => {
                    self.emit(QueuedEvent::Error(error));
                    Err(error)
                }
            };
        }

        if psm != CONTROL_PSM && psm != BROWSING_PSM {
            // Cover art runs on its own OBEX facade; other PSMs belong to
            // another profile.
            return Ok(());
        }

        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.handle = Some(handle);

        if psm == CONTROL_PSM {
            self.control.open(cid, mtu);
            self.session_active = true;
            self.state = AvrcpState::Connected;
            self.reset_registrations();
            info!(
                "avrcp",
                "control channel up",
                u16("cid", cid.raw()),
                u16("mtu", mtu)
            );
            self.emit(QueuedEvent::Connected {
                handle,
                role: self.role,
            });
            if self.role == AvrcpRole::Controller && self.config.browsing {
                self.state = AvrcpState::BrowsingConnecting;
                let Some(handle) = self.handle else {
                    return Err(Error::UnexpectedState);
                };
                let psm = self.pending_browsing_psm.unwrap_or(BROWSING_PSM);
                self.pending_browsing_psm = None;
                self.begin_browsing(handle, psm)?;
            }
        } else if psm == BROWSING_PSM {
            self.browsing.open(cid, mtu);
            self.state = AvrcpState::Browsing;
            info!(
                "avrcp",
                "browsing channel up",
                u16("cid", cid.raw()),
                u16("mtu", mtu)
            );
            self.emit(QueuedEvent::BrowsingConnected { handle });
        }
        Ok(())
    }

    pub(super) fn on_data(
        &mut self,
        _handle: ConnHandle,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<(), Error> {
        if self.control.cid == Some(cid) {
            return self.feed_control(data);
        }
        if self.browsing.cid == Some(cid) {
            return self.feed_browsing(data);
        }
        Ok(())
    }

    pub(super) fn feed_control(&mut self, data: &[u8]) -> Result<(), Error> {
        match feed_channel(&mut self.control, data) {
            Ok(Some(message)) => self.handle_message(
                false,
                message.transaction,
                message.message_type,
                &message.data[..message.len],
            ),
            Ok(None) => Ok(()),
            Err(error) => {
                warn!(
                    "avrcp",
                    "control message dropped",
                    text("avctp decode or reassembly failed")
                );
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(Error::Avctp(error)));
                Ok(())
            }
        }
    }

    pub(super) fn feed_browsing(&mut self, data: &[u8]) -> Result<(), Error> {
        match feed_channel(&mut self.browsing, data) {
            Ok(Some(message)) => self.handle_message(
                true,
                message.transaction,
                message.message_type,
                &message.data[..message.len],
            ),
            Ok(None) => Ok(()),
            Err(error) => {
                warn!(
                    "avrcp",
                    "browsing message dropped",
                    text("avctp decode or reassembly failed")
                );
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(Error::Avctp(error)));
                Ok(())
            }
        }
    }

    pub(super) fn on_channel_closed(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
        reason: Status,
    ) -> Result<(), Error> {
        if self.control.cid == Some(cid) {
            info!("avrcp", "control channel down", u16("cid", cid.raw()));
            self.control.close();
            self.clear_transactions();
            self.reset_registrations();
            if self.browsing.is_open() {
                let browsing = self.browsing.cid;
                self.browsing.close();
                if let Some(browsing) = browsing {
                    let _ = self.push_action(ControlAction::Disconnect { cid: browsing });
                }
                self.emit(QueuedEvent::BrowsingDisconnected { handle });
            }
            if self.session_active {
                self.session_active = false;
                self.emit(QueuedEvent::Disconnected { handle, reason });
            }
            self.state = AvrcpState::Idle;
        } else if self.browsing.cid == Some(cid) {
            info!("avrcp", "browsing channel down", u16("cid", cid.raw()));
            self.browsing.close();
            self.emit(QueuedEvent::BrowsingDisconnected { handle });
            if self.state == AvrcpState::Browsing {
                self.state = AvrcpState::Connected;
            }
        } else if self.role == AvrcpRole::Controller {
            // The SDP discovery state machine owns its own channel.
            let event = Event::L2capChannelClosed {
                handle,
                cid,
                psm,
                direction,
                reason,
            };
            let _ = sdp::handle_input(&mut self.discovery, &event);
        }
        Ok(())
    }

    pub(super) fn handle_message(
        &mut self,
        browsing: bool,
        transaction: u8,
        message_type: MessageType,
        payload: &[u8],
    ) -> Result<(), Error> {
        if browsing {
            return match (self.role, message_type) {
                (AvrcpRole::Target, MessageType::Command) => {
                    self.handle_target_browsing(transaction, payload)
                }
                (AvrcpRole::Controller, MessageType::Response) => {
                    self.handle_controller_browsing(transaction, payload)
                }
                _ => Ok(()),
            };
        }

        let frame = match avc::Frame::decode(payload) {
            Ok(frame) => frame,
            Err(error) => {
                warn!("avrcp", "avc frame dropped", text("decode failed"));
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(Error::Avc(error)));
                return Ok(());
            }
        };
        let message = match AvcMessage::parse(&frame) {
            Ok(message) => message,
            Err(error) => {
                warn!("avrcp", "avc message dropped", text("parse failed"));
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(Error::Avc(error)));
                return Ok(());
            }
        };

        match (self.role, message_type) {
            (AvrcpRole::Target, MessageType::Command) => {
                self.handle_target_command(transaction, message)
            }
            (AvrcpRole::Controller, MessageType::Response) => {
                self.handle_controller_response(transaction, message)
            }
            _ => Ok(()),
        }
    }
}
