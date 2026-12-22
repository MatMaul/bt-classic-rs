//! Handling of core events and inbound link data.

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
    pub(crate) fn handle_core_event(
        &mut self,
        now: Instant,
        event: &Event<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        if let Some(link) = event.link() {
            return match link {
                LinkEvent::Connected { handle, addr } => self.on_connected(handle, addr),
                LinkEvent::Disconnected { handle, reason } => self.on_disconnected(handle, reason),
                LinkEvent::SecurityState { handle, state } => self.on_security(handle, state),
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    self.awaiting_security = true;
                    self.emit(QueuedEvent::SecurityRequired {
                        handle,
                        requirements,
                    });
                    Ok(())
                }
            };
        }
        if let Some(l2cap) = event.l2cap() {
            return match l2cap {
                L2capEvent::Request { handle, cid, psm } => {
                    self.on_channel_request(handle, cid, psm)
                }
                L2capEvent::Opened {
                    handle,
                    cid,
                    psm,
                    mtu,
                    direction,
                } => self.on_channel_opened(handle, cid, psm, mtu, direction),
                L2capEvent::Data { handle, cid, data } => self.on_data(handle, cid, data),
                L2capEvent::Closed {
                    handle,
                    cid,
                    psm,
                    direction,
                    reason,
                } => self.on_channel_closed(handle, cid, psm, direction, reason),
                L2capEvent::TxReady { .. } => Ok(()),
            };
        }
        if event.sdp().is_none() {
            return Ok(());
        }
        if self.role != AvrcpRole::Controller {
            return Ok(());
        }
        match sdp::handle_input(&mut self.discovery, event) {
            Ok(Some(info)) => {
                self.peer_features = info.features;
                self.peer_version = info.profile_version;
                let Some(handle) = self.handle else {
                    return Err(Error::UnexpectedState);
                };
                let psm = info.control_psm.unwrap_or(CONTROL_PSM);
                debug!("avrcp", "sdp discovery complete", |line| {
                    line.u16("control_psm", psm);
                    line.text(if info.browsing_psm.is_some() {
                        "browsing advertised"
                    } else {
                        "no browsing"
                    });
                });
                self.peer_cover_art_psm = info.cover_art_psm;
                self.begin_control(handle, psm, info.browsing_psm)
            }
            Ok(None) => Ok(()),
            Err(error) => {
                if self.config.control_psm_fallback
                    && self.state == AvrcpState::Discovering
                    && !self.control.is_open()
                    && let Some(handle) = self.handle
                {
                    warn!(
                        "avrcp",
                        "sdp discovery failed",
                        text("falling back to the control psm")
                    );
                    self.emit(QueuedEvent::DiscoveryFallback { handle, error });
                    return match self.begin_control(handle, CONTROL_PSM, None) {
                        Ok(()) => Ok(()),
                        Err(error) => {
                            self.emit(QueuedEvent::Error(error));
                            Err(error)
                        }
                    };
                }
                warn!("avrcp", "sdp discovery failed", text("no fallback"));
                self.emit(QueuedEvent::Error(error));
                Err(error)
            }
        }
    }

    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        for index in 0..MAX_TRANSACTIONS {
            let expired = match &self.pending[index] {
                Some(pending) => pending
                    .deadline
                    .is_some_and(|deadline| Instant::reached(now, deadline)),
                None => false,
            };
            if expired {
                warn!("avrcp", "transaction timeout", |line| {
                    if let Some(pending) = self.pending[index] {
                        line.u8("transaction", pending.transaction);
                    }
                });
                self.pending[index] = None;
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(Error::Timeout));
            }
        }
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let mut deadline: Option<Instant> = None;
        for pending in self.pending.iter().flatten() {
            let Some(value) = pending.deadline else {
                continue;
            };
            deadline = Some(match deadline {
                Some(current) if current.as_micros() <= value.as_micros() => current,
                _ => value,
            });
        }
        deadline
    }

    pub(crate) fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        if let Some(action) = self.discovery.pop_action() {
            return Some(match action {
                SdpAction::Connect(handle) => L2capAction::SdpConnect { handle },
                SdpAction::Search(handle) => L2capAction::SdpSearch {
                    handle,
                    pattern: self.discovery.pattern(),
                    attributes: self.discovery.attributes(),
                    max_bytes: self.config.sdp_max_bytes,
                },
                SdpAction::Continue(handle) => L2capAction::SdpContinue { handle },
                SdpAction::Disconnect(handle) => L2capAction::SdpDisconnect { handle },
            });
        }

        if let Some(action) = self.actions.pop_front() {
            return Some(match action {
                ControlAction::Connect {
                    handle,
                    psm,
                    params,
                } => L2capAction::Connect {
                    handle,
                    psm,
                    params,
                },
                ControlAction::Accept { cid, params } => L2capAction::Accept { cid, params },
                ControlAction::Reject { cid, result } => L2capAction::Reject { cid, result },
                ControlAction::Disconnect { cid } => L2capAction::Disconnect { cid },
            });
        }

        if let Some((cid, data)) = self.control.poll_frame() {
            return Some(L2capAction::Send { cid, data });
        }
        if let Some((cid, data)) = self.browsing.poll_frame() {
            return Some(L2capAction::Send { cid, data });
        }

        None
    }

    pub(crate) fn poll_event(&mut self) -> Option<AvrcpEvent<'_>> {
        let event = self.events.pop_front();
        if let Some(event) = event {
            return Some(match event {
                QueuedEvent::Connected { handle, role } => AvrcpEvent::Connected { handle, role },
                QueuedEvent::BrowsingConnected { handle } => {
                    AvrcpEvent::BrowsingConnected { handle }
                }
                QueuedEvent::BrowsingDisconnected { handle } => {
                    AvrcpEvent::BrowsingDisconnected { handle }
                }
                QueuedEvent::Passthrough {
                    handle,
                    operation,
                    pressed,
                } => AvrcpEvent::Passthrough {
                    handle,
                    operation,
                    pressed,
                },
                QueuedEvent::Notification { handle, event } => {
                    AvrcpEvent::Notification { handle, event }
                }
                QueuedEvent::Volume { handle, absolute } => AvrcpEvent::Volume { handle, absolute },
                QueuedEvent::Metadata { handle, block, len } => AvrcpEvent::Metadata {
                    handle,
                    attributes: &self.metadata[usize::from(block)]
                        [..usize::from(len).min(METADATA)],
                },
                QueuedEvent::PlayStatus { handle, status } => {
                    AvrcpEvent::PlayStatus { handle, status }
                }
                QueuedEvent::Capabilities {
                    handle,
                    capability,
                    data,
                    len,
                } => AvrcpEvent::Capabilities {
                    handle,
                    capability,
                    data,
                    len,
                },
                QueuedEvent::UnitInfo {
                    handle,
                    unit_type,
                    company_id,
                    unit_id,
                } => AvrcpEvent::UnitInfo {
                    handle,
                    unit_type,
                    company_id,
                    unit_id,
                },
                QueuedEvent::SubunitInfo { handle, page, data } => {
                    AvrcpEvent::SubunitInfo { handle, page, data }
                }
                QueuedEvent::BrowsingResponse {
                    handle,
                    pdu,
                    status,
                    uid_counter,
                    item_count,
                } => AvrcpEvent::BrowsingResponse {
                    handle,
                    pdu,
                    status,
                    uid_counter,
                    item_count,
                },
                QueuedEvent::Disconnected { handle, reason } => {
                    AvrcpEvent::Disconnected { handle, reason }
                }
                QueuedEvent::SecurityRequired {
                    handle,
                    requirements,
                } => AvrcpEvent::SecurityRequired {
                    handle,
                    requirements,
                },
                QueuedEvent::DiscoveryFallback { handle, error } => {
                    AvrcpEvent::DiscoveryFallback { handle, error }
                }
                QueuedEvent::Error(error) => AvrcpEvent::Error(error),
            });
        }

        None
    }
}
