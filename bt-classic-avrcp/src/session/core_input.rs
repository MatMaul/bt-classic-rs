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
                L2capEvent::TxReady { cid } => {
                    self.set_in_flight(cid, false);
                    Ok(())
                }
            };
        }
        if let Event::L2capChannelReconfigured { cid, .. } = *event {
            // The core drops a frame that it gets during the reconfiguration
            // and does not report the channel as ready for it.
            self.set_in_flight(cid, false);
            return Ok(());
        }
        if event.sdp().is_none() {
            return Ok(());
        }
        if self.role != AvrcpRole::Controller {
            return Ok(());
        }
        match self.discovery.handle_event(event) {
            Ok(SdpProbeOutcome::Complete { info, .. }) => {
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
            Ok(SdpProbeOutcome::Record { .. } | SdpProbeOutcome::Ignored) => Ok(()),
            Err(error) => {
                let error = Error::from(error);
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
        self.sending = None;
        if let Some(action) = self.discovery.pop_action() {
            return Some(action);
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
            self.sending = Some(cid);
            return Some(L2capAction::Send { cid, data });
        }
        if let Some((cid, data)) = self.browsing.poll_frame() {
            self.sending = Some(cid);
            return Some(L2capAction::Send { cid, data });
        }

        None
    }

    /// Notes that the last action did not fail.
    ///
    /// A frame is with the core now, so its channel waits for
    /// [`L2capEvent::TxReady`] before it hands out the next one.
    pub(crate) fn action_applied(&mut self) {
        if let Some(cid) = self.sending.take() {
            self.set_in_flight(cid, true);
        }
    }

    fn set_in_flight(&mut self, cid: ChannelId, in_flight: bool) {
        if self.control.cid == Some(cid) {
            self.control.in_flight = in_flight;
        } else if self.browsing.cid == Some(cid) {
            self.browsing.in_flight = in_flight;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    type TestEngine = Engine<512, 512, 672, 512, 16>;

    fn cid(raw: u16) -> ChannelId {
        ChannelId::new(raw).unwrap()
    }

    fn receive(engine: &mut TestEngine, event: Event<'_>) {
        engine.handle_core_event(Instant::ZERO, &event).unwrap();
    }

    fn open(engine: &mut TestEngine, raw: u16, psm: u16) {
        let event = Event::L2capChannelOpened {
            handle: ConnHandle::new(1).unwrap(),
            cid: cid(raw),
            psm,
            mtu: DEFAULT_MTU,
            direction: ChannelDirection::Inbound,
        };
        receive(engine, event);
    }

    /// A target with two messages for the control channel 0x40 and two for the
    /// browsing channel 0x41.
    fn target_with_messages() -> TestEngine {
        let mut engine = TestEngine::new(AvrcpRole::Target, AvrcpConfig::default()).unwrap();
        open(&mut engine, 0x40, CONTROL_PSM);
        open(&mut engine, 0x41, BROWSING_PSM);
        for transaction in 0..2 {
            let response = MessageType::Response;
            engine.control.enqueue(transaction, response, &[0]).unwrap();
            engine
                .browsing
                .enqueue(transaction, response, &[0])
                .unwrap();
        }
        engine
    }

    /// Returns the channel of the next frame. The core takes the frame.
    fn send_one(engine: &mut TestEngine) -> Option<u16> {
        let raw = match engine.poll_action()? {
            L2capAction::Send { cid, .. } => cid.raw(),
            other => panic!("unexpected action {other:?}"),
        };
        engine.action_applied();
        Some(raw)
    }

    #[test]
    fn a_busy_channel_does_not_hold_back_the_other() {
        let mut engine = target_with_messages();
        assert_eq!(send_one(&mut engine), Some(0x40));
        assert_eq!(send_one(&mut engine), Some(0x41));
        assert_eq!(send_one(&mut engine), None);

        receive(&mut engine, Event::L2capTxReady { cid: cid(0x40) });
        assert_eq!(send_one(&mut engine), Some(0x40));
        assert_eq!(send_one(&mut engine), None);

        receive(&mut engine, Event::L2capTxReady { cid: cid(0x41) });
        assert_eq!(send_one(&mut engine), Some(0x41));
    }

    #[test]
    fn a_channel_does_not_wait_for_a_frame_that_is_gone() {
        // The core refused the first frame.
        let mut engine = target_with_messages();
        assert!(engine.poll_action().is_some());
        assert_eq!(send_one(&mut engine), Some(0x40));

        // It dropped the first frame, because the peer changed the channel.
        let mut engine = target_with_messages();
        assert_eq!(send_one(&mut engine), Some(0x40));
        let event = Event::L2capChannelReconfigured {
            handle: ConnHandle::new(1).unwrap(),
            cid: cid(0x40),
            mtu: DEFAULT_MTU,
        };
        receive(&mut engine, event);
        assert_eq!(send_one(&mut engine), Some(0x40));

        // The browsing channel closed with its frame and opened again.
        assert_eq!(send_one(&mut engine), Some(0x41));
        let event = Event::L2capChannelClosed {
            handle: ConnHandle::new(1).unwrap(),
            cid: cid(0x41),
            psm: BROWSING_PSM,
            direction: ChannelDirection::Inbound,
            reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
        };
        receive(&mut engine, event);
        open(&mut engine, 0x41, BROWSING_PSM);
        let response = MessageType::Response;
        engine.browsing.enqueue(2, response, &[0]).unwrap();
        assert_eq!(send_one(&mut engine), Some(0x41));
    }
}
