//! Deadlines, timeouts, L2CAP actions, events, and core events.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    /// Returns the next profile deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = self.mux_deadline;
        for dlc in &self.dlcs {
            if let Some(candidate) = dlc.deadline {
                deadline = Some(match deadline {
                    Some(current) if Instant::reached(candidate, current) => current,
                    _ => candidate,
                });
            }
        }
        deadline
    }

    /// Expires timers and retries outstanding procedures.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;

        if let Some(deadline) = self.mux_deadline
            && Instant::reached(now, deadline)
        {
            self.mux_deadline = None;
            match self.mux_state {
                MuxState::WaitUa => {
                    warn!(
                        "rfcomm",
                        "multiplexer procedure timed out",
                        text("sabm"),
                        dec("retry", u32::from(self.mux_retries))
                    );
                    if self.mux_retries < self.config.max_retries {
                        self.mux_retries = self.mux_retries.saturating_add(1);
                        if self
                            .send_control(0, FrameType::Sabm, true, self.command_bit())
                            .is_ok()
                        {
                            self.mux_deadline =
                                Some(now.wrapping_add(self.config.response_timeout));
                        }
                    } else {
                        self.abort_mux(Status::CONNECTION_TIMEOUT);
                    }
                }
                MuxState::Closing => {
                    warn!(
                        "rfcomm",
                        "multiplexer procedure timed out",
                        text("disc"),
                        dec("retry", u32::from(self.mux_retries))
                    );
                    if self.mux_retries < self.config.max_retries {
                        self.mux_retries = self.mux_retries.saturating_add(1);
                        if self
                            .send_control(0, FrameType::Disc, true, self.command_bit())
                            .is_ok()
                        {
                            self.mux_deadline =
                                Some(now.wrapping_add(self.config.response_timeout));
                        }
                    } else {
                        self.abort_mux(Status::CONNECTION_TIMEOUT);
                    }
                }
                _ => {}
            }
        }

        let mut index = self.dlcs.len();
        while index > 0 {
            index -= 1;
            let Some(deadline) = self.dlcs[index].deadline else {
                continue;
            };
            if !Instant::reached(now, deadline) {
                continue;
            }
            warn!("rfcomm", "dlc procedure timed out", |line| {
                line.u8("dlci", self.dlcs[index].dlci);
                line.text(match self.dlcs[index].state {
                    DlcState::WaitPnResponse => "pn",
                    DlcState::WaitSabm => "pn response",
                    DlcState::WaitUa => "sabm",
                    DlcState::Closing => "disc",
                    DlcState::Incoming | DlcState::Open => "idle",
                });
                line.dec("retry", u32::from(self.dlcs[index].retries));
            });
            match self.dlcs[index].state {
                DlcState::WaitPnResponse => {
                    if self.dlcs[index].retries < self.config.max_retries {
                        self.dlcs[index].retries = self.dlcs[index].retries.saturating_add(1);
                        self.dlcs[index].deadline =
                            Some(now.wrapping_add(self.config.response_timeout));
                        let _ = self.send_pn_command(index);
                    } else {
                        self.abort_dlc(index, Status::CONNECTION_TIMEOUT);
                    }
                }
                DlcState::WaitSabm => {
                    if self.dlcs[index].retries < self.config.max_retries {
                        self.dlcs[index].retries = self.dlcs[index].retries.saturating_add(1);
                        self.dlcs[index].deadline =
                            Some(now.wrapping_add(self.config.response_timeout));
                        let _ = self.send_pn_response(index);
                    } else {
                        self.abort_dlc(index, Status::CONNECTION_TIMEOUT);
                    }
                }
                DlcState::WaitUa => {
                    if self.dlcs[index].retries < self.config.max_retries {
                        self.dlcs[index].retries = self.dlcs[index].retries.saturating_add(1);
                        self.dlcs[index].deadline =
                            Some(now.wrapping_add(self.config.response_timeout));
                        let _ = self.send_sabm(index);
                    } else {
                        self.abort_dlc(index, Status::CONNECTION_TIMEOUT);
                    }
                }
                DlcState::Closing => {
                    if self.dlcs[index].retries < self.config.max_retries {
                        self.dlcs[index].retries = self.dlcs[index].retries.saturating_add(1);
                        self.dlcs[index].deadline =
                            Some(now.wrapping_add(self.config.response_timeout));
                        let dlci = self.dlcs[index].dlci;
                        let _ = self.send_control(dlci, FrameType::Disc, true, self.command_bit());
                    } else {
                        self.finish_close(index, Status::CONNECTION_TIMEOUT);
                    }
                }
                DlcState::Incoming | DlcState::Open => {
                    self.dlcs[index].deadline = None;
                }
            }
        }

        self.start_pending_outbound();
        self.pump_tx();
        self.pump_rx();
    }

    /// Returns the next queued action.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        if let Some((cid, len)) = self.take_credit_grant() {
            return Some(L2capAction::Send {
                cid,
                data: &self.credit_frame[..len],
            });
        }
        let action = self.actions.pop_front()?;
        if matches!(action, ActionMeta::Send { .. }) {
            self.pending_sends = self.pending_sends.saturating_sub(1);
            if self.pending_sends == 0 {
                // The buffer is free again, and admission control has to see
                // that before the next frame is queued. The returned slice
                // stays valid until then.
                self.action_data_len = 0;
            }
        }
        Some(match action {
            ActionMeta::Connect {
                handle,
                psm,
                params,
            } => L2capAction::Connect {
                handle,
                psm,
                params,
            },
            ActionMeta::Accept { cid, params } => L2capAction::Accept { cid, params },
            ActionMeta::Reject { cid, result } => L2capAction::Reject { cid, result },
            ActionMeta::Send { cid, offset, len } => L2capAction::Send {
                cid,
                data: &self.action_data[offset..offset + len],
            },
            ActionMeta::Disconnect { cid } => L2capAction::Disconnect { cid },
        })
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        !self.actions.is_empty() || (self.cid.is_some() && self.credit_grant_due().is_some())
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<RfcommEvent<'_>> {
        self.pump_rx();
        let event = self.events.pop_front()?;
        Some(match event {
            EventMeta::Connected { handle, dlci } => RfcommEvent::Connected { handle, dlci },
            EventMeta::Incoming {
                handle,
                dlci,
                server_channel,
            } => RfcommEvent::Incoming {
                handle,
                dlci,
                server_channel,
            },
            EventMeta::ChannelOpened { handle, dlci } => {
                RfcommEvent::ChannelOpened { handle, dlci }
            }
            EventMeta::Data {
                handle,
                dlci,
                len,
                data,
            } => {
                let len = usize::from(len);
                self.rx_scratch[..len].copy_from_slice(&data[..len]);
                RfcommEvent::Data {
                    handle,
                    dlci,
                    data: &self.rx_scratch[..len],
                }
            }
            EventMeta::Closed {
                handle,
                dlci,
                reason,
            } => RfcommEvent::Closed {
                handle,
                dlci,
                reason,
            },
            EventMeta::Credit {
                handle,
                dlci,
                credits,
            } => RfcommEvent::Credit {
                handle,
                dlci,
                credits,
            },
            EventMeta::Error(error) => RfcommEvent::Error(error),
        })
    }

    /// Consumes one core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;
        if let Some(link) = event.link() {
            return match link {
                LinkEvent::Connected { handle, .. } => {
                    if self.handle.is_none() {
                        self.handle = Some(handle);
                    }
                    Ok(())
                }
                LinkEvent::Disconnected { handle, reason } => {
                    if self.handle.is_some() && self.handle != Some(handle) {
                        return Ok(());
                    }
                    self.close_all(reason);
                    self.reset_link(true);
                    Ok(())
                }
                LinkEvent::SecurityState { .. } | LinkEvent::SecurityRequired { .. } => Ok(()),
            };
        }
        let Some(l2cap) = event.l2cap() else {
            return Ok(());
        };
        match l2cap {
            L2capEvent::Request { handle, cid, psm } => self.on_l2cap_request(handle, cid, psm),
            L2capEvent::Opened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => self.on_l2cap_opened(handle, cid, psm, mtu, direction),
            L2capEvent::Data { handle, cid, data } => self.on_l2cap_data(handle, cid, data),
            L2capEvent::Closed {
                handle,
                cid,
                reason,
                ..
            } => {
                if self.handle.is_some() && self.handle != Some(handle) {
                    return Ok(());
                }
                if self.cid != Some(cid) {
                    return Ok(());
                }
                self.close_all(reason);
                self.reset_link(false);
                Ok(())
            }
            L2capEvent::TxReady { cid } => {
                if self.cid == Some(cid) {
                    self.start_pending_outbound();
                    self.pump_tx();
                }
                Ok(())
            }
        }
    }
}
