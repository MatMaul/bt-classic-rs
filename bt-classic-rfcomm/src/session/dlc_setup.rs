//! DLC parameter negotiation and start/accept/open flows.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    /// Sends what had to wait for room: the answers to accepted DLCs and the
    /// frames that end a DLC or the multiplexer.
    pub(super) fn send_deferred(&mut self) {
        if self.mux_disc_waits {
            let disc = self.send_control(0, FrameType::Disc, true, self.command_bit());
            self.mux_disc_waits = disc.is_err();
        }
        for index in (0..self.dlcs.len()).rev() {
            if self.dlcs[index].accepted
                && let Err(error) = self.accept_dlc(index)
            {
                self.emit(EventMeta::Error(error));
            }
            // Cancel and Reject end the DLC with their frame, and `Closed`
            // needs a place for that.
            if let DlcState::Ending(last_frame) = self.dlcs[index].state
                && (last_frame == LastFrame::Disc || !self.events.is_full())
            {
                self.send_last_frame(index, last_frame);
            }
        }
    }

    fn send_last_frame(&mut self, index: usize, last_frame: LastFrame) {
        let dlci = self.dlcs[index].dlci;
        let (frame_type, command) = match last_frame {
            LastFrame::Disc | LastFrame::Cancel => (FrameType::Disc, self.command_bit()),
            LastFrame::Reject => (FrameType::Dm, self.response_bit()),
        };
        if self.send_control(dlci, frame_type, true, command).is_err() {
            return;
        }
        match last_frame {
            LastFrame::Disc => self.dlcs[index].state = DlcState::Closing,
            LastFrame::Cancel => {
                self.finish_close(index, Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);
            }
            LastFrame::Reject => {
                self.finish_close(index, Status::REJECTED_DUE_TO_LIMITED_RESOURCES);
            }
        }
    }

    pub(super) fn start_pending_outbound(&mut self) {
        if !matches!(self.mux_state, MuxState::Open) {
            return;
        }
        while let Some(server_channel) = self.pending_outbound.pop() {
            if !self.has_room(1, MAX_CONTROL_FRAME) {
                debug!(
                    "rfcomm",
                    "dlc start deferred",
                    u8("server_channel", server_channel),
                    text("action queue full")
                );
                let _ = self.pending_outbound.push(server_channel);
                return;
            }
            if let Err(error) = self.start_dlc(server_channel) {
                self.emit(EventMeta::Error(error));
            }
        }
    }

    pub(super) fn start_dlc(&mut self, server_channel: u8) -> Result<(), Error> {
        if !frame::is_server_channel(server_channel) {
            return Err(Error::InvalidParameter);
        }
        let dlci = frame::dlci_for(server_channel, true);
        if self.dlc_index(dlci).is_some() {
            return Err(Error::UnexpectedState);
        }
        if self.dlcs.len() >= MAX_DLCS {
            warn!(
                "rfcomm",
                "dlc rejected",
                u8("server_channel", server_channel),
                text("no free dlc slot")
            );
            return Err(Error::NoResources);
        }
        let mut dlc = Dlc::new(dlci, self.config);
        dlc.state = DlcState::WaitPnResponse;
        dlc.credit_based = true;
        dlc.tx_credits = 0;
        dlc.peer_mtu = self.local_frame_size;
        dlc.rx_credits = u16::from(self.config.initial_credits);
        dlc.deadline = Some(self.now.wrapping_add(self.config.response_timeout));
        self.dlcs.push(dlc).map_err(|_| Error::NoResources)?;
        let index = self.dlcs.len() - 1;
        debug!(
            "rfcomm",
            "dlc started",
            u8("server_channel", server_channel),
            u8("dlci", dlci),
            text("pn sent")
        );
        if let Err(error) = self.send_pn_command(index) {
            let _ = self.dlcs.remove(index);
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn send_pn_command(&mut self, index: usize) -> Result<(), Error> {
        let dlci = self.dlcs[index].dlci;
        let pn = Pn {
            dlci,
            flow_control: mcc::PN_FLOW_CONTROL_COMMAND,
            priority: 0,
            ack_timer: 0,
            max_frame_size: self.local_frame_size,
            max_retransmissions: 0,
            credits: self.config.initial_credits,
        };
        let mut value = [0u8; Pn::LEN];
        pn.encode(&mut value);
        self.send_mcc(MccType::Pn, true, &value)
    }

    pub(super) fn send_pn_response(&mut self, index: usize) -> Result<(), Error> {
        let dlc = &self.dlcs[index];
        // A peer that opened the DLC without sending a PN command did not tell
        // us whether it supports credit-based flow control. Answer without
        // credits instead of claiming a mode the peer never asked for; a PN
        // response that arrives later upgrades the DLC through `apply_pn`.
        let credit_based = dlc.peer_pn.map(Pn::credit_based).unwrap_or(false);
        debug!("rfcomm", "pn negotiated", |line| {
            line.u8("dlci", dlc.dlci);
            line.bool("credit_based", credit_based);
            if credit_based {
                line.dec("credits", u32::from(dlc.rx_credits.min(255)));
            } else {
                line.text("peer sent no pn; no credit mode");
            }
        });
        let pn = Pn {
            dlci: dlc.dlci,
            flow_control: if credit_based {
                mcc::PN_FLOW_CONTROL_RESPONSE
            } else {
                0
            },
            priority: dlc.peer_pn.map(|pn| pn.priority).unwrap_or(0),
            ack_timer: dlc.peer_pn.map(|pn| pn.ack_timer).unwrap_or(0),
            max_frame_size: dlc.peer_mtu,
            max_retransmissions: 0,
            credits: if credit_based {
                dlc.rx_credits.min(255) as u8
            } else {
                0
            },
        };
        let mut value = [0u8; Pn::LEN];
        pn.encode(&mut value);
        self.send_mcc(MccType::Pn, false, &value)
    }

    pub(super) fn send_sabm(&mut self, index: usize) -> Result<(), Error> {
        let dlci = self.dlcs[index].dlci;
        self.send_control(dlci, FrameType::Sabm, true, self.command_bit())?;
        self.dlcs[index].state = DlcState::WaitUa;
        self.dlcs[index].deadline = Some(self.now.wrapping_add(self.config.response_timeout));
        Ok(())
    }

    pub(super) fn send_ua(&mut self, index: usize) -> Result<(), Error> {
        let dlci = self.dlcs[index].dlci;
        self.send_control(dlci, FrameType::Ua, true, self.response_bit())
    }

    /// Answers a DLC that the application accepted.
    ///
    /// The answer goes out as a whole. Without room for all of it the DLC stays
    /// as it is, and [`Self::send_deferred`] tries again later.
    pub(super) fn accept_dlc(&mut self, index: usize) -> Result<(), Error> {
        if self.dlcs[index].state != DlcState::Incoming {
            return Ok(());
        }
        self.dlcs[index].accepted = true;
        // A PN response, and a UA with an MSC command.
        let frames = usize::from(self.dlcs[index].peer_pn.is_some())
            + 2 * usize::from(self.dlcs[index].sabm_received);
        // The answer can bring two events, the credits and the open DLC.
        let events_fit = self.events.is_empty() || self.events.len() + 2 <= MAX_EVENTS;
        if !events_fit || !self.has_room(frames, frames * MAX_CONTROL_FRAME) {
            debug!(
                "rfcomm",
                "dlc answer deferred",
                u8("dlci", self.dlcs[index].dlci),
                text("queue full")
            );
            return Ok(());
        }
        debug!(
            "rfcomm",
            "dlc accepted",
            u8("dlci", self.dlcs[index].dlci),
            bool("pn_received", self.dlcs[index].peer_pn.is_some())
        );
        let answered = self.answer_dlc(index);
        if answered.is_err() {
            // The caller has the error, so nothing may try again by itself.
            self.dlcs[index].accepted = false;
        }
        answered
    }

    fn answer_dlc(&mut self, index: usize) -> Result<(), Error> {
        if let Some(pn) = self.dlcs[index].peer_pn {
            self.answer_pn(index, pn)?;
        }
        if self.dlcs[index].sabm_received {
            self.send_ua(index)?;
            self.open_dlc(index)?;
        } else {
            self.dlcs[index].state = DlcState::WaitSabm;
            self.dlcs[index].deadline = Some(self.now.wrapping_add(self.config.response_timeout));
            self.dlcs[index].retries = 0;
        }
        Ok(())
    }

    pub(super) fn open_dlc(&mut self, index: usize) -> Result<(), Error> {
        self.dlcs[index].state = DlcState::Open;
        self.dlcs[index].deadline = None;
        self.dlcs[index].retries = 0;
        let dlci = self.dlcs[index].dlci;
        info!(
            "rfcomm",
            "dlc opened",
            u8("dlci", dlci),
            u8("server_channel", frame::server_channel(dlci)),
            bool("credit_based", self.dlcs[index].credit_based)
        );
        let mut value = [0u8; Msc::LEN];
        Msc {
            dlci,
            signals: mcc::DEFAULT_V24,
        }
        .encode(&mut value);
        self.send_mcc(MccType::Msc, true, &value)?;
        if let Some(handle) = self.handle {
            self.emit(EventMeta::ChannelOpened { handle, dlci });
        }
        self.pump_tx();
        Ok(())
    }

    /// Applies a PN command of the peer and queues the response.
    ///
    /// A DLC that gets credits this way starts with the full grant, and the
    /// response tells the peer about it. Data has to wait until the response is
    /// queued, so the caller pumps it afterwards.
    pub(super) fn answer_pn(&mut self, index: usize, pn: Pn) -> Result<(), Error> {
        let had_credits = self.dlcs[index].credit_based;
        self.apply_pn(index, pn);
        if self.dlcs[index].credit_based && !had_credits {
            self.dlcs[index].rx_credits = u16::from(self.config.initial_credits);
        }
        self.send_pn_response(index)
    }

    pub(super) fn apply_pn(&mut self, index: usize, pn: Pn) {
        let local = self.local_frame_size;
        let peer_mtu = if pn.max_frame_size == 0 {
            local
        } else {
            pn.max_frame_size.min(local).max(1)
        };
        let credit_based = pn.credit_based();
        {
            let dlc = &mut self.dlcs[index];
            dlc.peer_mtu = peer_mtu;
            dlc.credit_based = credit_based;
            dlc.tx_credits = if credit_based {
                u16::from(pn.credits)
            } else {
                u16::MAX
            };
            dlc.remote_flow_control = false;
        }
        if credit_based
            && pn.credits > 0
            && let Some(handle) = self.handle
        {
            let dlci = self.dlcs[index].dlci;
            self.emit(EventMeta::Credit {
                handle,
                dlci,
                credits: pn.credits,
            });
        }
    }
}
