//! Public server/client channel operations: listen, connect, send, close.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    /// Registers a server channel for inbound DLCs.
    ///
    /// `handle` binds the session to an ACL connection. A session may listen on
    /// several server channels, but only one ACL connection at a time.
    pub fn listen(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        server_channel: u8,
    ) -> Result<(), Error> {
        self.now = now;
        self.bind_handle(handle)?;
        if !frame::is_server_channel(server_channel) {
            return Err(Error::InvalidParameter);
        }
        if matches!(self.role, Some(RfcommRole::Initiator))
            && !matches!(self.mux_state, MuxState::Closed)
        {
            return Err(Error::UnexpectedState);
        }
        self.server_channels |= 1u32 << (server_channel - 1);
        Ok(())
    }

    /// Stops listening on a server channel.
    pub fn unlisten(&mut self, server_channel: u8) -> Result<(), Error> {
        if !frame::is_server_channel(server_channel) {
            return Err(Error::InvalidParameter);
        }
        let mask = 1u32 << (server_channel - 1);
        if self.server_channels & mask == 0 {
            return Err(Error::NotFound);
        }
        self.server_channels &= !mask;
        Ok(())
    }

    /// Opens `server_channel` as an outbound DLC.
    ///
    /// If the multiplexer is not open yet, the session opens L2CAP to PSM
    /// `0x0003`, starts the multiplexer, and then opens the DLC. Several DLCs
    /// may be queued before the multiplexer becomes ready.
    pub fn connect(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        server_channel: u8,
    ) -> Result<(), Error> {
        self.now = now;
        self.bind_handle(handle)?;
        if !frame::is_server_channel(server_channel) {
            return Err(Error::InvalidParameter);
        }
        if matches!(self.role, Some(RfcommRole::Acceptor))
            && !matches!(self.mux_state, MuxState::Closed)
        {
            return Err(Error::UnexpectedState);
        }
        self.role = Some(RfcommRole::Initiator);
        match self.mux_state {
            MuxState::Open => self.start_dlc(server_channel),
            MuxState::Closed => {
                if self.pending_outbound.contains(&server_channel) {
                    return Err(Error::UnexpectedState);
                }
                self.pending_outbound
                    .push(server_channel)
                    .map_err(|_| Error::NoResources)?;
                self.mux_state = MuxState::WaitL2cap;
                self.queue_connect()
            }
            MuxState::WaitL2cap => {
                if self.pending_outbound.contains(&server_channel) {
                    return Err(Error::UnexpectedState);
                }
                self.pending_outbound
                    .push(server_channel)
                    .map_err(|_| Error::NoResources)?;
                Ok(())
            }
            MuxState::Closing => Err(Error::UnexpectedState),
            MuxState::WaitSabm | MuxState::WaitUa => {
                if self.pending_outbound.contains(&server_channel) {
                    return Err(Error::UnexpectedState);
                }
                self.pending_outbound
                    .push(server_channel)
                    .map_err(|_| Error::NoResources)?;
                Ok(())
            }
        }
    }

    /// Accepts a DLC that was reported with [`RfcommEvent::Incoming`].
    pub fn accept(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.now = now;
        let index = self.dlc_index(dlci).ok_or(Error::NotFound)?;
        if self.dlcs[index].state == DlcState::Incoming {
            self.accept_dlc(index)?;
        }
        Ok(())
    }

    /// Rejects a DLC that was reported with [`RfcommEvent::Incoming`].
    pub fn reject(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.now = now;
        let index = self.dlc_index(dlci).ok_or(Error::NotFound)?;
        if !matches!(
            self.dlcs[index].state,
            DlcState::Incoming | DlcState::WaitSabm
        ) {
            return Err(Error::UnexpectedState);
        }
        let handle = self.handle;
        let dlci = self.dlcs[index].dlci;
        warn!(
            "rfcomm",
            "dlc rejected",
            u8("dlci", dlci),
            text("rejected by application")
        );
        self.send_control(dlci, FrameType::Dm, true, self.response_bit())?;
        let _ = self.dlcs.remove(index);
        if let Some(handle) = handle {
            self.emit(EventMeta::Closed {
                handle,
                dlci,
                reason: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
            });
        }
        Ok(())
    }

    /// Queues data for an open DLC.
    ///
    /// The whole slice is accepted or none of it is. Data larger than the
    /// negotiated frame size is fragmented across frames, subject to credit
    /// flow control. Returns [`Error::WouldBlock`] when the per-DLC TX buffer
    /// cannot hold the slice right now, and [`Error::NoResources`] when the
    /// slice can never fit in the configured capacity.
    pub fn send(&mut self, dlci: u8, data: &[u8]) -> Result<(), Error> {
        let index = self.dlc_index(dlci).ok_or(Error::NotFound)?;
        if self.dlcs[index].state != DlcState::Open {
            return Err(Error::UnexpectedState);
        }
        if data.is_empty() {
            return Ok(());
        }
        if data.len() > TX_CAPACITY {
            return Err(Error::NoResources);
        }
        if self.dlcs[index].tx.len() + data.len() > TX_CAPACITY {
            return Err(Error::WouldBlock);
        }
        for &byte in data {
            self.dlcs[index]
                .tx
                .push_back(byte)
                .map_err(|_| Error::NoResources)?;
        }
        self.pump_tx();
        let dlc = &self.dlcs[index];
        if !dlc.tx.is_empty() {
            if self.flow_off {
                debug!(
                    "rfcomm",
                    "transmit waiting",
                    u8("dlci", dlc.dlci),
                    text("aggregate flow control off")
                );
            } else if dlc.credit_based && dlc.tx_credits == 0 {
                debug!(
                    "rfcomm",
                    "transmit waiting",
                    u8("dlci", dlc.dlci),
                    text("no transmit credits")
                );
            } else if dlc.remote_flow_control {
                debug!(
                    "rfcomm",
                    "transmit waiting",
                    u8("dlci", dlc.dlci),
                    text("peer flow control off")
                );
            }
        }
        Ok(())
    }

    /// Returns whether a DLC has no information bytes waiting for a frame.
    ///
    /// Profile engines use this to avoid appending a new AT line to a frame
    /// that is still waiting for RFCOMM credits; some peers (Zephyr's HFP
    /// implementation, for example) parse only one AT line per RFCOMM frame.
    #[must_use]
    pub fn tx_is_empty(&self, dlci: u8) -> bool {
        match self.dlc_index(dlci) {
            Some(index) => self.dlcs[index].tx.is_empty(),
            None => true,
        }
    }

    /// Returns the number of bytes that can still be queued for a DLC.
    ///
    /// The result is zero when the DLC does not exist or its per-DLC transmit
    /// buffer is full.
    #[must_use]
    pub fn tx_free(&self, dlci: u8) -> usize {
        match self.dlc_index(dlci) {
            Some(index) => TX_CAPACITY.saturating_sub(self.dlcs[index].tx.len()),
            None => 0,
        }
    }

    /// Closes a DLC.
    ///
    /// The session uses the most recent `now` supplied by another call.
    pub fn close(&mut self, dlci: u8) -> Result<(), Error> {
        let index = self.dlc_index(dlci).ok_or(Error::NotFound)?;
        match self.dlcs[index].state {
            DlcState::Incoming => {
                self.reject(self.now, dlci)?;
            }
            DlcState::WaitPnResponse | DlcState::WaitSabm | DlcState::WaitUa => {
                let handle = self.handle;
                let dlci = self.dlcs[index].dlci;
                self.send_control(dlci, FrameType::Disc, true, self.command_bit())?;
                let _ = self.dlcs.remove(index);
                if let Some(handle) = handle {
                    self.emit(EventMeta::Closed {
                        handle,
                        dlci,
                        reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                    });
                }
            }
            DlcState::Open => {
                self.dlcs[index].state = DlcState::Closing;
                self.dlcs[index].tx.clear();
                self.dlcs[index].retries = 0;
                self.dlcs[index].deadline =
                    Some(self.now.wrapping_add(self.config.response_timeout));
                let dlci = self.dlcs[index].dlci;
                self.send_control(dlci, FrameType::Disc, true, self.command_bit())?;
            }
            DlcState::Closing => {}
        }
        Ok(())
    }

    /// Closes a DLC at `now`.
    ///
    /// This is the time-aware form of [`Self::close`]. The session uses the
    /// supplied time for the disconnect response deadline.
    pub fn close_at(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.now = now;
        self.close(dlci)
    }

    /// Closes the multiplexer and releases the L2CAP channel.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let Some(cid) = self.cid else {
            return Err(Error::UnexpectedState);
        };
        match self.mux_state {
            MuxState::Open => {
                self.send_control(0, FrameType::Disc, true, self.command_bit())?;
                self.mux_state = MuxState::Closing;
                self.mux_deadline = Some(now.wrapping_add(self.config.response_timeout));
                self.mux_retries = 0;
                let reason = Status::CONNECTION_TERMINATED_BY_LOCAL_HOST;
                self.close_all(reason);
                Ok(())
            }
            MuxState::Closed => {
                self.reset_link(false);
                self.queue_disconnect(cid)
            }
            _ => {
                self.close_all(Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);
                self.reset_link(false);
                self.queue_disconnect(cid)
            }
        }
    }
}
