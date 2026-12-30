//! Bind the multiplexer to an L2CAP link and handle L2CAP callbacks.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    pub(super) fn bind_handle(&mut self, handle: ConnHandle) -> Result<(), Error> {
        match self.handle {
            Some(current) if current != handle => Err(Error::UnexpectedState),
            Some(_) => Ok(()),
            None => {
                self.handle = Some(handle);
                Ok(())
            }
        }
    }

    pub(super) fn on_l2cap_request(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    ) -> Result<(), Error> {
        if psm != frame::PSM {
            return Ok(());
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        if self.handle.is_none() {
            self.handle = Some(handle);
        }
        if self.server_channels == 0 {
            warn!(
                "rfcomm",
                "channel rejected",
                text("no server channel is listened on")
            );
            self.queue_reject(cid, ConnectionResult::PsmNotSupported)?;
            return Ok(());
        }
        if self.cid.is_some() || !matches!(self.mux_state, MuxState::Closed) {
            warn!(
                "rfcomm",
                "channel rejected",
                text("multiplexer already active")
            );
            self.queue_reject(cid, ConnectionResult::NoResourcesAvailable)?;
            return Ok(());
        }
        self.cid = Some(cid);
        self.role = Some(RfcommRole::Acceptor);
        self.mux_state = MuxState::WaitSabm;
        self.mux_deadline = None;
        self.peer_l2cap_mtu = self.config.l2cap_params.mtu;
        self.local_frame_size = self.config.max_frame_size;
        self.queue_accept(cid)
    }

    pub(super) fn on_l2cap_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    ) -> Result<(), Error> {
        if psm != frame::PSM {
            return Ok(());
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        match self.cid {
            Some(current) if current == cid => {}
            None if matches!(direction, ChannelDirection::Inbound)
                && self.server_channels != 0
                && matches!(self.mux_state, MuxState::Closed) =>
            {
                self.handle = Some(handle);
                self.cid = Some(cid);
                self.role = Some(RfcommRole::Acceptor);
                self.mux_state = MuxState::WaitSabm;
            }
            None if matches!(direction, ChannelDirection::Outbound)
                && matches!(self.mux_state, MuxState::WaitL2cap) =>
            {
                self.handle = Some(handle);
                self.cid = Some(cid);
                self.role = Some(RfcommRole::Initiator);
            }
            _ => return Ok(()),
        }

        self.peer_l2cap_mtu = mtu.max(5);
        self.local_frame_size = self.config.max_frame_size.min(mtu.saturating_sub(5)).max(1);

        match direction {
            ChannelDirection::Outbound => {
                self.role = Some(RfcommRole::Initiator);
                self.mux_state = MuxState::WaitUa;
                self.mux_retries = 0;
                self.send_control(0, FrameType::Sabm, true, self.command_bit())?;
                self.mux_deadline = Some(self.now.wrapping_add(self.config.response_timeout));
            }
            ChannelDirection::Inbound => {
                self.role = Some(RfcommRole::Acceptor);
                self.mux_state = MuxState::WaitSabm;
                self.mux_deadline = None;
            }
        }
        debug!("rfcomm", "multiplexer starting", |line| {
            line.text(if matches!(direction, ChannelDirection::Outbound) {
                "sabm sent"
            } else {
                "waiting for peer sabm"
            });
        });
        Ok(())
    }

    pub(super) fn on_l2cap_data(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        if self.cid != Some(cid) {
            return Ok(());
        }
        self.pump_rx();
        // A command that waited for room may have ended the multiplexer.
        if self.cid != Some(cid) {
            return Ok(());
        }
        if self.rx_backlog.push_slice(data).is_err() {
            self.rx_dropped = self.rx_dropped.saturating_add(1);
            warn!(
                "rfcomm",
                "receive backlog full",
                text("sdu dropped"),
                dec("dropped", self.rx_dropped)
            );
            self.emit(EventMeta::Error(Error::NoResources));
            return Err(Error::NoResources);
        }
        self.pump_rx();
        Ok(())
    }

    pub(super) fn on_mux_open(&mut self) -> Result<(), Error> {
        self.mux_state = MuxState::Open;
        self.mux_deadline = None;
        self.mux_retries = 0;
        if let Some(handle) = self.handle {
            info!("rfcomm", "multiplexer open", u16("handle", handle.raw()));
            self.emit(EventMeta::Connected { handle, dlci: 0 });
        }
        self.start_pending_outbound();
        self.pump_tx();
        Ok(())
    }
}
