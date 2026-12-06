//! Outbound frame and L2CAP action queuing.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    pub(super) fn replenish_credits(&mut self, index: usize) {
        if !self.dlcs[index].credit_based {
            return;
        }
        let threshold = u16::from(self.config.initial_credits / 2).max(1);
        if self.dlcs[index].rx_credits > threshold {
            return;
        }
        let grant =
            u16::from(self.config.initial_credits).saturating_sub(self.dlcs[index].rx_credits);
        if grant == 0 {
            return;
        }
        let dlci = self.dlcs[index].dlci;
        if self.send_uih(dlci, Some(grant as u8), &[]).is_ok() {
            self.dlcs[index].rx_credits = self.dlcs[index].rx_credits.saturating_add(grant);
            debug!(
                "rfcomm",
                "credits granted",
                u8("dlci", dlci),
                dec("credits", u32::from(grant)),
                dec("rx_credits", u32::from(self.dlcs[index].rx_credits))
            );
        }
    }

    pub(super) fn send_mcc(
        &mut self,
        kind: MccType,
        command: bool,
        value: &[u8],
    ) -> Result<(), Error> {
        let mut info = [0u8; 2 + mcc::MAX_VALUE_LEN];
        let len = mcc::encode_info(&mut info, kind, command, value)?;
        self.send_uih(frame::CONTROL_DLCI, None, &info[..len])
    }

    pub(super) fn send_uih(
        &mut self,
        frame_dlci: u8,
        credit: Option<u8>,
        info: &[u8],
    ) -> Result<(), Error> {
        let control = frame::control(FrameType::Uih, credit.is_some());
        self.queue_frame(frame_dlci, self.command_bit(), control, credit, info)
    }

    pub(super) fn send_control(
        &mut self,
        frame_dlci: u8,
        frame_type: FrameType,
        pf: bool,
        command: bool,
    ) -> Result<(), Error> {
        let control = frame::control(frame_type, pf);
        self.queue_frame(frame_dlci, command, control, None, &[])
    }

    pub(super) fn queue_frame(
        &mut self,
        frame_dlci: u8,
        command: bool,
        control: u8,
        credit: Option<u8>,
        info: &[u8],
    ) -> Result<(), Error> {
        let cid = self.cid.ok_or(Error::UnexpectedState)?;
        let mut buffer = [0u8; MAX_FRAME_TOTAL];
        let len = frame::encode(&mut buffer, frame_dlci, command, control, credit, info)?;
        self.queue_send(cid, &buffer[..len])
    }

    pub(super) fn queue_connect(&mut self) -> Result<(), Error> {
        let handle = self.handle.ok_or(Error::UnexpectedState)?;
        self.queue_action(ActionMeta::Connect {
            handle,
            psm: frame::PSM,
            params: self.config.l2cap_params,
        })
    }

    pub(super) fn queue_accept(&mut self, cid: ChannelId) -> Result<(), Error> {
        self.queue_action(ActionMeta::Accept {
            cid,
            params: self.config.l2cap_params,
        })
    }

    pub(super) fn queue_reject(
        &mut self,
        cid: ChannelId,
        result: ConnectionResult,
    ) -> Result<(), Error> {
        self.queue_action(ActionMeta::Reject { cid, result })
    }

    pub(super) fn queue_disconnect(&mut self, cid: ChannelId) -> Result<(), Error> {
        self.queue_action(ActionMeta::Disconnect { cid })
    }

    pub(super) fn queue_action(&mut self, action: ActionMeta) -> Result<(), Error> {
        self.actions
            .push_back(action)
            .map_err(|_| Error::WouldBlock)
    }

    pub(super) fn queue_send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        if self.actions.is_full() {
            debug!("rfcomm", "transmit deferred", text("action queue full"));
            return Err(Error::WouldBlock);
        }
        if self.pending_sends == 0 {
            self.action_data_len = 0;
        }
        let end = self.action_data_len + data.len();
        if end > ACTION_DATA_LEN {
            warn!(
                "rfcomm",
                "transmit rejected",
                text("action data buffer full")
            );
            return Err(Error::NoResources);
        }
        self.action_data[self.action_data_len..end].copy_from_slice(data);
        let offset = self.action_data_len;
        self.action_data_len = end;
        self.actions
            .push_back(ActionMeta::Send {
                cid,
                offset,
                len: data.len(),
            })
            .map_err(|_| Error::WouldBlock)?;
        self.pending_sends = self.pending_sends.saturating_add(1);
        Ok(())
    }
}
