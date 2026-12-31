//! Outbound frame and L2CAP action queuing.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    /// Returns the DLC that is owed a credit grant.
    pub(super) fn credit_grant_due(&self) -> Option<usize> {
        let initial = u16::from(self.config.initial_credits);
        let threshold = initial / 2;
        self.dlcs.iter().position(|dlc| {
            dlc.state == DlcState::Open && dlc.credit_based && dlc.rx_credits <= threshold
        })
    }

    /// Encodes the next credit grant into `credit_frame`.
    ///
    /// The grant follows from the DLC state each time an action is polled, so
    /// a full action queue delays it but cannot lose it. It goes out ahead of
    /// queued frames, but not ahead of a PN frame. That may be the response
    /// that turns credits on or that states the current count.
    pub(super) fn take_credit_grant(&mut self) -> Option<(ChannelId, usize)> {
        let cid = self.cid?;
        let index = self.credit_grant_due()?;
        if self.pn_frame_queued() {
            return None;
        }
        let command = self.command_bit();
        let dlc = &mut self.dlcs[index];
        let grant = u16::from(self.config.initial_credits) - dlc.rx_credits;
        let len = frame::encode(
            &mut self.credit_frame,
            dlc.dlci,
            command,
            frame::control(FrameType::Uih, true),
            Some(grant as u8),
            &[],
        )
        .ok()?;
        dlc.rx_credits += grant;
        debug!(
            "rfcomm",
            "credits granted",
            u8("dlci", dlc.dlci),
            dec("credits", u32::from(grant)),
            dec("rx_credits", u32::from(dlc.rx_credits))
        );
        Some((cid, len))
    }

    fn pn_frame_queued(&self) -> bool {
        self.actions.iter().any(|action| match *action {
            ActionMeta::Send { offset, len, .. } => {
                frame::parse(&self.action_data[offset..offset + len]).is_ok_and(|(frame, _)| {
                    frame.dlci == frame::CONTROL_DLCI
                        && Mcc::parse(frame.info).is_ok_and(|mcc| mcc.kind == MccType::Pn)
                })
            }
            _ => false,
        })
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
        if !self.has_room(1, data.len()) {
            debug!("rfcomm", "transmit deferred", text("action queue full"));
            return Err(Error::WouldBlock);
        }
        let end = self.action_data_len + data.len();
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
