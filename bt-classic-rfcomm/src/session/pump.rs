//! Transmit and receive pumps plus frame admission control.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    pub(super) fn pump_tx(&mut self) {
        if !matches!(self.mux_state, MuxState::Open) || self.flow_off || self.dlcs.is_empty() {
            return;
        }
        let Some(cid) = self.cid else {
            return;
        };
        let count = self.dlcs.len();
        let mut progress = true;
        while progress {
            progress = false;
            for offset in 0..count {
                let index = (self.tx_cursor + offset) % count;
                let (dlci, max_payload) = {
                    let dlc = &self.dlcs[index];
                    if dlc.state != DlcState::Open
                        || dlc.tx.is_empty()
                        || dlc.remote_flow_control
                        || (dlc.credit_based && dlc.tx_credits == 0)
                    {
                        continue;
                    }
                    let max = usize::from(dlc.peer_mtu)
                        .min(usize::from(self.local_frame_size))
                        .min(usize::from(self.peer_l2cap_mtu).saturating_sub(5))
                        .clamp(1, MAX_FRAME_PAYLOAD);
                    (dlc.dlci, max)
                };
                if self.actions.is_full() {
                    return;
                }
                let len = self.dlcs[index].tx.len().min(max_payload);
                if len == 0 {
                    continue;
                }
                let mut info = [0u8; MAX_FRAME_PAYLOAD];
                for (slot, byte) in info.iter_mut().take(len).enumerate() {
                    *byte = *self.dlcs[index].tx.get(slot).unwrap_or(&0);
                }
                let mut buffer = [0u8; MAX_FRAME_TOTAL];
                let Ok(encoded) = frame::encode(
                    &mut buffer,
                    dlci,
                    self.command_bit(),
                    frame::control(FrameType::Uih, false),
                    None,
                    &info[..len],
                ) else {
                    return;
                };
                if self.queue_send(cid, &buffer[..encoded]).is_err() {
                    return;
                }
                let dlc = &mut self.dlcs[index];
                for _ in 0..len {
                    let _ = dlc.tx.pop_front();
                }
                if dlc.credit_based {
                    dlc.tx_credits = dlc.tx_credits.saturating_sub(1);
                }
                progress = true;
            }
            if !self.dlcs.is_empty() {
                self.tx_cursor = (self.tx_cursor + 1) % self.dlcs.len();
            }
        }
    }

    pub(super) fn pump_rx(&mut self) {
        loop {
            if self.rx_backlog.is_empty() {
                break;
            }
            let total = match frame::frame_len(self.rx_backlog.as_slice()) {
                Ok(total) => total,
                Err(error) => {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    warn!(
                        "rfcomm",
                        "frame rejected",
                        text(frame_error_label(error)),
                        dec("protocol_errors", self.protocol_errors)
                    );
                    self.rx_backlog.clear();
                    self.emit(EventMeta::Error(Error::Frame(error)));
                    break;
                }
            };
            if total > MAX_FRAME_TOTAL {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!(
                    "rfcomm",
                    "frame rejected",
                    text("frame too large"),
                    dec("protocol_errors", self.protocol_errors)
                );
                self.rx_backlog.clear();
                self.emit(EventMeta::Error(Error::Frame(FrameError::InvalidLength)));
                break;
            }
            if self.rx_backlog.len() < total {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!(
                    "rfcomm",
                    "frame rejected",
                    text("frame split across l2cap sdus"),
                    dec("protocol_errors", self.protocol_errors)
                );
                self.rx_backlog.clear();
                self.emit(EventMeta::Error(Error::Frame(FrameError::Incomplete)));
                break;
            }

            let mut buffer = [0u8; MAX_FRAME_TOTAL];
            self.rx_backlog.copy_prefix(&mut buffer[..total]);
            let (frame, consumed) = match frame::parse(&buffer[..total]) {
                Ok(parsed) => parsed,
                Err(error) => {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    warn!(
                        "rfcomm",
                        "frame rejected",
                        text(frame_error_label(error)),
                        dec("protocol_errors", self.protocol_errors)
                    );
                    self.rx_backlog.clear();
                    self.emit(EventMeta::Error(Error::Frame(error)));
                    break;
                }
            };
            if !self.can_process(&frame) {
                break;
            }
            self.rx_backlog.remove_prefix(consumed);
            if let Err(error) = self.handle_frame(frame) {
                self.emit(EventMeta::Error(error));
            }
        }
    }

    pub(super) fn can_process(&self, frame: &Frame<'_>) -> bool {
        let event_slots = match frame.frame_type {
            FrameType::Uih if frame.dlci != frame::CONTROL_DLCI => {
                let chunks = frame.info.len().div_ceil(MAX_DATA_EVENT);
                chunks + usize::from(frame.credit.is_some())
            }
            _ => 1,
        };
        if self.events.len() + event_slots > MAX_EVENTS {
            return false;
        }
        let needs_action = match frame.frame_type {
            FrameType::Sabm => 3,
            FrameType::Disc => 2,
            FrameType::Dm if frame.dlci == frame::CONTROL_DLCI => 1,
            FrameType::Dm => 0,
            FrameType::Ua if frame.dlci == frame::CONTROL_DLCI => {
                1 + self.pending_outbound.len().min(MAX_DLCS)
            }
            FrameType::Ua => 1,
            FrameType::Uih if frame.dlci == frame::CONTROL_DLCI => 3,
            _ => 0,
        };
        if needs_action > 0 {
            if self.actions.len() + needs_action > MAX_ACTIONS {
                return false;
            }
            if self.action_data_len + needs_action * MAX_CONTROL_FRAME > ACTION_DATA_LEN {
                return false;
            }
        }
        true
    }

    pub(super) fn handle_frame(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        match frame.frame_type {
            FrameType::Sabm => self.on_sabm(frame),
            FrameType::Disc => self.on_disc(frame),
            FrameType::Ua => self.on_ua(frame),
            FrameType::Dm => self.on_dm(frame),
            FrameType::Uih if frame.dlci == frame::CONTROL_DLCI => self.on_mcc(frame.info),
            FrameType::Uih => self.on_data(frame),
            FrameType::Unknown(_) => Ok(()),
        }
    }
}
