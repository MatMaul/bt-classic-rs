//! DLC/multiplexer teardown, close, reset, and event emission.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    pub(super) fn finish_close(&mut self, index: usize, reason: Status) {
        let handle = self.handle;
        let dlci = self.dlcs[index].dlci;
        let _ = self.dlcs.remove(index);
        if let Some(handle) = handle {
            info!(
                "rfcomm",
                "dlc closed",
                u8("dlci", dlci),
                u8("reason", reason.raw())
            );
            self.emit(EventMeta::Closed {
                handle,
                dlci,
                reason,
            });
        }
    }

    /// Ends a DLC as soon as there is room for `last_frame`.
    pub(super) fn end_dlc(&mut self, index: usize, last_frame: LastFrame) {
        let deadline = self.now.wrapping_add(self.config.response_timeout);
        let dlc = &mut self.dlcs[index];
        dlc.state = DlcState::Ending(last_frame);
        dlc.deadline = Some(deadline);
        dlc.retries = 0;
        dlc.tx.clear();
        self.send_deferred();
    }

    pub(super) fn abort_dlc(&mut self, index: usize, reason: Status) {
        let dlci = self.dlcs[index].dlci;
        let _ = self.send_control(dlci, FrameType::Disc, true, self.command_bit());
        self.finish_close(index, reason);
    }

    pub(super) fn abort_mux(&mut self, reason: Status) {
        let cid = self.cid;
        self.close_all(reason);
        self.reset_link(false);
        if let Some(cid) = cid {
            let _ = self.queue_disconnect(cid);
        }
    }

    pub(super) fn finish_mux_close(&mut self) {
        let cid = self.cid;
        self.reset_link(false);
        if let Some(cid) = cid {
            let _ = self.queue_disconnect(cid);
        }
    }

    pub(super) fn close_all(&mut self, reason: Status) {
        let handle = self.handle;
        if !matches!(self.mux_state, MuxState::Closed)
            && let Some(handle) = handle
        {
            info!("rfcomm", "multiplexer closed", u8("reason", reason.raw()));
            self.emit(EventMeta::Closed {
                handle,
                dlci: 0,
                reason,
            });
        }
        while let Some(dlc) = self.dlcs.pop() {
            if let Some(handle) = handle {
                info!(
                    "rfcomm",
                    "dlc closed",
                    u8("dlci", dlc.dlci),
                    u8("reason", reason.raw())
                );
                self.emit(EventMeta::Closed {
                    handle,
                    dlci: dlc.dlci,
                    reason,
                });
            }
        }
    }

    pub(super) fn reset_link(&mut self, clear_handle: bool) {
        self.cid = None;
        self.mux_state = MuxState::Closed;
        self.mux_disc_waits = false;
        self.mux_deadline = None;
        self.mux_retries = 0;
        self.peer_l2cap_mtu = self.config.l2cap_params.mtu;
        self.local_frame_size = self.config.max_frame_size;
        self.flow_off = false;
        self.role = None;
        self.dlcs.clear();
        self.pending_outbound.clear();
        self.actions.clear();
        self.action_data_len = 0;
        self.pending_sends = 0;
        self.rx_backlog.clear();
        self.tx_cursor = 0;
        if clear_handle {
            self.handle = None;
        }
    }

    pub(super) fn emit(&mut self, event: EventMeta) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
    }

    pub(super) fn emit_data(&mut self, handle: ConnHandle, dlci: u8, payload: &[u8]) {
        for chunk in payload.chunks(MAX_DATA_EVENT) {
            let mut data = [0u8; MAX_DATA_EVENT];
            data[..chunk.len()].copy_from_slice(chunk);
            if self
                .events
                .push_back(EventMeta::Data {
                    handle,
                    dlci,
                    len: chunk.len() as u16,
                    data,
                })
                .is_err()
            {
                self.events_dropped = self.events_dropped.saturating_add(1);
            }
        }
    }
}
