//! Per-connection creation, teardown, and flush.

use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    /// Creates the per-connection L2CAP state.
    pub(crate) fn add_connection(&mut self, handle: ConnHandle) -> Result<(), Error> {
        if self.connection_index(handle).is_some() {
            return Ok(());
        }
        let index = self.free_connection_slot().ok_or(Error::NoResources)?;
        self.connections[index] = Some(ConnectionState::new(handle));
        Ok(())
    }

    /// Closes every channel on a connection and releases its signaling state.
    #[must_use]
    pub(crate) fn remove_connection(&mut self, handle: ConnHandle, reason: Status) -> Effects {
        let mut effects = Effects::new();
        for index in 0..self.channels.len() {
            if self.channels[index]
                .as_ref()
                .is_some_and(|channel| channel.handle == handle)
            {
                self.remove_channel(index, reason, &mut effects);
            }
        }
        if let Some(index) = self.connection_index(handle) {
            self.connections[index] = None;
        }
        effects
    }

    /// Drops every link-scoped record after a controller reset.
    ///
    /// Registered PSMs, timing parameters, and diagnostics survive: they are
    /// host configuration or cumulative counters, not controller state. The
    /// channel and per-connection tables are cleared because `HCI_Reset`
    /// discards every link without a `Disconnection Complete` (Core Vol 4 Part
    /// E §7.3.2), and any deferred effect refers to a channel that no longer
    /// exists.
    pub(crate) fn reset_links(&mut self) {
        self.channels.clear();
        self.connections.clear();
        self.deferred_effects = Effects::new();
        self.next_cid = MIN_DYNAMIC_CID;
    }

    /// Recovers or releases in-flight TX state after a controller flush.
    ///
    /// Vol 4 Part E §7.7.17 scopes `Flush Occurred` to the current user data
    /// already submitted to the controller for `handle` (and the remaining HCI
    /// ACL fragments of an L2CAP PDU that was partially submitted). Host-local
    /// data that has never reached the controller — other channels' queued
    /// SDUs and unsent signaling PDUs — is left queued. Only the connection's
    /// active fragmented PDU and segmented channels with frames already
    /// submitted are affected.
    #[must_use]
    pub(crate) fn flush(&mut self, handle: ConnHandle, now: Instant) -> Effects {
        let mut effects = Effects::new();
        let Some(conn_index) = self.connection_index(handle) else {
            return effects;
        };
        let active = self.connections[conn_index]
            .as_ref()
            .and_then(|conn| conn.tx_active.map(|active| active.source));
        if let Some(conn) = self.connections[conn_index].as_mut() {
            conn.tx_active = None;
        }

        match active {
            // The front signaling PDU was only partially emitted; the rest of
            // that PDU must not be sent after its first fragment was flushed.
            // Signaling PDUs queued behind it were never submitted and stay.
            Some(TxSource::Signal) => {
                if let Some(conn) = self.connections[conn_index].as_mut() {
                    conn.signal_tx.pop_front();
                }
            }
            // Only the channel whose PDU was being fragmented is affected;
            // other channels' queued SDUs remain host-local.
            Some(TxSource::Channel(index)) => {
                if let Some(channel) = self.channels.get_mut(index).and_then(Option::as_mut)
                    && channel.handle == handle
                    && channel.tx_pending
                {
                    channel.tx_pending = false;
                    channel.tx_buf.clear();
                    emit(
                        &mut effects,
                        L2capEvent::TxReady {
                            cid: ChannelId::from_raw(channel.local_cid),
                            owner: channel.owner,
                        },
                    );
                }
            }
            Some(TxSource::Segmented { .. }) | None => {}
        }

        for index in 0..self.channels.len() {
            let fatal = {
                let Some(channel) = self.channels[index].as_mut() else {
                    continue;
                };
                if channel.handle != handle {
                    continue;
                }
                let Some(ertm) = channel.segmented.as_mut() else {
                    continue;
                };
                if !ertm.has_sent_frames() {
                    // Nothing from this channel was in the controller; its
                    // queued SDU is still host-local.
                    continue;
                }
                let flushed = ertm.flush(now);
                if flushed.aborted {
                    channel.tx_buf.clear();
                    emit(
                        &mut effects,
                        L2capEvent::TxReady {
                            cid: ChannelId::from_raw(channel.local_cid),
                            owner: channel.owner,
                        },
                    );
                }
                if let Some((first_seq, last_seq)) = flushed.lost {
                    emit(
                        &mut effects,
                        L2capEvent::FlushOutcome {
                            handle,
                            cid: ChannelId::from_raw(channel.local_cid),
                            first_seq,
                            last_seq,
                            owner: channel.owner,
                        },
                    );
                }
                flushed.fatal
            };
            if fatal {
                self.close_after_fatal(
                    index,
                    Some(conn_index),
                    now,
                    Status::CONNECTION_TIMEOUT,
                    &mut effects,
                );
            }
        }
        effects
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l2cap::state::tests_support::*;

    #[test]
    fn flush_keeps_other_channels_and_unsent_signaling_queued() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let first = add_open_basic_channel(&mut state, handle, MIN_DYNAMIC_CID, 0x0040);
        let second = add_open_basic_channel(&mut state, handle, MIN_DYNAMIC_CID + 2, 0x0041);

        state.send(first, &[0xaa; 10]).unwrap();
        state.send(second, &[0xbb, 0xcc]).unwrap();

        // Emit only the first 6 octets of the first channel's PDU so it is the
        // one partially in the controller.
        let mut out = [0u8; 64];
        let tx = state.poll_tx(&mut out, 6, now).unwrap();
        assert!(tx.pb.is_first());
        assert_eq!(tx.handle, handle);

        // Start a signaling PDU and leave it unsent in the signaling queue.
        {
            let conn = state
                .connections
                .iter_mut()
                .flatten()
                .find(|conn| conn.handle == handle)
                .unwrap();
            let mut pdu = Vec::new();
            pdu.extend_from_slice(&[0x08, 0x00, 0x01, 0x00, 0x08, 0x01, 0x00, 0x00])
                .unwrap();
            assert!(
                conn.signal_tx
                    .push_back(SignalPdu {
                        data: pdu,
                        channel: None,
                    })
                    .is_ok()
            );
        }

        let effects = state.flush(handle, now);

        assert_eq!(
            effects.as_slice(),
            &[L2capEvent::TxReady {
                cid: first,
                owner: OwnerId::UNOWNED,
            }]
        );
        let first_channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == first.raw())
            .unwrap();
        assert!(!first_channel.tx_pending);
        assert!(first_channel.tx_buf.is_empty());
        let second_channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == second.raw())
            .unwrap();
        assert!(second_channel.tx_pending, "unsent SDU was discarded");
        assert_eq!(second_channel.tx_buf.as_slice(), &[0xbb, 0xcc]);
        let conn = state
            .connections
            .iter()
            .flatten()
            .find(|conn| conn.handle == handle)
            .unwrap();
        assert_eq!(conn.signal_tx.len(), 1, "unsent signaling was discarded");
        assert!(conn.tx_active.is_none());
    }

    #[test]
    fn flush_drops_only_the_partially_sent_signaling_pdu() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        {
            let conn = state
                .connections
                .iter_mut()
                .flatten()
                .find(|conn| conn.handle == handle)
                .unwrap();
            for identifier in [1u8, 2u8] {
                let mut pdu = Vec::new();
                pdu.extend_from_slice(&[0x08, 0x00, 0x01, 0x00, 0x08, identifier, 0x00, 0x00])
                    .unwrap();
                assert!(
                    conn.signal_tx
                        .push_back(SignalPdu {
                            data: pdu,
                            channel: None,
                        })
                        .is_ok()
                );
            }
        }

        // Only part of the first signaling PDU reaches the controller.
        let mut out = [0u8; 64];
        let tx = state.poll_tx(&mut out, 6, now).unwrap();
        assert!(tx.pb.is_first());

        let effects = state.flush(handle, now);
        assert!(effects.is_empty());
        let conn = state
            .connections
            .iter()
            .flatten()
            .find(|conn| conn.handle == handle)
            .unwrap();
        assert_eq!(conn.signal_tx.len(), 1);
        assert_eq!(conn.signal_tx.front().unwrap().data[5], 2);
        assert!(conn.tx_active.is_none());
    }

    #[test]
    fn flush_leaves_a_streaming_sdu_with_no_sent_frames_queued() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let params = L2capChannelParams::streaming(64, SegmentedParams { mps: 16, fcs: true }, 100);
        let index = state.free_channel_slot().unwrap();
        let local_cid = MIN_DYNAMIC_CID;
        let mut channel = Channel::new(
            handle,
            local_cid,
            Some(0x0042),
            0x1001,
            OwnerId::UNOWNED,
            ChannelDirection::Outbound,
            ChannelState::Open,
            params,
            params.accept_modes,
            None,
        );
        channel.segmented = Some(SegmentedChannel::new_streaming(
            &params.segmented,
            &params.segmented,
        ));
        state.channels[index] = Some(channel);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa; 20]).unwrap();

        let effects = state.flush(handle, now);

        assert!(effects.is_empty());
        let channel = state.channels[index].as_ref().unwrap();
        assert_eq!(channel.tx_buf.len(), 20);
        assert!(channel.segmented.as_ref().unwrap().tx_active());
        assert_eq!(state.reliability_counters(cid).unwrap().flushes, 0);
    }

    #[test]
    fn flush_reports_only_ertm_channels_with_sent_frames() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let sent = add_open_ertm_channel(&mut state, handle, MIN_DYNAMIC_CID, 0x0040);
        let queued = add_open_ertm_channel(&mut state, handle, MIN_DYNAMIC_CID + 2, 0x0041);

        state.send(sent, &[0xaa; 20]).unwrap();
        state.send(queued, &[0xbb; 20]).unwrap();

        let mut out = [0u8; 64];
        // Emit one complete I-frame from the first channel only (its first
        // channel is selected first; `max = 64` is enough for one frame).
        let tx = state.poll_tx(&mut out, 64, now).unwrap();
        assert!(tx.pb.is_first());

        let effects = state.flush(handle, now);
        assert_eq!(effects.len(), 1);
        assert!(matches!(
            effects.as_slice()[0],
            L2capEvent::FlushOutcome { cid, .. } if cid == sent
        ));
        assert_eq!(state.reliability_counters(sent).unwrap().flushes, 1);
        assert_eq!(state.reliability_counters(queued).unwrap().flushes, 0);
        let queued_channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == queued.raw())
            .unwrap();
        assert_eq!(queued_channel.tx_buf.len(), 20);
        assert!(queued_channel.segmented.as_ref().unwrap().tx_active());
    }
}
