//! Egress: fragmenting buffered signaling and channel PDUs into ACL packets.

use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    /// Writes the next L2CAP fragment into `out`.
    pub(crate) fn poll_tx(&mut self, out: &mut [u8], max: usize, now: Instant) -> Option<L2capTx> {
        let max = max.min(out.len());
        if max == 0 {
            return None;
        }

        for conn_index in 0..self.connections.len() {
            let Some(handle) = self.connections[conn_index]
                .as_ref()
                .map(|conn| conn.handle)
            else {
                continue;
            };

            // A completed signaling PDU frees a slot, so retry commands retained
            // from an earlier C-frame before choosing the next source. Only do
            // this between PDUs: resuming could remove a channel and drop the
            // PDU that is currently being fragmented. The effects they produce
            // are delivered by the host after this poll.
            if self.connections[conn_index]
                .as_ref()
                .is_some_and(|conn| conn.tx_active.is_none())
            {
                let mut resumed = Effects::new();
                self.service_deferred(conn_index, now, &mut resumed);
                self.resume_ready_configurations(conn_index, now, &mut resumed);
                for effect in resumed {
                    let _ = self.deferred_effects.push(effect);
                }
            }

            let source = match self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.tx_active)
            {
                Some(active) => active.source,
                None => {
                    let has_signal = self.connections[conn_index]
                        .as_ref()
                        .is_some_and(|conn| !conn.signal_tx.is_empty());
                    if has_signal {
                        TxSource::Signal
                    } else {
                        let segmented =
                            self.channels
                                .iter_mut()
                                .enumerate()
                                .find_map(|(index, slot)| {
                                    let channel = slot.as_mut()?;
                                    if channel.handle != handle
                                        || !application_tx_allowed(channel.state)
                                    {
                                        return None;
                                    }
                                    let Channel {
                                        segmented, tx_buf, ..
                                    } = channel;
                                    let engine = segmented.as_mut()?;
                                    if !engine.has_tx() {
                                        return None;
                                    }
                                    let frame = engine.next_frame(now, tx_buf)?;
                                    Some(TxSource::Segmented { index, frame })
                                });
                        match segmented {
                            Some(source) => source,
                            None => match self.channels.iter().position(|slot| {
                                slot.as_ref().is_some_and(|ch| {
                                    ch.handle == handle
                                        && ch.tx_pending
                                        && ch.segmented.is_none()
                                        && application_tx_allowed(ch.state)
                                })
                            }) {
                                Some(index) => TxSource::Channel(index),
                                None => continue,
                            },
                        }
                    }
                }
            };

            let offset = self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.tx_active)
                .map_or(0, |active| active.offset);

            let total = match source {
                TxSource::Signal => {
                    4 + self.connections[conn_index]
                        .as_ref()
                        .and_then(|conn| conn.signal_tx.front())
                        .map(|pdu| pdu.data.len())?
                }
                TxSource::Channel(index) => {
                    4 + self.channels[index].as_ref().map(|ch| ch.tx_buf.len())?
                }
                TxSource::Segmented { index, frame } => {
                    let channel = self.channels[index].as_ref()?;
                    let fcs = channel
                        .segmented
                        .as_ref()
                        .is_some_and(SegmentedChannel::tx_fcs);
                    frame.encoded_len(fcs)
                }
            };

            if offset >= total {
                if let Some(conn) = self.connections[conn_index].as_mut() {
                    conn.tx_active = None;
                }
                continue;
            }

            let len = (total - offset).min(max);
            // Vol 3 Part A §7.5: every PDU on a reliable connection is
            // non-automatically-flushable. The signaling channel and ERTM are
            // always reliable; a Basic-mode channel is reliable only while its
            // negotiated Flush Timeout is infinite (§5.2).
            let reliable = match source {
                TxSource::Signal => true,
                // Streaming PDUs are deliberately flushable: a finite flush
                // timeout is what keeps isochronous traffic timely (§8.7).
                TxSource::Segmented { index, .. } => self.channels[index]
                    .as_ref()
                    .is_some_and(|channel| channel.mode.is_ertm()),
                TxSource::Channel(index) => self.channels[index]
                    .as_ref()
                    .is_some_and(Channel::is_reliable),
            };
            let pb = if offset != 0 {
                PbFlag::Continuing
            } else if reliable {
                PbFlag::FirstNonFlushable
            } else {
                PbFlag::FirstFlushable
            };

            match source {
                TxSource::Signal => {
                    let conn = self.connections[conn_index].as_ref()?;
                    let pdu = conn.signal_tx.front()?;
                    let length = (pdu.data.len() as u16).to_le_bytes();
                    let cid = SIGNALING_CID.to_le_bytes();
                    let header = [length[0], length[1], cid[0], cid[1]];
                    write_pdu(&mut out[..len], &header, &pdu.data, offset);
                }
                TxSource::Channel(index) => {
                    let channel = self.channels[index].as_ref()?;
                    // The CID field names the peer's channel endpoint, not the
                    // local one.
                    let cid = channel.remote_cid?;
                    let length = (channel.tx_buf.len() as u16).to_le_bytes();
                    let cid = cid.to_le_bytes();
                    let header = [length[0], length[1], cid[0], cid[1]];
                    write_pdu(&mut out[..len], &header, &channel.tx_buf, offset);
                }
                TxSource::Segmented { index, frame } => {
                    let channel = self.channels[index].as_ref()?;
                    let fcs = channel
                        .segmented
                        .as_ref()
                        .is_some_and(SegmentedChannel::tx_fcs);
                    let cid = channel.remote_cid.unwrap_or(channel.local_cid);
                    reliability::write_frame(
                        &frame,
                        cid,
                        fcs,
                        &channel.tx_buf,
                        offset,
                        &mut out[..len],
                    );
                }
            }

            let end = offset + len;
            let mut completed_index = None;
            let completed = if end == total {
                match source {
                    TxSource::Signal => {
                        self.connections[conn_index].as_mut()?.signal_tx.pop_front();
                        None
                    }
                    TxSource::Channel(index) => {
                        let channel = self.channels[index].as_mut()?;
                        channel.tx_pending = false;
                        channel.tx_buf.clear();
                        completed_index = Some(index);
                        Some(ChannelId::from_raw(channel.local_cid))
                    }
                    TxSource::Segmented { index, .. } => {
                        let channel = self.channels[index].as_mut()?;
                        // Streaming keeps the SDU buffer alive until the last
                        // I-frame is written; report the SDU as completed only
                        // once the final frame has been fully emitted.
                        let completed = channel
                            .segmented
                            .as_mut()
                            .is_some_and(SegmentedChannel::frame_complete);
                        if completed {
                            completed_index = Some(index);
                        }
                        completed.then(|| ChannelId::from_raw(channel.local_cid))
                    }
                }
            } else {
                None
            };

            if let Some(conn) = self.connections[conn_index].as_mut() {
                conn.tx_active = if end == total {
                    None
                } else {
                    Some(TxActive {
                        source,
                        offset: end,
                    })
                };
            }
            if let Some(index) = completed_index {
                let mut resumed = Effects::new();
                self.resume_deferred_configuration(index, conn_index, now, &mut resumed);
                for effect in resumed {
                    let _ = self.deferred_effects.push(effect);
                }
            }

            return Some(L2capTx {
                handle,
                pb,
                len,
                completed,
            });
        }

        None
    }
}

/// Whether application PDUs may still be emitted on a channel in `state`.
///
/// Vol 3 Part A §6.1.5 Table 6.7 requires the outgoing SDU to be complete
/// before the channel enters `CONFIG` for a reconfiguration, so application
/// PDUs are emitted only in `OPEN`. Once the channel enters
/// `WAIT_DISCONNECT`, §4.6 discards outgoing data; the earlier states have no
/// accepted application data. Signaling PDUs are queued on the connection and
/// are not affected by this check.
fn application_tx_allowed(state: ChannelState) -> bool {
    state == ChannelState::Open
}

/// Writes the `offset`-relative slice of `header` followed by `payload` into
/// `out`.
///
/// `out` is one ACL fragment, so the two runs are copied with `copy_from_slice`
/// instead of the per-octet loop the fragment framing used to need. The caller
/// guarantees `offset` is within `header.len() + payload.len()` and that `out`
/// is at most the remaining length.
fn write_pdu(out: &mut [u8], header: &[u8; 4], payload: &[u8], offset: usize) {
    let end = offset + out.len();
    let header_len = header.len();
    let mut written = 0;
    if offset < header_len {
        let take = (header_len - offset).min(out.len());
        out[..take].copy_from_slice(&header[offset..offset + take]);
        written = take;
    }
    if end > header_len {
        let payload_start = offset.max(header_len) - header_len;
        let count = end - offset.max(header_len);
        out[written..written + count]
            .copy_from_slice(&payload[payload_start..payload_start + count]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PSM: u16 = 0x1001;
    const PEER_CID: u16 = 0x0042;

    fn state_with_channel(channel_state: ChannelState) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let local_cid = MIN_DYNAMIC_CID;
        let params = L2capChannelParams::basic(672);
        let index = state.free_channel_slot().expect("free channel slot");
        state.channels[index] = Some(Channel::new(
            handle,
            local_cid,
            Some(PEER_CID),
            TEST_PSM,
            OwnerId::UNOWNED,
            ChannelDirection::Inbound,
            channel_state,
            params,
            params.accept_modes,
            None,
        ));
        (state, handle, local_cid)
    }

    fn state_with_ertm_channel(
        channel_state: ChannelState,
    ) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let local_cid = MIN_DYNAMIC_CID;
        let params = L2capChannelParams::enhanced_retransmission(
            64,
            SegmentedParams { mps: 16, fcs: true },
            ErtmParams::new(),
        );
        let index = state.free_channel_slot().expect("free channel slot");
        let mut channel = Channel::new(
            handle,
            local_cid,
            Some(PEER_CID),
            TEST_PSM,
            OwnerId::UNOWNED,
            ChannelDirection::Inbound,
            channel_state,
            params,
            params.accept_modes,
            None,
        );
        channel.segmented = Some(SegmentedChannel::new_ertm(
            &params.segmented,
            &params.segmented,
            &params.ertm,
            &params.ertm,
        ));
        state.channels[index] = Some(channel);
        (state, handle, local_cid)
    }

    fn channel(state: &L2capState<2, 4, 64>, cid: u16) -> &Channel<64> {
        state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == cid)
            .expect("channel")
    }

    fn set_flush_timeout(state: &mut L2capState<2, 4, 64>, cid: u16, timeout: Option<u16>) {
        let channel = state
            .channels
            .iter_mut()
            .flatten()
            .find(|channel| channel.local_cid == cid)
            .expect("channel");
        channel.params.flush_timeout = timeout;
    }

    fn next_tx(state: &mut L2capState<2, 4, 64>, now: Instant) -> Option<std::vec::Vec<u8>> {
        next_tx_fragment(state, 64, now).map(|(_, bytes)| bytes)
    }

    fn next_tx_fragment(
        state: &mut L2capState<2, 4, 64>,
        max: usize,
        now: Instant,
    ) -> Option<(PbFlag, std::vec::Vec<u8>)> {
        let mut out = [0u8; 64];
        state.poll_tx(&mut out, max, now).map(|tx| {
            if tx.pb.is_first() {
                assert_ne!(tx.pb, PbFlag::Complete, "L2CAP never emits 0b11");
            } else {
                assert_eq!(tx.pb, PbFlag::Continuing);
            }
            (tx.pb, out[..tx.len].to_vec())
        })
    }

    fn assert_disconnect_then_silence(
        state: &mut L2capState<2, 4, 64>,
        local_cid: u16,
        now: Instant,
    ) {
        let request = next_tx(state, now).expect("expected a Disconnection Request");
        assert_eq!(request[4], code::DISCONNECTION_REQUEST);
        assert_eq!(
            u16::from_le_bytes([request[10], request[11]]),
            local_cid,
            "the request must name the local channel"
        );
        assert!(
            next_tx(state, now).is_none(),
            "no application data may follow the Disconnection Request"
        );
    }

    #[test]
    fn ertm_pdu_uses_the_non_flushable_pb_flag() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_ertm_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let (pb, _) = next_tx_fragment(&mut state, 64, now).expect("expected an I-frame");
        assert_eq!(pb, PbFlag::FirstNonFlushable);
    }

    #[test]
    fn fragmented_ertm_pdu_starts_non_flushable_then_continues() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_ertm_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa; 16]).unwrap();

        let (first, _) = next_tx_fragment(&mut state, 8, now).expect("first fragment");
        assert_eq!(first, PbFlag::FirstNonFlushable);
        let (second, _) = next_tx_fragment(&mut state, 8, now).expect("second fragment");
        assert_eq!(second, PbFlag::Continuing);
    }

    #[test]
    fn basic_pdu_without_a_flush_timeout_uses_the_non_flushable_pb_flag() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let (pb, _) = next_tx_fragment(&mut state, 64, now).expect("expected a PDU");
        assert_eq!(pb, PbFlag::FirstNonFlushable);
    }

    #[test]
    fn basic_pdu_with_an_infinite_flush_timeout_uses_the_non_flushable_pb_flag() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        set_flush_timeout(&mut state, local_cid, Some(u16::MAX));
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let (pb, _) = next_tx_fragment(&mut state, 64, now).expect("expected a PDU");
        assert_eq!(pb, PbFlag::FirstNonFlushable);
    }

    #[test]
    fn basic_pdu_with_a_finite_flush_timeout_uses_the_flushable_pb_flag() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        set_flush_timeout(&mut state, local_cid, Some(100));
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let (pb, _) = next_tx_fragment(&mut state, 64, now).expect("expected a PDU");
        assert_eq!(pb, PbFlag::FirstFlushable);
    }

    #[test]
    fn fragmented_basic_pdu_with_a_finite_flush_timeout_stays_flushable() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        set_flush_timeout(&mut state, local_cid, Some(100));
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa; 16]).unwrap();

        let (first, _) = next_tx_fragment(&mut state, 8, now).expect("first fragment");
        assert_eq!(first, PbFlag::FirstFlushable);
        let (second, _) = next_tx_fragment(&mut state, 8, now).expect("second fragment");
        assert_eq!(second, PbFlag::Continuing);
    }

    #[test]
    fn fragmented_basic_pdu_without_a_flush_timeout_stays_non_flushable() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa; 16]).unwrap();

        let (first, _) = next_tx_fragment(&mut state, 8, now).expect("first fragment");
        assert_eq!(first, PbFlag::FirstNonFlushable);
        let (second, _) = next_tx_fragment(&mut state, 8, now).expect("second fragment");
        assert_eq!(second, PbFlag::Continuing);
    }

    #[test]
    fn signaling_pdu_uses_the_non_flushable_pb_flag() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        state
            .disconnect(ChannelId::from_raw(local_cid), now)
            .unwrap();

        let (pb, _) = next_tx_fragment(&mut state, 64, now).expect("expected signaling");
        assert_eq!(pb, PbFlag::FirstNonFlushable);
    }

    #[test]
    fn local_disconnect_in_open_discards_queued_sdu() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let effects = state.disconnect(cid, now).unwrap();
        assert_eq!(
            effects.as_slice(),
            &[L2capEvent::TxReady {
                cid,
                owner: OwnerId::UNOWNED,
            }]
        );

        let channel = channel(&state, local_cid);
        assert_eq!(channel.state, ChannelState::WaitDisconnect);
        assert!(!channel.tx_pending);
        assert!(channel.tx_buf.is_empty());

        assert_disconnect_then_silence(&mut state, local_cid, now);
    }

    #[test]
    fn local_disconnect_in_config_discards_queued_sdu() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_channel(ChannelState::Config);
        let cid = ChannelId::from_raw(local_cid);

        // An SDU accepted before a reconfiguration is discarded when the
        // channel is closed, regardless of the state it entered.
        let queued = state.channels.iter_mut().flatten().next().unwrap();
        queued
            .tx_buf
            .extend_from_slice(&[0xaa, 0xbb, 0xcc])
            .unwrap();
        queued.tx_pending = true;

        let effects = state.disconnect(cid, now).unwrap();
        assert_eq!(
            effects.as_slice(),
            &[L2capEvent::TxReady {
                cid,
                owner: OwnerId::UNOWNED,
            }]
        );

        let channel = channel(&state, local_cid);
        assert_eq!(channel.state, ChannelState::WaitDisconnect);
        assert!(!channel.tx_pending);
        assert!(channel.tx_buf.is_empty());

        assert_disconnect_then_silence(&mut state, local_cid, now);
    }

    #[test]
    fn local_disconnect_in_open_discards_ertm_sdu() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = state_with_ertm_channel(ChannelState::Open);
        let cid = ChannelId::from_raw(local_cid);
        state.send(cid, &[0xaa, 0xbb, 0xcc]).unwrap();

        let effects = state.disconnect(cid, now).unwrap();
        assert_eq!(
            effects.as_slice(),
            &[L2capEvent::TxReady {
                cid,
                owner: OwnerId::UNOWNED,
            }]
        );

        let channel = channel(&state, local_cid);
        assert_eq!(channel.state, ChannelState::WaitDisconnect);
        assert!(!channel.segmented.as_ref().expect("ERTM state").tx_active());
        assert!(channel.tx_buf.is_empty());

        assert_disconnect_then_silence(&mut state, local_cid, now);
    }
}
