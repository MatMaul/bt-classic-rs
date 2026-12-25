//! Inbound ACL reassembly and per-PDU dispatch into the signaling and
//! channel/ERTM receive paths.

use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    /// Reassembles and processes an incoming ACL payload.
    pub(crate) fn receive(
        &mut self,
        handle: ConnHandle,
        pb: PbFlag,
        data: &[u8],
        now: Instant,
    ) -> Result<Effects, Error> {
        let conn_index = self.connection_index(handle).ok_or(Error::NotFound)?;
        let mut effects = Effects::new();

        if pb.is_first() {
            let abandoned = {
                let conn = self.connections[conn_index]
                    .as_mut()
                    .ok_or(Error::NotFound)?;
                let abandoned = if conn.rx.active {
                    conn.rx.target
                } else {
                    RxTarget::None
                };
                if conn.rx.active {
                    conn.rx.reset();
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                }
                conn.rx.start();
                abandoned
            };
            self.abort_ertm_rx(conn_index, abandoned);
        } else if !self.connections[conn_index]
            .as_ref()
            .is_some_and(|conn| conn.rx.active)
        {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Err(Error::Malformed);
        }

        let complete = pb.is_complete();
        let mut offset = 0usize;

        // Collect the four-byte L2CAP header, possibly across fragments.
        let initial_header_len = self.connections[conn_index]
            .as_ref()
            .map_or(0, |conn| conn.rx.header_len);
        if initial_header_len < signal::HEADER_LEN {
            let header_len = initial_header_len;

            let take = (signal::HEADER_LEN - header_len).min(data.len() - offset);
            if take == 0 {
                if complete {
                    self.reset_rx_pdu(conn_index)?;
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    return Err(Error::Malformed);
                }
                return Ok(effects);
            }

            {
                let conn = self.connections[conn_index]
                    .as_mut()
                    .ok_or(Error::NotFound)?;
                conn.rx.header[header_len..header_len + take]
                    .copy_from_slice(&data[offset..offset + take]);
                conn.rx.header_len += take;
                conn.rx.received += take;
            }
            offset += take;

            if header_len + take < signal::HEADER_LEN {
                if complete {
                    self.reset_rx_pdu(conn_index)?;
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    return Err(Error::Malformed);
                }
                return Ok(effects);
            }

            let (length, cid) = {
                let header = self.connections[conn_index]
                    .as_ref()
                    .ok_or(Error::NotFound)?
                    .rx
                    .header;
                (
                    usize::from(u16::from_le_bytes([header[0], header[1]])),
                    u16::from_le_bytes([header[2], header[3]]),
                )
            };
            let expected = signal::HEADER_LEN + length;

            let mut target = RxTarget::Discard;
            // Set when the frame violates the §3.3.7 step 3 length rules. The
            // payload is still discarded below, then the channel is closed
            // through the normal disconnection procedure.
            let mut fatal_segmented: Option<usize> = None;
            // Set when the application has left a received SDU unconsumed for too
            // long. The PDU is discarded, then the channel is closed through the
            // normal disconnection procedure.
            let mut overrun_close: Option<usize> = None;
            if cid == SIGNALING_CID {
                if length <= signal::MAX_PDU {
                    target = RxTarget::Signaling;
                } else {
                    // The C-frame exceeds the local MTU_sig. §4 requires a
                    // Command Reject that reports the supported MTU, and §4.1
                    // requires a single reject matching the first request, so
                    // keep the first command header and discard the rest.
                    target = RxTarget::OversizeSignaling;
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    emit(
                        &mut effects,
                        L2capEvent::RxOverrun {
                            handle,
                            cid: None,
                            owner: OwnerId::UNOWNED,
                        },
                    );
                }
            } else if let Some(index) = self.channel_index(cid) {
                let (channel_handle, owner, state, mode, busy, capacity, local_mps, fcs) = {
                    let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
                    let (local_mps, fcs) = channel
                        .segmented
                        .as_ref()
                        .map(|ertm| (ertm.local_mps(), ertm.rx_fcs()))
                        .unwrap_or((channel.params.segmented.mps, channel.params.segmented.fcs));
                    (
                        channel.handle,
                        channel.owner,
                        channel.state,
                        channel.mode,
                        channel.rx_ready,
                        usize::from(channel.local_mtu).min(L2CAP_MTU),
                        local_mps,
                        fcs,
                    )
                };

                if channel_handle != handle {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    emit(
                        &mut effects,
                        L2capEvent::RxOverrun {
                            handle,
                            cid: ChannelId::new(cid),
                            owner,
                        },
                    );
                } else if state != ChannelState::Open {
                    // Vol 3 Part A §6.1.4 Table 6.6 and §6.1.6 Table 6.8:
                    // Basic-mode L2CAP_Data does not close the channel on its own.
                    // In CONFIG
                    // the PDU must be processed: Basic SDUs are buffered and
                    // delivered when the channel opens, ERTM S-frames run their
                    // normal processing, and ERTM I-frames are held when a
                    // receive state already exists (a reconfiguration) or
                    // discarded when it does not (discarding during ERTM
                    // configuration is allowed). WAIT_DISCONNECT and the
                    // pre-configuration states ignore data. An ERTM framing
                    // violation is still fatal (§3.3.7 step 3), as is a Basic-mode
                    // channel whose application leaves [`RX_OVERRUN_LIMIT`] SDUs
                    // unconsumed (§7.6).
                    if state == ChannelState::Config {
                        if mode.is_segmented() {
                            let fcs_len = if fcs { 2 } else { 0 };
                            // §3.3.4: MPS bounds the Information Payload. A Start
                            // frame also carries the two-octet L2CAP SDU Length, so
                            // the information field may reach `MPS + 2`; the exact
                            // SAR-dependent bound is enforced once the control
                            // field has been read (`decide`).
                            if length < 2 + fcs_len
                                || length - 2 - fcs_len > usize::from(local_mps) + 2
                            {
                                self.protocol_errors = self.protocol_errors.saturating_add(1);
                                emit(
                                    &mut effects,
                                    L2capEvent::RxOverrun {
                                        handle,
                                        cid: ChannelId::new(cid),
                                        owner,
                                    },
                                );
                                fatal_segmented = Some(index);
                            } else {
                                let info_len = length - 2 - fcs_len;
                                let header = self.connections[conn_index]
                                    .as_ref()
                                    .ok_or(Error::NotFound)?
                                    .rx
                                    .header;
                                if let Some(conn) = self.connections[conn_index].as_mut()
                                    && let Some(channel) = self.channels[index].as_mut()
                                    && let Some(ertm) = channel.segmented.as_mut()
                                {
                                    ertm.begin_pdu(&mut conn.rx_stage, &header, info_len, fcs_len);
                                    target = RxTarget::Segmented(index);
                                }
                                // Without an ERTM receive state the frame
                                // cannot be processed; discarding it during
                                // configuration is allowed.
                            }
                        } else if length > capacity || busy {
                            self.protocol_errors = self.protocol_errors.saturating_add(1);
                            emit(
                                &mut effects,
                                L2capEvent::RxOverrun {
                                    handle,
                                    cid: ChannelId::new(cid),
                                    owner,
                                },
                            );
                            if self.channels[index]
                                .as_mut()
                                .is_some_and(Channel::record_rx_overrun)
                            {
                                overrun_close = Some(index);
                            }
                        } else {
                            // Buffer the SDU; it is delivered once the channel
                            // reaches OPEN (`try_open`).
                            target = RxTarget::Channel(index);
                        }
                    }
                } else if mode.is_segmented() {
                    let fcs_len = if fcs { 2 } else { 0 };
                    // §3.3.4: MPS bounds the Information Payload. A Start frame
                    // also carries the two-octet L2CAP SDU Length, so the
                    // information field may reach `MPS + 2`; the exact
                    // SAR-dependent bound is enforced once the control field has
                    // been read (`decide`).
                    if length < 2 + fcs_len || length - 2 - fcs_len > usize::from(local_mps) + 2 {
                        self.protocol_errors = self.protocol_errors.saturating_add(1);
                        emit(
                            &mut effects,
                            L2capEvent::RxOverrun {
                                handle,
                                cid: ChannelId::new(cid),
                                owner,
                            },
                        );
                        fatal_segmented = Some(index);
                    } else {
                        let info_len = length - 2 - fcs_len;
                        let header = self.connections[conn_index]
                            .as_ref()
                            .ok_or(Error::NotFound)?
                            .rx
                            .header;
                        if let Some(conn) = self.connections[conn_index].as_mut()
                            && let Some(channel) = self.channels[index].as_mut()
                            && let Some(ertm) = channel.segmented.as_mut()
                        {
                            ertm.begin_pdu(&mut conn.rx_stage, &header, info_len, fcs_len);
                            target = RxTarget::Segmented(index);
                        }
                    }
                } else if busy || length > capacity {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    emit(
                        &mut effects,
                        L2capEvent::RxOverrun {
                            handle,
                            cid: ChannelId::new(cid),
                            owner,
                        },
                    );
                    if self.channels[index]
                        .as_mut()
                        .is_some_and(Channel::record_rx_overrun)
                    {
                        overrun_close = Some(index);
                    }
                } else {
                    target = RxTarget::Channel(index);
                }
            } else {
                // §3 Data packet format: a PDU on an unassigned or reserved
                // CID shall be ignored, without error accounting or an event.
                target = RxTarget::Discard;
            }

            {
                let conn = self.connections[conn_index]
                    .as_mut()
                    .ok_or(Error::NotFound)?;
                conn.rx.cid = cid;
                conn.rx.expected = expected;
                conn.rx.target = target;
            }

            if let Some(index) = fatal_segmented {
                // §3.3.7 steps 3a/3b/3c: a PDU that is too small or larger than
                // the local MPS (or an S-frame with the wrong length) closes the
                // channel, or disconnects the ACL for fixed channels. Fixed
                // channels do not use ERTM in this stack, so the ERTM path is
                // always a connection-oriented channel and its normal §4.6
                // disconnection is used. The frame was routed to Discard, so it
                // is not reassembled or delivered.
                if let Some(ertm) = self.channels[index]
                    .as_mut()
                    .and_then(|channel| channel.segmented.as_mut())
                {
                    ertm.note_framing_error();
                }
                self.close_after_fatal(
                    index,
                    Some(conn_index),
                    now,
                    Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                    &mut effects,
                );
            }

            if let Some(index) = overrun_close {
                // §7.6 permits closing a channel when the target application does
                // not accept the data in a timely manner.
                self.close_after_fatal(
                    index,
                    Some(conn_index),
                    now,
                    Status::HOST_RX_OVERRUN,
                    &mut effects,
                );
            }

            match target {
                RxTarget::Signaling => {
                    self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?
                        .signal_rx
                        .clear();
                }
                RxTarget::Channel(index) => {
                    if let Some(channel) = self.channels[index].as_mut() {
                        channel.rx_buf.clear();
                    }
                }
                RxTarget::Segmented(_) => {}
                RxTarget::None | RxTarget::Discard | RxTarget::OversizeSignaling => {}
            }
        }

        // Copy the PDU payload into its destination buffer.
        loop {
            let (received, expected, target) = {
                let conn = self.connections[conn_index]
                    .as_ref()
                    .ok_or(Error::NotFound)?;
                (conn.rx.received, conn.rx.expected, conn.rx.target)
            };
            if received >= expected {
                break;
            }
            if offset >= data.len() {
                if complete {
                    let target = self.connections[conn_index]
                        .as_ref()
                        .map_or(RxTarget::None, |conn| conn.rx.target);
                    self.reset_rx_pdu(conn_index)?;
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    // Discard the partially copied PDU before reporting a
                    // reliable Basic-mode channel as unreliable (§7.2.2).
                    if let RxTarget::Channel(index) = target
                        && let Some(channel) = self.channels.get_mut(index).and_then(Option::as_mut)
                    {
                        channel.rx_buf.clear();
                    }
                    if self.mark_channel_unreliable(handle, target, &mut effects) {
                        return Ok(effects);
                    }
                    return Err(Error::Malformed);
                }
                return Ok(effects);
            }

            let count = (expected - received).min(data.len() - offset);
            match target {
                RxTarget::Signaling => {
                    let conn = self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?;
                    let _ = conn
                        .signal_rx
                        .extend_from_slice(&data[offset..offset + count]);
                    conn.rx.received += count;
                }
                RxTarget::Channel(index) => {
                    if let Some(channel) = self.channels[index].as_mut() {
                        let _ = channel
                            .rx_buf
                            .extend_from_slice(&data[offset..offset + count]);
                    }
                    self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?
                        .rx
                        .received += count;
                }
                RxTarget::Segmented(index) => {
                    let payload_offset = received.saturating_sub(signal::HEADER_LEN);
                    let conn = self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?;
                    if let Some(channel) = self.channels[index].as_mut() {
                        let ready = channel.rx_ready;
                        // The SDU Length in a Start frame is bounded by the local
                        // receive MTU negotiated for this channel, not by the
                        // shared buffer capacity (§3.3.7 step 4c).
                        let local_mtu = channel.local_mtu;
                        let Channel {
                            segmented, rx_buf, ..
                        } = channel;
                        if let Some(engine) = segmented.as_mut() {
                            engine.ingest(
                                &mut conn.rx_stage,
                                rx_buf,
                                ready,
                                local_mtu,
                                payload_offset,
                                &data[offset..offset + count],
                            );
                        }
                    }
                    conn.rx.received += count;
                }
                RxTarget::None | RxTarget::Discard => {
                    self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?
                        .rx
                        .received += count;
                }
                RxTarget::OversizeSignaling => {
                    let conn = self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?;
                    conn.rx.scan_oversize(&data[offset..offset + count]);
                    conn.rx.received += count;
                }
            }
            offset += count;
        }

        let (target, oversize_request_id) = {
            let conn = self.connections[conn_index]
                .as_ref()
                .ok_or(Error::NotFound)?;
            (conn.rx.target, conn.rx.oversize_request_id)
        };
        self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?
            .rx
            .reset();

        if offset < data.len() {
            // §7.2.2: the PDU Length field is a consistency check. Extra bytes
            // beyond the signaled length mean the PDU does not match, so it is
            // discarded; a reliable Basic-mode channel is reported unreliable.
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            self.abort_ertm_rx(conn_index, target);
            if let RxTarget::Channel(index) = target
                && let Some(channel) = self.channels.get_mut(index).and_then(Option::as_mut)
            {
                channel.rx_buf.clear();
            }
            let _ = self.mark_channel_unreliable(handle, target, &mut effects);
            return Ok(effects);
        }

        match target {
            RxTarget::Signaling => {
                // If a previous frame was retained because the TX queue was full,
                // try to answer it now (the ACL path may have drained in the
                // meantime) before queueing this frame behind it. Do not resume
                // while a PDU is mid-fragment: a resumed command can remove a
                // channel and drop that PDU.
                if self.connections[conn_index]
                    .as_ref()
                    .is_some_and(|conn| conn.tx_active.is_none())
                {
                    self.service_deferred(conn_index, now, &mut effects);
                }
                let mut pdu = [0u8; signal::MAX_PDU];
                let length = {
                    let conn = self.connections[conn_index]
                        .as_ref()
                        .ok_or(Error::NotFound)?;
                    pdu[..conn.signal_rx.len()].copy_from_slice(&conn.signal_rx);
                    conn.signal_rx.len()
                };
                if self
                    .process_signaling(conn_index, &pdu[..length], now, &mut effects)
                    .is_err()
                {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                }
            }
            RxTarget::Channel(index) => {
                if let Some(channel) = self.channels[index].as_mut()
                    && !channel.rx_ready
                {
                    channel.rx_ready = true;
                    // Data received during CONFIG is buffered but only
                    // reported once the channel opens; `try_open` emits the
                    // deferred event.
                    if channel.state == ChannelState::Open {
                        emit(
                            &mut effects,
                            L2capEvent::Data {
                                handle,
                                cid: ChannelId::from_raw(channel.local_cid),
                                owner: channel.owner,
                            },
                        );
                    }
                }
            }
            RxTarget::Segmented(index) => {
                let mut result = RxResult::default();
                let mut cid = None;
                let mut owner = OwnerId::UNOWNED;
                let mut deliver = false;
                let conn = self.connections[conn_index]
                    .as_mut()
                    .ok_or(Error::NotFound)?;
                if let Some(channel) = self.channels[index].as_mut() {
                    cid = Some(ChannelId::from_raw(channel.local_cid));
                    owner = channel.owner;
                    let Channel {
                        segmented,
                        rx_buf,
                        tx_buf,
                        rx_ready,
                        state,
                        ..
                    } = channel;
                    if let Some(engine) = segmented.as_mut() {
                        result = engine.finish_pdu(&mut conn.rx_stage, rx_buf, now);
                    }
                    if result.tx_complete {
                        tx_buf.clear();
                    }
                    if result.data && !*rx_ready {
                        *rx_ready = true;
                    }
                    // Streaming mode replaces an unconsumed SDU with a newer
                    // one; while a multi-frame replacement is still arriving,
                    // the application must not read the partial reassembly.
                    if result.incomplete {
                        *rx_ready = false;
                    }
                    // A complete SDU is only reported in OPEN. S-frames are
                    // still processed above (acknowledgements and poll
                    // handling) while the channel is in CONFIG.
                    deliver = result.data && *state == ChannelState::Open;
                }
                if let Some(cid) = cid {
                    if deliver {
                        emit(&mut effects, L2capEvent::Data { handle, cid, owner });
                    }
                    if result.tx_complete {
                        emit(&mut effects, L2capEvent::TxReady { cid, owner });
                    }
                }
                if result.tx_complete && !result.fatal {
                    // An acknowledged ERTM SDU completes the outgoing side of
                    // a deferred reconfiguration (Vol 3 Part A §6.1.5).
                    self.resume_deferred_configuration(index, conn_index, now, &mut effects);
                }
                if result.fatal {
                    // §8.6.5.9: an invalid ReqSeq, or an invalid TxSeq on a
                    // large window, is a protocol error that closes the channel
                    // through the normal disconnection procedure, exactly like
                    // a fatal ERTM timer expiry.
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    self.close_after_fatal(
                        index,
                        Some(conn_index),
                        now,
                        Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                        &mut effects,
                    );
                }
            }
            RxTarget::None | RxTarget::Discard => {}
            RxTarget::OversizeSignaling => {
                // §4.1: the identifier matches the first request command and a
                // frame carrying only responses is silently discarded. A
                // truncated frame with no complete request header is dropped.
                if let Some(identifier) = oversize_request_id
                    && self
                        .send_signaling_mtu_reject(conn_index, identifier)
                        .is_err()
                {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                }
            }
        }

        Ok(effects)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_link() -> (L2capState<2, 4, 64>, ConnHandle) {
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        (state, handle)
    }

    fn signaling_pdu(payload: &[u8]) -> std::vec::Vec<u8> {
        let mut pdu = std::vec::Vec::new();
        pdu.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        pdu.extend_from_slice(&SIGNALING_CID.to_le_bytes());
        pdu.extend_from_slice(payload);
        pdu
    }

    fn command(code: u8, identifier: u8, data: &[u8]) -> std::vec::Vec<u8> {
        let mut out = std::vec::Vec::new();
        out.push(code);
        out.push(identifier);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    fn poll_signaling(state: &mut L2capState<2, 4, 64>, now: Instant) -> Option<std::vec::Vec<u8>> {
        let mut out = [0u8; 64];
        let capacity = out.len();
        state
            .poll_tx(&mut out, capacity, now)
            .map(|tx| out[..tx.len].to_vec())
    }

    /// Builds a connection-oriented data PDU (no ERTM control field).
    fn channel_pdu(cid: u16, payload: &[u8]) -> std::vec::Vec<u8> {
        let mut pdu = std::vec::Vec::new();
        pdu.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        pdu.extend_from_slice(&cid.to_le_bytes());
        pdu.extend_from_slice(payload);
        pdu
    }

    /// Creates a link with a single Basic-mode channel in `channel_state`.
    fn state_with_channel(channel_state: ChannelState) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
        let (mut state, handle) = state_with_link();
        let local_cid = MIN_DYNAMIC_CID;
        let params = L2capChannelParams::basic(672);
        let index = state.free_channel_slot().expect("free channel slot");
        state.channels[index] = Some(Channel::new(
            handle,
            local_cid,
            Some(0x0042),
            0x1001,
            OwnerId::UNOWNED,
            ChannelDirection::Inbound,
            channel_state,
            params,
            params.accept_modes,
            None,
        ));
        (state, handle, local_cid)
    }

    /// Creates a link with a single ERTM channel with an active reliability
    /// state and the given local MPS.
    fn state_with_ertm_channel(
        channel_state: ChannelState,
        mps: u16,
    ) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
        let (mut state, handle) = state_with_link();
        let local_cid = MIN_DYNAMIC_CID;
        let params = L2capChannelParams::enhanced_retransmission(
            64,
            SegmentedParams { mps, fcs: true },
            ErtmParams::new(),
        );
        let index = state.free_channel_slot().expect("free channel slot");
        let mut channel = Channel::new(
            handle,
            local_cid,
            Some(0x0042),
            0x1001,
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

    /// Asserts that a framing error closed the channel once through the §4.6
    /// disconnection procedure and counted it as such.
    fn assert_closed_after_framing_error(state: &mut L2capState<2, 4, 64>, cid: u16, now: Instant) {
        assert_eq!(
            state.channels().next().map(|channel| channel.state),
            Some(ChannelState::WaitDisconnect),
            "the channel was not handed to the disconnection procedure"
        );
        let counters = state
            .reliability_counters(ChannelId::from_raw(cid))
            .expect("ERTM counters");
        assert_eq!(counters.framing_errors, 1);
        assert_eq!(counters.sequence_errors, 0);

        let request = poll_signaling(state, now).expect("expected a Disconnection Request");
        assert_eq!(request[4], code::DISCONNECTION_REQUEST);
        assert!(
            poll_signaling(state, now).is_none(),
            "the channel closed more than once"
        );
    }

    #[test]
    fn oversized_single_command_gets_mtu_exceeded_reject() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = state_with_link();

        let oversized = command(code::ECHO_REQUEST, 0x21, &[0u8; 72]);
        assert!(oversized.len() > signal::MAX_PDU);
        let packet = signaling_pdu(&oversized);

        let effects = state
            .receive(handle, PbFlag::Complete, &packet, now)
            .unwrap();
        assert_eq!(
            effects.as_slice(),
            &[L2capEvent::RxOverrun {
                handle,
                cid: None,
                owner: OwnerId::UNOWNED,
            }]
        );

        let reject = poll_signaling(&mut state, now).expect("expected a Command Reject");
        assert_eq!(
            reject,
            [
                0x08, 0x00, 0x01, 0x00, // L2CAP header: length 8, CID 0x0001
                0x01, 0x21, 0x04, 0x00, // Command Reject, identifier 0x21, data length 4
                0x01, 0x00, // reason 0x0001, signaling MTU exceeded
                0x40, 0x00, // Reason Data: the local MTU_sig (64)
            ]
        );
        assert!(
            poll_signaling(&mut state, now).is_none(),
            "an oversized frame earns exactly one reject"
        );
    }

    #[test]
    fn oversized_command_with_zero_identifier_is_dropped() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = state_with_link();

        // §4: identifier 0 is invalid and must never be emitted in a reject.
        let oversized = command(code::ECHO_REQUEST, 0, &[0u8; 72]);
        let packet = signaling_pdu(&oversized);
        state
            .receive(handle, PbFlag::Complete, &packet, now)
            .unwrap();

        assert!(poll_signaling(&mut state, now).is_none());
    }

    #[test]
    fn oversized_multi_command_gets_one_reject_for_the_first_request() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = state_with_link();

        let mut oversized = command(code::ECHO_REQUEST, 7, &[0xaa, 0xbb]);
        oversized.extend_from_slice(&command(code::ECHO_REQUEST, 8, &[0u8; 60]));
        assert!(oversized.len() > signal::MAX_PDU);
        let packet = signaling_pdu(&oversized);

        state
            .receive(handle, PbFlag::Complete, &packet, now)
            .unwrap();

        let reject = poll_signaling(&mut state, now).expect("expected a Command Reject");
        assert_eq!(&reject[4..6], &[code::COMMAND_REJECT, 7]);
        assert_eq!(
            &reject[8..10],
            &signal::reject_reason::SIGNALING_MTU_EXCEEDED.to_le_bytes()
        );
        assert_eq!(&reject[10..12], &(signal::MAX_PDU as u16).to_le_bytes());
        assert!(
            poll_signaling(&mut state, now).is_none(),
            "a multi-command frame earns a single reject"
        );
    }

    #[test]
    fn oversized_frame_split_across_fragments_gets_one_reject() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = state_with_link();

        let packet = signaling_pdu(&command(code::ECHO_REQUEST, 0x30, &[0u8; 72]));

        // The first fragment stops inside the first command header; the rest
        // arrives in a continuation fragment.
        state
            .receive(handle, PbFlag::FirstFlushable, &packet[..6], now)
            .unwrap();
        state
            .receive(handle, PbFlag::Continuing, &packet[6..], now)
            .unwrap();

        let reject = poll_signaling(&mut state, now).expect("expected a Command Reject");
        assert_eq!(&reject[4..6], &[code::COMMAND_REJECT, 0x30]);
        assert_eq!(
            &reject[8..10],
            &signal::reject_reason::SIGNALING_MTU_EXCEEDED.to_le_bytes()
        );
        assert!(poll_signaling(&mut state, now).is_none());
    }

    #[test]
    fn oversized_response_frame_is_silently_discarded() {
        let now = Instant::from_micros(0);
        for code in [
            code::CONNECTION_RESPONSE,
            code::CONNECTION_PARAMETER_UPDATE_RESPONSE,
            code::LE_CREDIT_BASED_CONNECTION_RESPONSE,
            code::CREDIT_BASED_CONNECTION_RESPONSE,
            code::CREDIT_BASED_RECONFIGURE_RESPONSE,
        ] {
            let (mut state, handle) = state_with_link();

            // §4.1: a frame carrying only responses is discarded, not rejected.
            let oversized = command(code, 3, &[0u8; 72]);
            let packet = signaling_pdu(&oversized);
            state
                .receive(handle, PbFlag::Complete, &packet, now)
                .unwrap();

            assert!(poll_signaling(&mut state, now).is_none());
        }
    }

    #[test]
    fn truncated_oversized_frame_is_dropped_without_panic() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = state_with_link();

        // The L2CAP header promises an oversized frame, but only two payload
        // bytes arrive in a complete ACL packet.
        let mut packet = std::vec::Vec::new();
        packet.extend_from_slice(&100u16.to_le_bytes());
        packet.extend_from_slice(&SIGNALING_CID.to_le_bytes());
        packet.extend_from_slice(&[code::ECHO_REQUEST, 9]);

        assert_eq!(
            state.receive(handle, PbFlag::Complete, &packet, now),
            Err(Error::Malformed)
        );
        assert!(
            poll_signaling(&mut state, now).is_none(),
            "a truncated frame has no identifier to reject"
        );
        assert!(state.protocol_errors() >= 1);

        // The connection still serves a well-formed frame afterwards.
        let echo = signaling_pdu(&command(code::ECHO_REQUEST, 5, &[]));
        state.receive(handle, PbFlag::Complete, &echo, now).unwrap();
        let response = poll_signaling(&mut state, now).expect("echo response");
        assert_eq!(&response[4..6], &[code::ECHO_RESPONSE, 5]);
    }

    #[test]
    fn data_in_config_is_buffered_without_teardown() {
        let now = Instant::from_micros(0);
        let (mut state, handle, cid) = state_with_channel(ChannelState::Config);
        let payload = [0xaa, 0xbb, 0xcc];
        let packet = channel_pdu(cid, &payload);

        let effects = state
            .receive(handle, PbFlag::Complete, &packet, now)
            .unwrap();

        // §6.1.4 Table 6.6: CONFIG processes the PDU and remains in the
        // substate. Nothing is reported and no protocol error is raised.
        assert!(effects.is_empty(), "CONFIG data must not emit an event");
        assert_eq!(state.protocol_errors(), 0);
        assert_eq!(
            state.channels().next().map(|channel| channel.state),
            Some(ChannelState::Config),
            "the channel must not be torn down"
        );
        assert_eq!(
            state.rx_data(ChannelId::from_raw(cid)),
            Some(payload.as_slice()),
            "the SDU is buffered until the channel opens"
        );
    }

    #[test]
    fn a_second_sdu_in_config_is_reported_as_overrun() {
        let now = Instant::from_micros(0);
        let (mut state, handle, cid) = state_with_channel(ChannelState::Config);

        let first = state
            .receive(handle, PbFlag::Complete, &channel_pdu(cid, &[0xaa]), now)
            .unwrap();
        assert!(first.is_empty(), "CONFIG buffering is silent");

        let effects = state
            .receive(handle, PbFlag::Complete, &channel_pdu(cid, &[0xbb]), now)
            .unwrap();
        assert!(
            effects.iter().any(|effect| matches!(
                effect,
                L2capEvent::RxOverrun { cid: Some(overrun_cid), .. }
                    if *overrun_cid == ChannelId::from_raw(cid)
            )),
            "the dropped CONFIG SDU was not reported: {effects:?}"
        );
        assert_eq!(
            state.channels().next().map(|channel| channel.state),
            Some(ChannelState::Config),
            "one overrun must not tear the channel down"
        );
    }

    #[test]
    fn repeated_overruns_close_the_channel() {
        let now = Instant::from_micros(0);
        let (mut state, handle, cid) = state_with_channel(ChannelState::Open);

        // Fill the single receive slot so every following complete SDU is a
        // dropped overrun.
        state
            .receive(handle, PbFlag::Complete, &channel_pdu(cid, &[1]), now)
            .unwrap();

        for _ in 1..RX_OVERRUN_LIMIT {
            let effects = state
                .receive(handle, PbFlag::Complete, &channel_pdu(cid, &[2]), now)
                .unwrap();
            assert!(
                effects
                    .iter()
                    .any(|effect| matches!(effect, L2capEvent::RxOverrun { .. }))
            );
            assert_eq!(
                state.channels().next().map(|channel| channel.state),
                Some(ChannelState::Open),
                "the channel closed before the overrun limit"
            );
        }

        let effects = state
            .receive(handle, PbFlag::Complete, &channel_pdu(cid, &[2]), now)
            .unwrap();
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, L2capEvent::RxOverrun { .. }))
        );
        assert_eq!(
            state.channels().next().map(|channel| channel.state),
            Some(ChannelState::WaitDisconnect),
            "the channel was not handed to the disconnection procedure"
        );

        let request = poll_signaling(&mut state, now).expect("expected a Disconnection Request");
        assert_eq!(request[4], code::DISCONNECTION_REQUEST);
        let identifier = request[5];
        let mut data = [0u8; 4];
        data[..2].copy_from_slice(&0x0042u16.to_le_bytes());
        data[2..].copy_from_slice(&cid.to_le_bytes());
        let response = signaling_pdu(&command(code::DISCONNECTION_RESPONSE, identifier, &data));

        let effects = state
            .receive(handle, PbFlag::Complete, &response, now)
            .unwrap();
        assert!(
            effects.iter().any(|effect| matches!(
                effect,
                L2capEvent::ChannelClosed { cid: closed, reason, .. }
                    if *closed == ChannelId::from_raw(cid)
                        && *reason == Status::HOST_RX_OVERRUN
            )),
            "the closure reason did not identify the overruns: {effects:?}"
        );
        assert!(state.channels().next().is_none());
    }

    #[test]
    fn consuming_the_buffered_sdu_resets_the_overrun_count() {
        let now = Instant::from_micros(0);
        let (mut state, handle, cid) = state_with_channel(ChannelState::Open);

        state
            .receive(handle, PbFlag::Complete, &channel_pdu(cid, &[1]), now)
            .unwrap();
        for _ in 1..RX_OVERRUN_LIMIT {
            state
                .receive(handle, PbFlag::Complete, &channel_pdu(cid, &[2]), now)
                .unwrap();
        }
        state.mark_rx_consumed(ChannelId::from_raw(cid));

        // Refill the slot, then repeat the same number of drops. The counter was
        // reset on consumption, so the channel must still be open.
        state
            .receive(handle, PbFlag::Complete, &channel_pdu(cid, &[3]), now)
            .unwrap();
        for _ in 1..RX_OVERRUN_LIMIT {
            state
                .receive(handle, PbFlag::Complete, &channel_pdu(cid, &[4]), now)
                .unwrap();
        }
        assert_eq!(
            state.channels().next().map(|channel| channel.state),
            Some(ChannelState::Open),
            "consuming the SDU must reset the overrun count"
        );
    }

    #[test]
    fn data_in_wait_disconnect_is_discarded_silently() {
        let now = Instant::from_micros(0);
        let (mut state, handle, cid) = state_with_channel(ChannelState::WaitDisconnect);
        let packet = channel_pdu(cid, &[0xaa, 0xbb, 0xcc]);

        let effects = state
            .receive(handle, PbFlag::Complete, &packet, now)
            .unwrap();

        // §6.1.6 Table 6.8: data is ignored in WAIT_DISCONNECT.
        assert!(effects.is_empty(), "WAIT_DISCONNECT data is silent");
        assert_eq!(state.protocol_errors(), 0);
        assert_eq!(
            state.channels().next().map(|channel| channel.state),
            Some(ChannelState::WaitDisconnect),
            "the channel must not be torn down"
        );
        assert!(
            !state.has_rx(ChannelId::from_raw(cid)),
            "nothing is queued for the application"
        );
    }

    #[test]
    fn oversized_ertm_pdu_closes_the_channel() {
        // §3.3.7 step 3a: an I-frame payload larger than the local MPS closes
        // the channel through the disconnection procedure.
        let now = Instant::from_micros(0);
        let (mut state, handle, cid) = state_with_ertm_channel(ChannelState::Open, 16);

        let info = [0xaau8; 20];
        let mut payload = std::vec::Vec::new();
        payload.extend_from_slice(&0x0000u16.to_le_bytes()); // I-frame, SAR=Complete
        payload.extend_from_slice(&info);
        payload.extend_from_slice(&[0x00, 0x00]); // FCS is irrelevant here
        let packet = channel_pdu(cid, &payload);
        assert_eq!(usize::from(u16::from_le_bytes([packet[0], packet[1]])), 24);

        let effects = state
            .receive(handle, PbFlag::Complete, &packet, now)
            .unwrap();
        assert!(effects.as_slice().iter().any(|event| matches!(
            event,
            L2capEvent::RxOverrun { cid: Some(event_cid), .. } if event_cid.raw() == cid
        )));
        assert!(state.protocol_errors() >= 1);
        assert!(
            !state.has_rx(ChannelId::from_raw(cid)),
            "the oversized frame was reassembled"
        );

        assert_closed_after_framing_error(&mut state, cid, now);
    }

    #[test]
    fn undersized_ertm_pdu_closes_the_channel() {
        // §3.3.7 step 3b: an ERTM PDU with FCS needs at least 8 octets total
        // (PDU Length 4). Two octets cannot even hold the control field.
        let now = Instant::from_micros(0);
        let (mut state, handle, cid) = state_with_ertm_channel(ChannelState::Open, 16);

        let packet = channel_pdu(cid, &[0x00, 0x00]);
        assert_eq!(usize::from(u16::from_le_bytes([packet[0], packet[1]])), 2);

        state
            .receive(handle, PbFlag::Complete, &packet, now)
            .unwrap();

        assert_closed_after_framing_error(&mut state, cid, now);
    }

    #[test]
    fn unknown_cid_is_ignored() {
        // §3: a PDU on an unassigned or reserved CID is silently ignored.
        let now = Instant::from_micros(0);
        let (mut state, handle, cid) = state_with_ertm_channel(ChannelState::Open, 16);

        let packet = channel_pdu(0x0099, &[0x00, 0x00, 0x00, 0x00]);
        let effects = state
            .receive(handle, PbFlag::Complete, &packet, now)
            .unwrap();

        assert!(effects.is_empty(), "unknown CID is silently discarded");
        assert_eq!(state.protocol_errors(), 0);
        assert_eq!(
            state.channels().next().map(|channel| channel.state),
            Some(ChannelState::Open),
            "an unknown CID must not close a channel"
        );
        let counters = state
            .reliability_counters(ChannelId::from_raw(cid))
            .expect("ERTM counters");
        assert_eq!(counters.framing_errors, 0);
        assert!(poll_signaling(&mut state, now).is_none());
    }

    #[test]
    fn removing_a_channel_abandons_its_in_progress_rx_reassembly() {
        let now = Instant::from_micros(0);
        let (mut state, handle, old_cid) = state_with_channel(ChannelState::Open);
        let index = state
            .channels
            .iter()
            .position(|slot| {
                slot.as_ref()
                    .is_some_and(|channel| channel.local_cid == old_cid)
            })
            .expect("channel slot");
        let packet = channel_pdu(old_cid, &[0xaa; 10]);

        // Start a multi-fragment PDU targeting the old channel's slot.
        let effects = state
            .receive(handle, PbFlag::FirstFlushable, &packet[..6], now)
            .unwrap();
        assert!(effects.is_empty());

        let mut effects = Effects::new();
        state.remove_channel(index, Status::SUCCESS, &mut effects);

        // A new channel reuses the slot. The old PDU's continuation must not
        // be routed into it.
        let new_cid = MIN_DYNAMIC_CID + 1;
        let params = L2capChannelParams::basic(672);
        state.channels[index] = Some(Channel::new(
            handle,
            new_cid,
            Some(0x0043),
            0x1001,
            OwnerId::UNOWNED,
            ChannelDirection::Inbound,
            ChannelState::Open,
            params,
            params.accept_modes,
            None,
        ));

        assert_eq!(
            state.receive(handle, PbFlag::Continuing, &packet[6..], now),
            Err(Error::Malformed)
        );
        let new_cid = ChannelId::from_raw(new_cid);
        assert!(!state.has_rx(new_cid));
        assert!(state.rx_data(new_cid).is_none_or(|data| data.is_empty()));
    }

    #[test]
    fn rejected_acl_fragment_aborts_partial_reassembly() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = state_with_link();
        let packet = signaling_pdu(&command(code::ECHO_REQUEST, 9, &[0xaa; 8]));

        // Start reassembling a multi-fragment signaling PDU.
        state
            .receive(handle, PbFlag::FirstFlushable, &packet[..5], now)
            .unwrap();

        // An HCI-layer rejected fragment (oversized payload or reserved PB)
        // has to abandon the partial PDU.
        state.reject_acl_fragment(handle);
        assert_eq!(state.protocol_errors(), 1);

        assert_eq!(
            state.receive(handle, PbFlag::Continuing, &packet[5..], now),
            Err(Error::Malformed),
            "a later continuation must not append across the dropped fragment"
        );
        assert!(poll_signaling(&mut state, now).is_none());
    }
    #[test]
    fn reliable_basic_channel_is_marked_unreliable_on_truncated_pdu() {
        let now = Instant::from_micros(0);
        let (mut state, handle, cid) = state_with_channel(ChannelState::Open);
        let packet = channel_pdu(cid, &[1, 2, 3]);
        let effects = state
            .receive(handle, PbFlag::Complete, &packet[..packet.len() - 1], now)
            .unwrap();
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::ChannelUnreliable { cid: event_cid, .. }]
                    if event_cid.raw() == cid
            ),
            "expected an unreliable indication: {effects:?}"
        );
        let channel_id = ChannelId::from_raw(cid);
        assert!(state.channel(channel_id).unwrap().unreliable);
        assert_eq!(state.protocol_errors(), 1);
        assert!(!state.has_rx(channel_id));
        assert!(
            state.rx_data(channel_id).is_none_or(|data| data.is_empty()),
            "the partial PDU must be discarded"
        );
        assert_eq!(
            state.channel(channel_id).unwrap().state,
            ChannelState::Open,
            "the channel stays open"
        );

        // A later invalid length does not repeat the indication.
        let effects = state
            .receive(handle, PbFlag::Complete, &packet[..packet.len() - 1], now)
            .unwrap();
        assert!(effects.is_empty());
        assert_eq!(state.protocol_errors(), 2);
    }

    #[test]
    fn reliable_basic_channel_is_marked_unreliable_on_trailing_bytes() {
        let now = Instant::from_micros(0);
        let (mut state, handle, cid) = state_with_channel(ChannelState::Open);
        let mut packet = channel_pdu(cid, &[1, 2, 3]);
        packet.push(0xff);
        let effects = state
            .receive(handle, PbFlag::Complete, &packet, now)
            .unwrap();
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::ChannelUnreliable { cid: event_cid, .. }]
                    if event_cid.raw() == cid
            ),
            "expected an unreliable indication: {effects:?}"
        );
        let channel_id = ChannelId::from_raw(cid);
        assert!(state.channel(channel_id).unwrap().unreliable);
        assert_eq!(state.protocol_errors(), 1);
        assert!(!state.has_rx(channel_id), "the invalid PDU is discarded");
        assert!(state.rx_data(channel_id).is_none_or(|data| data.is_empty()));
    }

    #[test]
    fn non_reliable_basic_channel_is_not_marked_unreliable() {
        let now = Instant::from_micros(0);
        let (mut state, handle, cid) = state_with_channel(ChannelState::Open);
        let index = state
            .channels
            .iter()
            .position(|slot| {
                slot.as_ref()
                    .is_some_and(|channel| channel.local_cid == cid)
            })
            .unwrap();
        state.channels[index].as_mut().unwrap().params.flush_timeout = Some(100);
        let packet = channel_pdu(cid, &[1, 2, 3]);
        assert_eq!(
            state.receive(handle, PbFlag::Complete, &packet[..packet.len() - 1], now,),
            Err(Error::Malformed)
        );
        assert_eq!(state.protocol_errors(), 1);
        assert!(!state.channel(ChannelId::from_raw(cid)).unwrap().unreliable);
    }

    #[test]
    fn oversized_frame_rejects_the_first_request_after_a_response() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = state_with_link();

        // A response command followed by a request command, together longer
        // than MTU_sig. §4.1 requires the reject to match the request's
        // identifier, not the leading response.
        let mut oversized = command(code::CONNECTION_RESPONSE, 5, &[0u8; 8]);
        oversized.extend_from_slice(&command(code::ECHO_REQUEST, 9, &[0u8; 60]));
        assert!(oversized.len() > signal::MAX_PDU);
        let packet = signaling_pdu(&oversized);

        state
            .receive(handle, PbFlag::Complete, &packet, now)
            .unwrap();

        let reject = poll_signaling(&mut state, now).expect("expected a Command Reject");
        assert_eq!(&reject[4..6], &[code::COMMAND_REJECT, 9]);
        assert_eq!(
            &reject[8..10],
            &signal::reject_reason::SIGNALING_MTU_EXCEEDED.to_le_bytes()
        );
        assert_eq!(&reject[10..12], &(signal::MAX_PDU as u16).to_le_bytes());
        assert!(
            poll_signaling(&mut state, now).is_none(),
            "a frame earns a single reject"
        );
    }

    #[test]
    fn oversized_response_then_request_split_across_fragments_rejects_request() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = state_with_link();

        let mut oversized = command(code::CONNECTION_RESPONSE, 5, &[0u8; 8]);
        oversized.extend_from_slice(&command(code::ECHO_REQUEST, 11, &[0u8; 60]));
        let packet = signaling_pdu(&oversized);
        // Split inside the leading response's payload so the scanner must skip
        // it across fragments before reading the request header.
        state
            .receive(handle, PbFlag::FirstFlushable, &packet[..10], now)
            .unwrap();
        state
            .receive(handle, PbFlag::Continuing, &packet[10..], now)
            .unwrap();

        let reject = poll_signaling(&mut state, now).expect("expected a Command Reject");
        assert_eq!(&reject[4..6], &[code::COMMAND_REJECT, 11]);
    }
}
