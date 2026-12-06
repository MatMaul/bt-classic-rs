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
            self.abort_ertm_rx(abandoned);
        } else if !self.connections[conn_index]
            .as_ref()
            .is_some_and(|conn| conn.rx.active)
        {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Err(Error::Malformed);
        }

        let complete = pb.is_complete();
        let mut offset = 0usize;
        let mut close_channel = None;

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
            if cid == SIGNALING_CID {
                if length <= signal::MAX_PDU {
                    target = RxTarget::Signaling;
                } else {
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
                        .ertm
                        .as_ref()
                        .map(|ertm| (ertm.local_mps(), ertm.rx_fcs()))
                        .unwrap_or((channel.params.ertm.mps, channel.params.ertm.fcs));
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
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    close_channel = Some(index);
                } else if mode.is_ertm() {
                    let fcs_len = if fcs { 2 } else { 0 };
                    if length < 2 + fcs_len || length - 2 - fcs_len > usize::from(local_mps) {
                        self.protocol_errors = self.protocol_errors.saturating_add(1);
                        emit(
                            &mut effects,
                            L2capEvent::RxOverrun {
                                handle,
                                cid: ChannelId::new(cid),
                                owner,
                            },
                        );
                    } else {
                        let info_len = length - 2 - fcs_len;
                        let header = self.connections[conn_index]
                            .as_ref()
                            .ok_or(Error::NotFound)?
                            .rx
                            .header;
                        if let Some(channel) = self.channels[index].as_mut()
                            && let Some(ertm) = channel.ertm.as_mut()
                        {
                            ertm.begin_pdu(&header, info_len, fcs_len);
                            target = RxTarget::Ertm(index);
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
                } else {
                    target = RxTarget::Channel(index);
                }
            } else {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                emit(
                    &mut effects,
                    L2capEvent::RxOverrun {
                        handle,
                        cid: ChannelId::new(cid),
                        owner: OwnerId::UNOWNED,
                    },
                );
            }

            {
                let conn = self.connections[conn_index]
                    .as_mut()
                    .ok_or(Error::NotFound)?;
                conn.rx.cid = cid;
                conn.rx.expected = expected;
                conn.rx.target = target;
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
                RxTarget::Ertm(_) => {}
                RxTarget::None | RxTarget::Discard => {}
            }

            if let Some(index) = close_channel.take() {
                self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, &mut effects);
                merge_effects(&mut effects, self.start_next_configuration(conn_index, now));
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
                    self.reset_rx_pdu(conn_index)?;
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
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
                RxTarget::Ertm(index) => {
                    let payload_offset = received.saturating_sub(signal::HEADER_LEN);
                    if let Some(channel) = self.channels[index].as_mut() {
                        let ready = channel.rx_ready;
                        let Channel { ertm, rx_buf, .. } = channel;
                        if let Some(ertm) = ertm.as_mut() {
                            ertm.ingest(
                                rx_buf,
                                ready,
                                payload_offset,
                                &data[offset..offset + count],
                            );
                        }
                    }
                    self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?
                        .rx
                        .received += count;
                }
                RxTarget::None | RxTarget::Discard => {
                    self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?
                        .rx
                        .received += count;
                }
            }
            offset += count;
        }

        let (target, _cid) = {
            let conn = self.connections[conn_index]
                .as_ref()
                .ok_or(Error::NotFound)?;
            (conn.rx.target, conn.rx.cid)
        };
        self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?
            .rx
            .reset();

        match target {
            RxTarget::Signaling => {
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
                    && channel.state == ChannelState::Open
                    && !channel.rx_ready
                {
                    channel.rx_ready = true;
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
            RxTarget::Ertm(index) => {
                let mut result = ErtmRxResult::default();
                let mut cid = None;
                let mut owner = OwnerId::UNOWNED;
                if let Some(channel) = self.channels[index].as_mut() {
                    cid = Some(ChannelId::from_raw(channel.local_cid));
                    owner = channel.owner;
                    let Channel {
                        ertm,
                        rx_buf,
                        tx_buf,
                        rx_ready,
                        ..
                    } = channel;
                    if let Some(ertm) = ertm.as_mut() {
                        result = ertm.finish_pdu(rx_buf, now);
                    }
                    if result.tx_complete {
                        tx_buf.clear();
                    }
                    if result.data && !*rx_ready {
                        *rx_ready = true;
                    }
                }
                if let Some(cid) = cid {
                    if result.data {
                        emit(&mut effects, L2capEvent::Data { handle, cid, owner });
                    }
                    if result.tx_complete {
                        emit(&mut effects, L2capEvent::TxReady { cid, owner });
                    }
                }
            }
            RxTarget::None | RxTarget::Discard => {}
        }

        if offset < data.len() {
            // A complete PDU was already processed; trailing bytes are
            // malformed but must not discard events produced by the PDU.
            self.protocol_errors = self.protocol_errors.saturating_add(1);
        }

        Ok(effects)
    }
}
