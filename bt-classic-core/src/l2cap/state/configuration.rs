//! The channel configuration state machine: option negotiation, mode
//! fallback, and opening or removing channels.

use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    pub(super) fn send_request(
        &mut self,
        conn_index: usize,
        kind: PendingKind,
        command: u8,
        data: &[u8],
    ) -> Result<(), Error> {
        let conn = self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?;
        if conn.pending.is_some() {
            return Err(Error::WouldBlock);
        }

        let identifier = conn.allocate_identifier();
        let pdu = signal::encode(command, identifier, data)?;
        conn.signal_tx
            .push_back(SignalPdu {
                data: pdu,
                channel: Some(kind.channel()),
            })
            .map_err(|_| Error::NoResources)?;
        conn.pending = Some(PendingRequest { identifier, kind });
        Ok(())
    }

    pub(super) fn send_response(
        &mut self,
        conn_index: usize,
        identifier: u8,
        command: u8,
        data: &[u8],
    ) -> Result<(), Error> {
        let conn = self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?;
        let pdu = signal::encode(command, identifier, data)?;
        conn.signal_tx
            .push_back(SignalPdu {
                data: pdu,
                channel: None,
            })
            .map_err(|_| Error::NoResources)
    }

    pub(super) fn start_next_configuration(&mut self, conn_index: usize, now: Instant) -> Effects {
        let mut effects = Effects::new();
        let Some(handle) = self.connections[conn_index]
            .as_ref()
            .map(|conn| conn.handle)
        else {
            return effects;
        };
        if self.connections[conn_index]
            .as_ref()
            .is_some_and(|conn| conn.pending.is_some())
        {
            return effects;
        }

        // A mode switch asked for while a sibling channel owned the signaling
        // channel kept its Configure Response waiting. The replacement request
        // must reach the peer before that response, while the peer is still
        // configuring, so send it first and answer immediately afterwards.
        if let Some(index) = self.channels.iter().position(|slot| {
            slot.as_ref().is_some_and(|channel| {
                channel.handle == handle
                    && channel.state == ChannelState::Config
                    && !channel.local_cfg_sent
                    && channel.deferred_config_response.is_some()
            })
        }) {
            let identifier = self.channels[index]
                .as_ref()
                .and_then(|channel| channel.deferred_config_response);
            if self.send_configure_request(index, conn_index, now).is_ok() {
                if let Some(channel) = self.channels[index].as_mut() {
                    channel.deferred_config_response = None;
                }
                if let Some(identifier) = identifier
                    && self
                        .send_configure_accept(index, conn_index, identifier)
                        .is_ok()
                    && let Some(channel) = self.channels[index].as_mut()
                {
                    channel.remote_cfg_rsp_sent = true;
                }
                self.try_open(index, &mut effects);
            }
            return effects;
        }

        // A disconnect deferred behind another signaling transaction takes
        // priority over starting a new configuration.
        if let Some(index) = self.channels.iter().position(|slot| {
            slot.as_ref().is_some_and(|channel| {
                channel.handle == handle
                    && channel.state == ChannelState::WaitDisconnect
                    && channel.disconnect_deferred
            })
        }) {
            let Some(channel) = self.channels[index].as_ref() else {
                return effects;
            };
            let (Some(remote_cid), local_cid) = (channel.remote_cid, channel.local_cid) else {
                return effects;
            };
            let data = [
                remote_cid.to_le_bytes()[0],
                remote_cid.to_le_bytes()[1],
                local_cid.to_le_bytes()[0],
                local_cid.to_le_bytes()[1],
            ];
            if self
                .send_request(
                    conn_index,
                    PendingKind::Disconnect(index),
                    code::DISCONNECTION_REQUEST,
                    &data,
                )
                .is_ok()
                && let Some(channel) = self.channels[index].as_mut()
            {
                channel.disconnect_deferred = false;
                channel.deadline = Some(now.wrapping_add(self.rtx));
            }
            return effects;
        }

        let Some(index) = self.channels.iter().position(|slot| {
            slot.as_ref().is_some_and(|channel| {
                channel.handle == handle
                    && channel.state == ChannelState::Config
                    && !channel.local_cfg_sent
            })
        }) else {
            return effects;
        };

        let _ = self.send_configure_request(index, conn_index, now);
        effects
    }

    /// Sends a Configure Request for one channel.
    ///
    /// The caller must ensure that no other signaling request is outstanding.
    pub(super) fn send_configure_request(
        &mut self,
        index: usize,
        conn_index: usize,
        now: Instant,
    ) -> Result<(), Error> {
        let (remote_cid, local_mtu, params) = {
            let Some(channel) = self.channels[index].as_ref() else {
                return Ok(());
            };
            let Some(remote_cid) = channel.remote_cid else {
                return Ok(());
            };
            (remote_cid, channel.local_mtu, channel.params)
        };

        // MTU (4) + flush timeout (4) + RFC (11) + FCS (3) + the fixed
        // destination CID and flags (4).
        let mut request = Vec::<u8, 32>::new();
        let _ = request.extend_from_slice(&remote_cid.to_le_bytes());
        let _ = request.extend_from_slice(&0u16.to_le_bytes());
        let _ = request.extend_from_slice(&[option::MTU, 2]);
        let _ = request.extend_from_slice(&local_mtu.to_le_bytes());
        if let Some(flush_timeout) = params.flush_timeout {
            let _ = request.extend_from_slice(&[option::FLUSH_TIMEOUT, 2]);
            let _ = request.extend_from_slice(&flush_timeout.to_le_bytes());
        }
        if params.mode.is_ertm() {
            let _ = request.extend_from_slice(&signal::encode_rfc_option(&params.ertm));
            let _ = request.extend_from_slice(&signal::encode_fcs_option(params.ertm.fcs));
        }

        self.send_request(
            conn_index,
            PendingKind::Configure(index),
            code::CONFIGURE_REQUEST,
            &request,
        )?;
        if let Some(channel) = self.channels[index].as_mut() {
            channel.local_cfg_sent = true;
            channel.deadline = Some(now.wrapping_add(self.rtx));
        }
        Ok(())
    }

    /// Sends the positive Configure Response for a peer request.
    ///
    /// A successful ERTM configuration must include the responder's
    /// Retransmission and Flow Control option; without it the peer cannot size
    /// its I-frames and may abandon the channel.
    pub(super) fn send_configure_accept(
        &mut self,
        index: usize,
        conn_index: usize,
        identifier: u8,
    ) -> Result<(), Error> {
        let (remote_cid, local_mtu, params, remote_ertm) = {
            let Some(channel) = self.channels[index].as_ref() else {
                return Ok(());
            };
            let Some(remote_cid) = channel.remote_cid else {
                return Ok(());
            };
            (
                remote_cid,
                channel.local_mtu,
                channel.params,
                channel.remote_ertm,
            )
        };

        let mut options = Vec::<u8, 32>::new();
        if params.mode.is_ertm() {
            let _ = options.extend_from_slice(&[option::MTU, 2]);
            let _ = options.extend_from_slice(&local_mtu.to_le_bytes());
            let mut ertm = params.ertm;
            if let Some(remote) = remote_ertm {
                // A positive response may not exceed the parameters the peer
                // offered in its request.
                ertm.tx_window = ertm.tx_window.min(remote.tx_window);
                ertm.mps = ertm.mps.min(remote.mps);
                ertm.fcs |= remote.fcs;
            }
            let _ = options.extend_from_slice(&signal::encode_rfc_option(&ertm));
            let _ = options.extend_from_slice(&signal::encode_fcs_option(ertm.fcs));
        }

        let response = configure_response_data(remote_cid, config_result::SUCCESS, &options);
        self.send_response(conn_index, identifier, code::CONFIGURE_RESPONSE, &response)
    }

    pub(super) fn try_open(&mut self, index: usize, effects: &mut Effects) {
        let Some(channel) = self.channels[index].as_ref() else {
            return;
        };
        if channel.state != ChannelState::Config
            || !channel.local_cfg_sent
            || !channel.local_cfg_rsp_received
            || !channel.remote_cfg_received
            || !channel.remote_cfg_rsp_sent
            || channel.remote_mode != Some(channel.mode)
        {
            return;
        }

        let handle = channel.handle;
        let local_cid = channel.local_cid;
        let psm = channel.psm;
        let owner = channel.owner;
        let direction = channel.direction;
        let mtu = channel.remote_mtu.unwrap_or(DEFAULT_MTU);
        let mode = channel.mode;
        let params = channel.params;
        let remote_ertm = channel.remote_ertm;
        info!("l2cap", "channel opened", |line| {
            line.u16("handle", handle.raw());
            line.u16("cid", local_cid);
            line.u16("psm", psm);
            line.text(match direction {
                ChannelDirection::Outbound => "outbound",
                ChannelDirection::Inbound => "inbound",
            });
        });

        let mut pending_rx = false;
        if let Some(channel) = self.channels[index].as_mut() {
            channel.state = ChannelState::Open;
            channel.deadline = None;
            pending_rx = channel.rx_ready;
            if mode.is_ertm()
                && let Some(remote) = remote_ertm
                && channel.ertm.is_none()
            {
                channel.ertm = Some(ErtmChannel::new(&params.ertm, &remote));
            }
        }

        emit(
            effects,
            L2capEvent::ChannelOpened {
                handle,
                cid: ChannelId::from_raw(local_cid),
                psm,
                mtu,
                direction,
                owner,
            },
        );
        // Data received while the channel was still in CONFIG was buffered
        // rather than discarded (Vol 3 Part A §6.1.4 Table 6.6). Report it now
        // that the channel is OPEN.
        if pending_rx {
            emit(
                effects,
                L2capEvent::Data {
                    handle,
                    cid: ChannelId::from_raw(local_cid),
                    owner,
                },
            );
        }
    }

    pub(super) fn remove_channel(&mut self, index: usize, reason: Status, effects: &mut Effects) {
        let Some(channel) = self.channels[index].take() else {
            return;
        };

        if let Some(conn_index) = self.connection_index(channel.handle)
            && let Some(conn) = self.connections[conn_index].as_mut()
        {
            if conn
                .pending
                .is_some_and(|pending| pending.kind.channel() == index)
            {
                conn.pending = None;
            }
            if conn.tx_active.is_some_and(|active| match active.source {
                TxSource::Channel(active_index) => active_index == index,
                TxSource::Ertm {
                    index: active_index,
                    ..
                } => active_index == index,
                TxSource::Signal => false,
            }) {
                conn.tx_active = None;
            }

            let active_signal = conn
                .tx_active
                .is_some_and(|active| active.source == TxSource::Signal);
            let active_removed = active_signal
                && conn
                    .signal_tx
                    .front()
                    .is_some_and(|pdu| pdu.channel == Some(index));
            if active_removed {
                conn.tx_active = None;
            }

            let mut kept = Deque::new();
            while let Some(pdu) = conn.signal_tx.pop_front() {
                if pdu.channel != Some(index) {
                    let _ = kept.push_back(pdu);
                }
            }
            conn.signal_tx = kept;
        }

        info!(
            "l2cap",
            "channel closed",
            u16("handle", channel.handle.raw()),
            u16("cid", channel.local_cid),
            u8("reason", reason.raw())
        );

        if let Some(ertm) = channel.ertm.as_ref() {
            self.removed_ertm.accumulate(ertm.counters());
        }

        emit(
            effects,
            L2capEvent::ChannelClosed {
                handle: channel.handle,
                cid: ChannelId::from_raw(channel.local_cid),
                reason,
                owner: channel.owner,
            },
        );
    }
}
