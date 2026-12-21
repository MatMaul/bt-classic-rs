//! Deadline computation and timeout handling for channels and ERTM.

use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    /// Returns the earliest channel deadline.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = None;
        for channel in self.channels.iter().flatten() {
            let channel_deadline = match (channel.deadline, channel.segmented.as_ref()) {
                (Some(protocol), Some(ertm)) => match ertm.next_deadline() {
                    Some(reliability) if Instant::reached(reliability, protocol) => {
                        Some(reliability)
                    }
                    _ => Some(protocol),
                },
                (Some(protocol), None) => Some(protocol),
                (None, Some(ertm)) => ertm.next_deadline(),
                (None, None) => None,
            };
            if let Some(channel_deadline) = channel_deadline {
                deadline = Some(match deadline {
                    Some(current) => {
                        if Instant::reached(channel_deadline, current) {
                            channel_deadline
                        } else {
                            current
                        }
                    }
                    None => channel_deadline,
                });
            }
        }
        deadline
    }

    /// Expires channels whose configuration or connection deadline has passed.
    #[must_use]
    pub(crate) fn handle_timeout(&mut self, now: Instant) -> Effects {
        let mut effects = Effects::new();
        for index in 0..self.channels.len() {
            let Some((handle, expired)) = self.channels[index].as_ref().map(|channel| {
                (
                    channel.handle,
                    channel
                        .deadline
                        .is_some_and(|deadline| Instant::reached(now, deadline)),
                )
            }) else {
                continue;
            };
            if !expired {
                continue;
            }

            let conn_index = self.connection_index(handle);
            if let Some(conn_index) = conn_index
                && self.connections[conn_index].as_ref().is_some_and(|conn| {
                    conn.pending
                        .is_some_and(|pending| pending.kind == PendingKind::Information(index))
                })
            {
                // The peer did not answer the Extended Feature Mask query. Do
                // not deadlock the channel: treat it as advertising no
                // features and retry the configuration in Basic mode.
                if let Some(conn) = self.connections[conn_index].as_mut() {
                    conn.pending = None;
                    conn.peer_features = Some(0);
                }
                if let Some(channel) = self.channels[index].as_mut() {
                    channel.set_configuration_deadline(now, self.rtx);
                }
                merge_effects(&mut effects, self.start_next_configuration(conn_index, now));
                continue;
            }
            if let Some(conn_index) = conn_index
                && let Some(conn) = self.connections[conn_index].as_mut()
                && conn
                    .pending
                    .is_some_and(|pending| pending.kind.channel() == index)
            {
                conn.pending = None;
            }

            warn!("l2cap", "channel timeout", |line| {
                line.u16("handle", handle.raw());
                line.u16(
                    "cid",
                    self.channels[index]
                        .as_ref()
                        .map_or(0, |channel| channel.local_cid),
                );
                if let Some(channel) = self.channels[index].as_ref() {
                    line.text(match channel.state {
                        ChannelState::WaitConnect => "wait-connect",
                        ChannelState::WaitConnectRsp => "wait-connect-rsp",
                        ChannelState::Config => "config",
                        ChannelState::Open => "open",
                        ChannelState::WaitDisconnect => "wait-disconnect",
                        ChannelState::Closed => "closed",
                    });
                }
            });
            if self.channels[index].as_ref().is_some_and(|channel| {
                channel.state == ChannelState::WaitConnect && channel.pending_connection_response
            }) && let Some(conn_index) = conn_index
            {
                // §4.3: a Pending Connection Response must be followed by
                // another Connection Response even when the wait times out.
                self.send_pending_connection_refusal(conn_index, index);
            }
            self.remove_channel(index, Status::HOST_TIMEOUT, &mut effects);
            if let Some(conn_index) = conn_index {
                merge_effects(&mut effects, self.start_next_configuration(conn_index, now));
            }
        }

        for index in 0..self.channels.len() {
            let Some(handle) = self.channels[index].as_ref().map(|channel| channel.handle) else {
                continue;
            };
            let timeout = self.channels[index]
                .as_mut()
                .and_then(|channel| channel.segmented.as_mut())
                .map_or(TimeoutOutcome::None, |ertm| ertm.handle_timeout(now));
            if timeout != TimeoutOutcome::Fatal {
                continue;
            }

            let conn_index = self.connection_index(handle);
            warn!(
                "l2cap",
                "ertm timeout",
                u16("handle", handle.raw()),
                u16(
                    "cid",
                    self.channels[index]
                        .as_ref()
                        .map_or(0, |channel| channel.local_cid),
                )
            );
            self.close_after_fatal(
                index,
                conn_index,
                now,
                Status::CONNECTION_TIMEOUT,
                &mut effects,
            );
        }
        effects
    }

    /// Closes a channel after a fatal local outcome.
    ///
    /// §8.6.5.6 "Close Channel", §8.6.5.9 (invalid ReqSeq/TxSeq), §5.4
    /// MaxTransmit, and the §7.6 receive-overrun policy require the normal
    /// disconnection procedure (Section 4.6) rather than a silent local removal,
    /// so the peer releases its half of the channel too. The channel stays until
    /// the Disconnection Response arrives (or RTX expires); `close_reason`
    /// preserves the fatal status for the eventual `ChannelClosed`. When no
    /// signaling slot is available the channel is removed locally as a
    /// documented fallback, and the peer releases its half when its own timers
    /// expire.
    pub(super) fn close_after_fatal(
        &mut self,
        index: usize,
        conn_index: Option<usize>,
        now: Instant,
        reason: Status,
        effects: &mut Effects,
    ) {
        let Some(channel) = self.channels[index].as_mut() else {
            return;
        };
        // The expiry consumed its retry budget; stop the reliability timers so
        // the elapsed deadline cannot fire again while the disconnect runs.
        if let Some(ertm) = channel.segmented.as_mut() {
            ertm.abort();
        }
        let state = channel.state;
        let local_cid = channel.local_cid;
        let has_remote_cid = channel.remote_cid.is_some();

        // A partially transmitted I-frame must not finish after the fatal
        // expiry; releasing the active source lets the Disconnection Request
        // take its place.
        if let Some(conn_index) = conn_index
            && let Some(conn) = self.connections[conn_index].as_mut()
            && conn.tx_active.is_some_and(|active| {
                matches!(active.source, TxSource::Segmented { index: active_index, .. } if active_index == index)
            })
        {
            conn.tx_active = None;
        }

        // A Disconnection Request is already outstanding (or queued behind
        // another transaction): never send a second one and never close early.
        if state == ChannelState::WaitDisconnect {
            return;
        }

        // A channel that never reached configuration has no peer endpoint to
        // name in a Disconnection Request. ERTM exists only after OPEN, but
        // keep the guard explicit for future callers.
        let can_disconnect =
            has_remote_cid && matches!(state, ChannelState::Open | ChannelState::Config);
        if !can_disconnect {
            self.remove_channel(index, reason, effects);
            if let Some(conn_index) = conn_index {
                merge_effects(effects, self.start_next_configuration(conn_index, now));
            }
            return;
        }

        if let Some(channel) = self.channels[index].as_mut() {
            channel.close_reason = Some(reason);
        }
        match self.disconnect(ChannelId::from_raw(local_cid), now) {
            Ok(disconnect_effects) => merge_effects(effects, disconnect_effects),
            Err(_) => {
                // No signaling slot (for example a full per-connection queue):
                // fall back to a local close so the channel is not leaked. The
                // peer is not told in this case; its own timers release its
                // half.
                self.remove_channel(index, reason, effects);
                if let Some(conn_index) = conn_index {
                    merge_effects(effects, self.start_next_configuration(conn_index, now));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PSM: u16 = 0x1001;
    const PEER_CID: u16 = 0x0042;

    type TestState = L2capState<2, 4, 64>;

    fn signal_pdu(command: &[u8]) -> std::vec::Vec<u8> {
        let mut pdu = std::vec::Vec::new();
        pdu.extend_from_slice(&(command.len() as u16).to_le_bytes());
        pdu.extend_from_slice(&SIGNALING_CID.to_le_bytes());
        pdu.extend_from_slice(command);
        pdu
    }

    fn command(command_code: u8, identifier: u8, data: &[u8]) -> std::vec::Vec<u8> {
        let mut command = std::vec::Vec::new();
        command.push(command_code);
        command.push(identifier);
        command.extend_from_slice(&(data.len() as u16).to_le_bytes());
        command.extend_from_slice(data);
        command
    }

    fn poll_pdu(state: &mut TestState, now: Instant) -> std::vec::Vec<u8> {
        let mut out = [0u8; 64];
        let capacity = out.len();
        let tx = state
            .poll_tx(&mut out, capacity, now)
            .expect("expected an outgoing PDU");
        assert_eq!(tx.pb, PbFlag::FirstNonFlushable);
        out[..tx.len].to_vec()
    }

    fn remote_cid(state: &TestState, local_cid: u16) -> u16 {
        state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .and_then(|channel| channel.remote_cid)
            .expect("channel has no remote CID")
    }

    fn disconnection(
        code: u8,
        identifier: u8,
        destination_cid: u16,
        source_cid: u16,
    ) -> std::vec::Vec<u8> {
        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&destination_cid.to_le_bytes());
        data.extend_from_slice(&source_cid.to_le_bytes());
        signal_pdu(&command(code, identifier, &data))
    }

    /// Drives a single outbound channel to OPEN with ERTM, using `max_transmit`
    /// as the peer's advertised retransmission limit.
    fn open_ertm(max_transmit: u8) -> (TestState, ConnHandle, u16) {
        let now = Instant::from_micros(0);
        let mut state = TestState::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        // These tests cover ERTM timers; the peer's Extended Feature Mask
        // exchange has its own tests.
        let conn_index = state.connection_index(handle).unwrap();
        state.connections[conn_index]
            .as_mut()
            .unwrap()
            .peer_features = Some(extended_features::SUPPORTED);

        let mut remote = ErtmParams::new();
        remote.max_transmit = max_transmit;
        remote.tx_window = 4;
        let mut remote_segmented = SegmentedParams::new();
        remote_segmented.mps = 32;

        let params = L2capChannelParams::enhanced_retransmission(
            MIN_MTU,
            SegmentedParams::new(),
            ErtmParams::new(),
        );
        let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();

        let connect = poll_pdu(&mut state, now);
        assert_eq!(connect[4], code::CONNECTION_REQUEST);
        let mut response = std::vec::Vec::new();
        response.extend_from_slice(&PEER_CID.to_le_bytes());
        response.extend_from_slice(&cid.raw().to_le_bytes());
        response.extend_from_slice(&0u16.to_le_bytes());
        response.extend_from_slice(&0u16.to_le_bytes());
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::CONNECTION_RESPONSE, connect[5], &response)),
                now,
            )
            .unwrap();

        let configure = poll_pdu(&mut state, now);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);
        let configure_id = configure[5];

        // Complete the local direction with a positive response.
        let mut local_response = std::vec::Vec::new();
        local_response.extend_from_slice(&cid.raw().to_le_bytes());
        local_response.extend_from_slice(&0u16.to_le_bytes());
        local_response.extend_from_slice(&config_result::SUCCESS.to_le_bytes());
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(
                    code::CONFIGURE_RESPONSE,
                    configure_id,
                    &local_response,
                )),
                now,
            )
            .unwrap();

        // The peer's matching Configure Request completes the other direction
        // and opens the channel, which creates the ERTM state.
        let mut options = std::vec::Vec::new();
        options.extend_from_slice(&[option::MTU, 2]);
        options.extend_from_slice(&MIN_MTU.to_le_bytes());
        options.extend_from_slice(&signal::encode_rfc_request_option(
            L2capMode::EnhancedRetransmission,
            &remote_segmented,
            &remote,
        ));
        options.extend_from_slice(&signal::encode_fcs_option(remote_segmented.fcs));
        let mut request = std::vec::Vec::new();
        request.extend_from_slice(&cid.raw().to_le_bytes());
        request.extend_from_slice(&0u16.to_le_bytes());
        request.extend_from_slice(&options);
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::CONFIGURE_REQUEST, 7, &request)),
                now,
            )
            .unwrap();

        let accept = poll_pdu(&mut state, now);
        assert_eq!(accept[4], code::CONFIGURE_RESPONSE);

        let info = state.channel(cid).unwrap();
        assert_eq!(info.state, ChannelState::Open);
        assert_eq!(info.mode, L2capMode::EnhancedRetransmission);
        (state, handle, cid.raw())
    }

    /// Sends one short SDU and emits its single I-frame, leaving it
    /// unacknowledged so the next timeout starts the poll handshake.
    fn send_unacked_frame(state: &mut TestState, local_cid: u16, now: Instant) {
        state
            .send(ChannelId::from_raw(local_cid), &[0x5a; 8])
            .unwrap();
        let frame = poll_pdu(state, now);
        // The frame is an I-frame on the channel CID, not a signaling PDU.
        assert_ne!(frame[4], code::DISCONNECTION_REQUEST);
    }

    /// Advances through the RetransTimer poll and the MonitorTimer retries
    /// until the outstanding poll reaches `MaxTransmit` and closes the
    /// channel. Returns the final fatal expiry.
    fn expire_poll_to_max_transmit(state: &mut TestState, now: Instant) -> Instant {
        // RetransTimer-Expires sends RR(P=1) and enters WAIT_F (§8.6.5.7).
        let expired = now.wrapping_add(Duration::from_millis(2_500));
        assert!(state.handle_timeout(expired).is_empty());
        let poll = poll_pdu(state, expired);
        assert!(poll[4] != code::DISCONNECTION_REQUEST);

        // MonitorTimer-Expires with RetryCount >= MaxTransmit closes (§8.6.5.8).
        let fatal = expired.wrapping_add(Duration::from_millis(12_100));
        assert!(state.handle_timeout(fatal).is_empty());
        fatal
    }

    #[test]
    fn fatal_timeout_sends_a_disconnection_request_and_waits() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, local_cid) = open_ertm(1);
        let peer_cid = remote_cid(&state, local_cid);
        send_unacked_frame(&mut state, local_cid, now);

        let now = expire_poll_to_max_transmit(&mut state, now);

        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .expect("the channel must survive until the peer answers");
        assert_eq!(channel.state, ChannelState::WaitDisconnect);
        assert_eq!(channel.close_reason, Some(Status::CONNECTION_TIMEOUT));

        let request = poll_pdu(&mut state, now);
        assert_eq!(request[4], code::DISCONNECTION_REQUEST);
        assert_eq!(
            u16::from_le_bytes([request[8], request[9]]),
            peer_cid,
            "the request must name the peer's channel"
        );
        assert_eq!(
            u16::from_le_bytes([request[10], request[11]]),
            local_cid,
            "the request must name our channel"
        );

        // A repeated expiry must not send a second request or close early.
        assert!(state.handle_timeout(now).is_empty());
        let mut out = [0u8; 64];
        let capacity = out.len();
        assert!(state.poll_tx(&mut out, capacity, now).is_none());
    }

    #[test]
    fn fatal_timeout_peer_response_closes_with_one_event() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_ertm(1);
        let peer_cid = remote_cid(&state, local_cid);
        send_unacked_frame(&mut state, local_cid, now);

        let now = expire_poll_to_max_transmit(&mut state, now);
        let request = poll_pdu(&mut state, now);
        assert_eq!(request[4], code::DISCONNECTION_REQUEST);

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &disconnection(
                    code::DISCONNECTION_RESPONSE,
                    request[5],
                    peer_cid,
                    local_cid,
                ),
                now,
            )
            .unwrap();
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::ChannelClosed { cid, reason, .. }]
                    if *cid == ChannelId::from_raw(local_cid)
                        && *reason == Status::CONNECTION_TIMEOUT
            ),
            "expected exactly one close carrying the fatal reason"
        );
        assert!(state.channel(ChannelId::from_raw(local_cid)).is_none());

        // The channel is gone, so no further timeout can close it again.
        assert!(
            state
                .handle_timeout(now.wrapping_add(Duration::from_secs(60)))
                .is_empty()
        );
    }

    #[test]
    fn fatal_timeout_without_signaling_room_closes_locally() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_ertm(1);
        send_unacked_frame(&mut state, local_cid, now);

        // Consume the RetransTimer poll, then exhaust the per-connection
        // signaling queue so the fatal Disconnection Request cannot be queued.
        let now = now.wrapping_add(Duration::from_millis(2_500));
        assert!(state.handle_timeout(now).is_empty());
        let _ = poll_pdu(&mut state, now);
        let conn_index = state.connection_index(handle).unwrap();
        let conn = state.connections[conn_index].as_mut().unwrap();
        while conn
            .signal_tx
            .push_back(SignalPdu {
                data: bt_core::collections::Vec::new(),
                channel: None,
            })
            .is_ok()
        {}

        let now = now.wrapping_add(Duration::from_millis(12_100));
        let effects = state.handle_timeout(now);
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::ChannelClosed { cid, reason, .. }]
                    if *cid == ChannelId::from_raw(local_cid)
                        && *reason == Status::CONNECTION_TIMEOUT
            ),
            "expected a single local close carrying the fatal reason"
        );
        assert!(state.channel(ChannelId::from_raw(local_cid)).is_none());
    }
}
