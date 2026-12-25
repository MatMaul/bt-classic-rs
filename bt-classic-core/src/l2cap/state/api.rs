//! Application-facing channel operations: PSM registration, connect,
//! accept, reject, send, disconnect, and channel queries.

use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    /// Registers or updates an unowned PSM policy.
    pub(crate) fn register_psm(&mut self, psm: u16, policy: PsmPolicy) -> Result<(), Error> {
        self.register_psm_for(psm, OwnerId::UNOWNED, policy)
    }

    /// Registers or updates a PSM policy on behalf of `owner`.
    pub(crate) fn register_psm_for(
        &mut self,
        psm: u16,
        owner: OwnerId,
        policy: PsmPolicy,
    ) -> Result<(), Error> {
        if !Self::valid_psm(psm) {
            return Err(Error::InvalidParameter);
        }
        let policy = self.normalize_psm_policy(policy)?;
        debug!("l2cap", "psm registered", |line| {
            line.u16("psm", psm);
            line.text(match policy.mode {
                L2capMode::Basic => "basic",
                L2capMode::EnhancedRetransmission => "ertm",
                L2capMode::Streaming => "streaming",
            });
            line.u16("mtu", policy.mtu);
            line.bool("auto_accept", policy.auto_accept);
        });

        if let Some(entry) = self.psms.iter_mut().find(|entry| entry.psm == psm) {
            if entry.reserved || (entry.owner != OwnerId::UNOWNED && entry.owner != owner) {
                return Err(Error::PsmInUse);
            }
            entry.policy = policy;
            if owner != OwnerId::UNOWNED {
                entry.owner = owner;
            }
            return Ok(());
        }

        self.psms
            .push(PsmEntry {
                psm,
                policy,
                owner,
                reserved: false,
            })
            .map_err(|_| Error::NoResources)
    }

    /// Registers a PSM reserved by the core.
    pub(crate) fn register_psm_reserved(
        &mut self,
        psm: u16,
        policy: PsmPolicy,
    ) -> Result<(), Error> {
        if !Self::valid_psm(psm) {
            return Err(Error::InvalidParameter);
        }
        let policy = self.normalize_psm_policy(policy)?;
        if let Some(entry) = self.psms.iter_mut().find(|entry| entry.psm == psm) {
            if !entry.reserved {
                return Err(Error::PsmInUse);
            }
            entry.policy = policy;
            return Ok(());
        }
        self.psms
            .push(PsmEntry {
                psm,
                policy,
                owner: OwnerId::UNOWNED,
                reserved: true,
            })
            .map_err(|_| Error::NoResources)
    }

    fn normalize_psm_policy(&self, policy: PsmPolicy) -> Result<PsmPolicy, Error> {
        let mtu = self.clamp_mtu(policy.mtu);
        if policy.accept_modes.is_empty() {
            return Err(Error::InvalidParameter);
        }
        // Auto-accept has no application-supplied parameters, so its default
        // mode must be permitted by the policy. Manual accept validates the
        // selected mode when `l2cap_accept`/`l2cap_accept_with_params` is called.
        if policy.auto_accept && !policy.accept_modes.contains(policy.mode) {
            return Err(Error::InvalidParameter);
        }

        let mut segmented = policy.segmented;
        let ertm = policy.ertm;
        // §5.2/§8.7: 0x0000 is not a defined Flush Timeout value, and a
        // Streaming-mode channel must be configured with a finite timeout.
        if policy.flush_timeout == Some(0)
            || (policy.mode.is_streaming()
                && !policy.flush_timeout.is_some_and(is_finite_flush_timeout))
        {
            return Err(Error::InvalidParameter);
        }
        let accepts_ertm = policy.mode.is_ertm()
            || policy
                .accept_modes
                .contains(L2capMode::EnhancedRetransmission);
        let accepts_streaming =
            policy.mode.is_streaming() || policy.accept_modes.contains(L2capMode::Streaming);
        if accepts_ertm {
            if !ertm.is_valid() {
                return Err(Error::InvalidParameter);
            }
        } else if accepts_streaming && !segmented.is_valid() {
            return Err(Error::InvalidParameter);
        }
        if accepts_ertm || accepts_streaming {
            segmented.mps = segmented.mps.min(mtu);
        }

        Ok(PsmPolicy {
            auto_accept: policy.auto_accept,
            security: policy.security,
            mtu,
            mode: policy.mode,
            accept_modes: policy.accept_modes,
            flush_timeout: policy.flush_timeout,
            segmented,
            ertm,
        })
    }

    /// Creates an outbound channel and sends a Connection Request.
    pub(crate) fn connect(
        &mut self,
        handle: ConnHandle,
        psm: u16,
        now: Instant,
    ) -> Result<ChannelId, Error> {
        let params = self.default_params(psm);
        self.connect_with(handle, psm, params, now)
    }

    /// Creates an outbound channel with explicit parameters.
    pub(crate) fn connect_with(
        &mut self,
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
        now: Instant,
    ) -> Result<ChannelId, Error> {
        if !Self::valid_psm(psm) {
            return Err(Error::InvalidParameter);
        }

        let params = self.normalize_params(params)?;
        let conn_index = self.connection_index(handle).ok_or(Error::NotFound)?;
        if self.connections[conn_index]
            .as_ref()
            .is_some_and(|conn| conn.pending.is_some())
        {
            return Err(Error::WouldBlock);
        }

        if let Some(requirements) = self.psm_security(psm) {
            let security = self.connections[conn_index]
                .as_ref()
                .map(|connection| connection.security)
                .unwrap_or(SecurityState::NONE);
            if !requirements.is_satisfied_by(security) {
                return Err(Error::InsufficientSecurity);
            }
        }

        let channel_index = self.free_channel_slot().ok_or(Error::NoResources)?;
        let local_cid = self.allocate_cid().ok_or(Error::NoResources)?;
        let deadline = now.wrapping_add(self.rtx);
        let owner = self.psm_owner(psm);

        self.channels[channel_index] = Some(Channel::new(
            handle,
            local_cid,
            None,
            psm,
            owner,
            ChannelDirection::Outbound,
            ChannelState::WaitConnectRsp,
            params,
            params.accept_modes,
            Some(deadline),
        ));

        let request = [
            psm.to_le_bytes()[0],
            psm.to_le_bytes()[1],
            local_cid.to_le_bytes()[0],
            local_cid.to_le_bytes()[1],
        ];
        if let Err(error) = self.send_request(
            conn_index,
            PendingKind::Connect(channel_index),
            code::CONNECTION_REQUEST,
            &request,
        ) {
            self.channels[channel_index] = None;
            return Err(error);
        }

        Ok(ChannelId::from_raw(local_cid))
    }

    /// Accepts an inbound channel request with the policy's default parameters.
    pub(crate) fn accept(&mut self, cid: ChannelId, now: Instant) -> Result<Effects, Error> {
        self.accept_inner(cid, None, now)
    }

    /// Accepts an inbound channel request with explicit parameters.
    pub(crate) fn accept_with(
        &mut self,
        cid: ChannelId,
        params: L2capChannelParams,
        now: Instant,
    ) -> Result<Effects, Error> {
        self.accept_inner(cid, Some(params), now)
    }

    pub(super) fn accept_inner(
        &mut self,
        cid: ChannelId,
        params: Option<L2capChannelParams>,
        now: Instant,
    ) -> Result<Effects, Error> {
        let index = self.channel_index(cid.raw()).ok_or(Error::NotFound)?;
        let (handle, remote_cid, request_id, accept_modes, current_params) = {
            let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
            if channel.state != ChannelState::WaitConnect {
                return Err(Error::UnexpectedEvent);
            }
            if channel.security_pending {
                // The request is held until the link satisfies the PSM security
                // policy; the application cannot bypass that check.
                return Err(Error::InsufficientSecurity);
            }
            (
                channel.handle,
                channel.remote_cid.ok_or(Error::UnexpectedEvent)?,
                channel.connect_request_id.ok_or(Error::UnexpectedEvent)?,
                channel.accept_modes,
                channel.params,
            )
        };

        let params = match params {
            Some(params) => {
                let params = self.normalize_params(params)?;
                if !accept_modes.contains(params.mode) {
                    return Err(Error::InvalidParameter);
                }
                params
            }
            None => {
                if !accept_modes.contains(current_params.mode) {
                    return Err(Error::InvalidParameter);
                }
                current_params
            }
        };

        let conn_index = self.connection_index(handle).ok_or(Error::NotFound)?;
        let response = response_data(cid.raw(), remote_cid, ConnectionResult::Success.as_raw(), 0);
        self.send_response(conn_index, request_id, code::CONNECTION_RESPONSE, &response)?;

        if let Some(channel) = self.channels[index].as_mut() {
            channel.set_params(params);
            channel.state = ChannelState::Config;
            channel.pending_connection_response = false;
            channel.local_cfg_sent = false;
            channel.local_cfg_rsp_received = false;
            channel.local_cfg_retried = false;
            channel.local_cfg_superseded = false;
            channel.remote_cfg_received = false;
            channel.remote_cfg_rsp_sent = false;
            channel.start_configuration(now, self.rtx);
        }

        Ok(self.start_next_configuration(conn_index, now))
    }

    /// Rejects an inbound channel request.
    pub(crate) fn reject(
        &mut self,
        cid: ChannelId,
        result: ConnectionResult,
        now: Instant,
    ) -> Result<Effects, Error> {
        let mut effects = Effects::new();
        let index = self.channel_index(cid.raw()).ok_or(Error::NotFound)?;
        let (handle, remote_cid, request_id) = {
            let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
            if channel.state != ChannelState::WaitConnect {
                return Err(Error::UnexpectedEvent);
            }
            (
                channel.handle,
                channel.remote_cid.ok_or(Error::UnexpectedEvent)?,
                channel.connect_request_id.ok_or(Error::UnexpectedEvent)?,
            )
        };

        if result == ConnectionResult::Success {
            return Err(Error::InvalidParameter);
        }

        let conn_index = self.connection_index(handle).ok_or(Error::NotFound)?;
        let response = response_data(0, remote_cid, result.as_raw(), 0);
        self.send_response(conn_index, request_id, code::CONNECTION_RESPONSE, &response)?;

        if result == ConnectionResult::Pending {
            if let Some(channel) = self.channels[index].as_mut() {
                // §6.2.2: the Pending response is governed by ERTX.
                channel.pending_connection_response = true;
                channel.deadline = Some(now.wrapping_add(self.ertx));
            }
        } else {
            self.remove_channel(index, result.status(), &mut effects);
        }

        Ok(effects)
    }

    /// Sends an SDU on an open channel.
    pub(crate) fn send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        let max_mtu = self.max_mtu();
        let index = self.channel_index(cid.raw()).ok_or(Error::NotFound)?;
        let channel = self.channels[index].as_mut().ok_or(Error::NotFound)?;

        if channel.state != ChannelState::Open {
            return Err(Error::UnexpectedEvent);
        }
        if channel.pending_reconfig.is_some() {
            // §6.1.5 Table 6.7: the outgoing SDU is completed before entering
            // the reconfiguration; suspend new SDUs until it finishes.
            return Err(Error::WouldBlock);
        }
        if data.len() > L2CAP_MTU {
            return Err(Error::BufferTooSmall);
        }

        let remote_mtu = channel.remote_mtu.unwrap_or(DEFAULT_MTU).min(max_mtu);
        if data.len() > usize::from(remote_mtu) {
            return Err(Error::InvalidParameter);
        }

        let Channel {
            segmented,
            tx_buf,
            tx_pending,
            mode,
            ..
        } = channel;
        if mode.is_segmented() {
            let engine = segmented.as_mut().ok_or(Error::UnexpectedEvent)?;
            if engine.tx_active() {
                return Err(Error::WouldBlock);
            }
            engine.start_sdu(data.len())?;
            tx_buf.clear();
            tx_buf
                .extend_from_slice(data)
                .map_err(|_| Error::BufferTooSmall)?;
            return Ok(());
        }

        if *tx_pending {
            return Err(Error::WouldBlock);
        }
        tx_buf.clear();
        tx_buf
            .extend_from_slice(data)
            .map_err(|_| Error::BufferTooSmall)?;
        *tx_pending = true;
        Ok(())
    }

    /// Discards application data queued for channel `index` and releases its
    /// owner.
    ///
    /// Vol 3 Part A §4.6: once a Disconnection Request is issued, outgoing
    /// data is discarded. An SDU accepted before the teardown must not be
    /// transmitted afterwards, and a partially emitted PDU is cancelled so the
    /// Disconnection Request can take its place. Signaling PDUs are never
    /// touched: the Disconnection Request is queued on the connection, not the
    /// channel.
    fn discard_queued_tx(&mut self, index: usize, effects: &mut Effects) {
        let conn_index = self
            .channels
            .get(index)
            .and_then(|slot| slot.as_ref())
            .and_then(|channel| self.connection_index(channel.handle));
        if let Some(conn_index) = conn_index
            && let Some(conn) = self.connections[conn_index].as_mut()
        {
            let active_channel = conn.tx_active.is_some_and(|active| match active.source {
                TxSource::Channel(active_index) => active_index == index,
                TxSource::Segmented {
                    index: active_index,
                    ..
                } => active_index == index,
                TxSource::Signal => false,
            });
            if active_channel {
                conn.tx_active = None;
            }
        }

        let Some(channel) = self.channels[index].as_mut() else {
            return;
        };
        // ERTM tracks the accepted SDU in its reliability state; aborting stops
        // retransmissions and polls so only the Disconnection Request follows.
        let released = if let Some(engine) = channel.segmented.as_mut() {
            let active = engine.tx_active();
            engine.abort();
            active
        } else {
            channel.tx_pending
        };
        channel.tx_pending = false;
        channel.tx_buf.clear();
        channel.pending_reconfig = None;
        channel.config_response_tail.clear();
        channel.config_response_tail_result = config_result::SUCCESS;
        if released {
            emit(
                effects,
                L2capEvent::TxReady {
                    cid: ChannelId::from_raw(channel.local_cid),
                    owner: channel.owner,
                },
            );
        }
    }

    /// Closes a channel, sending a Disconnection Request when appropriate.
    pub(crate) fn disconnect(&mut self, cid: ChannelId, now: Instant) -> Result<Effects, Error> {
        let mut effects = Effects::new();
        let index = self.channel_index(cid.raw()).ok_or(Error::NotFound)?;
        let (handle, state, remote_cid) = {
            let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
            (channel.handle, channel.state, channel.remote_cid)
        };
        let conn_index = self.connection_index(handle).ok_or(Error::NotFound)?;

        match state {
            // §6.1.4 Table 6.6: a CloseChannel_Req in CONFIG (like OPEN) sends
            // a Disconnection Request and enters WAIT_DISCONNECT. Removing the
            // channel locally would leave the peer configuring a stale channel
            // until its own RTX expires. The peer has a channel endpoint in
            // both states, so the request can name it.
            ChannelState::Open | ChannelState::Config => {
                if self.connections[conn_index]
                    .as_ref()
                    .is_some_and(|conn| conn.pending.is_some())
                {
                    // Another channel (or this channel's own Configure Request)
                    // owns the single outstanding signaling transaction. Keep
                    // the channel and send the Disconnection Request as soon as
                    // that transaction completes; dropping it locally would
                    // leave the peer with a stale channel. §6.2.1 starts RTX
                    // only when the Disconnection Request is actually sent, so
                    // do not arm a fresh deadline for a sibling's transaction.
                    let own_pending = self.connections[conn_index].as_ref().is_some_and(|conn| {
                        conn.pending
                            .is_some_and(|pending| pending.kind.channel() == index)
                    });
                    if let Some(channel) = self.channels[index].as_mut() {
                        channel.state = ChannelState::WaitDisconnect;
                        channel.config_start = None;
                        channel.disconnect_deferred = true;
                        channel.pending_reconfig = None;
                        if !own_pending {
                            channel.deadline = None;
                        }
                    }
                    self.discard_queued_tx(index, &mut effects);
                    debug!("l2cap", "disconnect deferred", u16("cid", cid.raw()));
                    return Ok(effects);
                }
                let remote_cid = remote_cid.ok_or(Error::UnexpectedEvent)?;
                let data = [
                    remote_cid.to_le_bytes()[0],
                    remote_cid.to_le_bytes()[1],
                    cid.raw().to_le_bytes()[0],
                    cid.raw().to_le_bytes()[1],
                ];
                self.send_request(
                    conn_index,
                    PendingKind::Disconnect(index),
                    code::DISCONNECTION_REQUEST,
                    &data,
                )?;
                if let Some(channel) = self.channels[index].as_mut() {
                    channel.state = ChannelState::WaitDisconnect;
                    channel.config_start = None;
                    channel.deadline = Some(now.wrapping_add(self.rtx));
                }
                self.discard_queued_tx(index, &mut effects);
                Ok(effects)
            }
            ChannelState::WaitDisconnect => Err(Error::WouldBlock),
            // §6.1.3 Table 6.3: refusing a pending inbound connection sends the
            // final L2CAP_CONNECTION_RSP. §4.3 requires it after a Pending
            // response, so the peer's ERTX wait ends promptly.
            ChannelState::WaitConnect => {
                self.send_pending_connection_refusal(conn_index, index);
                self.remove_channel(index, Status::SUCCESS, &mut effects);
                merge_effects(&mut effects, self.start_next_configuration(conn_index, now));
                Ok(effects)
            }
            // §6.1.2: there is no established peer channel to tear down and no
            // remote CID to name in a Disconnection Request. WAIT_CONNECT_RSP
            // has only sent a Connection Request the peer has not answered.
            ChannelState::WaitConnectRsp | ChannelState::Closed => {
                debug!("l2cap", "disconnect before config", u16("cid", cid.raw()));
                self.remove_channel(index, Status::SUCCESS, &mut effects);
                merge_effects(&mut effects, self.start_next_configuration(conn_index, now));
                Ok(effects)
            }
        }
    }

    /// Returns a snapshot of one channel.
    pub(crate) fn channel(&self, cid: ChannelId) -> Option<ChannelInfo> {
        self.channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_ref())
            .map(Channel::info)
    }

    /// Assigns an existing channel to `owner`.
    pub(crate) fn set_channel_owner(
        &mut self,
        cid: ChannelId,
        owner: OwnerId,
    ) -> Result<(), Error> {
        let index = self.channel_index(cid.raw()).ok_or(Error::NotFound)?;
        let channel = self.channels[index].as_mut().ok_or(Error::NotFound)?;
        channel.owner = owner;
        Ok(())
    }

    /// Iterates over the current channels.
    pub(crate) fn channels(&self) -> impl Iterator<Item = ChannelInfo> + '_ {
        self.channels.iter().flatten().map(Channel::info)
    }

    /// Returns the number of malformed or out-of-sequence PDUs observed.
    #[must_use]
    pub(crate) const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }

    /// Accounts for an inbound ACL fragment rejected before PDU dispatch.
    ///
    /// The fragment is not part of the L2CAP reassembly stream, so any
    /// partially reassembled PDU on `handle` is abandoned instead of letting a
    /// later `Continuing` fragment append across the missing packet. A partial
    /// ERTM PDU's staged receive payload is rolled back with the reassembly
    /// state (Vol 3 Part A §3.3.4, §3.3.7).
    pub(crate) fn reject_acl_fragment(&mut self, handle: ConnHandle) {
        self.protocol_errors = self.protocol_errors.saturating_add(1);
        if let Some(conn_index) = self.connection_index(handle) {
            let _ = self.reset_rx_pdu(conn_index);
        }
    }

    /// Returns the reliability counters for `cid`, if it is a segmented (ERTM
    /// or Streaming) channel.
    pub(crate) fn reliability_counters(&self, cid: ChannelId) -> Option<ReliabilityCounters> {
        self.channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_ref())
            .and_then(|channel| channel.segmented.as_ref())
            .map(SegmentedChannel::counters)
    }

    /// Returns reliability counters accumulated across all channels, including
    /// channels that have been torn down.
    #[must_use]
    pub(crate) fn reliability_totals(&self) -> ReliabilityCounters {
        let mut totals = self.removed_counters;
        for channel in self.channels.iter().flatten() {
            if let Some(ertm) = channel.segmented.as_ref() {
                totals.accumulate(ertm.counters());
            }
        }
        totals
    }

    /// Marks a received SDU as consumed by the application.
    pub(crate) fn mark_rx_consumed(&mut self, cid: ChannelId) {
        if let Some(channel) = self
            .channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_mut())
        {
            channel.rx_ready = false;
            channel.rx_overruns = 0;
            if let Some(ertm) = channel.segmented.as_mut() {
                ertm.rx_consumed();
            }
        }
    }

    /// Returns whether a complete SDU is waiting on `cid`.
    #[must_use]
    pub(crate) fn has_rx(&self, cid: ChannelId) -> bool {
        self.channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_ref())
            .is_some_and(|channel| channel.rx_ready)
    }

    /// Marks the buffered SDU as consumed without discarding it.
    pub(crate) fn clear_rx(&mut self, cid: ChannelId) {
        if let Some(channel) = self
            .channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_mut())
        {
            channel.rx_ready = false;
            channel.rx_overruns = 0;
            if let Some(ertm) = channel.segmented.as_mut() {
                ertm.rx_consumed();
            }
        }
    }

    /// Borrows the buffered SDU on `cid`.
    pub(crate) fn rx_data(&self, cid: ChannelId) -> Option<&[u8]> {
        self.channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_ref())
            .map(|channel| channel.rx_buf.as_slice())
    }

    /// Resets the connection-level reassembly state, rolling back a partial
    /// ERTM PDU if one was in progress.
    pub(super) fn reset_rx_pdu(&mut self, conn_index: usize) -> Result<(), Error> {
        let target = self
            .connections
            .get(conn_index)
            .and_then(Option::as_ref)
            .map_or(RxTarget::None, |conn| conn.rx.target);
        self.connections
            .get_mut(conn_index)
            .and_then(Option::as_mut)
            .ok_or(Error::NotFound)?
            .rx
            .reset();
        self.abort_ertm_rx(conn_index, target);
        Ok(())
    }

    /// Discards a partial ERTM PDU. Its payload was staged and never applied to
    /// the receive SDU, so only the staging buffer is cleared.
    pub(super) fn abort_ertm_rx(&mut self, conn_index: usize, target: RxTarget) {
        if let RxTarget::Segmented(index) = target
            && let Some(conn) = self
                .connections
                .get_mut(conn_index)
                .and_then(Option::as_mut)
            && let Some(channel) = self.channels[index].as_mut()
            && let Some(engine) = channel.segmented.as_mut()
        {
            engine.abort_pdu(&mut conn.rx_stage);
        }
    }
}
