//! Public session configuration, SEP management, queries, and timers.

use super::*;

impl Session {
    /// Creates a session.
    pub fn new(config: SessionConfig) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self {
            config,
            now: Instant::ZERO,
            handle: None,
            local_seps: Vec::new(),
            remote_seps: Vec::new(),
            signaling: None,
            signaling_connecting: false,
            media: None,
            media_peer_mtu: None,
            stream: None,
            pending_outbound: Deque::new(),
            pending_inbound: Vec::new(),
            pending_transaction: None,
            rx_fragment: RxFragment::new(),
            tx_queue: Deque::new(),
            tx_in_flight: false,
            actions: Deque::new(),
            action_data: [0; ACTION_DATA_LEN],
            action_data_len: 0,
            pending_sends: 0,
            events: Deque::new(),
            security: SecurityState::NONE,
            security_handle: None,
            counters: Counters::default(),
            next_label: 0,
            last_delay: 0,
            media_validated: false,
            capability_validator: None,
        })
    }

    /// Returns the session configuration.
    #[must_use]
    pub const fn config(&self) -> SessionConfig {
        self.config
    }

    /// Registers a codec-specific capability validator.
    ///
    /// The session invokes `validator` before accepting an inbound Set
    /// Configuration or Reconfigure request, and before sending an outbound
    /// Reconfigure. A rejection is answered with the matching error code.
    pub fn set_capability_validator(&mut self, validator: CapabilityValidator) {
        self.capability_validator = Some(validator);
    }

    /// Adds a local stream endpoint.
    pub fn add_local_sep(
        &mut self,
        seid: u8,
        tsep: SepType,
        media_type: MediaType,
        capabilities: &[u8],
    ) -> Result<(), Error> {
        if self.local_seps.iter().any(|sep| sep.seid == seid) {
            return Err(Error::InvalidParameter);
        }
        let sep = LocalSep::new(seid, tsep, media_type, capabilities)?;
        self.local_seps.push(sep).map_err(|_| Error::NoResources)
    }

    /// Returns the lowest unused local SEID, 1–62.
    pub fn allocate_seid(&self) -> Option<u8> {
        (1..=62u8).find(|seid| !self.local_seps.iter().any(|sep| sep.seid == *seid))
    }

    /// Adds an audio endpoint with the lowest unused SEID.
    pub fn add_audio_sep(&mut self, tsep: SepType, capabilities: &[u8]) -> Result<u8, Error> {
        let seid = self.allocate_seid().ok_or(Error::NoResources)?;
        self.add_local_sep(seid, tsep, MediaType::Audio, capabilities)?;
        Ok(seid)
    }

    /// Returns the local stream endpoints.
    #[must_use]
    pub fn local_seps(&self) -> &[LocalSep] {
        &self.local_seps
    }

    /// Returns the cached remote stream endpoints.
    #[must_use]
    pub fn remote_seps(&self) -> &[RemoteSep] {
        &self.remote_seps
    }

    /// Returns one cached remote endpoint.
    pub fn remote_sep(&self, seid: u8) -> Option<&RemoteSep> {
        self.remote_seps.iter().find(|sep| sep.seid == seid)
    }

    /// Returns the signaling channel, once configured.
    pub const fn signaling_cid(&self) -> Option<ChannelId> {
        self.signaling
    }

    /// Returns the media transport channel, once configured.
    pub const fn media_cid(&self) -> Option<ChannelId> {
        self.media
    }

    /// Returns the peer receive MTU negotiated for the media transport
    /// channel, once it is open.
    pub const fn media_peer_mtu(&self) -> Option<u16> {
        self.media_peer_mtu
    }

    /// Returns a snapshot of the active stream.
    pub fn stream(&self) -> Option<StreamInfo<'_>> {
        self.stream.as_ref().map(|stream| StreamInfo {
            local_seid: stream.local_seid,
            remote_seid: stream.remote_seid,
            state: stream.state,
            initiator: stream.initiator,
            media_cid: stream.media_cid,
            capabilities: stream.capabilities.as_slice(),
        })
    }

    /// Returns the most recently reported peer delay.
    #[must_use]
    pub const fn last_delay(&self) -> u16 {
        self.last_delay
    }

    /// Returns the counters.
    #[must_use]
    pub const fn counters(&self) -> Counters {
        self.counters
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = None;
        if let Some(transaction) = self.pending_transaction {
            deadline = Some(transaction.deadline);
        }
        if self.rx_fragment.active {
            deadline = Some(match deadline {
                Some(current) if Instant::reached(current, self.rx_fragment.deadline) => {
                    self.rx_fragment.deadline
                }
                Some(current) => current,
                None => self.rx_fragment.deadline,
            });
        }
        deadline
    }

    /// Expires due timers.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        if let Some(transaction) = self.pending_transaction
            && Instant::reached(now, transaction.deadline)
        {
            self.pending_transaction = None;
            self.restore_state_after_rejection(transaction.context);
            self.counters.timeouts = self.counters.timeouts.saturating_add(1);
            warn!(
                "avdtp",
                "transaction timeout",
                u8("signal", transaction.signal.as_raw())
            );
            if !self.settled_by_peer(&transaction.context) {
                self.emit(Event::Timeout {
                    signal: transaction.signal,
                });
            }
        }
        if self.rx_fragment.active && Instant::reached(now, self.rx_fragment.deadline) {
            let signal = self.rx_fragment.signal;
            self.rx_fragment.reset();
            self.counters.timeouts = self.counters.timeouts.saturating_add(1);
            warn!(
                "avdtp",
                "fragment timeout",
                u8("signal", signal.as_raw()),
                text("discarding partial signaling message")
            );
            self.emit(Event::Timeout { signal });
        }
    }

    /// Returns the next queued action.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        let action = self.actions.pop_front()?;
        if matches!(action, ActionMeta::Send { .. }) {
            self.pending_sends = self.pending_sends.saturating_sub(1);
        }
        Some(match action {
            ActionMeta::Connect {
                handle,
                psm,
                params,
            } => L2capAction::Connect {
                handle,
                psm,
                params,
            },
            ActionMeta::Accept { cid, params } => L2capAction::Accept { cid, params },
            ActionMeta::Reject { cid, result } => L2capAction::Reject { cid, result },
            ActionMeta::Send { cid, offset, len } => L2capAction::Send {
                cid,
                data: &self.action_data[offset..offset + len],
            },
            ActionMeta::Disconnect { cid } => L2capAction::Disconnect { cid },
        })
    }

    /// Returns the next queued event.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Opens the outbound AVDTP signaling channel.
    ///
    /// Returns `true` when this call queued an outbound connection, so this
    /// side is the initiator and must drive endpoint discovery. Returns `false`
    /// when the session is already attached to (or accepting) a peer-initiated
    /// signaling channel: the peer is the initiator and this side must wait
    /// for its commands. Some sinks, including the Bose QC35, open the
    /// signaling channel themselves.
    pub fn connect_signaling(&mut self, now: Instant, handle: ConnHandle) -> Result<bool, Error> {
        self.now = now;
        if let Some(current) = self.handle
            && current != handle
        {
            return Err(Error::UnexpectedState);
        }
        if self.signaling.is_some() {
            // A peer that opens the signaling channel first (some sinks do this
            // during SDP discovery) already attached the session: a later local
            // connect must not surface a spurious error.
            return Ok(false);
        }
        if self.signaling_connecting {
            // The peer's inbound signaling channel is accepted but has not
            // opened yet, so the session is already attaching to it.
            // `SignalingConnected` follows when it opens; a local connect
            // racing the peer's request must not surface a spurious error.
            if self
                .pending_inbound
                .iter()
                .any(|pending| pending.role == ChannelRole::Signaling)
            {
                return Ok(false);
            }
            return Err(Error::UnexpectedState);
        }
        if self.handle.is_none() {
            // Bind the ACL link before checking security so state reported for
            // a different link cannot satisfy this session's requirements.
            self.handle = Some(handle);
            if self
                .security_handle
                .is_some_and(|current| current != handle)
            {
                self.security = SecurityState::NONE;
                self.security_handle = None;
            }
        }
        if !self.security_ok() {
            warn!(
                "avdtp",
                "signaling connect blocked by security",
                u16("handle", handle.raw())
            );
            self.emit(Event::SecurityRequired {
                handle,
                requirements: self.config.security,
            });
            return Err(Error::InsufficientSecurity);
        }
        self.pending_outbound
            .push_back(PendingChannel {
                handle,
                role: ChannelRole::Signaling,
            })
            .map_err(|_| Error::NoResources)?;
        if let Err(error) =
            self.queue_connect(handle, L2capChannelParams::basic(self.config.signaling_mtu))
        {
            self.pending_outbound.pop_back();
            return Err(error);
        }
        self.signaling_connecting = true;
        Ok(true)
    }

    /// Closes the signaling and media channels, if any.
    pub fn disconnect(&mut self) -> Result<(), Error> {
        let media = self.media.take();
        let signaling = self.signaling.take();
        // Drop queued protocol output before queueing the channel disconnects so
        // stale commands or responses from the previous session cannot leak
        // onto the wire after an explicit disconnect.
        self.actions.clear();
        self.action_data_len = 0;
        self.pending_sends = 0;
        if let Some(cid) = media {
            self.queue_disconnect(cid)?;
        }
        if let Some(cid) = signaling {
            self.queue_disconnect(cid)?;
        }
        self.signaling_connecting = false;
        self.media_peer_mtu = None;
        self.stream = None;
        self.remote_seps.clear();
        self.pending_transaction = None;
        self.pending_outbound.clear();
        self.pending_inbound.clear();
        self.rx_fragment.reset();
        self.tx_queue.clear();
        self.tx_in_flight = false;
        self.media_validated = false;
        self.last_delay = 0;
        self.handle = None;
        self.security = SecurityState::NONE;
        self.security_handle = None;
        for sep in &mut self.local_seps {
            sep.state = StreamState::Idle;
        }
        Ok(())
    }

    /// Discovers remote stream endpoints.
    pub fn discover(&mut self, now: Instant) -> Result<(), Error> {
        self.send_command(now, SignalId::Discover, TxContext::Discover, Body::Empty)
    }

    /// Requests the capabilities of a remote endpoint.
    pub fn get_capabilities(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.send_command(
            now,
            SignalId::GetCapabilities,
            TxContext::GetCapabilities { seid },
            Body::Seid(seid),
        )
    }

    /// Requests every capability of a remote endpoint.
    pub fn get_all_capabilities(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.send_command(
            now,
            SignalId::GetAllCapabilities,
            TxContext::GetAllCapabilities { seid },
            Body::Seid(seid),
        )
    }

    /// Configures `acp_seid` on the peer with the local `int_seid`.
    pub fn set_configuration(
        &mut self,
        now: Instant,
        acp_seid: u8,
        int_seid: u8,
        capabilities: &[u8],
    ) -> Result<(), Error> {
        let capabilities = Capabilities::new_configuration(capabilities)
            .map_err(|error| Error::Malformed(error.error))?;
        let Some(local) = self.local_seps.iter().find(|sep| sep.seid == int_seid) else {
            return Err(Error::NotFound);
        };
        if local.state != StreamState::Idle {
            return Err(Error::UnexpectedState);
        }
        let Some(remote) = self.remote_sep(acp_seid) else {
            return Err(Error::NotFound);
        };
        if remote.tsep != local.tsep.opposite() {
            return Err(Error::InvalidParameter);
        }
        self.send_command(
            now,
            SignalId::SetConfiguration,
            TxContext::SetConfiguration {
                acp_seid,
                int_seid,
                capabilities,
            },
            Body::Configuration {
                acp_seid,
                int_seid: Some(int_seid),
                capabilities: capabilities.as_slice(),
            },
        )
    }

    /// Reads the current configuration of a remote endpoint.
    pub fn get_configuration(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.send_command(
            now,
            SignalId::GetConfiguration,
            TxContext::GetConfiguration { seid },
            Body::Seid(seid),
        )
    }

    /// Reconfigures a remote endpoint in the Open state.
    pub fn reconfigure(
        &mut self,
        now: Instant,
        seid: u8,
        capabilities: &[u8],
    ) -> Result<(), Error> {
        let capabilities = Capabilities::new_configuration(capabilities)
            .map_err(|error| Error::Malformed(error.error))?;
        let Some(stream) = self.stream else {
            return Err(Error::UnexpectedState);
        };
        if stream.remote_seid != seid || stream.state != StreamState::Open {
            return Err(Error::UnexpectedState);
        }
        let Some(local) = self
            .local_seps
            .iter()
            .copied()
            .find(|sep| sep.seid == stream.local_seid)
        else {
            return Err(Error::UnexpectedState);
        };
        if self
            .validate_configuration(&local, &capabilities, true)
            .is_err()
        {
            return Err(Error::InvalidParameter);
        }
        self.send_command(
            now,
            SignalId::Reconfigure,
            TxContext::Reconfigure { seid, capabilities },
            Body::Configuration {
                acp_seid: seid,
                int_seid: None,
                capabilities: capabilities.as_slice(),
            },
        )
    }

    /// Opens a configured stream.
    pub fn open(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.require_stream(seid, StreamState::Configured)?;
        self.send_command(
            now,
            SignalId::Open,
            TxContext::Open { seid },
            Body::Seid(seid),
        )
    }

    /// Starts an open stream.
    pub fn start(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.require_stream(seid, StreamState::Open)?;
        self.send_command(
            now,
            SignalId::Start,
            TxContext::Start { seid },
            Body::Seid(seid),
        )
    }

    /// Suspends a streaming stream.
    pub fn suspend(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        self.require_stream(seid, StreamState::Streaming)?;
        self.send_command(
            now,
            SignalId::Suspend,
            TxContext::Suspend { seid },
            Body::Seid(seid),
        )
    }

    /// Reports the sink latency to the peer, in tenths of a millisecond.
    ///
    /// Delay Reports are sent from the SNK to the SRC, so the active local
    /// endpoint must be a sink and the stream must be configured, open, or
    /// streaming (§8.19.1, A2DP §5.1.1.2). The peer's SEID is used as the ACP
    /// SEID. This succeeds only when the negotiated stream capabilities include
    /// Delay Reporting.
    pub fn report_delay(&mut self, now: Instant, delay: u16) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return Err(Error::UnexpectedState);
        };
        let Some(local) = self
            .local_seps
            .iter()
            .find(|sep| sep.seid == stream.local_seid)
        else {
            return Err(Error::UnexpectedState);
        };
        if local.tsep != SepType::Sink
            || !matches!(
                stream.state,
                StreamState::Configured | StreamState::Open | StreamState::Streaming
            )
        {
            return Err(Error::UnexpectedState);
        }
        if !stream
            .capabilities
            .contains_category(category::DELAY_REPORTING)
        {
            return Err(Error::DelayNotNegotiated);
        }
        let acp_seid = stream.remote_seid;
        self.send_command(
            now,
            SignalId::DelayReporting,
            TxContext::DelayReporting { delay },
            Body::Delay { acp_seid, delay },
        )
    }

    /// Closes a stream and enters AVDTP_CLOSING until the peer responds.
    pub fn close(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return Err(Error::UnexpectedState);
        };
        if stream.remote_seid != seid
            || !matches!(
                stream.state,
                StreamState::Configured | StreamState::Open | StreamState::Streaming
            )
        {
            return Err(Error::UnexpectedState);
        }
        let previous = stream.state;
        self.send_command(
            now,
            SignalId::Close,
            TxContext::Close { seid, previous },
            Body::Seid(seid),
        )?;
        self.set_stream_state(StreamState::Closing);
        Ok(())
    }

    /// Aborts a stream and enters AVDTP_ABORTING until the peer acknowledges.
    ///
    /// Abort may be sent in any state, including IDLE (§8.16.1, §9.9). When an
    /// active stream exists, its transport channel is released only after the
    /// Abort Response arrives (§6.17).
    pub fn abort(&mut self, now: Instant, seid: u8) -> Result<(), Error> {
        let previous = match self.stream {
            Some(stream) => {
                if stream.remote_seid != seid || stream.state == StreamState::Aborting {
                    return Err(Error::UnexpectedState);
                }
                Some(stream.state)
            }
            None => None,
        };
        self.send_abort_command(now, seid, previous)?;
        if previous.is_some() {
            self.set_stream_state(StreamState::Aborting);
        }
        Ok(())
    }

    /// Consumes one core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &CoreEvent<'_>) -> Result<(), Error> {
        self.now = now;
        if let Some(link) = event.link() {
            return match link {
                LinkEvent::SecurityState { handle, state } => {
                    if self.handle.is_some_and(|current| current != handle) {
                        return Ok(());
                    }
                    if self.security_handle != Some(handle) {
                        self.security = SecurityState::NONE;
                        self.security_handle = Some(handle);
                    }
                    self.security = state;
                    Ok(())
                }
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    if self.handle.is_none() || self.handle == Some(handle) {
                        self.emit(Event::SecurityRequired {
                            handle,
                            requirements,
                        });
                    }
                    Ok(())
                }
                LinkEvent::Disconnected { handle, reason } => {
                    if self.handle == Some(handle) || self.handle.is_none() {
                        self.reset_link();
                        self.emit(Event::Disconnected { handle, reason });
                    }
                    Ok(())
                }
                LinkEvent::Connected { .. } => Ok(()),
            };
        }
        let Some(l2cap) = event.l2cap() else {
            return Ok(());
        };
        match l2cap {
            L2capEvent::Request { handle, cid, psm } => {
                self.handle_channel_request(handle, cid, psm)
            }
            L2capEvent::Opened {
                handle,
                cid,
                psm,
                mtu,
                ..
            } => self.handle_channel_opened(handle, cid, psm, mtu),
            L2capEvent::Data { handle, cid, data } => self.handle_data(handle, cid, data),
            L2capEvent::Closed {
                handle,
                cid,
                psm,
                direction,
                reason,
            } => self.handle_channel_closed(handle, cid, psm, direction, reason),
            L2capEvent::TxReady { cid } => {
                if Some(cid) == self.signaling {
                    self.tx_in_flight = false;
                    self.schedule_tx()?;
                }
                Ok(())
            }
        }
    }
}
