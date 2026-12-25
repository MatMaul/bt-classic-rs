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
        conn.pending = Some(PendingRequest {
            identifier,
            kind,
            pending_response_received: false,
        });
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
        // Retain the response for the request being dispatched so a
        // retransmission can be answered with the same bytes (§4).
        conn.record_response(identifier, command, &pdu);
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

        // §5.4: Enhanced Retransmission and Streaming mode may only be offered
        // to a peer that advertised them in its Extended Feature Mask. Query the
        // mask once and wait for the answer; the channel's RTX deadline bounds
        // the wait and `handle_timeout` resolves the mode if the peer never
        // answers. If the query cannot be queued, the mode resolver falls back
        // to an accepted mode (Basic only unless the peer has been queried).
        if self.channel_prefers_enhanced(index)
            && self.connection_peer_features(conn_index).is_none()
            && self.send_information_request(conn_index, index).is_ok()
        {
            return effects;
        }

        let _ = self.send_configure_request(index, conn_index, now, &mut effects);
        effects
    }

    /// Whether the next Configure Request for `index` would offer a segmented
    /// mode (ERTM or Streaming).
    fn channel_prefers_enhanced(&self, index: usize) -> bool {
        self.channels
            .get(index)
            .and_then(|slot| slot.as_ref())
            .is_some_and(|channel| {
                channel.state == ChannelState::Config && channel.params.mode.is_segmented()
            })
    }

    /// Returns whether `mask` advertises the feature `mode` needs.
    fn mask_advertises(mask: u32, mode: L2capMode) -> bool {
        match mode {
            L2capMode::Basic => true,
            L2capMode::EnhancedRetransmission => {
                mask & extended_features::ENHANCED_RETRANSMISSION != 0
            }
            L2capMode::Streaming => mask & extended_features::STREAMING != 0,
        }
    }

    /// Returns the peer's Extended Feature Mask when it is known.
    fn connection_peer_features(&self, conn_index: usize) -> Option<u32> {
        self.connections
            .get(conn_index)
            .and_then(|slot| slot.as_ref())
            .and_then(|conn| conn.peer_features)
    }

    /// Returns whether the peer indicated FCS option support.
    ///
    /// §5.5: the FCS option shall only be sent to a peer that advertised the
    /// FCS bit in its Extended Feature Mask.
    fn peer_supports_fcs(&self, conn_index: usize) -> bool {
        self.connection_peer_features(conn_index)
            .is_some_and(|mask| mask & extended_features::FCS != 0)
    }

    /// Sends an Extended Feature Mask Information Request for the peer.
    ///
    /// The request is tracked as the connection's outstanding transaction, so a
    /// Configuration Request cannot be sent until the answer (or the channel's
    /// RTX deadline) releases it.
    fn send_information_request(&mut self, conn_index: usize, index: usize) -> Result<(), Error> {
        let data = info_type::EXTENDED_FEATURES.to_le_bytes();
        self.send_request(
            conn_index,
            PendingKind::Information(index),
            code::INFORMATION_REQUEST,
            &data,
        )
    }

    /// Chooses the mode to offer for `params` given the peer's Extended Feature
    /// Mask and the channel's accepted modes.
    ///
    /// §5.4: ERTM and Streaming require the peer's advertised feature bit; Basic
    /// is always available. The preferred mode is kept when it is accepted and
    /// available. Otherwise the highest-precedence accepted mode the peer
    /// supports is chosen. `None` means the channel accepts no mode the peer
    /// supports (state 2); the caller disconnects it rather than silently
    /// opening Basic.
    fn resolve_configure_mode(
        params: &L2capChannelParams,
        accept_modes: L2capModeMask,
        peer_features: Option<u32>,
    ) -> Option<L2capMode> {
        let mask = peer_features.unwrap_or(0);
        let available = |mode: L2capMode| {
            if !accept_modes.contains(mode) || !Self::mask_advertises(mask, mode) {
                return false;
            }
            match mode {
                L2capMode::Basic => true,
                L2capMode::EnhancedRetransmission => {
                    params.ertm.is_valid() && params.segmented.is_valid()
                }
                L2capMode::Streaming => {
                    params.segmented.is_valid()
                        && params.flush_timeout.is_some_and(is_finite_flush_timeout)
                }
            }
        };
        if available(params.mode) {
            return Some(params.mode);
        }
        [
            L2capMode::Basic,
            L2capMode::EnhancedRetransmission,
            L2capMode::Streaming,
        ]
        .into_iter()
        .find(|mode| available(*mode))
    }

    /// Sends a Configure Request for one channel.
    ///
    /// The caller must ensure that no other signaling request is outstanding.
    pub(super) fn send_configure_request(
        &mut self,
        index: usize,
        conn_index: usize,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        let (
            remote_cid,
            local_mtu,
            mut params,
            fresh,
            accept_modes,
            reconfiguring,
            previous_local_mtu,
            previous_flush_timeout,
        ) = {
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
                !channel.local_cfg_sent,
                channel.accept_modes,
                channel.reconfiguring,
                channel.reconfig_previous_local_mtu,
                channel.reconfig_previous_flush_timeout,
            )
        };
        if fresh && let Some(channel) = self.channels[index].as_mut() {
            // A new configuration transaction starts here; discard any partial
            // options left by an earlier, abandoned response sequence.
            channel.local_cfg_rsp_options.clear();
            channel.local_cfg_rsp_result = config_result::SUCCESS;
        }

        // §5.4/§5.5: ERTM, Streaming, and the FCS option may only be offered
        // when the peer advertised them in its Extended Feature Mask. Resolve a
        // mode that is both accepted by this channel and supported by the peer;
        // a state-2 channel with no such mode is disconnected, never silently
        // downgraded to Basic.
        let peer_features = self.connection_peer_features(conn_index);
        let Some(mode) = Self::resolve_configure_mode(&params, accept_modes, peer_features) else {
            debug!("l2cap", "no acceptable mode", text("disconnecting channel"));
            self.disconnect_for_configuration_conflict(index, conn_index, now, effects);
            return Ok(());
        };
        if mode != params.mode {
            params.mode = mode;
            if mode.is_ertm() {
                params.flush_timeout = None;
            }
        }
        if params.mode.is_segmented() && !self.peer_supports_fcs(conn_index) {
            // The FCS option cannot be negotiated with this peer; the default
            // is FCS enabled (§5.5).
            params.segmented.fcs = true;
        }
        if let Some(channel) = self.channels[index].as_mut() {
            channel.set_params(params);
        }

        // §4.4: include only options that differ from the default or the
        // previously agreed value. An all-default request carries no options
        // with C=0.
        let previous_mtu = if reconfiguring {
            previous_local_mtu.unwrap_or(DEFAULT_MTU)
        } else {
            DEFAULT_MTU
        };
        let previous_flush_timeout = if reconfiguring {
            previous_flush_timeout.unwrap_or(u16::MAX)
        } else {
            u16::MAX
        };
        // MTU (4) + flush timeout (4) + RFC (11) + FCS (3) + the fixed
        // destination CID and flags (4). A fresh request always ends the
        // fragment sequence (C=0); outgoing requests are never fragmented.
        let mut request = Vec::<u8, 32>::new();
        let _ = request.extend_from_slice(&remote_cid.to_le_bytes());
        let _ = request.extend_from_slice(&0u16.to_le_bytes());
        if local_mtu != previous_mtu {
            let _ = request.extend_from_slice(&[option::MTU, 2]);
            let _ = request.extend_from_slice(&local_mtu.to_le_bytes());
        }
        if !params.mode.is_ertm() {
            let flush_timeout = params.flush_timeout.unwrap_or(u16::MAX);
            if flush_timeout != previous_flush_timeout {
                let _ = request.extend_from_slice(&[option::FLUSH_TIMEOUT, 2]);
                let _ = request.extend_from_slice(&flush_timeout.to_le_bytes());
            }
        }
        if params.mode.is_segmented() {
            // Over ACL-U the Retransmission and Monitor timeout fields in an
            // ERTM Configure Request shall be zero (§8.6.2.1); the effective
            // local timers are derived from the link's flush timeout, or the
            // no-flush floor. Streaming mode reserves those fields entirely.
            let _ = request.extend_from_slice(&signal::encode_rfc_request_option(
                params.mode,
                &params.segmented,
                &params.ertm,
            ));
            if self.peer_supports_fcs(conn_index) {
                let _ = request.extend_from_slice(&signal::encode_fcs_option(params.segmented.fcs));
            }
        }

        self.send_request(
            conn_index,
            PendingKind::Configure(index),
            code::CONFIGURE_REQUEST,
            &request,
        )?;
        if let Some(channel) = self.channels[index].as_mut() {
            channel.local_cfg_sent = true;
            channel.set_configuration_deadline(now, self.rtx);
        }
        Ok(())
    }

    /// Sends a null-option Configure Request that asks the peer to keep sending
    /// its fragmented Configure Response (§4.5).
    ///
    /// This is sent after a response with C=1: the request names the channel and
    /// carries no options, with C cleared, so the peer replies with its next
    /// response fragment until it sends the final C=0 response.
    pub(super) fn send_null_configure_request(
        &mut self,
        index: usize,
        conn_index: usize,
        now: Instant,
    ) -> Result<(), Error> {
        let Some(remote_cid) = self.channels[index]
            .as_ref()
            .and_then(|channel| channel.remote_cid)
        else {
            return Ok(());
        };

        let mut request = Vec::<u8, 4>::new();
        let _ = request.extend_from_slice(&remote_cid.to_le_bytes());
        let _ = request.extend_from_slice(&0u16.to_le_bytes());
        self.send_request(
            conn_index,
            PendingKind::Configure(index),
            code::CONFIGURE_REQUEST,
            &request,
        )?;
        if let Some(channel) = self.channels[index].as_mut() {
            channel.set_configuration_deadline(now, self.rtx);
        }
        Ok(())
    }

    /// Sends a Configure Response carrying `options`, fragmenting the option
    /// list across Continuation responses (§4.5) when it cannot fit one command.
    ///
    /// Returns whether the final fragment was emitted by this call.
    pub(super) fn send_configure_response_with_options(
        &mut self,
        index: usize,
        conn_index: usize,
        identifier: u8,
        result: u16,
        flags: u16,
        options: Vec<u8, MAX_CONFIG_RESPONSE_OPTIONS>,
    ) -> Result<bool, Error> {
        let remote_cid = self.channels[index]
            .as_ref()
            .and_then(|channel| channel.remote_cid)
            .ok_or(Error::UnexpectedEvent)?;
        if let Some(channel) = self.channels[index].as_mut() {
            channel.config_response_tail = options;
            channel.config_response_tail_result = result;
        }
        self.send_configure_response_fragment(
            index, conn_index, remote_cid, identifier, result, flags,
        )
    }

    /// Sends the next fragment of a stored Configure Response option list.
    ///
    /// Returns `(result, complete)` where `complete` is true when this fragment
    /// carried the final options and cleared the Continuation flag.
    pub(super) fn send_configure_response_tail(
        &mut self,
        index: usize,
        conn_index: usize,
        identifier: u8,
        flags: u16,
    ) -> Result<(u16, bool), Error> {
        let (remote_cid, result) = {
            let channel = self.channels[index]
                .as_ref()
                .ok_or(Error::UnexpectedEvent)?;
            (
                channel.remote_cid.ok_or(Error::UnexpectedEvent)?,
                channel.config_response_tail_result,
            )
        };
        let complete = self.send_configure_response_fragment(
            index, conn_index, remote_cid, identifier, result, flags,
        )?;
        Ok((result, complete))
    }

    fn send_configure_response_fragment(
        &mut self,
        index: usize,
        conn_index: usize,
        remote_cid: u16,
        identifier: u8,
        result: u16,
        flags: u16,
    ) -> Result<bool, Error> {
        let (chunk, has_more) = {
            let channel = self.channels[index]
                .as_mut()
                .ok_or(Error::UnexpectedEvent)?;
            let chunk = take_config_response_chunk(&mut channel.config_response_tail);
            let has_more = !channel.config_response_tail.is_empty();
            if !has_more {
                channel.config_response_tail_result = config_result::SUCCESS;
            }
            (chunk, has_more)
        };
        let flags = if has_more {
            flags | signal::configure_flags::CONTINUATION
        } else {
            flags
        };
        let response = configure_response_data(remote_cid, result, flags, &chunk)?;
        self.send_response(conn_index, identifier, code::CONFIGURE_RESPONSE, &response)?;
        Ok(!has_more)
    }

    /// Sends the positive Configure Response for a peer request.
    ///
    /// A positive response carries the agreed MTU (§5.1). A successful ERTM
    /// configuration must also include the responder's Retransmission and Flow
    /// Control option; without it the peer cannot size its I-frames and may
    /// abandon the channel. `flags` mirrors the C bit of the request being
    /// answered (§4.4).
    pub(super) fn send_configure_accept(
        &mut self,
        index: usize,
        conn_index: usize,
        identifier: u8,
        flags: u16,
    ) -> Result<(), Error> {
        let (remote_cid, local_mtu, remote_mtu, params, remote_segmented, remote_ertm) = {
            let Some(channel) = self.channels[index].as_ref() else {
                return Ok(());
            };
            let Some(remote_cid) = channel.remote_cid else {
                return Ok(());
            };
            (
                remote_cid,
                channel.local_mtu,
                channel.remote_mtu,
                channel.params,
                channel.remote_segmented,
                channel.remote_ertm,
            )
        };

        // §5.1: a positive response should include the actual agreed MTU, the
        // minimum of the requester's MTU and this device's capability.
        let agreed_mtu = local_mtu.min(remote_mtu.unwrap_or(DEFAULT_MTU));
        let mut options = Vec::<u8, 32>::new();
        let _ = options.extend_from_slice(&[option::MTU, 2]);
        let _ = options.extend_from_slice(&agreed_mtu.to_le_bytes());
        if params.mode.is_segmented() {
            let mut segmented = params.segmented;
            let mut ertm = params.ertm;
            if let Some(remote) = remote_segmented {
                // A positive response may not exceed the parameters the peer
                // offered in its request.
                segmented.mps = segmented.mps.min(remote.mps);
                segmented.fcs |= remote.fcs;
            }
            if let Some(remote) = remote_ertm
                && params.mode.is_ertm()
            {
                ertm.tx_window = ertm.tx_window.min(remote.tx_window);
            }
            // §5.4: a positive response carries the timeout values the sender
            // will use, never the zero placeholders from the peer's request.
            // Streaming mode reserves them, so the encoder zeros them.
            let _ = options.extend_from_slice(&signal::encode_rfc_response_option(
                params.mode,
                &segmented,
                &ertm,
            ));
            // §5.5: the FCS option shall only be sent to a peer that advertised
            // the FCS bit in its Extended Feature Mask. Omitting it leaves the
            // 16-bit FCS default in force on both sides.
            if self.peer_supports_fcs(conn_index) {
                let _ = options.extend_from_slice(&signal::encode_fcs_option(segmented.fcs));
            }
        }

        let response =
            configure_response_data(remote_cid, config_result::SUCCESS, flags, &options)?;
        self.send_response(conn_index, identifier, code::CONFIGURE_RESPONSE, &response)
    }

    /// Moves an OPEN channel into CONFIG for a peer-initiated reconfiguration
    /// (Vol 3 Part A §6.1.5 Table 6.7).
    ///
    /// The channel enters the WAIT_SEND_CONFIG substate: the peer's acceptable
    /// request still has to be answered, and the local Configure Request for the
    /// reverse direction has not been sent. Both directions are renegotiated
    /// from scratch; [`Self::try_open`] reports `Reconfigured` once both
    /// complete. The caller only enters reconfiguration after the outgoing SDU
    /// has been transmitted (and acknowledged for ERTM).
    pub(super) fn enter_reconfiguration(
        &mut self,
        index: usize,
        mtu: u16,
        now: Instant,
        effects: &mut Effects,
    ) {
        let rtx = self.rtx;
        let Some(channel) = self.channels[index].as_mut() else {
            return;
        };
        if channel.state != ChannelState::Open {
            return;
        }
        channel.state = ChannelState::Config;
        channel.local_cfg_sent = false;
        channel.local_cfg_rsp_received = false;
        channel.local_cfg_retried = false;
        channel.local_cfg_superseded = false;
        channel.pending_reconfig = None;
        channel.mode_conflict_rejected = false;
        channel.config_response_tail.clear();
        channel.config_response_tail_result = config_result::SUCCESS;
        channel.remote_cfg_received = false;
        channel.remote_cfg_rsp_sent = false;
        channel.remote_cfg_options.clear();
        channel.local_cfg_rsp_options.clear();
        channel.local_cfg_rsp_result = config_result::SUCCESS;
        channel.reconfiguring = true;
        // §5.1: a segmented channel's MTU may not be reconfigured to a smaller
        // size. Remember the value in force so a smaller one is refused for the
        // rest of the reconfiguration. A channel that was Basic has no floor.
        channel.reconfig_local_mtu_floor = channel.mode.is_segmented().then_some(channel.local_mtu);
        channel.reconfig_previous_local_mtu = Some(channel.local_mtu);
        channel.reconfig_previous_flush_timeout =
            Some(channel.params.flush_timeout.unwrap_or(u16::MAX));
        channel.start_configuration(now, rtx);
        emit(
            effects,
            L2capEvent::Reconfiguring {
                handle: channel.handle,
                cid: ChannelId::from_raw(channel.local_cid),
                mtu,
                owner: channel.owner,
            },
        );
    }

    /// Resumes a Configure Request deferred while the channel's outgoing SDU
    /// was still in flight, once that SDU has completed (Vol 3 Part A §6.1.5
    /// Table 6.7).
    pub(super) fn resume_deferred_configuration(
        &mut self,
        index: usize,
        conn_index: usize,
        now: Instant,
        effects: &mut Effects,
    ) {
        let ready = self
            .channels
            .get(index)
            .and_then(|slot| slot.as_ref())
            .is_some_and(|channel| {
                channel.state == ChannelState::Open
                    && channel.pending_reconfig.is_some()
                    && !channel.has_outgoing_sdu()
            });
        if !ready {
            return;
        }
        let Some(pending) = self.channels[index]
            .as_mut()
            .and_then(|channel| channel.pending_reconfig.take())
        else {
            return;
        };
        if self
            .process_configure_request_options(index, conn_index, pending, now, effects)
            .is_err()
        {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
        }
    }

    /// Resumes every ready deferred Configure Request on a connection.
    pub(super) fn resume_ready_configurations(
        &mut self,
        conn_index: usize,
        now: Instant,
        effects: &mut Effects,
    ) {
        let Some(handle) = self
            .connections
            .get(conn_index)
            .and_then(|slot| slot.as_ref())
            .map(|conn| conn.handle)
        else {
            return;
        };
        for index in 0..self.channels.len() {
            let on_handle = self.channels[index]
                .as_ref()
                .is_some_and(|channel| channel.handle == handle);
            if on_handle {
                self.resume_deferred_configuration(index, conn_index, now, effects);
            }
        }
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
        let remote_segmented = channel.remote_segmented;
        let remote_ertm = channel.remote_ertm;
        let reconfiguring = channel.reconfiguring;
        if reconfiguring {
            info!("l2cap", "channel reconfigured", |line| {
                line.u16("handle", handle.raw());
                line.u16("cid", local_cid);
                line.u16("mtu", mtu);
            });
        } else {
            info!("l2cap", "channel opened", |line| {
                line.u16("handle", handle.raw());
                line.u16("cid", local_cid);
                line.u16("psm", psm);
                line.text(match direction {
                    ChannelDirection::Outbound => "outbound",
                    ChannelDirection::Inbound => "inbound",
                });
            });
        }

        let mut pending_rx = false;
        if let Some(channel) = self.channels[index].as_mut() {
            channel.state = ChannelState::Open;
            channel.deadline = None;
            channel.config_start = None;
            channel.reconfiguring = false;
            channel.reconfig_local_mtu_floor = None;
            channel.reconfig_previous_local_mtu = None;
            channel.reconfig_previous_flush_timeout = None;
            pending_rx = channel.rx_ready;
            if mode.is_segmented()
                && let Some(remote_segmented) = remote_segmented
                && channel.segmented.is_none()
            {
                let engine = if mode.is_streaming() {
                    Some(SegmentedChannel::new_streaming(
                        &params.segmented,
                        &remote_segmented,
                    ))
                } else {
                    remote_ertm.map(|remote_ertm| {
                        SegmentedChannel::new_ertm(
                            &params.segmented,
                            &remote_segmented,
                            &params.ertm,
                            &remote_ertm,
                        )
                    })
                };
                channel.segmented = engine;
            }
        }

        // A reconfiguration re-enters OPEN through the same two-phase exchange.
        // It must not look like a fresh channel open: profiles treat
        // `ChannelOpened` as the start of a new stream and would tear it down a
        // second time.
        if reconfiguring {
            emit(
                effects,
                L2capEvent::Reconfigured {
                    handle,
                    cid: ChannelId::from_raw(local_cid),
                    mtu,
                    owner,
                },
            );
        } else {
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
        }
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
        // Abandon any connection-level reassembly targeting this slot. The slot
        // allocator reuses the first free entry, so a stale `RxTarget` would
        // otherwise route the old PDU's remaining fragments into a new channel.
        if let Some(handle) = self.channels[index].as_ref().map(|channel| channel.handle)
            && let Some(conn_index) = self.connection_index(handle)
            && let Some(conn) = self.connections[conn_index].as_mut()
            && conn.rx.active
            && matches!(
                conn.rx.target,
                RxTarget::Channel(target) | RxTarget::Segmented(target) if target == index
            )
        {
            conn.rx.reset();
        }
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
                TxSource::Segmented {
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

        // A channel closed through the disconnection procedure reports the
        // procedure's own reason (`SUCCESS` from the peer's response, or
        // `HOST_TIMEOUT` when RTX expires). Preserve the fatal ERTM reason that
        // initiated it so the application still learns why the channel went
        // away (§8.6.5.6 "Close Channel", §5.4 MaxTransmit).
        let reason = match channel.close_reason {
            Some(stored) if reason == Status::SUCCESS || reason == Status::HOST_TIMEOUT => stored,
            _ => reason,
        };

        info!(
            "l2cap",
            "channel closed",
            u16("handle", channel.handle.raw()),
            u16("cid", channel.local_cid),
            u8("reason", reason.raw())
        );

        if let Some(ertm) = channel.segmented.as_ref() {
            self.removed_counters.accumulate(ertm.counters());
        }

        emit(
            effects,
            L2capEvent::ChannelClosed {
                handle: channel.handle,
                cid: ChannelId::from_raw(channel.local_cid),
                psm: channel.psm,
                direction: channel.direction,
                reason,
                owner: channel.owner,
            },
        );
    }
}

/// Removes as many complete options as fit in one Configure Response command
/// from `tail`.
///
/// Options are never split across response fragments (§4.5). An individual
/// option larger than one response command (only possible for an oversized
/// unknown option, since every known proposal is far smaller) cannot be sent
/// at all and is dropped rather than producing a partial option.
fn take_config_response_chunk(
    tail: &mut Vec<u8, MAX_CONFIG_RESPONSE_OPTIONS>,
) -> Vec<u8, MAX_CONFIGURE_RESPONSE_OPTION_FRAGMENT> {
    const LIMIT: usize = MAX_CONFIGURE_RESPONSE_OPTION_FRAGMENT;
    let mut chunk = Vec::new();
    while tail.len() >= 2 {
        let option_len = 2 + usize::from(tail[1]);
        if option_len > tail.len() {
            tail.clear();
            break;
        }
        if option_len > LIMIT {
            for _ in 0..option_len {
                let _ = tail.remove(0);
            }
            continue;
        }
        if chunk.len() + option_len > LIMIT {
            break;
        }
        for _ in 0..option_len {
            let byte = tail.remove(0);
            let _ = chunk.push(byte);
        }
    }
    if tail.len() == 1 {
        tail.clear();
    }
    chunk
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PSM: u16 = 0x1001;
    const PEER_CID: u16 = 0x0042;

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

    fn poll_signaling(state: &mut L2capState<2, 4, 64>, now: Instant) -> std::vec::Vec<u8> {
        let mut out = [0u8; 64];
        let tx = state
            .poll_tx(&mut out, 64, now)
            .expect("expected a signaling PDU");
        assert_eq!(tx.pb, PbFlag::FirstNonFlushable);
        out[..tx.len].to_vec()
    }

    /// Creates an inbound channel in CONFIG (Basic mode) after auto-accepting a
    /// connection, and drains the Connection Response and Configure Request.
    fn config_channel() -> (L2capState<2, 4, 64>, usize, usize) {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        state
            .register_psm(TEST_PSM, PsmPolicy::accepting(MIN_MTU))
            .unwrap();

        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&TEST_PSM.to_le_bytes());
        data.extend_from_slice(&PEER_CID.to_le_bytes());
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::CONNECTION_REQUEST, 1, &data)),
                now,
            )
            .unwrap();

        let connection_response = poll_signaling(&mut state, now);
        assert_eq!(connection_response[4], code::CONNECTION_RESPONSE);
        let configure = poll_signaling(&mut state, now);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);

        let index = state
            .channels
            .iter()
            .position(|slot| slot.is_some())
            .expect("channel created");
        let conn_index = state.connection_index(handle).unwrap();
        (state, index, conn_index)
    }

    #[test]
    fn null_configure_request_keeps_accumulated_response_options() {
        let now = Instant::from_micros(0);
        let (mut state, index, conn_index) = config_channel();
        // The auto-accepted channel already owns a Configure transaction;
        // release it so the follow-up request can be sent.
        if let Some(conn) = state.connections[conn_index].as_mut() {
            conn.pending = None;
        }

        let partial = [option::MTU, 2, 0x58, 0x02];
        if let Some(channel) = state.channels[index].as_mut() {
            channel
                .local_cfg_rsp_options
                .extend_from_slice(&partial)
                .unwrap();
            channel.local_cfg_rsp_result = config_result::UNACCEPTABLE_PARAMETERS;
        }

        state
            .send_null_configure_request(index, conn_index, now)
            .unwrap();
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONFIGURE_REQUEST);
        assert_eq!(
            u16::from_le_bytes([request[6], request[7]]),
            4,
            "a null-option request carries only DCID and flags"
        );
        assert_eq!(
            u16::from_le_bytes([request[10], request[11]]),
            0,
            "the follow-up request has C=0"
        );

        let channel = state.channels[index].as_ref().unwrap();
        assert_eq!(channel.local_cfg_rsp_options.as_slice(), &partial);
        assert_eq!(
            channel.local_cfg_rsp_result,
            config_result::UNACCEPTABLE_PARAMETERS,
            "the follow-up must not reset the response accumulation"
        );
    }

    #[test]
    fn fresh_configure_request_clears_stale_response_options() {
        let now = Instant::from_micros(0);
        let (mut state, index, conn_index) = config_channel();
        if let Some(conn) = state.connections[conn_index].as_mut() {
            conn.pending = None;
        }

        if let Some(channel) = state.channels[index].as_mut() {
            channel.local_cfg_sent = false;
            channel
                .local_cfg_rsp_options
                .extend_from_slice(&[option::MTU, 2, 0x58, 0x02])
                .unwrap();
            channel.local_cfg_rsp_result = config_result::UNACCEPTABLE_PARAMETERS;
        }

        let mut effects = Effects::new();
        state
            .send_configure_request(index, conn_index, now, &mut effects)
            .unwrap();
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONFIGURE_REQUEST);
        assert_eq!(
            u16::from_le_bytes([request[10], request[11]]),
            0,
            "a fresh outgoing request ends its fragment sequence (C=0)"
        );

        let channel = state.channels[index].as_ref().unwrap();
        assert!(channel.local_cfg_rsp_options.is_empty());
        assert_eq!(channel.local_cfg_rsp_result, config_result::SUCCESS);
    }

    /// A reconfiguration is a second CONFIG→OPEN pass: the channel enters
    /// WAIT_SEND_CONFIG, sends its reverse Configure Request, and `try_open`
    /// reports it as `Reconfigured` exactly once.
    #[test]
    fn reconfiguration_reopens_with_a_reconfigured_event() {
        let now = Instant::from_micros(0);
        let (mut state, index, conn_index) = config_channel();
        if let Some(conn) = state.connections[conn_index].as_mut() {
            conn.pending = None;
        }
        // The channel is OPEN and the peer sent an acceptable request.
        if let Some(channel) = state.channels[index].as_mut() {
            channel.state = ChannelState::Open;
            channel.deadline = None;
            channel.remote_mode = Some(channel.mode);
            channel.remote_mtu = Some(123);
        }

        let mut effects = Effects::new();
        state.enter_reconfiguration(index, 123, now, &mut effects);
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::Reconfiguring { mtu: 123, .. }]
            ),
            "the reconfiguration start must be reported: {effects:?}"
        );
        let channel = state.channels[index].as_ref().unwrap();
        assert_eq!(channel.state, ChannelState::Config);
        assert!(!channel.local_cfg_sent);
        assert!(channel.reconfiguring);

        // WAIT_SEND_CONFIG: the reverse direction is negotiated now.
        let _ = state.start_next_configuration(conn_index, now);
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONFIGURE_REQUEST);
        assert!(state.channels[index].as_ref().unwrap().local_cfg_sent);

        // Complete the peer's direction and the local response.
        if let Some(channel) = state.channels[index].as_mut() {
            channel.remote_cfg_received = true;
            channel.remote_cfg_rsp_sent = true;
            channel.local_cfg_rsp_received = true;
        }
        let mut effects = Effects::new();
        state.try_open(index, &mut effects);
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::Reconfigured { mtu: 123, .. }]
            ),
            "the completion must be reported as a reconfiguration: {effects:?}"
        );
        let channel = state.channels[index].as_ref().unwrap();
        assert_eq!(channel.state, ChannelState::Open);
        assert!(!channel.reconfiguring);

        let mut effects = Effects::new();
        state.try_open(index, &mut effects);
        assert!(
            effects.is_empty(),
            "a completed reconfiguration must not reopen twice"
        );
    }
}
