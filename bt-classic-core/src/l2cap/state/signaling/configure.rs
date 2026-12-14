use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    pub(super) fn handle_configure_request(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        if command.data.len() < 4 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }
        let mut data = Reader::new(command.data);
        let destination_cid = data.le_u16()?;
        let flags = data.le_u16()?;
        let continuation = flags & signal::configure_flags::CONTINUATION != 0;
        // Responses mirror only the Continuation bit; the other flag bits are
        // reserved and must be zero (§4.4).
        let response_flags = if continuation {
            signal::configure_flags::CONTINUATION
        } else {
            0
        };
        let handle = self.connections[conn_index]
            .as_ref()
            .ok_or(Error::NotFound)?
            .handle;

        let Some(index) = self.channel_index(destination_cid) else {
            return self.send_invalid_cid_reject(
                conn_index,
                command.identifier,
                destination_cid,
                0,
            );
        };
        let Some(channel) = self.channels[index].as_ref() else {
            return Ok(());
        };
        if channel.handle != handle
            || !matches!(channel.state, ChannelState::Config | ChannelState::Open)
        {
            return self.send_invalid_cid_reject(
                conn_index,
                command.identifier,
                destination_cid,
                0,
            );
        }
        // Configure Response Source CID is the requester's local CID, which is
        // this channel's remote CID.
        let remote_cid = channel.remote_cid.ok_or(Error::UnexpectedEvent)?;
        let fragment = &command.data[4..];

        // §4.4: every request carries only complete options. Validate each
        // fragment in isolation before joining it, so a truncated option in a
        // non-final fragment is rejected instead of corrupting the join.
        if signal::parse_config_options(fragment).is_err() {
            warn!(
                "l2cap",
                "configuration rejected",
                text("malformed options; closing channel")
            );
            let response =
                configure_response_data(remote_cid, config_result::REJECTED, response_flags, &[]);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONFIGURE_RESPONSE,
                &response,
            )?;
            self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
            return Ok(());
        }

        // Join this fragment onto the options of earlier C=1 fragments. The
        // join buffer is a dedicated per-channel budget, not the signaling PDU
        // limit: §4.4 allows the total option list to exceed `MTU_sig`, which is
        // exactly why the Continuation flag exists. A configuration that does
        // not fit is rejected without ever advancing the channel.
        let fits = self.channels[index].as_mut().is_some_and(|channel| {
            channel
                .remote_cfg_options
                .extend_from_slice(fragment)
                .is_ok()
        });
        if !fits {
            warn!(
                "l2cap",
                "configuration rejected",
                text("options exceed the bound; closing channel")
            );
            let response =
                configure_response_data(remote_cid, config_result::REJECTED, response_flags, &[]);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONFIGURE_RESPONSE,
                &response,
            )?;
            self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
            return Ok(());
        }

        if continuation {
            // §4.4: answer each fragment, mirror C=1, and defer the options and
            // the state-machine event until the C=0 fragment arrives.
            let response =
                configure_response_data(remote_cid, config_result::SUCCESS, response_flags, &[]);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONFIGURE_RESPONSE,
                &response,
            )?;
            return Ok(());
        }

        // C=0: the joined options form the request seen by the state machine.
        let joined = {
            let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
            signal::parse_config_options(&channel.remote_cfg_options)
        };
        let mut parsed = match joined {
            Ok(parsed) => parsed,
            Err(_) => {
                warn!(
                    "l2cap",
                    "configuration rejected",
                    text("malformed options; closing channel")
                );
                let response = configure_response_data(
                    remote_cid,
                    config_result::REJECTED,
                    response_flags,
                    &[],
                );
                self.send_response(
                    conn_index,
                    command.identifier,
                    code::CONFIGURE_RESPONSE,
                    &response,
                )?;
                self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
                return Ok(());
            }
        };
        if let Some(channel) = self.channels[index].as_mut() {
            channel.remote_cfg_options.clear();
        }

        // A Configure Request that selects a segmented mode, or carries the FCS
        // option, is itself evidence that the peer supports them. Cache that so
        // the reverse Configure Request can be offered without a separate query
        // (§5.4, §5.5).
        if let Some(mode) = parsed.mode
            && mode.is_segmented()
        {
            let mut inferred = match mode {
                L2capMode::EnhancedRetransmission => extended_features::ENHANCED_RETRANSMISSION,
                L2capMode::Streaming => extended_features::STREAMING,
                L2capMode::Basic => 0,
            };
            if parsed.fcs.is_some() {
                inferred |= extended_features::FCS;
            }
            if let Some(conn) = self.connections[conn_index].as_mut() {
                conn.peer_features = Some(conn.peer_features.unwrap_or(0) | inferred);
            }
        }

        // Vol 3 Part A §5.1/§5.4: after the channel has reached OPEN, a
        // reconfiguration may not shrink the MTU of an ERTM channel (§5.1) and
        // may change only the Retransmission and Monitor timeout fields of the
        // Retransmission and Flow Control option (§5.4). Every other ERTM
        // parameter is fixed, so a request that changes one is refused through
        // the normal negative response; the channel stays OPEN with its
        // negotiated values. The function marks the rejected options so the
        // negative response proposes acceptable values (§7.1.4 rule 2).
        if self.post_open_reconfiguration_forbidden(index, &mut parsed) {
            debug!(
                "l2cap",
                "configuration rejected",
                text("forbidden post-OPEN ERTM parameter change")
            );
            parsed.result = config_result::UNACCEPTABLE_PARAMETERS;
        }

        if parsed.result != config_result::SUCCESS {
            if parsed.result == config_result::UNACCEPTABLE_PARAMETERS
                || parsed.result == config_result::UNKNOWN_OPTIONS
            {
                debug!("l2cap", "configuration kept pending", |line| {
                    line.text(if parsed.result == config_result::UNKNOWN_OPTIONS {
                        "unknown options; waiting for peer retry"
                    } else {
                        "unacceptable parameters; waiting for peer retry"
                    });
                });
            } else {
                warn!(
                    "l2cap",
                    "configuration failed",
                    text("peer refused; closing channel")
                );
            }
            let (local_mtu, local_mode, local_segmented, local_ertm) = {
                let Some(channel) = self.channels[index].as_ref() else {
                    return Ok(());
                };
                (
                    channel.local_mtu,
                    channel.mode,
                    channel.params.segmented,
                    channel.params.ertm,
                )
            };
            // §7.1.4 rule 2: the rejected parameters must carry values that
            // are acceptable to this device, so propose the local MTU/mode
            // instead of echoing the peer's rejected options.
            let mut response_options = Vec::<u8, MAX_PDU>::new();
            signal::append_negative_response_options(
                &parsed,
                local_mtu,
                local_mode,
                &local_segmented,
                &local_ertm,
                &mut response_options,
            );
            let response = configure_response_data(
                remote_cid,
                parsed.result,
                response_flags,
                &response_options,
            );
            self.send_response(
                conn_index,
                command.identifier,
                code::CONFIGURE_RESPONSE,
                &response,
            )?;
            if parsed.result == config_result::UNACCEPTABLE_PARAMETERS
                || parsed.result == config_result::UNKNOWN_OPTIONS
            {
                // The requester may retry with different parameters, so keep
                // the channel in the configuration state. The configuration
                // deadline still bounds it. "Unknown Options" is a soft
                // failure: peers send options this host does not implement and
                // expect to retry the request without them.
                return Ok(());
            }
            self.remove_channel(index, Status::INVALID_HCI_COMMAND_PARAMETERS, effects);
            merge_effects(effects, self.start_next_configuration(conn_index, now));
            return Ok(());
        }

        let (local_mode, local_params, state, accept_modes, deferred) = {
            let Some(channel) = self.channels[index].as_ref() else {
                return Ok(());
            };
            (
                channel.mode,
                channel.params,
                channel.state,
                channel.accept_modes,
                channel.deferred_config_response.is_some(),
            )
        };
        let requested_mode = parsed.mode.unwrap_or(L2capMode::Basic);
        // The peer's MPS describes the largest I-frame payload *it* can
        // receive; it does not have to fit our channel buffer. Our own receive
        // limit is advertised separately in `local.mps`, and outbound frames
        // are additionally bounded by our MTU.

        if requested_mode != local_mode {
            // §5.4 state 1: when the channel accepts the requested mode, the
            // peer's mode takes precedence over the local preference. Follow it
            // in either direction and re-issue our Configure Request in that
            // mode so both directions agree. Only a genuinely required mode
            // (state 2, `accept_modes` excludes the request) is refused.
            //
            // A mode switch requires a replacement Configure Request. Send it
            // before answering the peer so the peer is still configuring when
            // it arrives: once the peer has our response it may open the
            // channel, and a Configure Request on an open channel is a
            // reconfiguration that many peers ignore or reject. The same is
            // true for a reconfiguration already in flight: the replacement
            // request must reach the peer before it leaves CONFIG.
            let pending = self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.pending);
            let signaling_free = pending.is_none();
            let own_config_pending = matches!(
                pending,
                Some(PendingRequest {
                    kind: PendingKind::Configure(pending_index),
                    ..
                }) if pending_index == index
            );
            // Requests may cross on the wire: both sides send a Configure
            // Request before seeing the other's. A downgrade to Basic cannot
            // wait for our own request to be answered, because a peer that also
            // follows the request would wait for ours: answer it now and
            // supersede the outstanding request instead. Its response describes
            // the old mode and is replaced when it arrives.
            let supersede_outstanding = own_config_pending && local_mode.is_segmented();
            let may_switch = matches!(state, ChannelState::Config | ChannelState::Open)
                && !deferred
                && accept_modes.contains(requested_mode);
            if may_switch {
                // Vol 3 Part A §6.1.5 Table 6.7: an acceptable Configure
                // Request on an OPEN channel starts a reconfiguration. Move to
                // CONFIG (WAIT_SEND_CONFIG), suspend new SDUs and tell the owner
                // to finish its outgoing one before both directions are
                // renegotiated.
                if state == ChannelState::Open {
                    self.enter_reconfiguration(
                        index,
                        parsed.mtu.unwrap_or(DEFAULT_MTU),
                        now,
                        effects,
                    );
                }
                let mut dropped_counters = None;
                let mut tx_released = false;
                if let Some(channel) = self.channels[index].as_mut() {
                    let mut params = channel.params;
                    params.mode = requested_mode;
                    if let Some(engine) = channel.segmented.take() {
                        // Leaving a segmented mode: its sequence state does not
                        // carry over. Release an SDU that the old engine still
                        // owned so the application can resend it.
                        if engine.tx_active() {
                            channel.tx_buf.clear();
                            tx_released = true;
                        }
                        dropped_counters = Some(engine.counters());
                    }
                    if requested_mode.is_ertm() {
                        // The flush timeout option belongs to Basic mode.
                        params.flush_timeout = None;
                    }
                    channel.set_params(params);
                    channel.local_cfg_sent = false;
                    channel.local_cfg_rsp_received = false;
                    channel.local_cfg_retried = true;
                    channel.local_cfg_superseded |= supersede_outstanding;
                    channel.remote_mtu = Some(parsed.mtu.unwrap_or(DEFAULT_MTU));
                    channel.remote_mode = Some(requested_mode);
                    channel.remote_segmented = if requested_mode.is_segmented() {
                        parsed.segmented
                    } else {
                        None
                    };
                    channel.remote_ertm = if requested_mode.is_ertm() {
                        parsed.ertm
                    } else {
                        None
                    };
                    channel.remote_cfg_received = true;
                    channel.remote_cfg_rsp_sent = false;
                    channel.set_configuration_deadline(now, self.rtx);
                }
                if let Some(counters) = dropped_counters {
                    self.removed_counters.accumulate(counters);
                }
                if tx_released && let Some(channel) = self.channels[index].as_ref() {
                    emit(
                        effects,
                        L2capEvent::TxReady {
                            cid: ChannelId::from_raw(channel.local_cid),
                            owner: channel.owner,
                        },
                    );
                }

                debug!("l2cap", "follower mode switch", |line| {
                    line.text(match requested_mode {
                        L2capMode::Basic => "following peer into basic",
                        L2capMode::EnhancedRetransmission => "following peer into ertm",
                        L2capMode::Streaming => "following peer into streaming",
                    });
                });
                if signaling_free {
                    self.send_configure_request(index, conn_index, now)?;
                    self.send_configure_accept(
                        index,
                        conn_index,
                        command.identifier,
                        response_flags,
                    )?;
                    if let Some(channel) = self.channels[index].as_mut() {
                        channel.remote_cfg_rsp_sent = true;
                    }
                    self.try_open(index, effects);
                } else if supersede_outstanding || matches!(requested_mode, L2capMode::Basic) {
                    // Basic has the highest precedence in state 1, so answer the
                    // peer now. Either its answer supersedes our outstanding
                    // request (re-issued when that request completes), or this
                    // channel has not sent a request yet and cannot be opened by
                    // the peer until it does. Holding the response would
                    // deadlock two peers that both follow each other.
                    self.send_configure_accept(
                        index,
                        conn_index,
                        command.identifier,
                        response_flags,
                    )?;
                    if let Some(channel) = self.channels[index].as_mut() {
                        channel.remote_cfg_rsp_sent = true;
                    }
                    debug!(
                        "l2cap",
                        "configuration response sent early",
                        text("replacement request still pending")
                    );
                } else {
                    // The connection's single outstanding signaling request
                    // belongs to a sibling. The replacement request cannot be
                    // sent yet, so hold the response until the signaling channel
                    // is free again, then send the replacement before answering
                    // the peer.
                    if let Some(channel) = self.channels[index].as_mut() {
                        channel.deferred_config_response = Some(command.identifier);
                    }
                    debug!(
                        "l2cap",
                        "configuration response deferred",
                        text("waiting for the signaling channel")
                    );
                }
                return Ok(());
            }

            debug!(
                "l2cap",
                "mode not acceptable",
                text("keeping local preference; peer may retry")
            );
            // §5.4 part two: reject by proposing this device's desired mode
            // with valid parameters instead of echoing the peer's option.
            let mut echo = Vec::<u8, 11>::new();
            let _ = echo.extend_from_slice(&signal::encode_mode_option(
                local_mode,
                &local_params.segmented,
                &local_params.ertm,
            ));
            let response = configure_response_data(
                remote_cid,
                config_result::UNACCEPTABLE_PARAMETERS,
                response_flags,
                &echo,
            );
            self.send_response(
                conn_index,
                command.identifier,
                code::CONFIGURE_RESPONSE,
                &response,
            )?;
            // The requester may retry with different parameters; do not tear
            // the channel down. The configuration deadline still bounds it.
            return Ok(());
        }

        let remote_segmented = if requested_mode.is_segmented() {
            parsed.segmented
        } else {
            None
        };
        let remote_ertm = if requested_mode.is_ertm() {
            parsed.ertm
        } else {
            None
        };
        // Vol 3 Part A §6.1.5 Table 6.7: an acceptable Configure Request on an
        // OPEN channel starts a reconfiguration even when the mode does not
        // change. MTU and mode changes are applied by the same two-phase
        // configuration as the initial exchange.
        let reconfiguring = state == ChannelState::Open;
        if reconfiguring {
            self.enter_reconfiguration(index, parsed.mtu.unwrap_or(DEFAULT_MTU), now, effects);
        }
        if let Some(channel) = self.channels[index].as_mut() {
            if reconfiguring
                && requested_mode.is_ertm()
                && let Some(requested) = remote_ertm
            {
                // §5.4: a post-OPEN reconfiguration may change only the two
                // timeout fields. Adopt them into the local parameters so the
                // positive response below advertises the timers the channel
                // will actually use, and update the live reliability state.
                // Zero is the required ACL-U wire value and means "keep the
                // locally derived timer" (§8.6.2.1).
                if requested.retransmission_timeout != 0 {
                    channel.params.ertm.retransmission_timeout = requested.retransmission_timeout;
                }
                if requested.monitor_timeout != 0 {
                    channel.params.ertm.monitor_timeout = requested.monitor_timeout;
                }
                if let Some(engine) = channel.segmented.as_mut() {
                    let params = channel.params.ertm;
                    engine.set_effective_timeouts(&params);
                }
            }
            channel.remote_mtu = Some(parsed.mtu.unwrap_or(DEFAULT_MTU));
            channel.remote_mode = Some(requested_mode);
            channel.remote_segmented = remote_segmented;
            channel.remote_ertm = remote_ertm;
            channel.remote_cfg_received = true;
        }
        self.send_configure_accept(index, conn_index, command.identifier, response_flags)?;
        if let Some(channel) = self.channels[index].as_mut() {
            channel.remote_cfg_rsp_sent = true;
        }
        self.try_open(index, effects);
        // WAIT_SEND_CONFIG: the reverse direction still needs a Configure
        // Request. This is a no-op when it was already sent or another
        // transaction is outstanding; the pending completion resumes it.
        merge_effects(effects, self.start_next_configuration(conn_index, now));

        Ok(())
    }

    /// Whether a Configure Request received on an OPEN ERTM channel changes a
    /// parameter that Vol 3 Part A §5.1/§5.4 forbids changing after OPEN.
    ///
    /// The MTU may not be reconfigured to a smaller size (§5.1), and only the
    /// Retransmission and Monitor timeouts may differ in a subsequent
    /// reconfiguration (§5.4). A mode change is not handled here: it follows the
    /// §5.4 state-1 precedence rules before reaching this check.
    ///
    /// On refusal the rejected options are marked in `parsed` so the caller's
    /// negative response proposes locally acceptable values (§7.1.4 rule 2).
    fn post_open_reconfiguration_forbidden(
        &self,
        index: usize,
        parsed: &mut signal::ConfigOptions,
    ) -> bool {
        let Some(channel) = self.channels[index].as_ref() else {
            return false;
        };
        if channel.state != ChannelState::Open || !channel.mode.is_segmented() {
            return false;
        }
        if parsed.mode != Some(channel.mode) {
            return false;
        }
        let mut forbidden = false;
        // §5.1: a segmented channel's MTU may not be reconfigured to a smaller
        // size. Compare the effective request value (an absent option means the
        // default 672, §5.1) with the peer receive MTU already in force.
        if let Some(current) = channel.remote_mtu
            && parsed.mtu.unwrap_or(DEFAULT_MTU) < current
        {
            parsed.mtu = None;
            parsed.mtu_rejected = true;
            forbidden = true;
        }
        // §5.4: after OPEN only the Retransmission and Monitor timeouts may
        // change for ERTM. Streaming reserves those fields, so every
        // meaningful parameter is fixed once the channel is open.
        let segmented_changed = match (parsed.segmented, channel.remote_segmented) {
            (Some(requested), Some(previous)) => {
                requested.mps != previous.mps || requested.fcs != channel.params.segmented.fcs
            }
            _ => false,
        };
        let ertm_changed = channel.mode.is_ertm()
            && match (parsed.ertm, channel.remote_ertm) {
                (Some(requested), Some(previous)) => {
                    requested.tx_window != previous.tx_window
                        || requested.max_transmit != previous.max_transmit
                }
                _ => false,
            };
        if segmented_changed || ertm_changed {
            parsed.rfc_rejected = true;
            forbidden = true;
        }
        forbidden
    }

    pub(super) fn handle_configure_response(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        if command.data.len() < 6 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }

        let mut data = Reader::new(command.data);
        let source_cid = data.le_u16()?;
        let flags = data.le_u16()?;
        let continuation = flags & signal::configure_flags::CONTINUATION != 0;
        let result = data.le_u16()?;

        let Some(pending) = self.connections[conn_index]
            .as_ref()
            .and_then(|conn| conn.pending)
        else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        };
        if pending.identifier != command.identifier {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        }
        let PendingKind::Configure(index) = pending.kind else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        };

        if self.channels[index]
            .as_ref()
            .is_none_or(|channel| channel.local_cid != source_cid)
        {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            self.connections[conn_index]
                .as_mut()
                .ok_or(Error::NotFound)?
                .pending = None;
            self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
            merge_effects(effects, self.start_next_configuration(conn_index, now));
            return Ok(());
        }

        // A Configure Request from the peer may have switched this channel's
        // mode while our own Configure Request was still outstanding. Its
        // response describes the superseded mode, so ignore the result and
        // finish the renegotiation: send the replacement request first, then
        // answer the peer while it is still configuring.
        let (deferred, superseded) =
            self.channels[index]
                .as_ref()
                .map_or((None, false), |channel| {
                    (
                        channel.deferred_config_response,
                        channel.local_cfg_superseded,
                    )
                });
        if deferred.is_some() || superseded {
            self.connections[conn_index]
                .as_mut()
                .ok_or(Error::NotFound)?
                .pending = None;
            let reissue = self.channels[index]
                .as_ref()
                .is_some_and(|channel| !channel.local_cfg_sent);
            if let Some(channel) = self.channels[index].as_mut() {
                channel.deferred_config_response = None;
                channel.local_cfg_superseded = false;
                // This response described a superseded transaction; drop any
                // partial response options collected for it.
                channel.local_cfg_rsp_options.clear();
                channel.local_cfg_rsp_result = config_result::SUCCESS;
            }
            if reissue {
                self.send_configure_request(index, conn_index, now)?;
            }
            if let Some(identifier) = deferred {
                self.send_configure_accept(index, conn_index, identifier, 0)?;
                if let Some(channel) = self.channels[index].as_mut() {
                    channel.remote_cfg_rsp_sent = true;
                }
                self.try_open(index, effects);
            }
            return Ok(());
        }

        // §4.4/§4.5: every Configure Response fragment carries complete
        // options. Validate each fragment in isolation, like the request path,
        // so a malformed list fails the transaction instead of being silently
        // discarded while the channel advances with unapplied parameters.
        let fragment = &command.data[6..];
        let Ok(fragment_options) = signal::parse_config_options(fragment) else {
            self.reject_malformed_configure_response(conn_index, index, source_cid, now, effects);
            return Ok(());
        };

        // §4.5 Table 4.8 / §7.1.3: a Pending result is not final. The Lockstep
        // process answers Pending while the peer's Controller arbitrates QoS and
        // sends the final response later, so the request stays outstanding and
        // its deadline switches from RTX to ERTX (§6.2.2). No channel state
        // advances until the final response for the same identifier arrives.
        if result == config_result::PENDING {
            // A Pending response carries the same wildcard return values and
            // adjustments as a positive one (§4.5).
            self.apply_configure_response_options(index, &fragment_options);
            if let Some(channel) = self.channels[index].as_mut() {
                channel.set_configuration_deadline(now, self.ertx);
            }
            debug!("l2cap", "configuration pending", u16("cid", source_cid));
            return Ok(());
        }

        self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?
            .pending = None;

        // §4.5: a response with C=1 means the peer still has options to send.
        // Join this fragment and keep the transaction alive with a null-option
        // Configure Request (C=0) until the peer sends its final C=0 response.
        if continuation {
            let fits = self.channels[index].as_mut().is_some_and(|channel| {
                channel
                    .local_cfg_rsp_options
                    .extend_from_slice(fragment)
                    .is_ok()
            });
            if !fits {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
                merge_effects(effects, self.start_next_configuration(conn_index, now));
                return Ok(());
            }
            // §4.4: the transaction fails if any fragment failed.
            if result != config_result::SUCCESS
                && let Some(channel) = self.channels[index].as_mut()
                && channel.local_cfg_rsp_result == config_result::SUCCESS
            {
                channel.local_cfg_rsp_result = result;
            }
            self.send_null_configure_request(index, conn_index, now)?;
            return Ok(());
        }

        // Join the final fragment onto earlier C=1 response options. The join
        // uses the same dedicated per-channel budget as the request direction;
        // an oversized response closes the channel instead of opening it.
        let fits = self.channels[index].as_mut().is_some_and(|channel| {
            channel
                .local_cfg_rsp_options
                .extend_from_slice(fragment)
                .is_ok()
        });
        if !fits {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
            merge_effects(effects, self.start_next_configuration(conn_index, now));
            return Ok(());
        }
        let (result, options) = {
            let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
            // The transaction succeeds only if every fragment succeeded (§4.4).
            let result = if channel.local_cfg_rsp_result != config_result::SUCCESS {
                channel.local_cfg_rsp_result
            } else {
                result
            };
            (
                result,
                signal::parse_config_options(&channel.local_cfg_rsp_options).ok(),
            )
        };
        if let Some(channel) = self.channels[index].as_mut() {
            channel.local_cfg_rsp_options.clear();
            channel.local_cfg_rsp_result = config_result::SUCCESS;
        }
        let Some(options) = options else {
            self.reject_malformed_configure_response(conn_index, index, source_cid, now, effects);
            return Ok(());
        };

        // A positive Configure Response may adjust the parameters we proposed.
        // The MTU option is the actual receive MTU for traffic into this
        // device; the RFC/FCS options describe the peer's receive-side
        // agreement and bound what this side may send.
        if result == config_result::SUCCESS {
            self.apply_configure_response_options(index, &options);
        }

        if result == config_result::SUCCESS {
            if let Some(channel) = self.channels[index].as_mut() {
                channel.local_cfg_rsp_received = true;
                // The final response ends the ERTX transaction. Until the peer's
                // own direction completes, the channel keeps the ordinary RTX
                // deadline; `try_open` clears it once the channel opens.
                channel.set_configuration_deadline(now, self.rtx);
            }
            self.try_open(index, effects);
        } else if result == config_result::UNACCEPTABLE_PARAMETERS {
            // §7.1.4 rule 3: the retry keeps every previously sent option but
            // gives the explicitly rejected negotiable options the acceptable
            // values the peer proposed. Apply those values first so the next
            // request is not a byte-for-byte repeat of the rejected one.
            let proposed_change = self.apply_negative_configure_response_options(index, &options);
            if proposed_change && self.restart_configuration(index, now) {
                debug!(
                    "l2cap",
                    "configuration retried with proposed values",
                    u16("cid", source_cid)
                );
            } else if self.retry_configuration_in_other_mode(index, now) {
                // The negative response did not change any value (some peers
                // reject a mode without proposing one). Basic mode is mandatory,
                // so an ERTM preference can retreat to it, and the reverse
                // switch covers a peer that only accepts ERTM.
                debug!(
                    "l2cap",
                    "configuration retried in other mode",
                    u16("cid", source_cid)
                );
            } else {
                // No acceptable alternative exists: retrying would send the same
                // rejected values and only burn an RTX interval.
                warn!(
                    "l2cap",
                    "configuration failed",
                    u16("cid", source_cid),
                    text("no acceptable retry; closing channel")
                );
                self.remove_channel(index, Status::INVALID_HCI_COMMAND_PARAMETERS, effects);
            }
        } else if result == config_result::FLOW_SPEC_REJECTED {
            // §4.5: the peer's Controller cannot support the requested flow
            // spec. This stack does not negotiate Extended Flow Specifications,
            // so there is no adjusted QoS to retry with: fail the channel with a
            // distinct negative result rather than treating the code as unknown.
            warn!(
                "l2cap",
                "configuration failed",
                u16("cid", source_cid),
                text("flow spec rejected")
            );
            self.remove_channel(index, Status::INVALID_HCI_COMMAND_PARAMETERS, effects);
        } else if result == config_result::REJECTED || result == config_result::UNKNOWN_OPTIONS {
            warn!(
                "l2cap",
                "configuration failed",
                u16("cid", source_cid),
                text("retries exhausted; closing channel")
            );
            self.remove_channel(index, Status::INVALID_HCI_COMMAND_PARAMETERS, effects);
        } else {
            // Table 4.8 defines every result below 0x0006; anything else is a
            // protocol violation by the peer, not a plain configuration refusal.
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            warn!(
                "l2cap",
                "configuration failed",
                u16("cid", source_cid),
                text("unknown result; closing channel")
            );
            self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
        }

        merge_effects(effects, self.start_next_configuration(conn_index, now));
        Ok(())
    }

    /// Fails a configuration transaction whose Configure Response carried
    /// malformed options.
    ///
    /// Vol 3 Part A §4.4/§4.5 require every fragment to contain complete
    /// options; a malformed list is a peer protocol violation, so the channel
    /// closes rather than opening with parameters that were never applied.
    fn reject_malformed_configure_response(
        &mut self,
        conn_index: usize,
        index: usize,
        source_cid: u16,
        now: Instant,
        effects: &mut Effects,
    ) {
        self.protocol_errors = self.protocol_errors.saturating_add(1);
        warn!(
            "l2cap",
            "configuration failed",
            u16("cid", source_cid),
            text("malformed response options; closing channel")
        );
        if let Some(conn) = self.connections[conn_index].as_mut() {
            conn.pending = None;
        }
        self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
        merge_effects(effects, self.start_next_configuration(conn_index, now));
    }

    fn apply_configure_response_options(&mut self, index: usize, options: &signal::ConfigOptions) {
        let Some(channel) = self.channels[index].as_mut() else {
            return;
        };

        if let Some(mtu) = options.mtu {
            // §5.1: while an ERTM channel is being reconfigured its MTU shall not
            // be reduced; keep the value in force instead of adopting a smaller
            // one the peer proposes.
            let agreed = match channel.reconfig_local_mtu_floor {
                Some(floor) => channel.local_mtu.min(mtu).max(floor),
                None => channel.local_mtu.min(mtu),
            };
            channel.local_mtu = agreed;
            channel.params.mtu = agreed;
        }

        if !channel.mode.is_segmented() {
            return;
        }

        // FCS is channel-wide: either side requesting it enables it in both
        // directions. Fold the response into the local parameters only; the
        // peer's own request stays untouched in `remote_segmented`, which must
        // keep reporting what the peer asked for. `SegmentedChannel` unions the
        // two sides when it builds the effective state. The response's TxWindow/MPS
        // describe the responder's outgoing flow (our receive direction), so
        // they do not replace the peer-receive parameters learned from its own
        // Configure Request.
        if let Some(response) = options.segmented {
            channel.params.segmented.fcs |= response.fcs;
        }
        if let Some(fcs) = options.fcs {
            channel.params.segmented.fcs |= fcs;
        }
    }

    /// Applies the acceptable values a peer proposed in a negative Configure
    /// Response and reports whether they change the next Configure Request.
    ///
    /// §7.1.4 rules 3-5: a negative response carries new acceptable values for
    /// the negotiable options it rejects, and options it omits are considered
    /// accepted. MTU is non-negotiable but a lower value is still applied as an
    /// adjustment. The reported change decides whether a retry can differ from
    /// the request the peer just rejected.
    fn apply_negative_configure_response_options(
        &mut self,
        index: usize,
        options: &signal::ConfigOptions,
    ) -> bool {
        let Some(channel) = self.channels[index].as_mut() else {
            return false;
        };
        let mut params = channel.params;
        let mut changed = false;

        if let Some(mtu) = options.mtu {
            let agreed = match channel.reconfig_local_mtu_floor {
                Some(floor) => channel.local_mtu.min(mtu).max(floor),
                None => channel.local_mtu.min(mtu),
            };
            if agreed != channel.local_mtu || agreed != params.mtu {
                changed = true;
            }
            params.mtu = agreed;
        }

        // A proposed Retransmission and Flow Control option is the peer's
        // acceptable mode; prefer it over guessing the other mode. It is only
        // adopted when this channel may actually settle on it.
        if let Some(mode) = options.mode
            && (mode == params.mode || channel.accept_modes.contains(mode))
        {
            if mode != params.mode {
                changed = true;
            }
            params.mode = mode;
            if mode.is_segmented() {
                if let Some(segmented) = options.segmented {
                    if segmented != params.segmented {
                        changed = true;
                    }
                    params.segmented = segmented;
                }
                if mode.is_ertm()
                    && let Some(ertm) = options.ertm
                {
                    if ertm_request_differs(&params.ertm, &ertm) {
                        changed = true;
                    }
                    params.ertm = ertm;
                }
                // The flush timeout option belongs to Basic mode; Streaming
                // mode keeps it because it requires a finite flush timeout.
                if mode.is_ertm() && params.flush_timeout.take().is_some() {
                    changed = true;
                }
            }
        }

        if let Some(flush_timeout) = options.flush_timeout
            && !params.mode.is_ertm()
            && params.flush_timeout != Some(flush_timeout)
        {
            params.flush_timeout = Some(flush_timeout);
            changed = true;
        }

        if let Some(fcs) = options.fcs
            && params.mode.is_segmented()
            && params.segmented.fcs != fcs
        {
            params.segmented.fcs = fcs;
            changed = true;
        }

        channel.set_params(params);
        changed
    }

    /// Switches a rejected channel to its other accepted mode and re-queues its
    /// Configure Request.
    ///
    /// Returns whether the retry was started. A channel is retried at most
    /// once, and only when [`L2capChannelParams::accept_modes`] contains the
    /// other mode. The peer must not already have declared a different receive
    /// mode: a symmetric channel could not open in a third mode.
    pub(super) fn retry_configuration_in_other_mode(&mut self, index: usize, now: Instant) -> bool {
        let Some(channel) = self.channels[index].as_mut() else {
            return false;
        };
        if channel.local_cfg_retried || channel.state != ChannelState::Config {
            return false;
        }
        // Pick an accepted alternative mode, preferring Basic (the mandatory
        // fallback), then ERTM, then Streaming.
        let other = if !matches!(channel.mode, L2capMode::Basic)
            && channel.params.accept_modes.contains(L2capMode::Basic)
        {
            L2capMode::Basic
        } else if !channel.mode.is_ertm()
            && channel
                .params
                .accept_modes
                .contains(L2capMode::EnhancedRetransmission)
        {
            L2capMode::EnhancedRetransmission
        } else if !channel.mode.is_streaming()
            && channel.params.accept_modes.contains(L2capMode::Streaming)
        {
            L2capMode::Streaming
        } else {
            return false;
        };
        if channel.remote_mode.is_some_and(|mode| mode != other) {
            return false;
        }
        let mut params = channel.params;
        params.mode = other;
        if other.is_ertm() {
            params.flush_timeout = None;
        }
        channel.set_params(params);
        channel.local_cfg_sent = false;
        channel.local_cfg_rsp_received = false;
        channel.local_cfg_retried = true;
        channel.set_configuration_deadline(now, self.rtx);
        true
    }

    /// Re-queues the Configure Request after the peer's proposed acceptable
    /// values have been applied, when switching modes is not possible.
    ///
    /// Returns whether the retry was started. A channel is restarted at most
    /// once; the configuration deadline bounds a peer that keeps rejecting the
    /// same parameters.
    pub(super) fn restart_configuration(&mut self, index: usize, now: Instant) -> bool {
        let Some(channel) = self.channels[index].as_mut() else {
            return false;
        };
        if channel.local_cfg_retried || channel.state != ChannelState::Config {
            return false;
        }
        channel.local_cfg_sent = false;
        channel.local_cfg_rsp_received = false;
        channel.local_cfg_retried = true;
        channel.set_configuration_deadline(now, self.rtx);
        true
    }
}
