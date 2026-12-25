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
                configure_response_data(remote_cid, config_result::REJECTED, response_flags, &[])?;
            self.send_response(
                conn_index,
                command.identifier,
                code::CONFIGURE_RESPONSE,
                &response,
            )?;
            self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
            return Ok(());
        }

        // A null-option Configure Request collects the remaining fragments of
        // an outgoing Configure Response whose Continuation flag was set (§4.5).
        let wants_response_tail = self.channels[index].as_ref().is_some_and(|channel| {
            !channel.config_response_tail.is_empty() && channel.remote_cfg_options.is_empty()
        });
        if wants_response_tail && fragment.is_empty() && !continuation {
            let (result, complete) = self.send_configure_response_tail(
                index,
                conn_index,
                command.identifier,
                response_flags,
            )?;
            if complete && result == config_result::SUCCESS {
                if let Some(channel) = self.channels[index].as_mut() {
                    channel.remote_cfg_rsp_sent = true;
                }
                self.try_open(index, effects);
                merge_effects(effects, self.start_next_configuration(conn_index, now));
            }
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
                configure_response_data(remote_cid, config_result::REJECTED, response_flags, &[])?;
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
                configure_response_data(remote_cid, config_result::SUCCESS, response_flags, &[])?;
            self.send_response(
                conn_index,
                command.identifier,
                code::CONFIGURE_RESPONSE,
                &response,
            )?;
            return Ok(());
        }

        // C=0: the joined options form the request seen by the state machine.
        let raw_options = {
            let Some(channel) = self.channels[index].as_mut() else {
                return Ok(());
            };
            core::mem::replace(&mut channel.remote_cfg_options, Vec::new())
        };

        if self.channels[index]
            .as_ref()
            .is_some_and(|channel| channel.pending_reconfig.is_some())
        {
            let ready = self.channels[index].as_ref().is_some_and(|channel| {
                channel.state == ChannelState::Open && !channel.has_outgoing_sdu()
            });
            if ready {
                self.resume_deferred_configuration(index, conn_index, now, effects);
            }
            return Ok(());
        }

        // Vol 3 Part A §6.1.5 Table 6.7: an acceptable Configure Request on an
        // OPEN channel starts a reconfiguration, but the outgoing SDU must be
        // completed from the remote entity's view before entering CONFIG. Hold
        // the request until the TX path reports the SDU drained.
        if self.channels[index].as_ref().is_some_and(|channel| {
            channel.state == ChannelState::Open && channel.has_outgoing_sdu()
        }) {
            if let Some(channel) = self.channels[index].as_mut() {
                channel.pending_reconfig = Some(ReceivedConfigureRequest {
                    identifier: command.identifier,
                    response_flags,
                    options: raw_options,
                });
            }
            debug!(
                "l2cap",
                "configuration deferred",
                text("waiting for the outgoing sdu")
            );
            return Ok(());
        }

        self.process_configure_request_options(
            index,
            conn_index,
            ReceivedConfigureRequest {
                identifier: command.identifier,
                response_flags,
                options: raw_options,
            },
            now,
            effects,
        )
    }

    pub(in crate::l2cap::state) fn process_configure_request_options(
        &mut self,
        index: usize,
        conn_index: usize,
        request: ReceivedConfigureRequest,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        let identifier = request.identifier;
        let response_flags = request.response_flags;
        let remote_cid = self.channels[index]
            .as_ref()
            .and_then(|channel| channel.remote_cid)
            .ok_or(Error::UnexpectedEvent)?;
        let mut parsed = match signal::parse_config_options(request.options.as_slice()) {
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
                )?;
                self.send_response(conn_index, identifier, code::CONFIGURE_RESPONSE, &response)?;
                self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
                return Ok(());
            }
        };
        if let Some(channel) = self.channels[index].as_mut() {
            channel.config_response_tail.clear();
            channel.config_response_tail_result = config_result::SUCCESS;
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

        let (
            local_mode,
            state,
            accept_modes,
            reconfiguring,
            previous_mtu,
            previous_mode,
            previous_segmented,
            previous_ertm,
        ) = {
            let Some(channel) = self.channels[index].as_ref() else {
                return Ok(());
            };
            (
                channel.mode,
                channel.state,
                channel.accept_modes,
                channel.reconfiguring,
                channel.remote_mtu,
                channel.remote_mode,
                channel.remote_segmented,
                channel.remote_ertm,
            )
        };

        // §4.4: any missing configuration parameter retains its most recently
        // accepted value (the default only for the initial configuration).
        let requested_mode = parsed
            .mode
            .unwrap_or_else(|| previous_mode.unwrap_or(L2capMode::Basic));
        let requested_mtu = parsed
            .mtu
            .unwrap_or_else(|| previous_mtu.unwrap_or(DEFAULT_MTU));
        let requested_segmented = if requested_mode.is_segmented() {
            if parsed.mode.is_some() {
                parsed.segmented
            } else {
                previous_segmented
            }
        } else {
            None
        };
        let requested_ertm = if requested_mode.is_ertm() {
            if parsed.mode.is_some() {
                parsed.ertm
            } else {
                previous_ertm
            }
        } else {
            None
        };

        // Vol 3 Part A §5.1/§5.4: after the channel has reached OPEN, a
        // reconfiguration may not shrink the MTU of an ERTM channel (§5.1) and
        // may change only the Retransmission and Monitor timeout fields of the
        // Retransmission and Flow Control option (§5.4). Every other ERTM
        // parameter is fixed, so a request that changes one is refused through
        // the normal negative response; the channel stays OPEN with its
        // negotiated values. The function marks the rejected options so the
        // negative response proposes acceptable values (§7.1.4 rule 2).
        if self.post_open_reconfiguration_forbidden(
            index,
            requested_mode,
            requested_mtu,
            &mut parsed,
        ) {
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
            let (local_mtu, local_flush_timeout, local_mode, local_segmented, local_ertm) = {
                let Some(channel) = self.channels[index].as_ref() else {
                    return Ok(());
                };
                (
                    channel.local_mtu,
                    channel.params.flush_timeout,
                    channel.mode,
                    channel.params.segmented,
                    channel.params.ertm,
                )
            };
            // §7.1.4 rule 2: the rejected parameters must carry values that
            // are acceptable to this device, so propose the local MTU/mode
            // instead of echoing the peer's rejected options.
            let mut response_options = Vec::<u8, MAX_CONFIG_RESPONSE_OPTIONS>::new();
            signal::append_negative_response_options(
                &parsed,
                local_mtu,
                local_flush_timeout,
                local_mode,
                &local_segmented,
                &local_ertm,
                &mut response_options,
            )?;
            let keep_configurable = parsed.result == config_result::UNACCEPTABLE_PARAMETERS
                || parsed.result == config_result::UNKNOWN_OPTIONS;
            let _ = self.send_configure_response_with_options(
                index,
                conn_index,
                identifier,
                parsed.result,
                response_flags,
                response_options,
            )?;
            if keep_configurable {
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

        let initial_configuration = state == ChannelState::Config && !reconfiguring;

        if requested_mode != local_mode {
            if self.channels[index]
                .as_ref()
                .is_some_and(|channel| channel.mode_conflict_rejected)
            {
                // §5.4 state-1 part two: a second Configure Request that still
                // does not propose the local desired mode disconnects the
                // channel.
                debug!(
                    "l2cap",
                    "mode conflict persisted",
                    text("disconnecting channel")
                );
                self.disconnect_for_configuration_conflict(index, conn_index, now, effects);
                return Ok(());
            }

            let accepted = accept_modes.contains(requested_mode);
            let peer_higher = requested_mode.precedence() > local_mode.precedence();

            if peer_higher && accepted {
                // §5.4 state-1 part one: the peer proposes a higher-precedence
                // mode. Accept it, move the local preference to the same mode,
                // and re-issue our Configure Request in that mode so both
                // directions agree.
                if state == ChannelState::Open {
                    self.enter_reconfiguration(index, requested_mtu, now, effects);
                }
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
                // Our own lower-precedence Configure Request is still
                // outstanding: its eventual response is superseded by the new
                // mode and a replacement is sent when it arrives.
                let supersede_outstanding = own_config_pending && local_mode.is_segmented();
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
                    channel.mode_conflict_rejected = false;
                    channel.local_cfg_sent = false;
                    channel.local_cfg_rsp_received = false;
                    channel.local_cfg_retried = true;
                    channel.local_cfg_superseded |= supersede_outstanding;
                    channel.remote_mtu = Some(requested_mtu);
                    channel.remote_mode = Some(requested_mode);
                    channel.remote_segmented = requested_segmented;
                    channel.remote_ertm = requested_ertm;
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

                debug!("l2cap", "mode switch", |line| {
                    line.text(match requested_mode {
                        L2capMode::Basic => "following peer into basic",
                        L2capMode::EnhancedRetransmission => "following peer into ertm",
                        L2capMode::Streaming => "following peer into streaming",
                    });
                });
                if signaling_free {
                    // Queue the replacement request first so it reaches the
                    // peer while it is still configuring, without ever
                    // withholding the response (§7.1).
                    self.send_configure_request(index, conn_index, now, effects)?;
                }
                self.send_configure_accept(index, conn_index, identifier, response_flags)?;
                if let Some(channel) = self.channels[index].as_mut() {
                    channel.remote_cfg_rsp_sent = true;
                }
                if signaling_free {
                    self.try_open(index, effects);
                }
                return Ok(());
            }

            if !accepted && initial_configuration {
                // §5.4 state 2: the channel requires its local mode and the
                // peer proposes a different one in the initial configuration.
                // Refuse it and disconnect the channel.
                self.send_mode_conflict_response(index, conn_index, identifier, response_flags)?;
                self.disconnect_for_configuration_conflict(index, conn_index, now, effects);
                return Ok(());
            }

            // §5.4 state-1 part two (or an unacceptable reconfiguration option
            // on an OPEN channel per Table 6.7): reject by proposing this
            // device's desired mode instead of echoing the peer's option, and
            // stay in the current state.
            debug!(
                "l2cap",
                "mode not acceptable",
                text("keeping local preference; peer may retry")
            );
            self.send_mode_conflict_response(index, conn_index, identifier, response_flags)?;
            if !peer_higher && let Some(channel) = self.channels[index].as_mut() {
                channel.mode_conflict_rejected = true;
            }
            return Ok(());
        }

        let remote_segmented = requested_segmented;
        let remote_ertm = requested_ertm;
        // Vol 3 Part A §6.1.5 Table 6.7: an acceptable Configure Request on an
        // OPEN channel starts a reconfiguration even when the mode does not
        // change. MTU and mode changes are applied by the same two-phase
        // configuration as the initial exchange.
        let reconfiguring = state == ChannelState::Open;
        if reconfiguring {
            self.enter_reconfiguration(index, requested_mtu, now, effects);
        }
        if let Some(channel) = self.channels[index].as_mut() {
            channel.mode_conflict_rejected = false;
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
            channel.remote_mtu = Some(requested_mtu);
            channel.remote_mode = Some(requested_mode);
            channel.remote_segmented = remote_segmented;
            channel.remote_ertm = remote_ertm;
            channel.remote_cfg_received = true;
        }
        self.send_configure_accept(index, conn_index, identifier, response_flags)?;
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

    /// Sends a negative Configure Response proposing the local mode.
    fn send_mode_conflict_response(
        &mut self,
        index: usize,
        conn_index: usize,
        identifier: u8,
        response_flags: u16,
    ) -> Result<(), Error> {
        let (remote_cid, local_mode, local_segmented, local_ertm) = {
            let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
            (
                channel.remote_cid.ok_or(Error::UnexpectedEvent)?,
                channel.mode,
                channel.params.segmented,
                channel.params.ertm,
            )
        };
        let mut echo = Vec::<u8, 11>::new();
        echo.extend_from_slice(&signal::encode_mode_option(
            local_mode,
            &local_segmented,
            &local_ertm,
        ))
        .map_err(|_| Error::BufferTooSmall)?;
        let response = configure_response_data(
            remote_cid,
            config_result::UNACCEPTABLE_PARAMETERS,
            response_flags,
            &echo,
        )?;
        self.send_response(conn_index, identifier, code::CONFIGURE_RESPONSE, &response)
    }

    /// Tears down a channel after a §5.4 mode conflict.
    pub(in crate::l2cap::state) fn disconnect_for_configuration_conflict(
        &mut self,
        index: usize,
        conn_index: usize,
        now: Instant,
        effects: &mut Effects,
    ) {
        let Some((local_cid, state)) = self.channels[index]
            .as_ref()
            .map(|channel| (channel.local_cid, channel.state))
        else {
            return;
        };
        if state == ChannelState::WaitDisconnect {
            return;
        }
        if let Some(channel) = self.channels[index].as_mut() {
            channel.close_reason = Some(Status::INVALID_HCI_COMMAND_PARAMETERS);
            channel.pending_reconfig = None;
        }
        match self.disconnect(ChannelId::from_raw(local_cid), now) {
            Ok(disconnect_effects) => merge_effects(effects, disconnect_effects),
            Err(_) => {
                self.remove_channel(index, Status::INVALID_HCI_COMMAND_PARAMETERS, effects);
                merge_effects(effects, self.start_next_configuration(conn_index, now));
            }
        }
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
        requested_mode: L2capMode,
        requested_mtu: u16,
        parsed: &mut signal::ConfigOptions,
    ) -> bool {
        let Some(channel) = self.channels[index].as_ref() else {
            return false;
        };
        if channel.state != ChannelState::Open || !channel.mode.is_segmented() {
            return false;
        }
        if requested_mode != channel.mode {
            return false;
        }
        let mut forbidden = false;
        // §5.1: a segmented channel's MTU may not be reconfigured to a smaller
        // size. Compare the effective request value (an absent option retains
        // the previously agreed value, §4.4) with the peer receive MTU already
        // in force.
        if let Some(current) = channel.remote_mtu
            && requested_mtu < current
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

        // Table 6.8: a Configure Response in WAIT_DISCONNECT is ignored. Release
        // the superseded Configure transaction so a deferred Disconnection
        // Request can be sent.
        if self.channels[index]
            .as_ref()
            .is_some_and(|channel| channel.state == ChannelState::WaitDisconnect)
        {
            self.connections[conn_index]
                .as_mut()
                .ok_or(Error::NotFound)?
                .pending = None;
            if let Some(channel) = self.channels[index].as_mut() {
                channel.local_cfg_superseded = false;
                channel.local_cfg_rsp_options.clear();
                channel.local_cfg_rsp_result = config_result::SUCCESS;
            }
            merge_effects(effects, self.start_next_configuration(conn_index, now));
            return Ok(());
        }

        // A Configure Request from the peer may have switched this channel's
        // mode while our own Configure Request was still outstanding. Its
        // response describes the superseded mode, so ignore the result and
        // finish the renegotiation with a replacement request in the new mode.
        if self.channels[index]
            .as_ref()
            .is_some_and(|channel| channel.local_cfg_superseded)
        {
            self.connections[conn_index]
                .as_mut()
                .ok_or(Error::NotFound)?
                .pending = None;
            let reissue = self.channels[index]
                .as_ref()
                .is_some_and(|channel| !channel.local_cfg_sent);
            if let Some(channel) = self.channels[index].as_mut() {
                channel.local_cfg_superseded = false;
                // This response described a superseded transaction; drop any
                // partial response options collected for it.
                channel.local_cfg_rsp_options.clear();
                channel.local_cfg_rsp_result = config_result::SUCCESS;
            }
            if reissue {
                self.send_configure_request(index, conn_index, now, effects)?;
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
        if fragment_options.result == config_result::REJECTED {
            // A non-negotiable option this stack cannot honour (Extended Flow
            // Specification) is a fatal rejection, never a positive response.
            self.reject_malformed_configure_response(conn_index, index, source_cid, now, effects);
            return Ok(());
        }

        // §4.5 Table 4.8 / §7.1.3: a Pending result is not final. The Lockstep
        // process answers Pending while the peer's Controller arbitrates QoS and
        // sends the final response later, so the request stays outstanding and
        // its deadline switches from RTX to ERTX (§6.2.2). No channel state
        // advances until the final response for the same identifier arrives.
        if result == config_result::PENDING {
            let duplicate = self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.pending)
                .is_some_and(|pending| pending.pending_response_received);
            if duplicate {
                // §4: a duplicate Pending response is silently discarded. It
                // must not restart ERTX or re-apply its option adjustments.
                return Ok(());
            }
            if let Some(pending) = self.connections[conn_index]
                .as_mut()
                .and_then(|conn| conn.pending.as_mut())
            {
                pending.pending_response_received = true;
            }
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

        // §5.4 state-1 part two: receiving a negative Configure Response after
        // rejecting the peer's lower-precedence mode disconnects the channel.
        // A negative response that proposes a mode of lower precedence than the
        // local mode is the same conflict.
        if result != config_result::SUCCESS {
            let conflict_rejected = self.channels[index]
                .as_ref()
                .is_some_and(|channel| channel.mode_conflict_rejected);
            let lower_proposal = self.channels[index].as_ref().is_some_and(|channel| {
                options.mode.is_some_and(|mode| {
                    mode != channel.mode && mode.precedence() < channel.mode.precedence()
                })
            });
            if conflict_rejected || lower_proposal {
                debug!(
                    "l2cap",
                    "configuration rejected in mode conflict",
                    text("disconnecting channel")
                );
                self.disconnect_for_configuration_conflict(index, conn_index, now, effects);
                return Ok(());
            }
        }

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
                // §6.2.1: the final response disables RTX. If the peer's own
                // Configure Request is still outstanding, only the overall
                // §7.1.4 configuration bound remains; `try_open` clears it once
                // the channel opens.
                channel.deadline = channel
                    .config_start
                    .map(|start| start.wrapping_add(MAX_CONFIGURATION));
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

        // §4.5: a positive/Pending response may adjust the non-negotiated
        // Flush Timeout the requester proposed. The option belongs to Basic and
        // Streaming mode; ERTM recovers lost PDUs through its own ARQ.
        if let Some(flush_timeout) = options.flush_timeout
            && !channel.mode.is_ertm()
            && channel.params.flush_timeout != Some(flush_timeout)
        {
            channel.params.flush_timeout = Some(flush_timeout);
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
            && (mode == params.mode
                || (channel.accept_modes.contains(mode)
                    && mode.precedence() > params.mode.precedence()))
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
        // Pick an accepted mode with higher §5.4 precedence than the rejected
        // one, preferring Basic (the mandatory fallback), then ERTM, then
        // Streaming. A lower-precedence fallback would violate state 1.
        let current = channel.mode;
        let accept_modes = channel.accept_modes;
        let higher = |mode: L2capMode| {
            mode.precedence() > current.precedence() && accept_modes.contains(mode)
        };
        let other = if higher(L2capMode::Basic) {
            L2capMode::Basic
        } else if higher(L2capMode::EnhancedRetransmission) {
            L2capMode::EnhancedRetransmission
        } else if higher(L2capMode::Streaming) {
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
