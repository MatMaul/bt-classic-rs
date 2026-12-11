//! Signaling-channel ingress: command dispatch and the connection,
//! configuration, disconnection, and information handlers.

use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    pub(super) fn process_signaling(
        &mut self,
        conn_index: usize,
        pdu: &[u8],
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        // Retained commands must be answered before this frame so the peer's
        // command order is preserved. Queue the frame behind them.
        if self.connections[conn_index]
            .as_ref()
            .is_some_and(|conn| !conn.deferred_signaling.is_empty())
        {
            self.retain_signaling(conn_index, pdu, effects);
            return Ok(());
        }

        let mut rest = pdu;
        while !rest.is_empty() {
            // A command can emit a response and, when it completes a connection
            // or a mode switch, one replacement request. Leave room for both so
            // a full queue never aborts the frame part-way through a command;
            // the untouched tail is retained and resumed instead (§4, §4.1).
            if !self.signaling_has_room(conn_index) {
                self.retain_signaling(conn_index, rest, effects);
                return Ok(());
            }

            let mut commands = CommandIter::new(rest);
            let Some(command) = commands.next() else {
                break;
            };
            let command = command?;
            rest = commands.remaining();
            // §4: signaling identifier 0x00 is invalid and shall never be used
            // in any command. A response carrying it cannot be correlated and
            // shall be silently discarded, so drop either kind before dispatch
            // and count the violation instead of echoing the identifier.
            if command.identifier == 0 {
                warn!(
                    "l2cap",
                    "invalid signaling identifier",
                    u8("code", command.code)
                );
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                continue;
            }

            // §4: a retransmitted request is answered with the response sent
            // the first time. A Connection Request is recognised from the
            // retained channel instead (its response depends on the channel
            // state), so only the other request codes use this cache.
            if !signal::is_response(command.code) {
                if command.code == code::CONNECTION_REQUEST {
                    if let Some(conn) = self.connections[conn_index].as_mut() {
                        conn.last_answered = None;
                    }
                } else {
                    if let Some(entry) = self.duplicate_response(conn_index, command) {
                        self.push_encoded_response(
                            conn_index,
                            &entry.response[..entry.response_len as usize],
                        )?;
                        continue;
                    }
                    if let Some(conn) = self.connections[conn_index].as_mut() {
                        conn.last_answered = LastAnswered::request(command);
                    }
                }
            }
            self.handle_command(conn_index, command, now, effects)?;
        }
        Ok(())
    }

    /// Returns the retained response when `command` retransmits the last
    /// request answered on this signaling channel.
    fn duplicate_response(&self, conn_index: usize, command: Command<'_>) -> Option<LastAnswered> {
        let connection = self.connections.get(conn_index)?.as_ref()?;
        let entry = connection.last_answered?;
        entry.matches(command).then_some(entry)
    }

    /// Queues an already-encoded response PDU.
    fn push_encoded_response(&mut self, conn_index: usize, pdu: &[u8]) -> Result<(), Error> {
        let conn = self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?;
        let mut data = Vec::new();
        data.extend_from_slice(pdu)
            .map_err(|_| Error::NoResources)?;
        conn.signal_tx
            .push_back(SignalPdu {
                data,
                channel: None,
            })
            .map_err(|_| Error::NoResources)
    }

    /// Whether the signaling queue can accept the PDUs one more command may
    /// emit.
    fn signaling_has_room(&self, conn_index: usize) -> bool {
        self.connections
            .get(conn_index)
            .and_then(|slot| slot.as_ref())
            .is_some_and(|conn| {
                conn.signal_tx.len() + SIGNALING_PDUS_PER_COMMAND <= MAX_SIGNALING_TX
            })
    }

    /// Retains commands that cannot be answered yet.
    ///
    /// They are processed as the ACL TX path frees signaling slots, so a legal
    /// C-frame is never abandoned part-way through. The buffer is bounded; a
    /// peer that floods C-frames faster than they can be transmitted eventually
    /// overruns it, which is reported as an RX overrun, not as a protocol error.
    fn retain_signaling(&mut self, conn_index: usize, rest: &[u8], effects: &mut Effects) {
        let Some(conn) = self.connections[conn_index].as_mut() else {
            return;
        };
        if conn.deferred_signaling.extend_from_slice(rest).is_err() {
            let handle = conn.handle;
            emit(
                effects,
                L2capEvent::RxOverrun {
                    handle,
                    cid: None,
                    owner: OwnerId::UNOWNED,
                },
            );
        }
    }

    /// Resumes retained inbound commands once the TX queue has room.
    ///
    /// Called from [`poll_tx`](Self::poll_tx), where a signaling slot becomes
    /// free. Effects are collected in `deferred_effects` for the host to
    /// deliver after the poll.
    pub(super) fn service_deferred(
        &mut self,
        conn_index: usize,
        now: Instant,
        effects: &mut Effects,
    ) {
        let mut buf = [0u8; MAX_DEFERRED_SIGNALING];
        let len = {
            let Some(conn) = self.connections[conn_index].as_mut() else {
                return;
            };
            if conn.deferred_signaling.is_empty() {
                return;
            }
            let len = conn.deferred_signaling.len();
            buf[..len].copy_from_slice(&conn.deferred_signaling);
            conn.deferred_signaling.clear();
            len
        };
        if self
            .process_signaling(conn_index, &buf[..len], now, effects)
            .is_err()
        {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
        }
    }

    /// Takes the effects produced while resuming retained commands from the TX
    /// path.
    pub(crate) fn take_deferred_effects(&mut self) -> Effects {
        core::mem::take(&mut self.deferred_effects)
    }

    pub(super) fn handle_command(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        match command.code {
            code::CONNECTION_REQUEST => {
                self.handle_connection_request(conn_index, command, now, effects)
            }
            code::CONNECTION_RESPONSE => {
                self.handle_connection_response(conn_index, command, now, effects)
            }
            code::CONFIGURE_REQUEST => {
                self.handle_configure_request(conn_index, command, now, effects)
            }
            code::CONFIGURE_RESPONSE => {
                self.handle_configure_response(conn_index, command, now, effects)
            }
            code::DISCONNECTION_REQUEST => {
                self.handle_disconnection_request(conn_index, command, now, effects)
            }
            code::DISCONNECTION_RESPONSE => {
                self.handle_disconnection_response(conn_index, command, now, effects)
            }
            code::ECHO_REQUEST => {
                self.send_response(
                    conn_index,
                    command.identifier,
                    code::ECHO_RESPONSE,
                    command.data,
                )?;
                Ok(())
            }
            code::INFORMATION_REQUEST => self.handle_information_request(conn_index, command),
            code::INFORMATION_RESPONSE => {
                self.handle_information_response(conn_index, command, now, effects)
            }
            code::COMMAND_REJECT => {
                self.handle_command_reject(conn_index, command, now, effects);
                Ok(())
            }
            // Table 4.2 response codes that did not match an arm above are
            // uncorrelated (or superfluous) responses. §4.1 forbids answering
            // a response with a Command Reject, so discard them.
            _ if signal::is_response(command.code) => Ok(()),
            _ => {
                let reject = signal::reject_reason::NOT_UNDERSTOOD.to_le_bytes();
                self.send_response(
                    conn_index,
                    command.identifier,
                    code::COMMAND_REJECT,
                    &reject,
                )?;
                Ok(())
            }
        }
    }

    pub(super) fn handle_connection_request(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        if command.data.len() != 4 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }
        let mut data = Reader::new(command.data);
        let psm = data.le_u16()?;
        let source_cid = data.le_u16()?;
        let (handle, security) = {
            let connection = self.connections[conn_index]
                .as_ref()
                .ok_or(Error::NotFound)?;
            (connection.handle, connection.security)
        };
        let policy = self.psm_policy(psm);

        // A retransmitted Connection Request uses the identifier of the original
        // request. Repeat the response that matches the retained channel so a
        // lost signaling PDU does not strand the peer until its ERTX expires.
        if let Some(index) = self.channels.iter().position(|slot| {
            slot.as_ref().is_some_and(|channel| {
                channel.handle == handle
                    && channel.remote_cid == Some(source_cid)
                    && channel.psm == psm
                    && channel.connect_request_id == Some(command.identifier)
            })
        }) {
            let (state, security_pending, local_cid) = {
                let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
                (channel.state, channel.security_pending, channel.local_cid)
            };
            // The final response was already sent for these states; repeat it.
            if matches!(
                state,
                ChannelState::Config | ChannelState::Open | ChannelState::WaitDisconnect
            ) {
                let response =
                    response_data(local_cid, source_cid, ConnectionResult::Success.as_raw(), 0);
                self.send_response(
                    conn_index,
                    command.identifier,
                    code::CONNECTION_RESPONSE,
                    &response,
                )?;
                return Ok(());
            }
            if security_pending
                && self.resolve_pending_security_request(index, conn_index, now, effects)?
            {
                return Ok(());
            }
            let response = response_data(0, source_cid, ConnectionResult::Pending.as_raw(), 0);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;
            return Ok(());
        }

        let reject = if !Self::valid_psm(psm) || policy.is_none() {
            Some(ConnectionResult::PsmNotSupported)
        } else if ChannelId::new(source_cid).is_none() {
            Some(ConnectionResult::InvalidSourceCid)
        } else if self
            .channels
            .iter()
            .flatten()
            .any(|channel| channel.handle == handle && channel.remote_cid == Some(source_cid))
        {
            Some(ConnectionResult::SourceCidAlreadyAllocated)
        } else if !self.has_free_channel_slot() {
            Some(ConnectionResult::NoResourcesAvailable)
        } else {
            None
        };

        if let Some(result) = reject {
            warn!("l2cap", "connection rejected", |line| {
                line.u16("psm", psm);
                line.text(match result {
                    ConnectionResult::PsmNotSupported => "psm not registered",
                    ConnectionResult::InvalidSourceCid => "invalid source cid",
                    ConnectionResult::SourceCidAlreadyAllocated => "source cid in use",
                    ConnectionResult::NoResourcesAvailable => "no channel slot",
                    _ => "rejected",
                });
            });
            let response = response_data(0, source_cid, result.as_raw(), 0);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;
            return Ok(());
        }

        let policy = policy.ok_or(Error::InvalidParameter)?;
        let owner = self.psm_owner(psm);
        let security_satisfied = policy.security.is_satisfied_by(security);
        // Authorization is an application policy the stack cannot evaluate. An
        // otherwise automatic policy holds the request for the application
        // instead of auto-accepting it.
        let authorization_pending = policy.auto_accept && policy.security.authorization;

        let Some(channel_index) = self.free_channel_slot() else {
            let response = response_data(
                0,
                source_cid,
                ConnectionResult::NoResourcesAvailable.as_raw(),
                0,
            );
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;
            return Ok(());
        };
        let Some(local_cid) = self.allocate_cid() else {
            let response = response_data(
                0,
                source_cid,
                ConnectionResult::NoResourcesAvailable.as_raw(),
                0,
            );
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;
            return Ok(());
        };
        let local_mtu = self.clamp_mtu(policy.mtu);
        let params = L2capChannelParams::from_policy(policy, local_mtu);
        // A request held for link security has no local deadline: the peer's
        // ERTX timer (at least 60 s) governs it, Pending responses are repeated
        // for retransmissions, and the ACL disconnect releases the channel.
        let deadline = security_satisfied.then(|| now.wrapping_add(self.rtx));

        let mut channel = Channel::new(
            handle,
            local_cid,
            Some(source_cid),
            psm,
            owner,
            ChannelDirection::Inbound,
            ChannelState::WaitConnect,
            params,
            policy.accept_modes,
            deadline,
        );
        channel.connect_request_id = Some(command.identifier);
        channel.security_pending = !security_satisfied;
        self.channels[channel_index] = Some(channel);

        if !security_satisfied {
            info!(
                "l2cap",
                "connection pending on security",
                u16("handle", handle.raw()),
                u16("psm", psm)
            );
            // Vol 3 Part C §5.2.2.2: the Pending response stops the peer's RTX
            // timer and starts its ERTX timer before any user prompt.
            let response = response_data(0, source_cid, ConnectionResult::Pending.as_raw(), 0);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;
            emit(
                effects,
                L2capEvent::SecurityRequired {
                    handle,
                    psm,
                    requirements: policy.security,
                    owner,
                },
            );
            return Ok(());
        }

        // Security is satisfied but the application must authorize the service.
        // The request stays pending until `accept`/`reject` answers it.
        if authorization_pending {
            let response = response_data(0, source_cid, ConnectionResult::Pending.as_raw(), 0);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;
            if let Some(channel) = self.channels[channel_index].as_mut() {
                // §6.2.2: the Pending response replaces RTX with ERTX, giving
                // the application up to 300 s to authorize the service.
                channel.deadline = Some(now.wrapping_add(self.ertx));
            }
            emit(
                effects,
                L2capEvent::ChannelRequest {
                    handle,
                    cid: ChannelId::from_raw(local_cid),
                    psm,
                    owner,
                },
            );
            return Ok(());
        }

        debug!("l2cap", "connection request", |line| {
            line.u16("psm", psm);
            line.text(if policy.auto_accept {
                "auto-accepted"
            } else {
                "forwarded to application"
            });
        });

        if policy.auto_accept {
            let response =
                response_data(local_cid, source_cid, ConnectionResult::Success.as_raw(), 0);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;

            if let Some(channel) = self.channels[channel_index].as_mut() {
                channel.state = ChannelState::Config;
                channel.start_configuration(now, self.rtx);
            }
            merge_effects(effects, self.start_next_configuration(conn_index, now));
        } else {
            emit(
                effects,
                L2capEvent::ChannelRequest {
                    handle,
                    cid: ChannelId::from_raw(local_cid),
                    psm,
                    owner,
                },
            );
        }

        Ok(())
    }

    pub(super) fn handle_connection_response(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        // §4.3: the payload is exactly the two CIDs, the result, and the
        // optional status. §4 calls a Data Length other than the one the packet
        // type defines invalid behavior, so trailing octets are a malformed
        // packet rather than padding to ignore.
        if command.data.len() != 8 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }

        let mut data = Reader::new(command.data);
        let destination_cid = data.le_u16()?;
        let source_cid = data.le_u16()?;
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
        let PendingKind::Connect(index) = pending.kind else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        };

        if result == ConnectionResult::Pending.as_raw() {
            if let Some(channel) = self.channels[index].as_mut() {
                // §6.2.2: a Pending response stops RTX and starts ERTX.
                channel.deadline = Some(now.wrapping_add(self.ertx));
            }
            return Ok(());
        }

        self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?
            .pending = None;

        if result != ConnectionResult::Success.as_raw() {
            warn!(
                "l2cap",
                "outbound connection refused",
                u16(
                    "cid",
                    self.channels[index].as_ref().map_or(0, |c| c.local_cid),
                )
            );
            let reason = ConnectionResult::from_raw(result)
                .map(ConnectionResult::status)
                .unwrap_or(Status::UNSPECIFIED_ERROR);
            self.remove_channel(index, reason, effects);
            merge_effects(effects, self.start_next_configuration(conn_index, now));
            return Ok(());
        }

        let handle = self.connections[conn_index]
            .as_ref()
            .ok_or(Error::NotFound)?
            .handle;
        // §4.3: a successful result only establishes the channel if the DCID is
        // in the dynamic range and is not already allocated by the peer. The
        // peer's allocation is visible here as the remote CID of the other
        // channels on the same link; accepting a duplicate would make both
        // outbound endpoints share one mapping. Local and remote CID spaces are
        // independent, so a DCID that happens to equal a local CID is valid.
        let destination_cid_in_use = self.channels.iter().enumerate().any(|(other, slot)| {
            other != index
                && slot.as_ref().is_some_and(|other| {
                    other.handle == handle && other.remote_cid == Some(destination_cid)
                })
        });

        let Some(channel) = self.channels[index].as_mut() else {
            return Ok(());
        };
        if source_cid != channel.local_cid
            || ChannelId::new(destination_cid).is_none()
            || destination_cid_in_use
        {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
            merge_effects(effects, self.start_next_configuration(conn_index, now));
            return Ok(());
        }

        channel.remote_cid = Some(destination_cid);
        channel.state = ChannelState::Config;
        channel.local_cfg_sent = false;
        channel.local_cfg_rsp_received = false;
        channel.local_cfg_retried = false;
        channel.local_cfg_superseded = false;
        channel.deferred_config_response = None;
        channel.remote_cfg_received = false;
        channel.remote_cfg_rsp_sent = false;
        channel.start_configuration(now, self.rtx);

        merge_effects(effects, self.start_next_configuration(conn_index, now));
        Ok(())
    }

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
        // join buffer is bounded by the signaling PDU limit; a configuration
        // that does not fit is rejected without ever advancing the channel.
        let fits = self.channels[index].as_mut().is_some_and(|channel| {
            channel.remote_cfg_options.len() + fragment.len() <= signal::MAX_PDU
                && channel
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

        // A Configure Request that selects Enhanced Retransmission mode, or
        // carries the FCS option, is itself evidence that the peer supports
        // them. Cache that so the reverse Configure Request can be offered
        // without a separate query (§5.4, §5.5).
        if parsed.mode == Some(L2capMode::EnhancedRetransmission) {
            let mut inferred = extended_features::ENHANCED_RETRANSMISSION;
            if parsed.fcs.is_some() {
                inferred |= extended_features::FCS;
            }
            if let Some(conn) = self.connections[conn_index].as_mut() {
                conn.peer_features = Some(conn.peer_features.unwrap_or(0) | inferred);
            }
        }

        // Vol 3 Part A §5.4: after the channel has reached OPEN, a subsequent
        // reconfiguration may change only the Retransmission and Monitor
        // timeout fields of the Retransmission and Flow Control option. Every
        // other ERTM parameter is fixed, so a request that changes one is
        // refused through the normal negative response; the channel stays OPEN
        // with its negotiated values.
        if self.post_open_reconfiguration_forbidden(index, &parsed) {
            debug!(
                "l2cap",
                "configuration rejected",
                text("forbidden post-OPEN ERTM parameter change")
            );
            parsed.result = config_result::UNACCEPTABLE_PARAMETERS;
            // Make the negative response propose the local ERTM option (§7.1.4
            // rule 2) instead of echoing the rejected values.
            parsed.rfc_rejected = true;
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
            let (local_mtu, local_mode, local_ertm) = {
                let Some(channel) = self.channels[index].as_ref() else {
                    return Ok(());
                };
                (channel.local_mtu, channel.mode, channel.params.ertm)
            };
            // §7.1.4 rule 2: the rejected parameters must carry values that
            // are acceptable to this device, so propose the local MTU/mode
            // instead of echoing the peer's rejected options.
            let mut response_options = Vec::<u8, MAX_PDU>::new();
            signal::append_negative_response_options(
                &parsed,
                local_mtu,
                local_mode,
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
            let supersede_outstanding = own_config_pending && local_mode.is_ertm();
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
                let mut dropped_ertm = None;
                let mut tx_released = false;
                if let Some(channel) = self.channels[index].as_mut() {
                    let mut params = channel.params;
                    params.mode = requested_mode;
                    if requested_mode.is_ertm() {
                        // The flush timeout option belongs to Basic mode.
                        params.flush_timeout = None;
                    } else if let Some(ertm) = channel.ertm.take() {
                        // Leaving ERTM: its sequence state does not carry over
                        // into Basic mode. Release an SDU that can no longer be
                        // acknowledged so the owner can resend it.
                        if ertm.tx_active() {
                            channel.tx_buf.clear();
                            tx_released = true;
                        }
                        dropped_ertm = Some(ertm.counters());
                    }
                    channel.set_params(params);
                    channel.local_cfg_sent = false;
                    channel.local_cfg_rsp_received = false;
                    channel.local_cfg_retried = true;
                    channel.local_cfg_superseded |= supersede_outstanding;
                    channel.remote_mtu = Some(parsed.mtu.unwrap_or(DEFAULT_MTU));
                    channel.remote_mode = Some(requested_mode);
                    channel.remote_ertm = if requested_mode.is_ertm() {
                        parsed.ertm
                    } else {
                        None
                    };
                    channel.remote_cfg_received = true;
                    channel.remote_cfg_rsp_sent = false;
                    channel.set_configuration_deadline(now, self.rtx);
                }
                if let Some(counters) = dropped_ertm {
                    self.removed_ertm.accumulate(counters);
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
                    line.text(if requested_mode.is_ertm() {
                        "following peer into ertm"
                    } else {
                        "following peer into basic"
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
                } else if supersede_outstanding || !requested_mode.is_ertm() {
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
            let _ =
                echo.extend_from_slice(&signal::encode_mode_option(local_mode, &local_params.ertm));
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
                if let Some(ertm) = channel.ertm.as_mut() {
                    let params = channel.params.ertm;
                    ertm.set_effective_timeouts(&params);
                }
            }
            channel.remote_mtu = Some(parsed.mtu.unwrap_or(DEFAULT_MTU));
            channel.remote_mode = Some(requested_mode);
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
    /// parameter that Vol 3 Part A §5.4 forbids changing after OPEN.
    ///
    /// Only the Retransmission and Monitor timeouts may differ in a subsequent
    /// reconfiguration. A mode change is not handled here: it follows the §5.4
    /// state-1 precedence rules before reaching this check.
    fn post_open_reconfiguration_forbidden(
        &self,
        index: usize,
        parsed: &signal::ConfigOptions,
    ) -> bool {
        let Some(channel) = self.channels[index].as_ref() else {
            return false;
        };
        if channel.state != ChannelState::Open || !channel.mode.is_ertm() {
            return false;
        }
        if parsed.mode != Some(L2capMode::EnhancedRetransmission) {
            return false;
        }
        let (Some(requested), Some(previous)) = (parsed.ertm, channel.remote_ertm) else {
            return false;
        };
        // FCS is agreed channel-wide (`local || remote`), so compare against the
        // setting in force rather than the peer's previous request alone.
        requested.tx_window != previous.tx_window
            || requested.max_transmit != previous.max_transmit
            || requested.mps != previous.mps
            || requested.fcs != channel.params.ertm.fcs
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

        // §4.5 Table 4.8 / §7.1.3: a Pending result is not final. The Lockstep
        // process answers Pending while the peer's Controller arbitrates QoS and
        // sends the final response later, so the request stays outstanding and
        // its deadline switches from RTX to ERTX (§6.2.2). No channel state
        // advances until the final response for the same identifier arrives.
        if result == config_result::PENDING {
            if let Ok(options) = signal::parse_config_options(&command.data[6..]) {
                // A Pending response carries the same wildcard return values and
                // adjustments as a positive one (§4.5).
                self.apply_configure_response_options(index, &options);
            }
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
            let fragment = &command.data[6..];
            let fits = self.channels[index].as_mut().is_some_and(|channel| {
                channel.local_cfg_rsp_options.len() + fragment.len() <= signal::MAX_PDU
                    && channel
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
        // is bounded like the request direction; an oversized response closes
        // the channel instead of opening it.
        let fragment = &command.data[6..];
        let fits = self.channels[index].as_mut().is_some_and(|channel| {
            channel.local_cfg_rsp_options.len() + fragment.len() <= signal::MAX_PDU
                && channel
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
            let options = signal::parse_config_options(&channel.local_cfg_rsp_options).ok();
            (result, options)
        };
        if let Some(channel) = self.channels[index].as_mut() {
            channel.local_cfg_rsp_options.clear();
            channel.local_cfg_rsp_result = config_result::SUCCESS;
        }

        // A positive Configure Response may adjust the parameters we proposed.
        // The MTU option is the actual receive MTU for traffic into this
        // device; the RFC/FCS options describe the peer's receive-side
        // agreement and bound what this side may send.
        if result == config_result::SUCCESS
            && let Some(options) = options.as_ref()
        {
            self.apply_configure_response_options(index, options);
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
            let proposed_change = options.as_ref().is_some_and(|options| {
                self.apply_negative_configure_response_options(index, options)
            });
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

    fn apply_configure_response_options(&mut self, index: usize, options: &signal::ConfigOptions) {
        let Some(channel) = self.channels[index].as_mut() else {
            return;
        };

        if let Some(mtu) = options.mtu {
            let agreed = channel.local_mtu.min(mtu);
            channel.local_mtu = agreed;
            channel.params.mtu = agreed;
        }

        if !channel.mode.is_ertm() {
            return;
        }

        // FCS is channel-wide: either side requesting it enables it in both
        // directions. Fold the response into the local parameters only; the
        // peer's own request stays untouched in `remote_ertm`, which must keep
        // reporting what the peer asked for. `ErtmChannel::new` unions the two
        // sides when it builds the effective state. The response's TxWindow/MPS
        // describe the responder's outgoing flow (our receive direction), so
        // they do not replace the peer-receive parameters learned from its own
        // Configure Request.
        if let Some(response) = options.ertm {
            channel.params.ertm.fcs |= response.fcs;
        }
        if let Some(fcs) = options.fcs {
            channel.params.ertm.fcs |= fcs;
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
            let agreed = channel.local_mtu.min(mtu);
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
            if mode.is_ertm() {
                if let Some(ertm) = options.ertm {
                    if ertm_request_differs(&params.ertm, &ertm) {
                        changed = true;
                    }
                    params.ertm = ertm;
                }
                // The flush timeout option is only valid in Basic mode.
                if params.flush_timeout.take().is_some() {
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
            && params.mode.is_ertm()
            && params.ertm.fcs != fcs
        {
            params.ertm.fcs = fcs;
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
        let other = match channel.mode {
            L2capMode::Basic => L2capMode::EnhancedRetransmission,
            L2capMode::EnhancedRetransmission => L2capMode::Basic,
        };
        if !channel.params.accept_modes.contains(other)
            || channel.remote_mode.is_some_and(|mode| mode != other)
        {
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

    pub(super) fn handle_disconnection_request(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        if command.data.len() != 4 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }
        let mut data = Reader::new(command.data);
        let destination_cid = data.le_u16()?;
        let source_cid = data.le_u16()?;
        let handle = self.connections[conn_index]
            .as_ref()
            .ok_or(Error::NotFound)?
            .handle;

        let Some(index) = self.channel_index(destination_cid) else {
            return self.send_invalid_cid_reject(
                conn_index,
                command.identifier,
                destination_cid,
                source_cid,
            );
        };
        let Some(channel) = self.channels[index].as_ref() else {
            return Ok(());
        };
        if channel.handle != handle {
            return self.send_invalid_cid_reject(
                conn_index,
                command.identifier,
                destination_cid,
                source_cid,
            );
        }
        // §4.6: the SCID must name the same channel the DCID resolved to. A
        // DCID match with a wrong SCID is a stray or injected request, so it is
        // silently discarded instead of tearing down the matched channel.
        if channel.remote_cid != Some(source_cid) {
            debug!(
                "l2cap",
                "disconnection request SCID mismatch",
                u16("dcid", destination_cid),
                u16("scid", source_cid)
            );
            return Ok(());
        }
        let local_cid = channel.local_cid;

        let response = disconnection_data(local_cid, source_cid);
        self.send_response(
            conn_index,
            command.identifier,
            code::DISCONNECTION_RESPONSE,
            &response,
        )?;
        self.remove_channel(index, Status::SUCCESS, effects);
        merge_effects(effects, self.start_next_configuration(conn_index, now));
        Ok(())
    }

    pub(super) fn handle_disconnection_response(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        if command.data.len() != 4 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }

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
        let PendingKind::Disconnect(index) = pending.kind else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        };

        let mut data = Reader::new(command.data);
        let destination_cid = data.le_u16()?;
        let source_cid = data.le_u16()?;

        // §4.7: the response repeats the request's CIDs relative to this device,
        // so the DCID names the peer endpoint and the SCID the local one. A
        // mismatch must not complete the transaction or close the channel, and
        // the pending Disconnect (with its deadline) is left untouched.
        let matches = self
            .channels
            .get(index)
            .and_then(|slot| slot.as_ref())
            .is_some_and(|channel| {
                channel.remote_cid == Some(destination_cid) && channel.local_cid == source_cid
            });
        if !matches {
            debug!(
                "l2cap",
                "disconnection response CID mismatch",
                u16("dcid", destination_cid),
                u16("scid", source_cid)
            );
            return Ok(());
        }

        self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?
            .pending = None;
        self.remove_channel(index, Status::SUCCESS, effects);
        merge_effects(effects, self.start_next_configuration(conn_index, now));
        Ok(())
    }

    pub(super) fn handle_information_request(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
    ) -> Result<(), Error> {
        if command.data.len() != 2 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }
        let info_type_value = Reader::new(command.data).le_u16()?;

        let mut response = Vec::<u8, 12>::new();
        let _ = response.extend_from_slice(&info_type_value.to_le_bytes());
        match info_type_value {
            info_type::EXTENDED_FEATURES => {
                let _ = response.extend_from_slice(&info_result::SUCCESS.to_le_bytes());
                let _ = response.extend_from_slice(&extended_features::SUPPORTED.to_le_bytes());
            }
            info_type::FIXED_CHANNELS_SUPPORTED => {
                let _ = response.extend_from_slice(&info_result::SUCCESS.to_le_bytes());
                // Fixed Channels Supported is a 64-bit mask indexed by CID:
                // bit 0 is the null identifier and must be clear; bit 1 is the
                // mandatory L2CAP signaling channel.
                let _ = response.extend_from_slice(&(1u64 << 1).to_le_bytes());
            }
            _ => {
                let _ = response.extend_from_slice(&info_result::NOT_SUPPORTED.to_le_bytes());
            }
        }

        self.send_response(
            conn_index,
            command.identifier,
            code::INFORMATION_RESPONSE,
            &response,
        )
    }

    /// Completes an outbound Extended Feature Mask query.
    ///
    /// The peer's mask is cached on the connection so ERTM/FCS can be offered
    /// only when advertised (§5.4, §5.5). A result that is not a successful
    /// Extended Features answer (a rejection, an unimplemented type, or a
    /// malformed body) is recorded as an empty mask so configuration falls back
    /// to Basic instead of waiting.
    pub(super) fn handle_information_response(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        let Some(pending) = self.connections[conn_index]
            .as_ref()
            .and_then(|conn| conn.pending)
        else {
            // An uncorrelated response is discarded, never rejected (§4.1).
            return Ok(());
        };
        let PendingKind::Information(_) = pending.kind else {
            return Ok(());
        };
        if pending.identifier != command.identifier {
            return Ok(());
        }

        let features = parse_extended_features(command.data).unwrap_or(0);
        if let Some(conn) = self.connections[conn_index].as_mut() {
            conn.pending = None;
            conn.peer_features = Some(features);
        }
        debug!(
            "l2cap",
            "peer extended features",
            u16(
                "handle",
                self.connections[conn_index]
                    .as_ref()
                    .map_or(0, |conn| conn.handle.raw())
            ),
            u32("features", features)
        );
        merge_effects(effects, self.start_next_configuration(conn_index, now));
        Ok(())
    }

    pub(super) fn handle_command_reject(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) {
        // §4.1: the Reason field is exactly two octets and Reason Data is
        // optional per reason, so a shorter payload is malformed. A Command
        // Reject must not be answered with another one, so count the violation
        // and discard it.
        if command.data.len() < 2 {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return;
        }
        let Some(pending) = self.connections[conn_index]
            .as_ref()
            .and_then(|conn| conn.pending)
        else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return;
        };
        if pending.identifier != command.identifier {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return;
        }

        if let PendingKind::Information(_) = pending.kind {
            // The peer rejected the feature query. Treat it as advertising no
            // features so the waiting channel falls back to Basic mode instead
            // of being closed.
            if let Some(conn) = self.connections[conn_index].as_mut() {
                conn.pending = None;
                conn.peer_features = Some(0);
            }
            debug!(
                "l2cap",
                "peer feature query rejected",
                u16(
                    "handle",
                    self.connections[conn_index]
                        .as_ref()
                        .map_or(0, |conn| conn.handle.raw())
                )
            );
            merge_effects(effects, self.start_next_configuration(conn_index, now));
            return;
        }

        warn!(
            "l2cap",
            "signaling rejected",
            u16(
                "cid",
                self.channels[pending.kind.channel()]
                    .as_ref()
                    .map_or(0, |channel| channel.local_cid),
            ),
            text("closing channel")
        );
        self.connections[conn_index]
            .as_mut()
            .expect("connection still exists")
            .pending = None;
        self.remove_channel(pending.kind.channel(), Status::UNSUPPORTED_FEATURE, effects);
        merge_effects(effects, self.start_next_configuration(conn_index, now));
    }

    pub(super) fn send_command_reject(
        &mut self,
        conn_index: usize,
        identifier: u8,
        reason: u16,
    ) -> Result<(), Error> {
        self.send_response(
            conn_index,
            identifier,
            code::COMMAND_REJECT,
            &reason.to_le_bytes(),
        )
    }

    /// Sends the Command Reject owed for a C-frame longer than `MTU_sig`.
    ///
    /// The Reason Data field carries the local MTU_sig, so the peer knows the
    /// largest C-frame this device accepts and can retry a shorter one.
    pub(super) fn send_signaling_mtu_reject(
        &mut self,
        conn_index: usize,
        identifier: u8,
    ) -> Result<(), Error> {
        let mut data = [0u8; 4];
        data[..2].copy_from_slice(&signal::reject_reason::SIGNALING_MTU_EXCEEDED.to_le_bytes());
        data[2..4].copy_from_slice(&(signal::MAX_PDU as u16).to_le_bytes());
        self.send_response(conn_index, identifier, code::COMMAND_REJECT, &data)
    }

    /// Sends a Command Reject for an invalid CID. The reason-specific payload
    /// echoes the rejected request's destination and source CIDs.
    pub(super) fn send_invalid_cid_reject(
        &mut self,
        conn_index: usize,
        identifier: u8,
        destination_cid: u16,
        source_cid: u16,
    ) -> Result<(), Error> {
        let mut data = [0u8; 6];
        data[..2].copy_from_slice(&signal::reject_reason::INVALID_CID_IN_REQUEST.to_le_bytes());
        data[2..4].copy_from_slice(&destination_cid.to_le_bytes());
        data[4..6].copy_from_slice(&source_cid.to_le_bytes());
        self.send_response(conn_index, identifier, code::COMMAND_REJECT, &data)
    }
}

/// Returns whether two ERTM parameter sets produce different Configure Request
/// options.
///
/// Over ACL-U the Retransmission and Monitor timeout fields are always zero on
/// the wire (§8.6.2.1), so a difference in them alone does not make the request
/// differ from the one the peer just rejected.
fn ertm_request_differs(current: &ErtmParams, proposed: &ErtmParams) -> bool {
    current.tx_window != proposed.tx_window
        || current.max_transmit != proposed.max_transmit
        || current.mps != proposed.mps
        || current.fcs != proposed.fcs
}

fn disconnection_data(destination_cid: u16, source_cid: u16) -> [u8; 4] {
    let destination = destination_cid.to_le_bytes();
    let source = source_cid.to_le_bytes();
    [destination[0], destination[1], source[0], source[1]]
}

/// Extracts the Extended Feature Mask from an Information Response body.
///
/// Returns `None` for a response that is not a successful Extended Features
/// answer, so the caller can record an empty mask and fall back to Basic mode.
fn parse_extended_features(data: &[u8]) -> Option<u32> {
    let mut reader = Reader::new(data);
    let info_type_value = reader.le_u16().ok()?;
    let result = reader.le_u16().ok()?;
    if info_type_value != info_type::EXTENDED_FEATURES || result != info_result::SUCCESS {
        return None;
    }
    reader.le_u32().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PSM: u16 = 0x1001;
    const PEER_CID: u16 = 0x0042;

    fn configure_state(
        direction: ChannelDirection,
        accept_modes: L2capModeMask,
    ) -> (L2capState<2, 4, 64>, ConnHandle, u16, u8) {
        configure_state_with_rtx(direction, accept_modes, Duration::from_secs(30))
    }

    /// Marks the peer as advertising ERTM and FCS, as if its Extended Feature
    /// Mask had already been queried.
    fn mark_peer_features(state: &mut L2capState<2, 4, 64>, handle: ConnHandle) {
        let index = state.connection_index(handle).unwrap();
        state.connections[index].as_mut().unwrap().peer_features =
            Some(extended_features::SUPPORTED);
    }

    /// Returns whether a signaling command carries `option_type` in its
    /// configuration options.
    fn has_option(pdu: &[u8], option_type: u8) -> bool {
        // L2CAP header (4) | Code (1) | Identifier (1) | Length (2) |
        // DCID (2) | Flags (2) | options.
        let mut index = 12;
        while index + 2 <= pdu.len() {
            let kind = pdu[index];
            let len = usize::from(pdu[index + 1]);
            if kind == option_type {
                return true;
            }
            index += 2 + len;
        }
        false
    }

    /// Auto-accepts an inbound ERTM channel with the given cached peer mask and
    /// drains the Connection Response.
    fn inbound_ertm_state(peer_features: Option<u32>) -> (L2capState<2, 4, 64>, ConnHandle, usize) {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let conn_index = state.connection_index(handle).unwrap();
        state.connections[conn_index]
            .as_mut()
            .unwrap()
            .peer_features = peer_features;

        let policy = PsmPolicy::accepting(MIN_MTU).with_ertm(ErtmParams::new());
        state.register_psm(TEST_PSM, policy).unwrap();
        let psm = TEST_PSM.to_le_bytes();
        let peer = PEER_CID.to_le_bytes();
        let data = [psm[0], psm[1], peer[0], peer[1]];
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::CONNECTION_REQUEST, 1, &data)),
                now,
            )
            .unwrap();
        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONNECTION_RESPONSE);
        (state, handle, conn_index)
    }

    #[test]
    fn peer_ertm_and_fcs_mask_allows_ertm() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, _conn_index) = inbound_ertm_state(Some(
            extended_features::ENHANCED_RETRANSMISSION | extended_features::FCS,
        ));
        let configure = poll_signaling(&mut state, now);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);
        assert!(
            has_option(&configure, option::RETRANSMISSION_AND_FLOW_CONTROL),
            "an advertised ERTM peer must receive the RFC option"
        );
        assert!(
            has_option(&configure, option::FCS),
            "an advertised FCS peer must receive the FCS option"
        );
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
    }

    #[test]
    fn peer_without_the_ertm_bit_falls_back_to_basic() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, _conn_index) = inbound_ertm_state(Some(0));
        let configure = poll_signaling(&mut state, now);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);
        assert!(
            !has_option(&configure, option::RETRANSMISSION_AND_FLOW_CONTROL),
            "ERTM must not be offered without the advertised bit"
        );
        assert!(!has_option(&configure, option::FCS));
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.mode, L2capMode::Basic);
    }

    #[test]
    fn fcs_option_is_omitted_when_the_peer_lacks_the_bit() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, _conn_index) =
            inbound_ertm_state(Some(extended_features::ENHANCED_RETRANSMISSION));
        let configure = poll_signaling(&mut state, now);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);
        assert!(
            has_option(&configure, option::RETRANSMISSION_AND_FLOW_CONTROL),
            "ERTM is supported by this peer"
        );
        assert!(
            !has_option(&configure, option::FCS),
            "the FCS option requires the advertised bit"
        );
        let channel = state.channels.iter().flatten().next().unwrap();
        assert!(channel.params.ertm.fcs, "the default FCS stays enabled");
    }

    #[test]
    fn ertm_configuration_queries_the_peer_mask_first() {
        let now = Instant::from_micros(0);
        let (mut state, handle, _conn_index) = inbound_ertm_state(None);

        let query = poll_signaling(&mut state, now);
        assert_eq!(query[4], code::INFORMATION_REQUEST);
        assert_eq!(
            u16::from_le_bytes([query[8], query[9]]),
            info_type::EXTENDED_FEATURES,
            "the query asks for the Extended Feature Mask"
        );
        assert!(
            state
                .channels
                .iter()
                .flatten()
                .all(|channel| !channel.local_cfg_sent),
            "no Configure Request may precede the answer"
        );

        let mask =
            (extended_features::ENHANCED_RETRANSMISSION | extended_features::FCS).to_le_bytes();
        let mut response = std::vec::Vec::new();
        response.extend_from_slice(&info_type::EXTENDED_FEATURES.to_le_bytes());
        response.extend_from_slice(&info_result::SUCCESS.to_le_bytes());
        response.extend_from_slice(&mask);
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::INFORMATION_RESPONSE, query[5], &response)),
                now,
            )
            .unwrap();

        let configure = poll_signaling(&mut state, now);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);
        assert!(has_option(
            &configure,
            option::RETRANSMISSION_AND_FLOW_CONTROL
        ));
        assert!(has_option(&configure, option::FCS));
    }

    #[test]
    fn a_rejected_feature_query_falls_back_to_basic() {
        let now = Instant::from_micros(0);
        let (mut state, handle, _conn_index) = inbound_ertm_state(None);

        let query = poll_signaling(&mut state, now);
        assert_eq!(query[4], code::INFORMATION_REQUEST);
        let reject = signal::reject_reason::NOT_UNDERSTOOD.to_le_bytes();
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::COMMAND_REJECT, query[5], &reject)),
                now,
            )
            .unwrap();

        let configure = poll_signaling(&mut state, now);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);
        assert!(!has_option(
            &configure,
            option::RETRANSMISSION_AND_FLOW_CONTROL
        ));
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.mode, L2capMode::Basic);
    }

    #[test]
    fn an_unanswered_feature_query_falls_back_to_basic() {
        let now = Instant::from_micros(0);
        let (mut state, _handle, _conn_index) = inbound_ertm_state(None);

        let query = poll_signaling(&mut state, now);
        assert_eq!(query[4], code::INFORMATION_REQUEST);

        let later = now.wrapping_add(Duration::from_secs(31));
        let _effects = state.handle_timeout(later);
        let configure = poll_signaling(&mut state, later);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);
        assert!(
            !has_option(&configure, option::RETRANSMISSION_AND_FLOW_CONTROL),
            "an unanswered query must not deadlock or offer ERTM"
        );
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.mode, L2capMode::Basic);
    }

    fn configure_state_with_rtx(
        direction: ChannelDirection,
        accept_modes: L2capModeMask,
        rtx: Duration,
    ) -> (L2capState<2, 4, 64>, ConnHandle, u16, u8) {
        let now = Instant::from_micros(0);
        let mut state = L2capState::<2, 4, 64>::new(rtx, Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        // These tests exercise the configuration state machine itself; the
        // peer's Extended Feature Mask exchange is covered separately.
        mark_peer_features(&mut state, handle);

        let configure = match direction {
            ChannelDirection::Inbound => {
                let policy = PsmPolicy::accepting(MIN_MTU)
                    .with_ertm(ErtmParams::new())
                    .with_accept_modes(accept_modes);
                state.register_psm(TEST_PSM, policy).unwrap();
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
                let response = poll_signaling(&mut state, now);
                assert_eq!(response[4], code::CONNECTION_RESPONSE);
                poll_signaling(&mut state, now)
            }
            ChannelDirection::Outbound => {
                let params =
                    L2capChannelParams::enhanced_retransmission(MIN_MTU, ErtmParams::new())
                        .with_accept_modes(accept_modes);
                let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();
                let request = poll_signaling(&mut state, now);
                assert_eq!(request[4], code::CONNECTION_REQUEST);
                let mut data = std::vec::Vec::new();
                data.extend_from_slice(&PEER_CID.to_le_bytes());
                data.extend_from_slice(&cid.raw().to_le_bytes());
                data.extend_from_slice(&0u16.to_le_bytes());
                data.extend_from_slice(&0u16.to_le_bytes());
                state
                    .receive(
                        handle,
                        PbFlag::Complete,
                        &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
                        now,
                    )
                    .unwrap();
                poll_signaling(&mut state, now)
            }
        };
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);
        assert_eq!(
            configure[16],
            option::RETRANSMISSION_AND_FLOW_CONTROL,
            "the local preference must be ERTM"
        );

        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
        assert!(channel.local_cfg_sent);
        let local_cid = channel.local_cid;
        (state, handle, local_cid, configure[5])
    }

    /// Starts an outbound channel with explicit parameters, completes the
    /// Connection Request/Response exchange, and returns the first local
    /// Configure Request along with its identifier.
    fn outbound_config_with(
        params: L2capChannelParams,
    ) -> (L2capState<2, 4, 64>, ConnHandle, u16, u8, std::vec::Vec<u8>) {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        mark_peer_features(&mut state, handle);
        let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONNECTION_REQUEST);

        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&PEER_CID.to_le_bytes());
        data.extend_from_slice(&cid.raw().to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
                now,
            )
            .unwrap();

        let configure = poll_signaling(&mut state, now);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);
        let local_cid = state.channels.iter().flatten().next().unwrap().local_cid;
        (state, handle, local_cid, configure[5], configure)
    }

    fn poll_signaling(state: &mut L2capState<2, 4, 64>, now: Instant) -> std::vec::Vec<u8> {
        let mut out = [0u8; 64];
        let capacity = out.len();
        let tx = state
            .poll_tx(&mut out, capacity, now)
            .expect("expected an outgoing signaling PDU");
        assert_eq!(tx.pb, PbFlag::FirstNonFlushable);
        out[..tx.len].to_vec()
    }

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

    fn basic_configure_request(destination_cid: u16, identifier: u8) -> std::vec::Vec<u8> {
        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&destination_cid.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&[option::MTU, 2]);
        data.extend_from_slice(&MIN_MTU.to_le_bytes());
        signal_pdu(&command(code::CONFIGURE_REQUEST, identifier, &data))
    }

    /// An ERTM Configure Request matching [`configure_state`]'s preference, so
    /// the peer direction completes without a mode switch.
    fn ertm_configure_request(destination_cid: u16, identifier: u8) -> std::vec::Vec<u8> {
        ertm_configure_request_with(destination_cid, identifier, &ErtmParams::new())
    }

    /// An ERTM Configure Request carrying exactly `params`.
    ///
    /// [`signal::encode_rfc_option`] encodes the timeout fields verbatim, so a
    /// test can request a non-zero value that a conformant ACL-U peer would not
    /// send.
    fn ertm_configure_request_with(
        destination_cid: u16,
        identifier: u8,
        params: &ErtmParams,
    ) -> std::vec::Vec<u8> {
        let mut options = std::vec::Vec::new();
        options.extend_from_slice(&[option::MTU, 2]);
        options.extend_from_slice(&MIN_MTU.to_le_bytes());
        options.extend_from_slice(&signal::encode_rfc_option(params));
        options.extend_from_slice(&signal::encode_fcs_option(params.fcs));
        configure_request_with_flags(destination_cid, identifier, 0, &options)
    }

    fn configure_response(source_cid: u16, identifier: u8, result: u16) -> std::vec::Vec<u8> {
        configure_response_with_flags(source_cid, identifier, 0, result, &[])
    }

    fn configure_request_with_flags(
        destination_cid: u16,
        identifier: u8,
        flags: u16,
        options: &[u8],
    ) -> std::vec::Vec<u8> {
        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&destination_cid.to_le_bytes());
        data.extend_from_slice(&flags.to_le_bytes());
        data.extend_from_slice(options);
        signal_pdu(&command(code::CONFIGURE_REQUEST, identifier, &data))
    }

    fn configure_response_with_flags(
        source_cid: u16,
        identifier: u8,
        flags: u16,
        result: u16,
        options: &[u8],
    ) -> std::vec::Vec<u8> {
        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&source_cid.to_le_bytes());
        data.extend_from_slice(&flags.to_le_bytes());
        data.extend_from_slice(&result.to_le_bytes());
        data.extend_from_slice(options);
        signal_pdu(&command(code::CONFIGURE_RESPONSE, identifier, &data))
    }

    fn response_flags(pdu: &[u8]) -> u16 {
        u16::from_le_bytes([pdu[10], pdu[11]])
    }

    fn response_result(pdu: &[u8]) -> u16 {
        u16::from_le_bytes([pdu[12], pdu[13]])
    }

    /// An inbound channel whose local preference is Basic mode, already in
    /// CONFIG with its own Configure Request outstanding.
    fn basic_inbound_config() -> (L2capState<2, 4, 64>, ConnHandle, u16) {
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
        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONNECTION_RESPONSE);
        let configure = poll_signaling(&mut state, now);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);

        let local_cid = state
            .channels
            .iter()
            .flatten()
            .next()
            .expect("channel created")
            .local_cid;
        (state, handle, local_cid)
    }

    /// A state-1 channel that prefers ERTM accepts the peer's Basic request
    /// immediately, even while its own ERTM request is outstanding, and then
    /// re-issues its Configure Request in Basic.
    fn state1_downgrade_is_accepted(direction: ChannelDirection) {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, our_request) =
            configure_state(direction, L2capModeMask::ALL);

        state
            .receive(
                handle,
                PbFlag::Complete,
                &basic_configure_request(local_cid, 9),
                now,
            )
            .unwrap();

        // Basic wins in state 1: answer positively instead of deferring behind
        // the outstanding request or rejecting the peer's mode.
        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response[5], 9, "the response keeps the request identifier");
        assert_eq!(
            u16::from_le_bytes([response[12], response[13]]),
            config_result::SUCCESS
        );
        assert_eq!(
            &response[14..],
            &[],
            "a Basic accept must not carry an RFC option"
        );

        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.mode, L2capMode::Basic);
        assert_eq!(channel.remote_mode, Some(L2capMode::Basic));
        assert!(channel.local_cfg_superseded);

        // The answer to the superseded ERTM request is ignored; it triggers the
        // replacement request, which now proposes Basic.
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(
                    local_cid,
                    our_request,
                    config_result::UNACCEPTABLE_PARAMETERS,
                ),
                now,
            )
            .unwrap();
        let replacement = poll_signaling(&mut state, now);
        assert_eq!(replacement[4], code::CONFIGURE_REQUEST);
        assert_eq!(
            &replacement[12..],
            &[
                option::MTU,
                2,
                MIN_MTU.to_le_bytes()[0],
                MIN_MTU.to_le_bytes()[1],
            ],
            "the replacement request must propose Basic"
        );

        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.mode, L2capMode::Basic);
        assert_eq!(channel.remote_mode, Some(L2capMode::Basic));
        assert!(!channel.local_cfg_superseded);
        assert!(!channel.local_cfg_rsp_received);
    }

    /// A mode the channel genuinely requires (state 2) is still refused, with
    /// the local mode proposed in the negative response.
    fn required_mode_is_rejected(direction: ChannelDirection) {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, _) =
            configure_state(direction, L2capModeMask::ENHANCED_RETRANSMISSION);

        state
            .receive(
                handle,
                PbFlag::Complete,
                &basic_configure_request(local_cid, 9),
                now,
            )
            .unwrap();

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response[5], 9);
        assert_eq!(
            u16::from_le_bytes([response[12], response[13]]),
            config_result::UNACCEPTABLE_PARAMETERS
        );
        assert_eq!(
            &response[14..16],
            &[option::RETRANSMISSION_AND_FLOW_CONTROL, 9],
            "the rejection must propose the retransmission option"
        );
        assert_eq!(response[16], L2capMode::EnhancedRetransmission.as_raw());

        // No replacement request is sent for a mode conflict that no retry can
        // settle; the channel stays configurable until the peer answers.
        let mut out = [0u8; 64];
        assert!(state.poll_tx(&mut out, 64, now).is_none());
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
    }

    #[test]
    fn state1_downgrade_is_accepted_in_both_directions() {
        state1_downgrade_is_accepted(ChannelDirection::Inbound);
        state1_downgrade_is_accepted(ChannelDirection::Outbound);
    }

    #[test]
    fn required_mode_is_rejected_in_both_directions() {
        required_mode_is_rejected(ChannelDirection::Inbound);
        required_mode_is_rejected(ChannelDirection::Outbound);
    }

    #[test]
    fn best_effort_qos_is_accepted_without_a_qos_response() {
        let now = Instant::from_micros(0);
        for service_type in [0x00, 0x01] {
            let (mut state, handle, local_cid) = basic_inbound_config();

            let mut qos = [0u8; signal::QOS_OPTION_LEN + 2];
            qos[0] = option::QOS;
            qos[1] = signal::QOS_OPTION_LEN as u8;
            qos[3] = service_type;
            let mut options = std::vec::Vec::new();
            options.extend_from_slice(&[option::MTU, 2]);
            options.extend_from_slice(&MIN_MTU.to_le_bytes());
            options.extend_from_slice(&qos);

            state
                .receive(
                    handle,
                    PbFlag::Complete,
                    &configure_request_with_flags(local_cid, 9, 0, &options),
                    now,
                )
                .unwrap();

            let response = poll_signaling(&mut state, now);
            assert_eq!(response[4], code::CONFIGURE_RESPONSE);
            assert_eq!(
                u16::from_le_bytes([response[12], response[13]]),
                config_result::SUCCESS,
                "service type {service_type:#04x}"
            );
            assert_eq!(
                &response[14..],
                &[],
                "Best effort may omit the QoS option from the response"
            );
        }
    }

    #[test]
    fn guaranteed_qos_is_rejected_with_a_best_effort_proposal() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = basic_inbound_config();

        let mut qos = [0u8; signal::QOS_OPTION_LEN + 2];
        qos[0] = option::QOS;
        qos[1] = signal::QOS_OPTION_LEN as u8;
        qos[3] = 0x02; // Guaranteed
        let mut options = std::vec::Vec::new();
        options.extend_from_slice(&[option::MTU, 2]);
        options.extend_from_slice(&MIN_MTU.to_le_bytes());
        options.extend_from_slice(&qos);

        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_request_with_flags(local_cid, 9, 0, &options),
                now,
            )
            .unwrap();

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response[5], 9);
        assert_eq!(
            u16::from_le_bytes([response[12], response[13]]),
            config_result::UNACCEPTABLE_PARAMETERS
        );
        assert_eq!(
            &response[14..],
            &signal::encode_qos_best_effort_option(),
            "the rejection must propose Best effort"
        );

        // The requester may retry; the channel stays in CONFIG.
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.state, ChannelState::Config);
    }

    /// Returns a channel in CONFIG with no outstanding signaling request.
    fn settled_config(direction: ChannelDirection) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
        let (mut state, handle, local_cid, _) = configure_state(direction, L2capModeMask::ALL);
        let conn_index = state.connection_index(handle).unwrap();
        if let Some(conn) = state.connections[conn_index].as_mut() {
            // The test starts from a settled CONFIG channel, not one waiting
            // for its own Configure Response.
            conn.pending = None;
        }
        (state, handle, local_cid)
    }

    fn disconnect_in_config_sends_request_and_waits(direction: ChannelDirection) {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = settled_config(direction);
        let remote_cid = remote_cid_of(&state, local_cid);

        let effects = state
            .disconnect(ChannelId::from_raw(local_cid), now)
            .unwrap();
        assert!(effects.is_empty(), "the close is reported on completion");

        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .unwrap();
        assert_eq!(channel.state, ChannelState::WaitDisconnect);
        assert!(!channel.disconnect_deferred);

        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::DISCONNECTION_REQUEST);
        assert_eq!(u16::from_le_bytes([request[8], request[9]]), remote_cid);
        assert_eq!(u16::from_le_bytes([request[10], request[11]]), local_cid);

        // The peer's response completes the transaction and closes the
        // channel exactly once.
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &disconnection(
                    code::DISCONNECTION_RESPONSE,
                    request[5],
                    remote_cid,
                    local_cid,
                ),
                now,
            )
            .unwrap();
        assert!(matches!(
            effects.as_slice(),
            [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
        ));
        assert!(
            state
                .channels
                .iter()
                .flatten()
                .all(|channel| channel.local_cid != local_cid)
        );
        let conn_index = state.connection_index(handle).unwrap();
        assert!(
            state.connections[conn_index]
                .as_ref()
                .unwrap()
                .pending
                .is_none()
        );
    }

    #[test]
    fn disconnect_in_config_sends_request_and_waits_in_both_directions() {
        disconnect_in_config_sends_request_and_waits(ChannelDirection::Inbound);
        disconnect_in_config_sends_request_and_waits(ChannelDirection::Outbound);
    }

    #[test]
    fn disconnect_in_wait_connect_is_local() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state
            .register_psm(TEST_PSM, PsmPolicy::manual(MIN_MTU))
            .unwrap();
        state.add_connection(handle).unwrap();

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

        let local_cid = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.state == ChannelState::WaitConnect)
            .unwrap()
            .local_cid;

        let effects = state
            .disconnect(ChannelId::from_raw(local_cid), now)
            .unwrap();
        assert!(matches!(
            effects.as_slice(),
            [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
        ));
        assert!(
            state
                .channels
                .iter()
                .flatten()
                .all(|channel| channel.local_cid != local_cid)
        );
        // The peer never received an accepted channel, so no Disconnection
        // Request is sent.
        let mut out = [0u8; 64];
        assert!(state.poll_tx(&mut out, 64, now).is_none());
    }

    #[test]
    fn disconnect_in_config_defers_behind_own_configure_request() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, configure_id) =
            configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

        let effects = state
            .disconnect(ChannelId::from_raw(local_cid), now)
            .unwrap();
        assert!(effects.is_empty());
        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .unwrap();
        assert_eq!(channel.state, ChannelState::WaitDisconnect);
        assert!(channel.disconnect_deferred);

        // The signaling transaction is still owned by the Configure Request,
        // so the Disconnection Request must wait.
        let mut out = [0u8; 64];
        assert!(state.poll_tx(&mut out, 64, now).is_none());

        // A successful Configure Response releases the transaction, after which
        // the deferred Disconnection Request is sent before anything else.
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, configure_id, config_result::SUCCESS),
                now,
            )
            .unwrap();
        assert!(effects.is_empty(), "the channel is not open or closed yet");
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::DISCONNECTION_REQUEST);
        let remote_cid = u16::from_le_bytes([request[8], request[9]]);
        assert_eq!(u16::from_le_bytes([request[10], request[11]]), local_cid);

        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .unwrap();
        assert_eq!(channel.state, ChannelState::WaitDisconnect);
        assert!(!channel.disconnect_deferred);

        // The peer's response closes the channel normally, once.
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &disconnection(
                    code::DISCONNECTION_RESPONSE,
                    request[5],
                    remote_cid,
                    local_cid,
                ),
                now,
            )
            .unwrap();
        assert!(matches!(
            effects.as_slice(),
            [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
        ));
    }

    /// Advances a channel straight to OPEN so the disconnection paths can be
    /// exercised without replaying the whole configuration exchange.
    fn open_channel_with_modes(
        direction: ChannelDirection,
        accept_modes: L2capModeMask,
    ) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
        let (mut state, handle, local_cid, _) = configure_state(direction, accept_modes);
        force_open(&mut state, handle, local_cid);
        (state, handle, local_cid)
    }

    fn open_channel(direction: ChannelDirection) -> (L2capState<2, 4, 64>, ConnHandle, u16) {
        open_channel_with_modes(direction, L2capModeMask::ALL)
    }

    /// Puts an existing channel straight into OPEN and releases its outstanding
    /// Configure transaction.
    fn force_open(state: &mut L2capState<2, 4, 64>, handle: ConnHandle, local_cid: u16) {
        let conn_index = state.connection_index(handle).unwrap();
        if let Some(conn) = state.connections[conn_index].as_mut() {
            conn.pending = None;
        }
        if let Some(channel) = state
            .channels
            .iter_mut()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
        {
            channel.state = ChannelState::Open;
            channel.deadline = None;
        }
    }

    /// §4.3: a successful Connection Response whose DCID is already the remote
    /// CID of another channel on the link must not establish the new channel.
    #[test]
    fn connection_response_reusing_a_peer_cid_closes_only_the_new_channel() {
        let now = Instant::from_micros(0);
        let (mut state, handle, first_cid) = open_channel(ChannelDirection::Outbound);
        let first = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == first_cid)
            .expect("the first channel must exist");
        let peer_cid = first.remote_cid.expect("the first channel has a peer CID");
        let first_state = first.state;

        let second_cid = state
            .connect_with(handle, TEST_PSM, L2capChannelParams::basic(MIN_MTU), now)
            .unwrap();
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONNECTION_REQUEST);

        // The peer answers the second connect with the CID it already assigned
        // to the first channel.
        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&peer_cid.to_le_bytes());
        data.extend_from_slice(&second_cid.raw().to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
                now,
            )
            .unwrap();

        assert!(
            effects.iter().any(
                |effect| matches!(effect, L2capEvent::ChannelClosed { cid, .. } if *cid == second_cid)
            ),
            "the duplicate-DCID channel must be closed: {effects:?}"
        );
        assert!(
            state
                .channels
                .iter()
                .flatten()
                .all(|channel| channel.local_cid != second_cid.raw())
        );

        // The first channel keeps its peer CID and state.
        let first = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == first_cid)
            .expect("the first channel must survive");
        assert_eq!(first.remote_cid, Some(peer_cid));
        assert_eq!(first.state, first_state);
    }

    fn disconnection(
        command_code: u8,
        identifier: u8,
        destination_cid: u16,
        source_cid: u16,
    ) -> std::vec::Vec<u8> {
        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&destination_cid.to_le_bytes());
        data.extend_from_slice(&source_cid.to_le_bytes());
        signal_pdu(&command(command_code, identifier, &data))
    }

    fn remote_cid_of(state: &L2capState<2, 4, 64>, local_cid: u16) -> u16 {
        state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .and_then(|channel| channel.remote_cid)
            .unwrap()
    }

    /// Vol 3 Part A §6.1.5 Table 6.7: an acceptable Configure Request on an OPEN
    /// channel is a reconfiguration. The channel re-enters CONFIG, the reverse
    /// direction is renegotiated, and it returns to OPEN once both directions
    /// are configured. The peer's mode wins per the §5.4 state-1 rule.
    #[test]
    fn configure_request_in_open_reconfigures_and_reopens() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_channel(ChannelDirection::Outbound);

        // The channel prefers ERTM; the peer proposes Basic, which wins in
        // state 1 and is followed in both directions.
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &basic_configure_request(local_cid, 9),
                now,
            )
            .unwrap();
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::Reconfiguring { cid, mtu, .. }]
                    if *cid == ChannelId::from_raw(local_cid) && *mtu == MIN_MTU
            ),
            "the peer request must start a reconfiguration: {effects:?}"
        );

        // The replacement request is sent before the response, while the peer
        // is still configuring.
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONFIGURE_REQUEST);
        assert_eq!(
            &request[12..],
            &[
                option::MTU,
                2,
                MIN_MTU.to_le_bytes()[0],
                MIN_MTU.to_le_bytes()[1],
            ],
            "the reverse request must propose the accepted mode"
        );
        let reverse_id = request[5];

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response[5], 9, "the response keeps the request identifier");
        assert_eq!(response_result(&response), config_result::SUCCESS);

        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.state, ChannelState::Config);
        assert_eq!(channel.mode, L2capMode::Basic);
        assert_eq!(channel.remote_mode, Some(L2capMode::Basic));
        assert_eq!(channel.remote_mtu, Some(MIN_MTU));
        assert!(channel.remote_cfg_received);
        assert!(channel.remote_cfg_rsp_sent);
        assert!(channel.local_cfg_sent);
        assert!(!channel.local_cfg_rsp_received);

        // The reverse direction completes; the channel reopens exactly once and
        // is reported as a reconfiguration, not as a second open.
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, reverse_id, config_result::SUCCESS),
                now,
            )
            .unwrap();
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::Reconfigured { cid, mtu, .. }]
                    if *cid == ChannelId::from_raw(local_cid) && *mtu == MIN_MTU
            ),
            "expected one reconfiguration completion: {effects:?}"
        );
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.state, ChannelState::Open);
        assert_eq!(channel.remote_mtu, Some(MIN_MTU));

        // A duplicate response cannot open the channel a second time.
        let duplicate = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, reverse_id, config_result::SUCCESS),
                now,
            )
            .unwrap();
        assert!(duplicate.is_empty());
        assert_eq!(state.protocol_errors, 1);
        assert_eq!(
            state
                .channels
                .iter()
                .flatten()
                .filter(|channel| channel.local_cid == local_cid)
                .count(),
            1
        );
    }

    /// A reconfiguration that keeps the mode still renegotiates both
    /// directions: the response is accepted, then the stack sends its own
    /// Configure Request and only reopens when that is answered.
    #[test]
    fn configure_request_in_open_renegotiates_both_directions() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_channel(ChannelDirection::Inbound);
        let remote_cid = remote_cid_of(&state, local_cid);

        let mut options = std::vec::Vec::new();
        options.extend_from_slice(&[option::MTU, 2]);
        options.extend_from_slice(&512u16.to_le_bytes());
        options.extend_from_slice(&signal::encode_rfc_request_option(&ErtmParams::new()));
        options.extend_from_slice(&signal::encode_fcs_option(true));
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_request_with_flags(local_cid, 7, 0, &options),
                now,
            )
            .unwrap();
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::Reconfiguring { mtu: 512, .. }]
            ),
            "the request must start a reconfiguration: {effects:?}"
        );

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response[5], 7);
        assert_eq!(response_result(&response), config_result::SUCCESS);

        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONFIGURE_REQUEST);
        assert_eq!(
            u16::from_le_bytes([request[8], request[9]]),
            remote_cid,
            "the reverse request addresses the peer channel"
        );
        let reverse_id = request[5];

        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.state, ChannelState::Config);
        assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
        assert_eq!(channel.remote_mtu, Some(512));
        assert!(channel.local_cfg_sent);
        assert!(!channel.local_cfg_rsp_received);

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, reverse_id, config_result::SUCCESS),
                now,
            )
            .unwrap();
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::Reconfigured { mtu: 512, .. }]
            ),
            "expected a reconfiguration completion: {effects:?}"
        );
        assert_eq!(
            state
                .channels
                .iter()
                .flatten()
                .next()
                .map(|channel| channel.state),
            Some(ChannelState::Open)
        );
        assert_eq!(
            state
                .channels
                .iter()
                .flatten()
                .next()
                .and_then(|channel| channel.remote_mtu),
            Some(512)
        );
    }

    /// A mode change from Basic to ERTM on an OPEN channel follows the state-1
    /// precedence rule and reopens in the requested mode.
    #[test]
    fn mode_upgrade_in_open_is_accepted() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = basic_inbound_config();
        if let Some(channel) = state
            .channels
            .iter_mut()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
        {
            channel.accept_modes = L2capModeMask::ALL;
        }
        force_open(&mut state, handle, local_cid);

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &ertm_configure_request(local_cid, 5),
                now,
            )
            .unwrap();
        assert!(
            matches!(effects.as_slice(), [L2capEvent::Reconfiguring { .. }]),
            "the request must start a reconfiguration: {effects:?}"
        );

        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONFIGURE_REQUEST);
        assert_eq!(request[12], option::MTU);
        assert_eq!(
            request[16],
            option::RETRANSMISSION_AND_FLOW_CONTROL,
            "the reverse request must propose ERTM"
        );
        let reverse_id = request[5];

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response[5], 5);

        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.state, ChannelState::Config);
        assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
        assert_eq!(channel.remote_mode, Some(L2capMode::EnhancedRetransmission));

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, reverse_id, config_result::SUCCESS),
                now,
            )
            .unwrap();
        assert!(
            matches!(effects.as_slice(), [L2capEvent::Reconfigured { .. }]),
            "expected a reconfiguration completion: {effects:?}"
        );
        assert_eq!(
            state
                .channels
                .iter()
                .flatten()
                .next()
                .map(|channel| channel.mode),
            Some(L2capMode::EnhancedRetransmission)
        );
    }

    /// A reconfiguration whose reverse request cannot be sent yet (a sibling
    /// transaction owns the signaling channel) waits for it instead of
    /// deadlocking, and the requested direction is still answered immediately.
    #[test]
    fn reconfiguration_waits_for_a_sibling_transaction_without_deadlocking() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_channel(ChannelDirection::Inbound);
        let conn_index = state.connection_index(handle).unwrap();
        // A sibling channel's Connection Request now owns the signaling
        // transaction.
        let _sibling = state
            .connect_with(handle, TEST_PSM, L2capChannelParams::basic(MIN_MTU), now)
            .unwrap();

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &basic_configure_request(local_cid, 9),
                now,
            )
            .unwrap();
        assert!(matches!(
            effects.as_slice(),
            [L2capEvent::Reconfiguring { .. }]
        ));
        assert_eq!(
            state
                .channels
                .iter()
                .flatten()
                .find(|channel| channel.local_cid == local_cid)
                .map(|channel| channel.state),
            Some(ChannelState::Config)
        );
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(30))),
            "the reconfiguration must be bounded by RTX while it waits"
        );

        // The sibling's Connection Request is queued first, then this stack's
        // positive response. The reverse Configure Request must wait.
        let sibling_request = poll_signaling(&mut state, now);
        assert_eq!(sibling_request[4], code::CONNECTION_REQUEST);
        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response[5], 9);
        let mut out = [0u8; 64];
        assert!(
            state.poll_tx(&mut out, 64, now).is_none(),
            "the reverse request must wait for the sibling transaction"
        );

        // The sibling transaction ends; the pending replacement request is
        // sent for the reverse direction.
        state.connections[conn_index].as_mut().unwrap().pending = None;
        let _ = state.start_next_configuration(conn_index, now);
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONFIGURE_REQUEST);
        assert_eq!(
            u16::from_le_bytes([request[8], request[9]]),
            remote_cid_of(&state, local_cid)
        );
    }

    /// An unacceptable request on an OPEN channel is refused and leaves the
    /// channel open with its previous parameters, without a half-applied
    /// reconfiguration or a spurious reverse request.
    #[test]
    fn unacceptable_configure_request_in_open_keeps_the_channel_open() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_channel_with_modes(
            ChannelDirection::Outbound,
            L2capModeMask::ENHANCED_RETRANSMISSION,
        );

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &basic_configure_request(local_cid, 9),
                now,
            )
            .unwrap();
        assert!(
            effects.is_empty(),
            "a refused reconfiguration must not report a state change: {effects:?}"
        );

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response[5], 9);
        assert_eq!(
            response_result(&response),
            config_result::UNACCEPTABLE_PARAMETERS
        );
        assert_eq!(
            &response[14..16],
            &[option::RETRANSMISSION_AND_FLOW_CONTROL, 9],
            "the rejection must propose the required mode"
        );
        let mut out = [0u8; 64];
        assert!(
            state.poll_tx(&mut out, 64, now).is_none(),
            "no reverse Configure Request may be sent for a refused reconfiguration"
        );

        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.state, ChannelState::Open);
        assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
        assert_eq!(channel.remote_mtu, None, "the request must not be applied");
        assert!(!channel.remote_cfg_received);
    }

    /// Opens an ERTM channel through the full two-phase exchange, so the live
    /// [`ErtmChannel`] exists and `remote_ertm` holds the peer's request.
    fn open_ertm_channel() -> (L2capState<2, 4, 64>, ConnHandle, u16) {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, configure_id) =
            configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, configure_id, config_result::SUCCESS),
                now,
            )
            .unwrap();
        state
            .receive(
                handle,
                PbFlag::Complete,
                &ertm_configure_request(local_cid, 2),
                now,
            )
            .unwrap();
        // Drain the positive response queued for the peer's request.
        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response_result(&response), config_result::SUCCESS);

        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .expect("channel exists");
        assert_eq!(channel.state, ChannelState::Open);
        assert!(channel.ertm.is_some(), "the ERTM engine must be live");
        assert_eq!(
            channel.remote_ertm,
            Some(ErtmParams::new().request_timeouts())
        );
        (state, handle, local_cid)
    }

    /// §5.4: a post-OPEN reconfiguration may change the Retransmission and
    /// Monitor timeouts. The accepted values are applied to the live channel
    /// and advertised in the positive response.
    #[test]
    fn post_open_reconfiguration_applies_timeout_changes() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_ertm_channel();

        let mut requested = ErtmParams::new();
        requested.retransmission_timeout = 5_000;
        requested.monitor_timeout = 12_000;
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &ertm_configure_request_with(local_cid, 11, &requested),
                now,
            )
            .unwrap();
        assert!(
            matches!(effects.as_slice(), [L2capEvent::Reconfiguring { .. }]),
            "the timeout change must start a reconfiguration: {effects:?}"
        );

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response[5], 11);
        assert_eq!(response_result(&response), config_result::SUCCESS);
        // MTU + RFC + FCS: the RFC option starts after the 4-byte MTU option.
        let rfc = &response[18..29];
        assert_eq!(rfc[0], option::RETRANSMISSION_AND_FLOW_CONTROL);
        assert_eq!(
            u16::from_le_bytes([rfc[5], rfc[6]]),
            5_000,
            "the response must advertise the applied Retransmission timeout"
        );
        assert_eq!(
            u16::from_le_bytes([rfc[7], rfc[8]]),
            12_000,
            "the response must advertise the applied Monitor timeout"
        );

        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .unwrap();
        assert_eq!(channel.state, ChannelState::Config);
        assert_eq!(channel.params.ertm.retransmission_timeout, 5_000);
        assert_eq!(channel.params.ertm.monitor_timeout, 12_000);
        assert_eq!(
            channel.ertm.as_ref().unwrap().timeouts(),
            (Duration::from_millis(5_000), Duration::from_millis(12_000)),
            "the live reliability timers must be updated"
        );

        // The reverse direction completes and the channel returns to OPEN with
        // the renegotiated timers still in force.
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONFIGURE_REQUEST);
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, request[5], config_result::SUCCESS),
                now,
            )
            .unwrap();
        assert!(
            matches!(effects.as_slice(), [L2capEvent::Reconfigured { .. }]),
            "expected a reconfiguration completion: {effects:?}"
        );
        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .unwrap();
        assert_eq!(channel.state, ChannelState::Open);
        assert_eq!(
            channel.ertm.as_ref().unwrap().timeouts(),
            (Duration::from_millis(5_000), Duration::from_millis(12_000))
        );
    }

    /// §5.4: a post-OPEN reconfiguration that changes any other ERTM parameter
    /// is refused with `Unacceptable Parameters`, and the channel stays OPEN
    /// with its previous values.
    #[test]
    fn post_open_reconfiguration_rejects_forbidden_parameter_changes() {
        let now = Instant::from_micros(0);

        let base = ErtmParams::new();
        let mut tx_window = base;
        tx_window.tx_window = 8;
        let mut max_transmit = base;
        max_transmit.max_transmit = 7;
        let mut mps = base;
        mps.mps = 48;
        let mut fcs = base;
        fcs.fcs = false;

        for (label, requested) in [
            ("tx_window", tx_window),
            ("max_transmit", max_transmit),
            ("mps", mps),
            ("fcs", fcs),
        ] {
            let (mut state, handle, local_cid) = open_ertm_channel();
            let channel = state
                .channels
                .iter()
                .flatten()
                .find(|channel| channel.local_cid == local_cid)
                .unwrap();
            let old_params = channel.params.ertm;
            let old_remote = channel.remote_ertm;
            let old_timeouts = channel.ertm.as_ref().unwrap().timeouts();

            let effects = state
                .receive(
                    handle,
                    PbFlag::Complete,
                    &ertm_configure_request_with(local_cid, 12, &requested),
                    now,
                )
                .unwrap();
            assert!(
                effects.is_empty(),
                "{label}: a refused reconfiguration must not change state: {effects:?}"
            );

            let response = poll_signaling(&mut state, now);
            assert_eq!(response[4], code::CONFIGURE_RESPONSE, "{label}");
            assert_eq!(
                response_result(&response),
                config_result::UNACCEPTABLE_PARAMETERS,
                "{label}: the change must be refused"
            );
            assert_eq!(
                response[14],
                option::RETRANSMISSION_AND_FLOW_CONTROL,
                "{label}: the rejection must propose acceptable ERTM values"
            );
            let mut out = [0u8; 64];
            assert!(
                state.poll_tx(&mut out, 64, now).is_none(),
                "{label}: no reverse request may be sent"
            );

            let channel = state
                .channels
                .iter()
                .flatten()
                .find(|channel| channel.local_cid == local_cid)
                .unwrap();
            assert_eq!(channel.state, ChannelState::Open, "{label}");
            assert_eq!(channel.params.ertm, old_params, "{label}: local params");
            assert_eq!(channel.remote_ertm, old_remote, "{label}: remote params");
            assert_eq!(
                channel.ertm.as_ref().unwrap().timeouts(),
                old_timeouts,
                "{label}: live timers must be untouched"
            );
        }
    }

    /// A post-OPEN switch to Basic follows the state-1 precedence rule and
    /// tears down the ERTM engine so no stale sequence state survives.
    #[test]
    fn post_open_basic_downgrade_drops_the_ertm_engine() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_ertm_channel();

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &basic_configure_request(local_cid, 13),
                now,
            )
            .unwrap();
        assert!(
            matches!(effects.as_slice(), [L2capEvent::Reconfiguring { .. }]),
            "the mode change must start a reconfiguration: {effects:?}"
        );

        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .unwrap();
        assert_eq!(channel.state, ChannelState::Config);
        assert_eq!(channel.mode, L2capMode::Basic);
        assert!(channel.ertm.is_none(), "the ERTM engine must be dropped");
        assert_eq!(channel.remote_ertm, None);

        // The reverse direction completes in Basic and no ERTM engine returns.
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONFIGURE_REQUEST);
        assert_eq!(
            &request[12..],
            &[
                option::MTU,
                2,
                MIN_MTU.to_le_bytes()[0],
                MIN_MTU.to_le_bytes()[1]
            ],
            "the reverse request must propose Basic"
        );
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, request[5], config_result::SUCCESS),
                now,
            )
            .unwrap();
        assert!(
            matches!(effects.as_slice(), [L2capEvent::Reconfigured { .. }]),
            "expected a reconfiguration completion: {effects:?}"
        );
        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == local_cid)
            .unwrap();
        assert_eq!(channel.state, ChannelState::Open);
        assert!(channel.ertm.is_none());
    }

    fn disconnection_request_with_wrong_scid_is_discarded(direction: ChannelDirection) {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_channel(direction);
        let remote_cid = remote_cid_of(&state, local_cid);

        // The DCID resolves, but the SCID names no channel on this link.
        state
            .receive(
                handle,
                PbFlag::Complete,
                &disconnection(
                    code::DISCONNECTION_REQUEST,
                    20,
                    local_cid,
                    remote_cid.wrapping_add(1),
                ),
                now,
            )
            .unwrap();

        let conn_index = state.connection_index(handle).unwrap();
        assert!(
            state.connections[conn_index]
                .as_ref()
                .unwrap()
                .signal_tx
                .is_empty(),
            "a mismatched SCID must not be answered"
        );
        assert_eq!(state.protocol_errors, 0, "silent discard is not an error");
        assert!(
            state
                .channels
                .iter()
                .flatten()
                .any(|channel| channel.local_cid == local_cid),
            "the matched channel must survive a wrong SCID"
        );
    }

    fn disconnection_request_with_matching_cids_closes(direction: ChannelDirection) {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_channel(direction);
        let remote_cid = remote_cid_of(&state, local_cid);

        state
            .receive(
                handle,
                PbFlag::Complete,
                &disconnection(code::DISCONNECTION_REQUEST, 21, local_cid, remote_cid),
                now,
            )
            .unwrap();

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::DISCONNECTION_RESPONSE);
        assert_eq!(response[5], 21);
        assert_eq!(
            u16::from_le_bytes([response[8], response[9]]),
            local_cid,
            "the response repeats the request's DCID"
        );
        assert_eq!(
            u16::from_le_bytes([response[10], response[11]]),
            remote_cid,
            "the response repeats the request's SCID"
        );
        assert!(
            state
                .channels
                .iter()
                .flatten()
                .all(|channel| channel.local_cid != local_cid),
            "a matching request closes the channel"
        );
    }

    fn disconnection_response_with_wrong_cids_is_discarded(direction: ChannelDirection) {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_channel(direction);
        state
            .disconnect(ChannelId::from_raw(local_cid), now)
            .unwrap();
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::DISCONNECTION_REQUEST);
        let identifier = request[5];
        let remote_cid = u16::from_le_bytes([request[8], request[9]]);
        assert_eq!(u16::from_le_bytes([request[10], request[11]]), local_cid);

        for (destination_cid, source_cid) in [
            (remote_cid.wrapping_add(1), local_cid),
            (remote_cid, local_cid.wrapping_add(1)),
        ] {
            state
                .receive(
                    handle,
                    PbFlag::Complete,
                    &disconnection(
                        code::DISCONNECTION_RESPONSE,
                        identifier,
                        destination_cid,
                        source_cid,
                    ),
                    now,
                )
                .unwrap();

            let conn_index = state.connection_index(handle).unwrap();
            assert!(matches!(
                state.connections[conn_index].as_ref().unwrap().pending,
                Some(PendingRequest {
                    kind: PendingKind::Disconnect(_),
                    ..
                })
            ));
            let channel = state
                .channels
                .iter()
                .flatten()
                .find(|channel| channel.local_cid == local_cid)
                .unwrap();
            assert_eq!(channel.state, ChannelState::WaitDisconnect);
            assert_eq!(state.protocol_errors, 0, "silent discard is not an error");
        }

        // The transaction is still supervised and expires under RTX.
        let _ = state.handle_timeout(now.wrapping_add(Duration::from_secs(31)));
        assert!(
            state
                .channels
                .iter()
                .flatten()
                .all(|channel| channel.local_cid != local_cid)
        );
        let conn_index = state.connection_index(handle).unwrap();
        assert!(
            state.connections[conn_index]
                .as_ref()
                .unwrap()
                .pending
                .is_none()
        );
    }

    fn disconnection_response_with_matching_cids_closes(direction: ChannelDirection) {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_channel(direction);
        state
            .disconnect(ChannelId::from_raw(local_cid), now)
            .unwrap();
        let request = poll_signaling(&mut state, now);
        let identifier = request[5];
        let remote_cid = u16::from_le_bytes([request[8], request[9]]);

        state
            .receive(
                handle,
                PbFlag::Complete,
                &disconnection(
                    code::DISCONNECTION_RESPONSE,
                    identifier,
                    remote_cid,
                    local_cid,
                ),
                now,
            )
            .unwrap();

        assert!(
            state
                .channels
                .iter()
                .flatten()
                .all(|channel| channel.local_cid != local_cid),
            "a matching response closes the channel"
        );
        let conn_index = state.connection_index(handle).unwrap();
        assert!(
            state.connections[conn_index]
                .as_ref()
                .unwrap()
                .pending
                .is_none()
        );
    }

    #[test]
    fn disconnection_request_with_wrong_scid_is_discarded_in_both_directions() {
        disconnection_request_with_wrong_scid_is_discarded(ChannelDirection::Inbound);
        disconnection_request_with_wrong_scid_is_discarded(ChannelDirection::Outbound);
    }

    #[test]
    fn disconnection_request_with_matching_cids_closes_in_both_directions() {
        disconnection_request_with_matching_cids_closes(ChannelDirection::Inbound);
        disconnection_request_with_matching_cids_closes(ChannelDirection::Outbound);
    }

    /// §4: a retransmitted Connection Request whose source CID is already in
    /// use must repeat the original success response instead of rejecting it
    /// as `SourceCidAlreadyAllocated`.
    #[test]
    fn duplicate_connection_request_replays_success() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, _) =
            configure_state(ChannelDirection::Inbound, L2capModeMask::ALL);

        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&TEST_PSM.to_le_bytes());
        data.extend_from_slice(&PEER_CID.to_le_bytes());
        let request = signal_pdu(&command(code::CONNECTION_REQUEST, 1, &data));

        // The channel is already in CONFIG and owns `PEER_CID`.
        let effects = state
            .receive(handle, PbFlag::Complete, &request, now)
            .unwrap();
        assert!(effects.is_empty());

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONNECTION_RESPONSE);
        assert_eq!(response[5], 1);
        assert_eq!(
            u16::from_le_bytes([response[8], response[9]]),
            local_cid,
            "the replay names the allocated local CID"
        );
        assert_eq!(u16::from_le_bytes([response[10], response[11]]), PEER_CID);
        assert_eq!(
            u16::from_le_bytes([response[12], response[13]]),
            ConnectionResult::Success.as_raw(),
            "a retransmission must not be answered as already allocated"
        );
        assert_eq!(
            state.channels.iter().flatten().count(),
            1,
            "the retransmission must not allocate a second channel"
        );
    }

    /// §4: a retransmitted Disconnection Request for a channel that is already
    /// removed must repeat the original Disconnection Response instead of
    /// answering with an `Invalid CID` Command Reject.
    #[test]
    fn duplicate_disconnection_request_replays_response() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = open_channel(ChannelDirection::Inbound);
        let remote_cid = remote_cid_of(&state, local_cid);
        let request = disconnection(code::DISCONNECTION_REQUEST, 21, local_cid, remote_cid);

        state
            .receive(handle, PbFlag::Complete, &request, now)
            .unwrap();
        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::DISCONNECTION_RESPONSE);
        assert_eq!(response[5], 21);
        assert!(
            state
                .channels
                .iter()
                .flatten()
                .all(|channel| channel.local_cid != local_cid),
            "the channel is removed by the first request"
        );

        // The peer missed the response and retransmits the same request.
        state
            .receive(handle, PbFlag::Complete, &request, now)
            .unwrap();
        let replay = poll_signaling(&mut state, now);
        assert_eq!(replay, response, "the retransmission replays the response");
        assert_eq!(state.protocol_errors, 0);

        // A new request that reuses a different identifier is not a
        // retransmission and is still rejected for the missing channel.
        state
            .receive(
                handle,
                PbFlag::Complete,
                &disconnection(code::DISCONNECTION_REQUEST, 22, local_cid, remote_cid),
                now,
            )
            .unwrap();
        let reject = poll_signaling(&mut state, now);
        assert_eq!(reject[4], code::COMMAND_REJECT);
        assert_eq!(reject[5], 22);
        assert_eq!(
            u16::from_le_bytes([reject[8], reject[9]]),
            signal::reject_reason::INVALID_CID_IN_REQUEST
        );
    }

    #[test]
    fn disconnection_response_with_wrong_cids_is_discarded_in_both_directions() {
        disconnection_response_with_wrong_cids_is_discarded(ChannelDirection::Inbound);
        disconnection_response_with_wrong_cids_is_discarded(ChannelDirection::Outbound);
    }

    #[test]
    fn disconnection_response_with_matching_cids_closes_in_both_directions() {
        disconnection_response_with_matching_cids_closes(ChannelDirection::Inbound);
        disconnection_response_with_matching_cids_closes(ChannelDirection::Outbound);
    }

    /// A request split over a C=1 fragment and a final C=0 fragment is answered
    /// fragment by fragment, but only the C=0 fragment advances the channel and
    /// contributes the options that the state machine sees.
    #[test]
    fn fragmented_configure_request_is_processed_only_at_c0() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = basic_inbound_config();

        // First fragment: MTU 100, C=1.
        let mut mtu = std::vec::Vec::new();
        mtu.extend_from_slice(&[option::MTU, 2]);
        mtu.extend_from_slice(&100u16.to_le_bytes());
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_request_with_flags(
                    local_cid,
                    10,
                    signal::configure_flags::CONTINUATION,
                    &mtu,
                ),
                now,
            )
            .unwrap();

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response[5], 10, "each fragment is answered in kind");
        assert_eq!(
            response_flags(&response),
            signal::configure_flags::CONTINUATION,
            "the response mirrors C=1"
        );
        assert_eq!(response_result(&response), config_result::SUCCESS);

        let channel = state.channels.iter().flatten().next().unwrap();
        assert!(
            !channel.remote_cfg_received,
            "a C=1 fragment must not advance the state machine"
        );
        assert_eq!(channel.remote_mtu, None);

        // Second fragment: flush timeout, C=0. The MTU from the first fragment
        // is joined and parsed now.
        let mut flush = std::vec::Vec::new();
        flush.extend_from_slice(&[option::FLUSH_TIMEOUT, 2]);
        flush.extend_from_slice(&500u16.to_le_bytes());
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_request_with_flags(local_cid, 11, 0, &flush),
                now,
            )
            .unwrap();

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response[5], 11);
        assert_eq!(
            response_flags(&response),
            0,
            "the final response mirrors C=0"
        );
        assert_eq!(response_result(&response), config_result::SUCCESS);

        let channel = state.channels.iter().flatten().next().unwrap();
        assert!(channel.remote_cfg_received);
        assert_eq!(
            channel.remote_mtu,
            Some(100),
            "the first fragment is joined"
        );
        assert!(
            channel.remote_cfg_options.is_empty(),
            "the join buffer is reset"
        );
    }

    /// A Configure Response with C=1 keeps the transaction alive: the stack
    /// sends a null-option Configure Request and only processes the final C=0
    /// response.
    #[test]
    fn fragmented_configure_response_keeps_the_transaction_alive() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, configure_id) =
            configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response_with_flags(
                    local_cid,
                    configure_id,
                    signal::configure_flags::CONTINUATION,
                    config_result::SUCCESS,
                    &[],
                ),
                now,
            )
            .unwrap();

        let channel = state.channels.iter().flatten().next().unwrap();
        assert!(
            !channel.local_cfg_rsp_received,
            "a C=1 response must not complete the transaction"
        );

        // The stack asks for the rest with a null-option Configure Request.
        let follow_up = poll_signaling(&mut state, now);
        assert_eq!(follow_up[4], code::CONFIGURE_REQUEST);
        assert_eq!(
            u16::from_le_bytes([follow_up[10], follow_up[11]]),
            0,
            "the null-option follow-up has C=0"
        );
        assert_eq!(
            u16::from_le_bytes([follow_up[6], follow_up[7]]),
            4,
            "a null-option request carries only DCID and flags"
        );

        // The final C=0 response completes the local configuration.
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response_with_flags(
                    local_cid,
                    follow_up[5],
                    0,
                    config_result::SUCCESS,
                    &[],
                ),
                now,
            )
            .unwrap();
        let channel = state.channels.iter().flatten().next().unwrap();
        assert!(channel.local_cfg_rsp_received);
        assert!(channel.local_cfg_rsp_options.is_empty());
        let mut out = [0u8; 64];
        assert!(
            state.poll_tx(&mut out, 64, now).is_none(),
            "no further request is sent after C=0"
        );
    }

    /// Observations joined from C=1 fragments are bounded; an oversized
    /// accumulation is rejected and closes the channel without ever opening it.
    #[test]
    fn oversized_configure_request_accumulation_is_rejected() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = basic_inbound_config();

        // 56 bytes of an ignored hint option (type 0xBF, 54-byte value): the
        // most a single fragment can carry once the signaling headers are
        // accounted for.
        let mut hint = std::vec::Vec::new();
        hint.push(0xbf);
        hint.push(54);
        hint.extend_from_slice(&[0u8; 54]);
        assert_eq!(hint.len(), 56);
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_request_with_flags(
                    local_cid,
                    12,
                    signal::configure_flags::CONTINUATION,
                    &hint,
                ),
                now,
            )
            .unwrap();
        let response = poll_signaling(&mut state, now);
        assert_eq!(response_result(&response), config_result::SUCCESS);
        assert_eq!(
            response_flags(&response),
            signal::configure_flags::CONTINUATION
        );

        // A further 12 bytes push the join past the bounded buffer.
        let mut options = std::vec::Vec::new();
        options.extend_from_slice(&[option::MTU, 2]);
        options.extend_from_slice(&MIN_MTU.to_le_bytes());
        options.extend_from_slice(&[option::FLUSH_TIMEOUT, 2]);
        options.extend_from_slice(&0u16.to_le_bytes());
        options.extend_from_slice(&[option::FLUSH_TIMEOUT, 2]);
        options.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(options.len(), 12);
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_request_with_flags(local_cid, 13, 0, &options),
                now,
            )
            .unwrap();

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response_result(&response), config_result::REJECTED);
        assert!(
            effects
                .iter()
                .all(|effect| !matches!(effect, L2capEvent::ChannelOpened { .. })),
            "an oversized configuration must not open the channel"
        );
        assert!(matches!(
            effects.as_slice(),
            [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
        ));
        assert!(state.channels.iter().flatten().next().is_none());
    }

    /// A structurally malformed non-final fragment is rejected straight away:
    /// it is not joined with later fragments and the channel does not open.
    #[test]
    fn malformed_configure_fragment_is_rejected_without_opening() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = basic_inbound_config();

        // MTU declares two value octets but only one follows.
        let fragment = [option::MTU, 2, 0xa0];
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_request_with_flags(
                    local_cid,
                    14,
                    signal::configure_flags::CONTINUATION,
                    &fragment,
                ),
                now,
            )
            .unwrap();

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response_result(&response), config_result::REJECTED);
        assert_eq!(
            response_flags(&response),
            signal::configure_flags::CONTINUATION,
            "the response still mirrors the request's C bit"
        );
        assert!(matches!(
            effects.as_slice(),
            [L2capEvent::ChannelClosed { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
        ));
        assert!(state.channels.iter().flatten().next().is_none());
    }

    /// §4.5/§7.1.3: a Pending Configure Response keeps the request outstanding
    /// under ERTX; the final Success for the same identifier completes the local
    /// configuration and opens the channel exactly once.
    #[test]
    fn pending_configure_response_then_success_opens_once() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, configure_id) =
            configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

        // Complete the peer's direction so only the local response is missing.
        state
            .receive(
                handle,
                PbFlag::Complete,
                &ertm_configure_request(local_cid, 9),
                now,
            )
            .unwrap();
        let accept = poll_signaling(&mut state, now);
        assert_eq!(accept[4], code::CONFIGURE_RESPONSE);
        assert_eq!(response_result(&accept), config_result::SUCCESS);

        // Pending is not final: the request stays outstanding.
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, configure_id, config_result::PENDING),
                now,
            )
            .unwrap();
        let conn_index = state.connection_index(handle).unwrap();
        assert_eq!(
            state.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.pending)
                .map(|pending| pending.identifier),
            Some(configure_id),
            "a Pending response must keep the request alive"
        );
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(120))),
            "a Pending response switches to ERTX, capped by the 120 s configuration bound"
        );
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.state, ChannelState::Config);
        assert!(!channel.local_cfg_rsp_received);

        // 59 s after the Pending the channel is still alive; the 30 s RTX would
        // have closed it.
        assert!(
            state
                .handle_timeout(now.wrapping_add(Duration::from_secs(59)))
                .is_empty()
        );
        assert!(state.channels.iter().flatten().next().is_some());

        // The final Success for the same identifier completes the transaction.
        let final_now = now.wrapping_add(Duration::from_secs(59));
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, configure_id, config_result::SUCCESS),
                final_now,
            )
            .unwrap();
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::ChannelOpened { cid, .. }] if *cid == ChannelId::from_raw(local_cid)
            ),
            "expected the channel to open once: {effects:?}"
        );
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.state, ChannelState::Open);
        assert!(channel.local_cfg_rsp_received);

        // A duplicate final response is not a second open.
        let duplicate = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, configure_id, config_result::SUCCESS),
                final_now,
            )
            .unwrap();
        assert!(duplicate.is_empty());
        assert_eq!(state.protocol_errors, 1);
        assert_eq!(
            state
                .channels
                .iter()
                .flatten()
                .filter(|channel| channel.local_cid == local_cid)
                .count(),
            1
        );
    }

    /// A Pending response does not consume the transaction: the final negative
    /// result for the same identifier is still handled by the standard process,
    /// which retries in the other acceptable mode instead of opening.
    #[test]
    fn pending_configure_response_then_unacceptable_retries() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, configure_id) =
            configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, configure_id, config_result::PENDING),
                now,
            )
            .unwrap();

        let final_now = now.wrapping_add(Duration::from_secs(59));
        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(
                    local_cid,
                    configure_id,
                    config_result::UNACCEPTABLE_PARAMETERS,
                ),
                final_now,
            )
            .unwrap();
        assert!(
            effects
                .iter()
                .all(|effect| !matches!(effect, L2capEvent::ChannelOpened { .. })),
            "a rejection after Pending must not open the channel"
        );

        // The channel switches to Basic and re-requests in that mode.
        let replacement = poll_signaling(&mut state, final_now);
        assert_eq!(replacement[4], code::CONFIGURE_REQUEST);
        assert_eq!(
            &replacement[12..],
            &[
                option::MTU,
                2,
                MIN_MTU.to_le_bytes()[0],
                MIN_MTU.to_le_bytes()[1],
            ],
            "the retry must propose the other mode"
        );
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.mode, L2capMode::Basic);
        assert_eq!(channel.state, ChannelState::Config);
        assert!(!channel.local_cfg_rsp_received);
    }

    /// A rejected Flush Timeout is retried with the value the peer proposed in
    /// its negative response, not with the rejected value again (§7.1.4 rule 3).
    #[test]
    fn unacceptable_configure_response_uses_proposed_flush_timeout() {
        let now = Instant::from_micros(0);
        let params = L2capChannelParams::basic(MIN_MTU).with_flush_timeout(500);
        let (mut state, handle, local_cid, configure_id, rejected) = outbound_config_with(params);
        assert_eq!(
            signal::parse_config_options(&rejected[12..])
                .unwrap()
                .flush_timeout,
            Some(500),
            "the rejected request carries the local value"
        );

        let mut options = std::vec::Vec::new();
        options.extend_from_slice(&[option::FLUSH_TIMEOUT, 2]);
        options.extend_from_slice(&200u16.to_le_bytes());
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response_with_flags(
                    local_cid,
                    configure_id,
                    0,
                    config_result::UNACCEPTABLE_PARAMETERS,
                    &options,
                ),
                now,
            )
            .unwrap();

        let retried = poll_signaling(&mut state, now);
        assert_eq!(retried[4], code::CONFIGURE_REQUEST);
        assert_ne!(retried, rejected, "the retry must not repeat the request");
        let parsed = signal::parse_config_options(&retried[12..]).unwrap();
        assert_eq!(parsed.flush_timeout, Some(200));
        assert_eq!(parsed.mtu, Some(MIN_MTU));
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.params.flush_timeout, Some(200));
        assert!(channel.local_cfg_retried);
        assert!(channel.local_cfg_sent);
    }

    /// A rejected RFC option is retried with the mode and parameters the peer
    /// proposed instead of switching modes or repeating the rejected values.
    #[test]
    fn unacceptable_configure_response_uses_proposed_ertm_parameters() {
        let now = Instant::from_micros(0);
        let params = L2capChannelParams::enhanced_retransmission(MIN_MTU, ErtmParams::new())
            .with_accept_modes(L2capModeMask::ENHANCED_RETRANSMISSION);
        let (mut state, handle, local_cid, configure_id, rejected) = outbound_config_with(params);

        let proposed = ErtmParams {
            tx_window: 4,
            max_transmit: 2,
            retransmission_timeout: 0,
            monitor_timeout: 0,
            mps: 128,
            fcs: true,
        };
        let mut options = std::vec::Vec::new();
        options.extend_from_slice(&signal::encode_rfc_option(&proposed));
        options.extend_from_slice(&signal::encode_fcs_option(true));
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response_with_flags(
                    local_cid,
                    configure_id,
                    0,
                    config_result::UNACCEPTABLE_PARAMETERS,
                    &options,
                ),
                now,
            )
            .unwrap();

        let retried = poll_signaling(&mut state, now);
        assert_eq!(retried[4], code::CONFIGURE_REQUEST);
        assert_ne!(retried, rejected, "the retry must not repeat the request");
        let parsed = signal::parse_config_options(&retried[12..]).unwrap();
        assert_eq!(parsed.mode, Some(L2capMode::EnhancedRetransmission));
        let ertm = parsed.ertm.expect("an ERTM RFC option");
        assert_eq!(ertm.tx_window, proposed.tx_window);
        assert_eq!(ertm.max_transmit, proposed.max_transmit);
        assert_eq!(ertm.mps, proposed.mps);
        assert_eq!(
            ertm.retransmission_timeout, 0,
            "ACL-U request timeouts are zero"
        );
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
        assert_eq!(channel.params.ertm.tx_window, proposed.tx_window);
        assert!(channel.local_cfg_retried);
    }

    /// A rejected MTU is retried with the lower value the peer proposed.
    #[test]
    fn unacceptable_configure_response_uses_proposed_mtu() {
        let now = Instant::from_micros(0);
        let params = L2capChannelParams::basic(64);
        let (mut state, handle, local_cid, configure_id, rejected) = outbound_config_with(params);

        let mut options = std::vec::Vec::new();
        options.extend_from_slice(&[option::MTU, 2]);
        options.extend_from_slice(&MIN_MTU.to_le_bytes());
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response_with_flags(
                    local_cid,
                    configure_id,
                    0,
                    config_result::UNACCEPTABLE_PARAMETERS,
                    &options,
                ),
                now,
            )
            .unwrap();

        let retried = poll_signaling(&mut state, now);
        assert_eq!(retried[4], code::CONFIGURE_REQUEST);
        assert_ne!(retried, rejected, "the retry must not repeat the request");
        let parsed = signal::parse_config_options(&retried[12..]).unwrap();
        assert_eq!(parsed.mtu, Some(MIN_MTU));
        let channel = state.channels.iter().flatten().next().unwrap();
        assert_eq!(channel.local_mtu, MIN_MTU);
        assert_eq!(channel.params.mtu, MIN_MTU);
    }

    /// A negative response that proposes no acceptable alternative closes the
    /// channel instead of re-sending the same rejected request.
    #[test]
    fn unacceptable_configure_response_without_new_values_closes() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, configure_id) = configure_state(
            ChannelDirection::Outbound,
            L2capModeMask::ENHANCED_RETRANSMISSION,
        );

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(
                    local_cid,
                    configure_id,
                    config_result::UNACCEPTABLE_PARAMETERS,
                ),
                now,
            )
            .unwrap();

        let mut out = [0u8; 64];
        assert!(
            state.poll_tx(&mut out, 64, now).is_none(),
            "no doomed retry may be sent"
        );
        assert!(
            effects.iter().any(|effect| matches!(
                effect,
                L2capEvent::ChannelClosed { cid, .. } if cid.raw() == local_cid
            )),
            "the channel must close immediately: {effects:?}"
        );
        assert!(state.channels.iter().flatten().next().is_none());
    }

    /// A Pending response is supervised by ERTX, but the whole configuration
    /// still stops at the §7.1.4 120 s bound.
    #[test]
    fn pending_configure_response_uses_ertx() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, configure_id) =
            configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, configure_id, config_result::PENDING),
                now,
            )
            .unwrap();
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(120))),
            "ERTX must not extend configuration past 120 s"
        );

        // A response with a different identifier is out of order: it is counted
        // and leaves the outstanding transaction and its deadline untouched.
        let out_of_order = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(
                    local_cid,
                    configure_id.wrapping_add(1),
                    config_result::SUCCESS,
                ),
                now,
            )
            .unwrap();
        assert!(out_of_order.is_empty());
        assert_eq!(state.protocol_errors, 1);
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(120)))
        );

        // 59 s after the Pending the channel is still alive.
        assert!(
            state
                .handle_timeout(now.wrapping_add(Duration::from_secs(59)))
                .is_empty()
        );
        assert!(state.channels.iter().flatten().next().is_some());

        // The configuration bound still terminates the pending channel.
        let effects = state.handle_timeout(now.wrapping_add(Duration::from_secs(120)));
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::ChannelClosed { cid, reason, .. }]
                    if *cid == ChannelId::from_raw(local_cid) && *reason == Status::HOST_TIMEOUT
            ),
            "the pending channel did not time out: {effects:?}"
        );
        assert!(state.channels.iter().flatten().next().is_none());
        let conn_index = state.connection_index(handle).unwrap();
        assert!(
            state.connections[conn_index]
                .as_ref()
                .unwrap()
                .pending
                .is_none()
        );
    }

    /// §7.1.4: a peer that keeps the exchange alive with fragmented responses
    /// cannot stretch configuration past 120 s from its start.
    #[test]
    fn fragmented_configuration_cannot_outlive_120_seconds() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, configure_id) = configure_state_with_rtx(
            ChannelDirection::Outbound,
            L2capModeMask::ALL,
            Duration::from_secs(60),
        );

        // The first fragment arrives at the 60 s RTX limit. The follow-up
        // request would otherwise be bounded by another full RTX interval.
        let t60 = now.wrapping_add(Duration::from_secs(60));
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response_with_flags(
                    local_cid,
                    configure_id,
                    signal::configure_flags::CONTINUATION,
                    config_result::SUCCESS,
                    &[],
                ),
                t60,
            )
            .unwrap();
        let follow_up = poll_signaling(&mut state, t60);
        assert_eq!(follow_up[4], code::CONFIGURE_REQUEST);

        // A second fragment near the end of the window must not move the
        // deadline past the bound.
        let t119 = now.wrapping_add(Duration::from_secs(119));
        state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response_with_flags(
                    local_cid,
                    follow_up[5],
                    signal::configure_flags::CONTINUATION,
                    config_result::SUCCESS,
                    &[],
                ),
                t119,
            )
            .unwrap();
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(120))),
            "the configuration deadline must not exceed start + 120 s"
        );

        assert!(
            state
                .handle_timeout(now.wrapping_add(Duration::from_secs(119)))
                .is_empty()
        );
        let effects = state.handle_timeout(now.wrapping_add(Duration::from_secs(120)));
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::ChannelClosed { cid, reason, .. }]
                    if *cid == ChannelId::from_raw(local_cid) && *reason == Status::HOST_TIMEOUT
            ),
            "the configuration outlived the 120 s bound: {effects:?}"
        );
    }

    /// A result code outside Table 4.8 is a protocol violation: the channel is
    /// closed and the error counted.
    #[test]
    fn unknown_configure_result_closes_with_protocol_error() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, configure_id) =
            configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, configure_id, 0x0006),
                now,
            )
            .unwrap();
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::ChannelClosed { cid, reason, .. }]
                    if *cid == ChannelId::from_raw(local_cid)
                        && *reason == Status::HOST_PROTOCOL_ERROR
            ),
            "an unknown result must close the channel: {effects:?}"
        );
        assert_eq!(state.protocol_errors, 1);
        assert!(state.channels.iter().flatten().next().is_none());
    }

    /// Flow Spec Rejected (0x0005) is a defined negative result, so it closes
    /// the channel as a configuration failure without counting a protocol error.
    #[test]
    fn flow_spec_rejected_closes_as_a_negative_result() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid, configure_id) =
            configure_state(ChannelDirection::Outbound, L2capModeMask::ALL);

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &configure_response(local_cid, configure_id, config_result::FLOW_SPEC_REJECTED),
                now,
            )
            .unwrap();
        assert!(
            matches!(
                effects.as_slice(),
                [L2capEvent::ChannelClosed { cid, reason, .. }]
                    if *cid == ChannelId::from_raw(local_cid)
                        && *reason == Status::INVALID_HCI_COMMAND_PARAMETERS
            ),
            "flow spec rejection must close the channel: {effects:?}"
        );
        assert_eq!(state.protocol_errors, 0);
        assert!(state.channels.iter().flatten().next().is_none());
    }

    fn linked_state() -> (L2capState<2, 4, 64>, ConnHandle) {
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        (state, handle)
    }

    /// Builds a signaling frame payload from several commands.
    fn frame(commands: &[std::vec::Vec<u8>]) -> std::vec::Vec<u8> {
        let mut payload = std::vec::Vec::new();
        for command in commands {
            payload.extend_from_slice(command);
        }
        payload
    }

    fn poll_all_signaling(
        state: &mut L2capState<2, 4, 64>,
        now: Instant,
    ) -> std::vec::Vec<std::vec::Vec<u8>> {
        let mut pdus = std::vec::Vec::new();
        loop {
            let mut out = [0u8; 64];
            let capacity = out.len();
            let Some(tx) = state.poll_tx(&mut out, capacity, now) else {
                break;
            };
            assert_eq!(tx.pb, PbFlag::FirstNonFlushable);
            pdus.push(out[..tx.len].to_vec());
        }
        pdus
    }

    /// A C-frame may carry up to `MTU_sig / 4` minimum-size commands (§4).
    /// Every Echo Request in such a frame must be answered, in order, even
    /// though the old four-slot queue could hold only a quarter of them.
    #[test]
    fn full_echo_frame_is_answered_without_dropping_commands() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = linked_state();

        // 16 four-octet Echo Requests fill the 64-octet MTU_sig exactly.
        let commands: std::vec::Vec<_> = (1..=16u8)
            .map(|identifier| command(code::ECHO_REQUEST, identifier, &[]))
            .collect();
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&frame(&commands)),
                now,
            )
            .unwrap();

        let conn_index = state.connection_index(handle).unwrap();
        {
            let conn = state.connections[conn_index].as_ref().unwrap();
            assert!(
                conn.deferred_signaling.len() <= 4,
                "at most one four-octet command waits for a slot"
            );
        }
        assert_eq!(state.protocol_errors, 0, "a full queue is flow control");

        let responses = poll_all_signaling(&mut state, now);
        assert_eq!(responses.len(), 16, "every Echo Request must be answered");
        for (offset, response) in responses.iter().enumerate() {
            assert_eq!(response[4], code::ECHO_RESPONSE);
            assert_eq!(response[5], offset as u8 + 1, "responses stay in order");
        }

        let conn = state.connections[conn_index].as_ref().unwrap();
        assert!(conn.signal_tx.is_empty());
        assert!(conn.deferred_signaling.is_empty());
        assert_eq!(state.protocol_errors, 0);
    }

    /// A response code that matches no outstanding request is discarded, not
    /// rejected: §4.1 forbids sending a Command Reject for a response. An
    /// Information Response is the realistic case (a stale answer after an RTX
    /// retransmission); an Echo Response must be ignored the same way.
    #[test]
    fn uncorrelated_responses_are_ignored() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = linked_state();

        for response in [
            command(code::INFORMATION_RESPONSE, 1, &[1, 0, 8, 0]),
            command(code::ECHO_RESPONSE, 2, &[0xaa]),
        ] {
            state
                .receive(handle, PbFlag::Complete, &signal_pdu(&response), now)
                .unwrap();
        }

        let mut out = [0u8; 64];
        assert!(
            state.poll_tx(&mut out, 64, now).is_none(),
            "a response must not be answered"
        );
        assert_eq!(state.protocol_errors, 0);
    }

    /// §4: identifier 0x00 is invalid and shall never be used in any command or
    /// response. A command carrying it is dropped without an answer; the rest of
    /// the frame is still handled, and the violation is counted.
    #[test]
    fn identifier_zero_is_dropped_and_counted() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = linked_state();

        let payload = frame(&[
            command(code::ECHO_REQUEST, 0, &[]),
            command(code::ECHO_REQUEST, 7, &[]),
        ]);
        state
            .receive(handle, PbFlag::Complete, &signal_pdu(&payload), now)
            .unwrap();

        let responses = poll_all_signaling(&mut state, now);
        assert_eq!(responses.len(), 1, "the identifier-0 command is dropped");
        assert_eq!(responses[0][4], code::ECHO_RESPONSE);
        assert_eq!(responses[0][5], 7, "the rest of the frame is answered");
        assert_eq!(state.protocol_errors, 1);

        // An uncorrelated response is normally ignored without a counter bump,
        // but identifier 0x00 is invalid and is counted.
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::ECHO_RESPONSE, 0, &[])),
                now,
            )
            .unwrap();
        assert!(poll_all_signaling(&mut state, now).is_empty());
        assert_eq!(state.protocol_errors, 2);
    }

    /// §4.3: a Connection Response is exactly eight octets. A ninth octet is a
    /// malformed Data Length, so the command is rejected instead of silently
    /// ignoring the tail and completing the connection.
    #[test]
    fn over_long_connection_response_is_rejected_without_completing_connect() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = linked_state();

        let params = L2capChannelParams::enhanced_retransmission(MIN_MTU, ErtmParams::new())
            .with_accept_modes(L2capModeMask::ALL);
        let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONNECTION_REQUEST);

        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&PEER_CID.to_le_bytes());
        data.extend_from_slice(&cid.raw().to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());
        data.push(0xff);
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::CONNECTION_RESPONSE, request[5], &data)),
                now,
            )
            .unwrap();

        let reject = poll_signaling(&mut state, now);
        assert_eq!(reject[4], code::COMMAND_REJECT);
        assert_eq!(reject[5], request[5]);
        assert_eq!(
            &reject[8..10],
            &signal::reject_reason::NOT_UNDERSTOOD.to_le_bytes()
        );

        // The malformed response is not consumed: the connect stays pending and
        // the channel has not learned a remote CID.
        let conn_index = state.connection_index(handle).unwrap();
        assert!(
            state.connections[conn_index]
                .as_ref()
                .unwrap()
                .pending
                .is_some()
        );
        let channel = state
            .channels
            .iter()
            .flatten()
            .find(|channel| channel.local_cid == cid.raw())
            .unwrap();
        assert_eq!(channel.state, ChannelState::WaitConnectRsp);
        assert_eq!(channel.remote_cid, None);
    }

    /// The other fixed-size commands already compare `!=`: an extra octet must
    /// be treated as a malformed Data Length, not ignored.
    #[test]
    fn over_long_fixed_size_commands_are_rejected() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = linked_state();

        for (command_code, payload) in [
            (code::CONNECTION_REQUEST, &[0u8; 5][..]),
            (code::DISCONNECTION_REQUEST, &[0u8; 5][..]),
            (code::DISCONNECTION_RESPONSE, &[0u8; 5][..]),
            (code::INFORMATION_REQUEST, &[0u8; 3][..]),
        ] {
            state
                .receive(
                    handle,
                    PbFlag::Complete,
                    &signal_pdu(&command(command_code, 9, payload)),
                    now,
                )
                .unwrap();

            let reject = poll_signaling(&mut state, now);
            assert_eq!(reject[4], code::COMMAND_REJECT, "code {command_code:#x}");
            assert_eq!(reject[5], 9, "code {command_code:#x}");
            assert_eq!(
                &reject[8..10],
                &signal::reject_reason::NOT_UNDERSTOOD.to_le_bytes(),
                "code {command_code:#x}"
            );
        }
    }

    /// §4.1: a Command Reject always carries a two-octet Reason. A shorter
    /// payload is malformed, so it is counted and dropped instead of closing
    /// the pending transaction it names.
    #[test]
    fn short_command_reject_is_dropped_without_closing_the_channel() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = linked_state();

        let params = L2capChannelParams::enhanced_retransmission(MIN_MTU, ErtmParams::new())
            .with_accept_modes(L2capModeMask::ALL);
        let cid = state.connect_with(handle, TEST_PSM, params, now).unwrap();
        let request = poll_signaling(&mut state, now);

        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&command(code::COMMAND_REJECT, request[5], &[0x00])),
                now,
            )
            .unwrap();

        assert!(poll_all_signaling(&mut state, now).is_empty());
        assert_eq!(state.protocol_errors, 1);
        assert!(
            state
                .channels
                .iter()
                .flatten()
                .any(|channel| channel.local_cid == cid.raw()),
            "a malformed Command Reject must not close the pending channel"
        );
    }

    /// The response queue is shared with the single outstanding local request.
    /// A full inbound frame plus that request must still be answered; a command
    /// that does not fit yet is retained and resumed as TX slots free.
    #[test]
    fn shared_queue_keeps_a_local_request_and_answers_a_full_frame() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = linked_state();
        state
            .connect_with(handle, TEST_PSM, L2capChannelParams::basic(MIN_MTU), now)
            .unwrap();
        let conn_index = state.connection_index(handle).unwrap();
        assert_eq!(
            state.connections[conn_index]
                .as_ref()
                .unwrap()
                .signal_tx
                .len(),
            1,
            "the local Connection Request occupies the first slot"
        );

        let commands: std::vec::Vec<_> = (1..=16u8)
            .map(|identifier| command(code::ECHO_REQUEST, identifier, &[]))
            .collect();
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&frame(&commands)),
                now,
            )
            .unwrap();

        // The last two commands still wait for room, but they are retained, not
        // dropped.
        let conn = state.connections[conn_index].as_ref().unwrap();
        assert_eq!(conn.deferred_signaling.len(), 8);
        assert_eq!(state.protocol_errors, 0, "a full queue is flow control");

        let responses = poll_all_signaling(&mut state, now);
        assert_eq!(responses.len(), 17, "the request and all 16 responses");
        assert_eq!(responses[0][4], code::CONNECTION_REQUEST);
        for (offset, response) in responses[1..].iter().enumerate() {
            assert_eq!(response[4], code::ECHO_RESPONSE);
            assert_eq!(response[5], offset as u8 + 1, "responses stay in order");
        }

        let conn = state.connections[conn_index].as_ref().unwrap();
        assert!(conn.signal_tx.is_empty());
        assert!(
            conn.deferred_signaling.is_empty(),
            "the retained command must be resumed, not lost"
        );
        assert!(
            conn.pending.is_some(),
            "the local transaction stays outstanding"
        );
        assert_eq!(state.protocol_errors, 0);
    }

    /// A command resumed from the TX path can produce application events, which
    /// are returned through `deferred_effects` because the original `receive`
    /// call is already gone.
    #[test]
    fn effects_from_a_resumed_command_are_returned_from_the_tx_path() {
        let now = Instant::from_micros(0);
        let (mut state, handle, local_cid) = settled_config(ChannelDirection::Inbound);
        let conn_index = state.connection_index(handle).unwrap();
        let index = state
            .channels
            .iter()
            .position(|slot| {
                slot.as_ref()
                    .is_some_and(|channel| channel.local_cid == local_cid)
            })
            .unwrap();
        // The local direction is already configured; the peer's request opens it.
        state.channels[index]
            .as_mut()
            .unwrap()
            .local_cfg_rsp_received = true;

        let commands: std::vec::Vec<_> = (1..=16u8)
            .map(|identifier| command(code::ECHO_REQUEST, identifier, &[]))
            .collect();
        state
            .receive(
                handle,
                PbFlag::Complete,
                &signal_pdu(&frame(&commands)),
                now,
            )
            .unwrap();
        state
            .receive(
                handle,
                PbFlag::Complete,
                &ertm_configure_request(local_cid, 99),
                now,
            )
            .unwrap();
        assert!(
            !state.connections[conn_index]
                .as_ref()
                .unwrap()
                .deferred_signaling
                .is_empty(),
            "the Configure Request waits behind the queued responses"
        );

        let mut events = std::vec::Vec::new();
        loop {
            let mut out = [0u8; 64];
            let capacity = out.len();
            let Some(tx) = state.poll_tx(&mut out, capacity, now) else {
                break;
            };
            assert_eq!(tx.pb, PbFlag::FirstNonFlushable);
            events.extend(state.take_deferred_effects());
        }
        events.extend(state.take_deferred_effects());

        assert!(
            events.iter().any(|event| matches!(
                event,
                L2capEvent::ChannelOpened { cid, .. }
                    if *cid == ChannelId::from_raw(local_cid)
            )),
            "a resumed command's effects must reach the host: {events:?}"
        );
        assert_eq!(state.protocol_errors, 0);
        assert!(
            state.connections[conn_index]
                .as_ref()
                .unwrap()
                .deferred_signaling
                .is_empty()
        );
    }
}
