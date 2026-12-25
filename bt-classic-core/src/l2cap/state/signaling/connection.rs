use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    pub(super) fn handle_connection_request(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        let Some((decoded_psm, source_cid)) = signal::decode_connection_request_psm(command.data)
        else {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        };
        let (handle, security) = {
            let connection = self.connections[conn_index]
                .as_ref()
                .ok_or(Error::NotFound)?;
            (connection.handle, connection.security)
        };
        let psm = match decoded_psm {
            signal::DecodedPsm::TwoOctet(psm) => psm.get(),
            signal::DecodedPsm::Extended => {
                // §4.2 permits a PSM longer than two octets. The registry only
                // stores two-octet PSM values, so no local service can match a
                // longer field: answer with `PSM Not Supported` instead of
                // rejecting the command.
                warn!(
                    "l2cap",
                    "connection request for a multi-octet psm",
                    |line| {
                        line.u16("handle", handle.raw());
                    }
                );
                let response =
                    response_data(0, source_cid, ConnectionResult::PsmNotSupported.as_raw(), 0);
                self.send_response(
                    conn_index,
                    command.identifier,
                    code::CONNECTION_RESPONSE,
                    &response,
                )?;
                return Ok(());
            }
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
        // A security-held request is answered with Pending, so the peer's ERTX
        // and the local ERTX bound govern it (§4.3, §6.2.2).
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
            if let Some(channel) = self.channels[channel_index].as_mut() {
                channel.pending_connection_response = true;
                channel.deadline = Some(now.wrapping_add(self.ertx));
            }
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

        // Security is satisfied, but the application must still decide: either
        // the PSM is registered for manual accept, or the policy asks the
        // application to authorize the service. Hold the request and tell the
        // peer it is pending so its RTX is replaced by ERTX (§6.1.1 Table 6.1,
        // §6.2.2); the final response follows `accept`/`reject`.
        if !policy.auto_accept || policy.security.authorization {
            let response = response_data(0, source_cid, ConnectionResult::Pending.as_raw(), 0);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;
            if let Some(channel) = self.channels[channel_index].as_mut() {
                // §6.2.2: the Pending response replaces RTX with ERTX, giving
                // the application up to 300 s to decide.
                channel.pending_connection_response = true;
                channel.deadline = Some(now.wrapping_add(self.ertx));
            }
            debug!("l2cap", "connection request", |line| {
                line.u16("psm", psm);
                line.text(if policy.auto_accept {
                    "awaiting authorization"
                } else {
                    "forwarded to application"
                });
            });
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
            line.text("auto-accepted");
        });

        let response = response_data(local_cid, source_cid, ConnectionResult::Success.as_raw(), 0);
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
            let duplicate = self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.pending)
                .is_some_and(|pending| pending.pending_response_received);
            if duplicate {
                // §4: a duplicate Pending response is silently discarded and
                // must not restart the ERTX timer (§6.2.2).
                return Ok(());
            }
            if let Some(pending) = self.connections[conn_index]
                .as_mut()
                .and_then(|conn| conn.pending.as_mut())
            {
                pending.pending_response_received = true;
            }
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
        channel.remote_cfg_received = false;
        channel.remote_cfg_rsp_sent = false;
        channel.start_configuration(now, self.rtx);

        merge_effects(effects, self.start_next_configuration(conn_index, now));
        Ok(())
    }
}
