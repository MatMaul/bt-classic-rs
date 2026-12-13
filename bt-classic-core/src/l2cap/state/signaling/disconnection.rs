use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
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
}
