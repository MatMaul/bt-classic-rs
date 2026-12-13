use super::*;

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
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
}
