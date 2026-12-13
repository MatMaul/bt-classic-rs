//! Signaling-channel ingress: command dispatch, the shared rejection helpers,
//! and deferred-command retention.
//!
//! The command handlers are split by family under `signaling/`, matching the
//! `use super::*;` convention used elsewhere in the state machine.

use super::*;

mod configure;
mod connection;
mod disconnection;
mod information;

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
mod tests;
