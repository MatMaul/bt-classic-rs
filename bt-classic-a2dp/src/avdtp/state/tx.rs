//! Outbound AVDTP command encoding and transmit scheduling.

use super::*;

impl Session {
    /// Returns whether `handle`'s link security satisfies the session policy.
    ///
    /// Security state is per ACL link; state reported for another link never
    /// satisfies this session's requirements.
    pub(super) fn security_ok_for(&self, handle: ConnHandle) -> bool {
        let state = if self.security_handle == Some(handle) {
            self.security
        } else {
            SecurityState::NONE
        };
        self.config.security.is_satisfied_by(state)
    }

    pub(super) fn security_ok(&self) -> bool {
        self.handle
            .is_some_and(|handle| self.security_ok_for(handle))
    }

    pub(super) fn require_stream(&self, seid: u8, state: StreamState) -> Result<(), Error> {
        match self.stream {
            Some(stream) if stream.remote_seid == seid && stream.state == state => Ok(()),
            _ => Err(Error::UnexpectedState),
        }
    }

    pub(super) fn next_label(&mut self) -> u8 {
        let label = self.next_label & 0x0f;
        self.next_label = (self.next_label + 1) & 0x0f;
        label
    }

    pub(super) fn send_command(
        &mut self,
        now: Instant,
        signal: SignalId,
        context: TxContext,
        body: Body<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        if self.signaling.is_none() {
            return Err(Error::UnexpectedState);
        }
        if self.pending_transaction.is_some() {
            debug!(
                "avdtp",
                "command deferred",
                text("another signaling transaction is in flight")
            );
            return Err(Error::WouldBlock);
        }
        if !self.security_ok() {
            let handle = self.handle.ok_or(Error::UnexpectedState)?;
            warn!(
                "avdtp",
                "command blocked by security",
                u8("signal", signal.as_raw())
            );
            self.emit(Event::SecurityRequired {
                handle,
                requirements: self.config.security,
            });
            return Err(Error::InsufficientSecurity);
        }

        let mut buffer = [0u8; MAX_SIGNAL_MESSAGE];
        let seid = body.seid();
        let len = signal::encode_body(&mut buffer, body)?;
        let label = self.next_label();
        self.enqueue_message(
            label,
            MessageType::Command,
            Some(signal),
            seid,
            &buffer[..len],
        )?;
        self.pending_transaction = Some(PendingTransaction {
            label,
            signal,
            deadline: now.wrapping_add(self.config.response_timeout),
            context,
        });
        if let Err(error) = self.schedule_tx() {
            self.pending_transaction = None;
            self.tx_queue.pop_back();
            return Err(error);
        }
        Ok(())
    }

    /// Returns whether `context` addresses `seid`.
    pub(super) fn context_targets_seid(&self, context: TxContext, seid: u8) -> bool {
        match context {
            TxContext::Discover => false,
            TxContext::DelayReporting { .. } => {
                self.stream.is_some_and(|stream| stream.remote_seid == seid)
            }
            TxContext::SetConfiguration { acp_seid, .. } => acp_seid == seid,
            TxContext::GetCapabilities { seid: target }
            | TxContext::GetAllCapabilities { seid: target }
            | TxContext::GetConfiguration { seid: target }
            | TxContext::Reconfigure { seid: target, .. }
            | TxContext::Open { seid: target }
            | TxContext::Start { seid: target }
            | TxContext::Close { seid: target, .. }
            | TxContext::Suspend { seid: target }
            | TxContext::Abort { seid: target, .. } => target == seid,
        }
    }

    /// Sends an Abort command through the transaction model.
    ///
    /// Any outstanding transaction for the same SEID is cancelled and queued
    /// commands/fragments for it are flushed. Per §8.3, a fragmented message
    /// may only be interrupted by an Abort that addresses the same SEID.
    pub(super) fn send_abort_command(
        &mut self,
        now: Instant,
        seid: u8,
        previous: Option<StreamState>,
    ) -> Result<(), Error> {
        self.now = now;
        if self.signaling.is_none() {
            return Err(Error::UnexpectedState);
        }
        if !self.security_ok() {
            let handle = self.handle.ok_or(Error::UnexpectedState)?;
            warn!(
                "avdtp",
                "command blocked by security",
                u8("signal", SignalId::Abort.as_raw())
            );
            self.emit(Event::SecurityRequired {
                handle,
                requirements: self.config.security,
            });
            return Err(Error::InsufficientSecurity);
        }
        if let Some(pending) = self.pending_transaction
            && !self.context_targets_seid(pending.context, seid)
        {
            debug!(
                "avdtp",
                "abort deferred",
                text("another signaling transaction is in flight")
            );
            return Err(Error::WouldBlock);
        }

        let mut buffer = [0u8; MAX_SIGNAL_MESSAGE];
        let len = signal::encode_body(&mut buffer, Body::Seid(seid))?;
        let label = self.next_label();
        let flush_front = self.tx_queue.front().is_some_and(|message| {
            abort_flushes(message, seid) && message.started && message.offset < message.body_len
        });
        let remaining = self
            .tx_queue
            .iter()
            .filter(|message| !abort_flushes(message, seid))
            .count();
        if remaining + 1 > MAX_PENDING_SIGNALS {
            return Err(Error::WouldBlock);
        }

        self.pending_transaction = None;
        self.tx_queue
            .retain(|message| !abort_flushes(message, seid));
        if flush_front {
            self.discard_pending_signaling_sends();
        }

        let mut message = PendingSignal {
            label,
            message_type: MessageType::Command,
            signal: Some(SignalId::Abort),
            seid: Some(seid),
            body: [0; MAX_SIGNAL_MESSAGE],
            body_len: len,
            offset: 0,
            started: false,
        };
        message.body[..len].copy_from_slice(&buffer[..len]);
        if flush_front {
            self.tx_queue
                .push_front(message)
                .map_err(|_| Error::WouldBlock)?;
        } else {
            self.tx_queue
                .push_back(message)
                .map_err(|_| Error::WouldBlock)?;
        }
        self.pending_transaction = Some(PendingTransaction {
            label,
            signal: SignalId::Abort,
            deadline: now.wrapping_add(self.config.response_timeout),
            context: TxContext::Abort { seid, previous },
        });
        self.schedule_tx()
    }

    /// Drops signaling Send actions that have not reached the transport yet.
    pub(super) fn discard_pending_signaling_sends(&mut self) {
        if self.pending_sends == 0 {
            return;
        }
        self.actions
            .retain(|action| !matches!(action, ActionMeta::Send { .. }));
        self.pending_sends = 0;
        self.action_data_len = 0;
        self.tx_in_flight = false;
    }

    pub(super) fn enqueue_message(
        &mut self,
        label: u8,
        message_type: MessageType,
        signal: Option<SignalId>,
        seid: Option<u8>,
        body: &[u8],
    ) -> Result<(), Error> {
        if body.len() > MAX_SIGNAL_MESSAGE {
            return Err(Error::InvalidParameter);
        }
        if self.tx_queue.is_full() {
            return Err(Error::WouldBlock);
        }
        let mut message = PendingSignal {
            label,
            message_type,
            signal,
            seid,
            body: [0; MAX_SIGNAL_MESSAGE],
            body_len: body.len(),
            offset: 0,
            started: false,
        };
        message.body[..body.len()].copy_from_slice(body);
        self.tx_queue
            .push_back(message)
            .map_err(|_| Error::WouldBlock)
    }

    pub(super) fn schedule_tx(&mut self) -> Result<(), Error> {
        if self.tx_in_flight {
            return Ok(());
        }
        let Some(cid) = self.signaling else {
            return Ok(());
        };
        let Some(message) = self.tx_queue.front_mut() else {
            return Ok(());
        };
        let max =
            usize::from(self.config.max_signal_packet).min(usize::from(self.config.signaling_mtu));
        let mut packet = [0u8; MAX_SIGNAL_PACKET];
        let remaining = message.body_len - message.offset;

        let (len, new_offset, new_started, finish) = if !message.started {
            if message.message_type == MessageType::GeneralReject || remaining + 2 <= max {
                let header = Header {
                    transaction: message.label,
                    packet_type: PacketType::Single,
                    message_type: message.message_type,
                };
                let len = signal::encode_single(
                    &mut packet,
                    header,
                    message.signal,
                    &message.body[message.offset..message.body_len],
                )?;
                (len, message.body_len, true, true)
            } else {
                let signal = message.signal.ok_or(Error::InvalidParameter)?;
                let header = Header {
                    transaction: message.label,
                    packet_type: PacketType::Start,
                    message_type: message.message_type,
                };
                let chunk = max - 3;
                let end = message.offset + chunk;
                let packets = fragmented_packet_count(message.body_len, max)?;
                let len = signal::encode_start(
                    &mut packet,
                    header,
                    signal,
                    packets,
                    &message.body[message.offset..end],
                )?;
                (len, end, true, false)
            }
        } else if remaining < max {
            let header = Header {
                transaction: message.label,
                packet_type: PacketType::End,
                message_type: message.message_type,
            };
            let len = signal::encode_end(
                &mut packet,
                header,
                &message.body[message.offset..message.body_len],
            )?;
            (len, message.body_len, true, true)
        } else {
            let header = Header {
                transaction: message.label,
                packet_type: PacketType::Continue,
                message_type: message.message_type,
            };
            let chunk = max - 1;
            let end = message.offset + chunk;
            let len =
                signal::encode_continue(&mut packet, header, &message.body[message.offset..end])?;
            (len, end, true, false)
        };

        self.queue_send(cid, &packet[..len])?;
        if let Some(message) = self.tx_queue.front_mut() {
            message.offset = new_offset;
            message.started = new_started;
        }
        if finish {
            self.tx_queue.pop_front();
        }
        self.tx_in_flight = true;
        Ok(())
    }
}

/// Returns whether an Abort for `seid` flushes this queued signal.
///
/// Only commands addressed to the same SEID are flushed; responses and other
/// transactions are left on the wire.
fn abort_flushes(message: &PendingSignal, seid: u8) -> bool {
    message.message_type == MessageType::Command && message.seid == Some(seid)
}
