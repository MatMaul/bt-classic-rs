//! Outbound AVDTP command encoding and transmit scheduling.

use super::*;

impl Session {
    pub(super) fn security_ok(&self) -> bool {
        self.config.security.is_satisfied_by(self.security)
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
        let len = signal::encode_body(&mut buffer, body)?;
        let label = self.next_label();
        self.enqueue_message(label, MessageType::Command, Some(signal), &buffer[..len])?;
        self.pending_transaction = Some(PendingTransaction {
            label,
            signal,
            deadline: now.wrapping_add(self.config.response_timeout),
            context,
        });
        self.schedule_tx()
    }

    pub(super) fn enqueue_message(
        &mut self,
        label: u8,
        message_type: MessageType,
        signal: Option<SignalId>,
        body: &[u8],
    ) -> Result<(), Error> {
        if body.len() > MAX_SIGNAL_MESSAGE || self.tx_queue.is_full() {
            return Err(Error::WouldBlock);
        }
        let mut message = PendingSignal {
            label,
            message_type,
            signal,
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
