//! Inbound AVDTP command and response handlers.

use super::*;

/// Replaces the application service capabilities in `previous` with `update`.
///
/// Reconfigure only carries Media Codec or Content Protection capabilities;
/// transport capabilities such as Media Transport and Delay Reporting remain
/// configured as they were.
fn merge_reconfigured_capabilities(
    previous: &Capabilities,
    update: &Capabilities,
) -> Result<Capabilities, ProtocolError> {
    let mut buffer = [0u8; MAX_CAPABILITY_LEN];
    let mut len = 0usize;
    for capability in signal::capabilities(previous.as_slice()) {
        let capability = capability?;
        if update.contains_category(capability.category) {
            continue;
        }
        len += signal::encode_capability(&mut buffer[len..], capability.category, capability.data)?;
    }
    for capability in signal::capabilities(update.as_slice()) {
        let capability = capability?;
        len += signal::encode_capability(&mut buffer[len..], capability.category, capability.data)?;
    }
    Capabilities::new(&buffer[..len])
}

impl Session {
    pub(super) fn handle_command(
        &mut self,
        transaction: u8,
        signal: SignalId,
        data: &[u8],
    ) -> Result<(), Error> {
        if !signal.is_known() {
            self.counters.unsupported_signals = self.counters.unsupported_signals.saturating_add(1);
            warn!("avdtp", "unsupported signal", u8("signal", signal.as_raw()));
            return self.send_general_reject(transaction, signal);
        }

        let body = match signal::decode_body(signal, MessageType::Command, data) {
            Ok(body) => body,
            Err(error) => {
                self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
                self.counters.rejected_commands = self.counters.rejected_commands.saturating_add(1);
                return self.send_reject(transaction, signal, error);
            }
        };

        if matches!(
            signal,
            SignalId::SetConfiguration
                | SignalId::GetConfiguration
                | SignalId::Reconfigure
                | SignalId::Open
                | SignalId::Start
                | SignalId::Close
                | SignalId::Suspend
                | SignalId::DelayReporting
        ) && !self.security_ok()
        {
            warn!(
                "avdtp",
                "command blocked by security",
                u8("signal", signal.as_raw())
            );
            if let Some(handle) = self.handle {
                self.emit(Event::SecurityRequired {
                    handle,
                    requirements: self.config.security,
                });
            }
            if let Body::Seids(seids) = body
                && matches!(signal, SignalId::Start | SignalId::Suspend)
                && let Some(seid) = seids.first()
            {
                return self.send_reject_with_seid(
                    transaction,
                    signal,
                    seid,
                    ProtocolError::BadState,
                );
            }
            return self.send_reject(transaction, signal, ProtocolError::BadState);
        }

        match (signal, body) {
            (SignalId::Discover, Body::Empty) => self.handle_discover(transaction),
            (SignalId::GetCapabilities | SignalId::GetAllCapabilities, Body::Seid(seid)) => {
                self.handle_get_capabilities(transaction, signal, seid)
            }
            (
                SignalId::SetConfiguration,
                Body::Configuration {
                    acp_seid,
                    int_seid: Some(int_seid),
                    capabilities,
                },
            ) => self.handle_set_configuration(transaction, acp_seid, int_seid, capabilities),
            (SignalId::GetConfiguration, Body::Seid(seid)) => {
                self.handle_get_configuration(transaction, seid)
            }
            (
                SignalId::Reconfigure,
                Body::Configuration {
                    acp_seid,
                    int_seid: None,
                    capabilities,
                },
            ) => self.handle_reconfigure(transaction, acp_seid, capabilities),
            (SignalId::Open, Body::Seid(seid)) => self.handle_open(transaction, seid),
            (SignalId::Start, Body::Seids(seids)) => self.handle_start(transaction, seids),
            (SignalId::Suspend, Body::Seids(seids)) => self.handle_suspend(transaction, seids),
            (SignalId::Close, Body::Seid(seid)) => self.handle_close(transaction, seid),
            (SignalId::Abort, Body::Seid(seid)) => self.handle_abort(transaction, seid),
            (SignalId::SecurityControl, Body::Security { .. }) => {
                self.counters.unsupported_signals =
                    self.counters.unsupported_signals.saturating_add(1);
                self.send_reject(transaction, signal, ProtocolError::NotSupportedCommand)
            }
            (SignalId::DelayReporting, Body::Delay { acp_seid, delay }) => {
                self.handle_delay_reporting(transaction, acp_seid, delay)
            }
            _ => self.send_reject(transaction, signal, ProtocolError::BadLength),
        }
    }

    pub(super) fn handle_discover(&mut self, transaction: u8) -> Result<(), Error> {
        if self.local_seps.is_empty() {
            // §8.6.2: an AVDTP_DISCOVER_RSP shall carry at least one SEP. A
            // session with no local endpoint cannot answer a Discover.
            return self.send_reject(transaction, SignalId::Discover, ProtocolError::BadState);
        }
        let mut buffer = [0u8; MAX_LOCAL_SEPS * signal::SEP_INFO_LEN];
        let mut len = 0;
        for sep in &self.local_seps {
            let encoded = sep.info().encode();
            buffer[len..len + signal::SEP_INFO_LEN].copy_from_slice(&encoded);
            len += signal::SEP_INFO_LEN;
        }
        self.send_accept(
            transaction,
            SignalId::Discover,
            Body::Discover(&buffer[..len]),
        )
    }

    pub(super) fn handle_get_capabilities(
        &mut self,
        transaction: u8,
        signal: SignalId,
        seid: u8,
    ) -> Result<(), Error> {
        let mut buffer = [0u8; MAX_CAPABILITY_LEN];
        let len = match self.local_seps.iter().find(|sep| sep.seid == seid) {
            Some(sep) => {
                let capabilities = sep.capabilities();
                let len = capabilities.len().min(MAX_CAPABILITY_LEN);
                buffer[..len].copy_from_slice(&capabilities[..len]);
                len
            }
            None => {
                return self.send_reject(transaction, signal, ProtocolError::BadAcpSeid);
            }
        };
        self.send_accept(transaction, signal, Body::Capabilities(&buffer[..len]))
    }

    pub(super) fn handle_set_configuration(
        &mut self,
        transaction: u8,
        acp_seid: u8,
        int_seid: u8,
        capabilities: &[u8],
    ) -> Result<(), Error> {
        let Some(local) = self
            .local_seps
            .iter()
            .copied()
            .find(|sep| sep.seid == acp_seid)
        else {
            return self.send_reject(
                transaction,
                SignalId::SetConfiguration,
                ProtocolError::BadAcpSeid,
            );
        };
        if local.state != StreamState::Idle
            || self.stream.is_some()
            || matches!(
                self.pending_transaction
                    .map(|transaction| transaction.context),
                Some(TxContext::SetConfiguration { .. })
            )
        {
            return self.send_reject(
                transaction,
                SignalId::SetConfiguration,
                ProtocolError::SepInUse,
            );
        }
        if local.media_type != MediaType::Audio {
            return self.send_reject(
                transaction,
                SignalId::SetConfiguration,
                ProtocolError::BadServiceCategory,
            );
        }
        let capabilities = match Capabilities::new_configuration(capabilities) {
            Ok(capabilities) => capabilities,
            Err(error) => {
                return self.send_reject_category(
                    transaction,
                    SignalId::SetConfiguration,
                    CapabilityRejection::new(error.category, error.error),
                );
            }
        };
        if let Err(rejection) = self.validate_configuration(&local, &capabilities, false) {
            return self.send_reject_category(transaction, SignalId::SetConfiguration, rejection);
        }
        // §8.21.9: a SNK that supports Delay Reporting shall always configure
        // Delay Reporting when the remote SRC SEP offered it.
        if local.tsep == SepType::Sink
            && signal::find_capability(local.capabilities(), category::DELAY_REPORTING).is_some()
            && self
                .remote_sep(int_seid)
                .is_some_and(|sep| sep.contains_category(category::DELAY_REPORTING))
            && !capabilities.contains_category(category::DELAY_REPORTING)
        {
            return self.send_reject_category(
                transaction,
                SignalId::SetConfiguration,
                CapabilityRejection::new(
                    category::DELAY_REPORTING,
                    ProtocolError::UnsupportedConfiguration,
                ),
            );
        }
        let tsep = local.tsep;
        let media_type = local.media_type;

        if self.remote_sep(int_seid).is_none() {
            let remote = RemoteSep::inferred(int_seid, tsep.opposite(), media_type)?;
            self.remote_seps
                .push(remote)
                .map_err(|_| Error::NoResources)?;
        } else if self.remote_sep(int_seid).map(|sep| sep.tsep) != Some(tsep.opposite()) {
            return self.send_reject(
                transaction,
                SignalId::SetConfiguration,
                ProtocolError::BadAcpSeid,
            );
        }

        self.stream = Some(ActiveStream {
            local_seid: acp_seid,
            remote_seid: int_seid,
            state: StreamState::Configured,
            initiator: false,
            capabilities,
            media: MediaState::None,
            media_cid: None,
        });
        if let Some(local) = self.local_seps.iter_mut().find(|sep| sep.seid == acp_seid) {
            local.state = StreamState::Configured;
        }
        self.send_accept(transaction, SignalId::SetConfiguration, Body::Empty)?;
        info!(
            "avdtp",
            "stream configured",
            u8("local_seid", acp_seid),
            u8("remote_seid", int_seid)
        );
        self.emit(Event::Configured {
            local_seid: acp_seid,
            remote_seid: int_seid,
        });
        Ok(())
    }

    /// Validates a requested capability list against a local endpoint.
    pub(super) fn validate_configuration(
        &self,
        local: &LocalSep,
        capabilities: &Capabilities,
        reconfigure: bool,
    ) -> Result<(), CapabilityRejection> {
        // The list has already passed semantic validation through
        // `Capabilities::new_configuration`; this pass applies the
        // configuration-specific rules.
        let mut seen = 0u16;
        let mut has_transport = false;
        for capability in signal::capabilities(capabilities.as_slice()) {
            let capability = capability.map_err(|error| CapabilityRejection::new(0, error))?;
            let category = capability.category;
            let bit = 1u16 << category;
            seen |= bit;
            if category == category::MEDIA_TRANSPORT {
                has_transport = true;
            }
            if reconfigure
                && !matches!(
                    category,
                    category::MEDIA_CODEC | category::CONTENT_PROTECTION
                )
            {
                return Err(CapabilityRejection::new(
                    category,
                    ProtocolError::InvalidCapabilities,
                ));
            }
            if !reconfigure
                && matches!(
                    category,
                    category::REPORTING
                        | category::RECOVERY
                        | category::HEADER_COMPRESSION
                        | category::MULTIPLEXING
                )
            {
                return Err(CapabilityRejection::new(
                    category,
                    ProtocolError::UnsupportedConfiguration,
                ));
            }
        }
        if reconfigure {
            if seen & ((1u16 << category::MEDIA_CODEC) | (1u16 << category::CONTENT_PROTECTION))
                == 0
            {
                return Err(CapabilityRejection::new(0, ProtocolError::BadPayloadFormat));
            }
        } else if !has_transport {
            return Err(CapabilityRejection::new(0, ProtocolError::BadPayloadFormat));
        }
        if let Some(validator) = self.capability_validator {
            validator(local.capabilities(), capabilities.as_slice(), reconfigure)?;
        }
        for capability in signal::capabilities(capabilities.as_slice()) {
            let capability = capability.map_err(|error| CapabilityRejection::new(0, error))?;
            if !signal::capabilities(local.capabilities())
                .flatten()
                .any(|local_capability| local_capability.category == capability.category)
            {
                return Err(CapabilityRejection::new(
                    capability.category,
                    ProtocolError::UnsupportedConfiguration,
                ));
            }
        }
        Ok(())
    }

    pub(super) fn handle_get_configuration(
        &mut self,
        transaction: u8,
        seid: u8,
    ) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(
                transaction,
                SignalId::GetConfiguration,
                ProtocolError::BadState,
            );
        };
        if stream.local_seid != seid
            || !matches!(
                stream.state,
                StreamState::Configured | StreamState::Open | StreamState::Streaming
            )
        {
            return self.send_reject(
                transaction,
                SignalId::GetConfiguration,
                ProtocolError::BadState,
            );
        }
        let mut buffer = [0u8; MAX_CAPABILITY_LEN];
        let len = stream.capabilities.write_to(&mut buffer);
        self.send_accept(
            transaction,
            SignalId::GetConfiguration,
            Body::Capabilities(&buffer[..len]),
        )
    }

    pub(super) fn handle_reconfigure(
        &mut self,
        transaction: u8,
        seid: u8,
        capabilities: &[u8],
    ) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(transaction, SignalId::Reconfigure, ProtocolError::BadState);
        };
        if stream.local_seid != seid || stream.state != StreamState::Open {
            return self.send_reject(transaction, SignalId::Reconfigure, ProtocolError::BadState);
        }
        let capabilities = match Capabilities::new_configuration(capabilities) {
            Ok(capabilities) => capabilities,
            Err(error) => {
                return self.send_reject_category(
                    transaction,
                    SignalId::Reconfigure,
                    CapabilityRejection::new(error.category, error.error),
                );
            }
        };
        let Some(local) = self.local_seps.iter().copied().find(|sep| sep.seid == seid) else {
            return self.send_reject(transaction, SignalId::Reconfigure, ProtocolError::BadState);
        };
        if let Err(rejection) = self.validate_configuration(&local, &capabilities, true) {
            return self.send_reject_category(transaction, SignalId::Reconfigure, rejection);
        }
        let merged = match merge_reconfigured_capabilities(&stream.capabilities, &capabilities) {
            Ok(merged) => merged,
            Err(error) => return self.send_reject(transaction, SignalId::Reconfigure, error),
        };
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        if let Some(stream) = self.stream.as_mut() {
            stream.capabilities = merged;
        }
        self.send_accept(transaction, SignalId::Reconfigure, Body::Empty)?;
        debug!(
            "avdtp",
            "stream reconfigured",
            u8("local_seid", local_seid),
            u8("remote_seid", remote_seid)
        );
        self.emit(Event::Configured {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    pub(super) fn handle_open(&mut self, transaction: u8, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(transaction, SignalId::Open, ProtocolError::BadState);
        };
        if stream.local_seid != seid || stream.state != StreamState::Configured {
            return self.send_reject(transaction, SignalId::Open, ProtocolError::BadState);
        }
        let (local_seid, remote_seid, initiator) =
            (stream.local_seid, stream.remote_seid, stream.initiator);
        if let Some(stream) = self.stream.as_mut() {
            stream.state = StreamState::Open;
        }
        if let Some(local) = self
            .local_seps
            .iter_mut()
            .find(|sep| sep.seid == local_seid)
        {
            local.state = StreamState::Open;
        }
        self.send_accept(transaction, SignalId::Open, Body::Empty)?;
        info!(
            "avdtp",
            "stream open",
            u8("local_seid", local_seid),
            u8("remote_seid", remote_seid)
        );
        self.emit(Event::Opened {
            local_seid,
            remote_seid,
        });
        if initiator {
            self.open_media_outbound()
        } else {
            if let Some(stream) = self.stream.as_mut() {
                stream.media = MediaState::AwaitingInbound;
            }
            Ok(())
        }
    }

    pub(super) fn handle_start(
        &mut self,
        transaction: u8,
        seids: signal::SeidList,
    ) -> Result<(), Error> {
        if seids.is_empty() {
            return self.send_reject(transaction, SignalId::Start, ProtocolError::BadLength);
        }
        for seid in seids.iter() {
            let stream = match self.resolve_stream_seid(seid) {
                Ok(stream) => stream,
                Err(error) => {
                    return self.send_reject_with_seid(transaction, SignalId::Start, seid, error);
                }
            };
            if stream.state != StreamState::Open {
                return self.send_reject_with_seid(
                    transaction,
                    SignalId::Start,
                    seid,
                    ProtocolError::BadState,
                );
            }
            let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
            if let Some(stream) = self.stream.as_mut() {
                stream.state = StreamState::Streaming;
            }
            if let Some(local) = self
                .local_seps
                .iter_mut()
                .find(|sep| sep.seid == local_seid)
            {
                local.state = StreamState::Streaming;
            }
            info!(
                "avdtp",
                "stream started",
                u8("local_seid", local_seid),
                u8("remote_seid", remote_seid)
            );
            self.emit(Event::Started {
                local_seid,
                remote_seid,
            });
        }
        self.send_accept(transaction, SignalId::Start, Body::Empty)
    }

    pub(super) fn handle_suspend(
        &mut self,
        transaction: u8,
        seids: signal::SeidList,
    ) -> Result<(), Error> {
        if seids.is_empty() {
            return self.send_reject(transaction, SignalId::Suspend, ProtocolError::BadLength);
        }
        for seid in seids.iter() {
            let stream = match self.resolve_stream_seid(seid) {
                Ok(stream) => stream,
                Err(error) => {
                    return self.send_reject_with_seid(transaction, SignalId::Suspend, seid, error);
                }
            };
            if stream.state != StreamState::Streaming {
                return self.send_reject_with_seid(
                    transaction,
                    SignalId::Suspend,
                    seid,
                    ProtocolError::BadState,
                );
            }
            let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
            if let Some(stream) = self.stream.as_mut() {
                stream.state = StreamState::Open;
            }
            if let Some(local) = self
                .local_seps
                .iter_mut()
                .find(|sep| sep.seid == local_seid)
            {
                local.state = StreamState::Open;
            }
            info!(
                "avdtp",
                "stream suspended",
                u8("local_seid", local_seid),
                u8("remote_seid", remote_seid)
            );
            self.emit(Event::Suspended {
                local_seid,
                remote_seid,
            });
        }
        self.send_accept(transaction, SignalId::Suspend, Body::Empty)
    }

    fn resolve_stream_seid(&self, seid: u8) -> Result<ActiveStream, ProtocolError> {
        if let Some(stream) = self.stream
            && stream.local_seid == seid
        {
            return Ok(stream);
        }
        if self.local_seps.iter().any(|sep| sep.seid == seid) {
            Err(ProtocolError::BadState)
        } else {
            Err(ProtocolError::BadAcpSeid)
        }
    }

    pub(super) fn handle_close(&mut self, transaction: u8, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(transaction, SignalId::Close, ProtocolError::BadState);
        };
        if stream.local_seid != seid
            || !matches!(
                stream.state,
                StreamState::Configured
                    | StreamState::Open
                    | StreamState::Streaming
                    | StreamState::Closing
            )
        {
            return self.send_reject(transaction, SignalId::Close, ProtocolError::BadState);
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        // The peer that sent Close owns the transport-channel teardown; closing
        // it here would race with the peer's L2CAP Disconnection Request. When
        // both sides sent Close, neither may wait for the other.
        let crossed = stream.state == StreamState::Closing;
        self.send_accept(transaction, SignalId::Close, Body::Empty)?;
        self.set_stream_state(StreamState::Closing);
        self.teardown_stream(crossed)?;
        info!(
            "avdtp",
            "stream closed by peer",
            u8("local_seid", local_seid),
            u8("remote_seid", remote_seid)
        );
        self.emit(Event::Closed {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    pub(super) fn handle_abort(&mut self, transaction: u8, seid: u8) -> Result<(), Error> {
        let active = self.stream.filter(|stream| stream.local_seid == seid);
        let valid_sep = self.local_seps.iter().any(|sep| sep.seid == seid);
        if active.is_none() && !valid_sep {
            // §8.16.2: an Abort carrying an invalid SEID is not answered.
            debug!(
                "avdtp",
                "abort ignored",
                u8("local_seid", seid),
                text("invalid SEID")
            );
            return Ok(());
        }

        let Some(stream) = active else {
            // §9.9: an Abort received in IDLE is answered with an Abort
            // Response and does not change state.
            return self.send_accept(transaction, SignalId::Abort, Body::Empty);
        };

        // Abort resets both sides: cancel an outstanding outbound transaction,
        // queued fragments, and any partially received message (§6.17, §8.3).
        self.cancel_signaling_for_abort(stream.remote_seid);
        self.set_stream_state(StreamState::Aborting);
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        self.send_accept(transaction, SignalId::Abort, Body::Empty)?;
        self.teardown_stream(true)?;
        warn!(
            "avdtp",
            "stream aborted",
            u8("local_seid", local_seid),
            u8("remote_seid", remote_seid)
        );
        self.emit(Event::Aborted {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    /// Cancels signaling state for a stream reset by an inbound Abort.
    fn cancel_signaling_for_abort(&mut self, remote_seid: u8) {
        let pending_label = self.pending_transaction.take().map(|pending| pending.label);
        self.rx_fragment.reset();
        self.tx_queue.retain(|message| {
            if message.message_type != MessageType::Command {
                return true;
            }
            let same_seid = message.seid == Some(remote_seid);
            let same_pending = Some(message.label) == pending_label;
            !same_seid && !same_pending
        });
        self.discard_pending_signaling_sends();
    }

    pub(super) fn handle_delay_reporting(
        &mut self,
        transaction: u8,
        seid: u8,
        delay: u16,
    ) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.send_reject(
                transaction,
                SignalId::DelayReporting,
                ProtocolError::BadAcpSeid,
            );
        };
        if stream.local_seid != seid {
            return self.send_reject(
                transaction,
                SignalId::DelayReporting,
                ProtocolError::BadAcpSeid,
            );
        }
        if !matches!(
            stream.state,
            StreamState::Configured | StreamState::Open | StreamState::Streaming
        ) {
            return self.send_reject(
                transaction,
                SignalId::DelayReporting,
                ProtocolError::BadState,
            );
        }
        // The SNK should be the INT for Delay Reporting and the capability
        // should have been negotiated, but BlueZ accepts an inbound report for
        // any active stream regardless of SEP role/capability. Be lenient and
        // accept it; a sink facade ignores the event because it is not the
        // intended recipient (`A2dpSink`). Outbound reports still enforce the
        // sink role and negotiated capability in `report_delay`.
        self.last_delay = delay;
        self.send_accept(transaction, SignalId::DelayReporting, Body::Empty)?;
        self.emit(Event::DelayReported { delay });
        Ok(())
    }

    pub(super) fn handle_response(
        &mut self,
        transaction: u8,
        message_type: MessageType,
        signal: SignalId,
        data: &[u8],
    ) -> Result<(), Error> {
        let Some(pending) = self.pending_transaction else {
            // §8.4.6: a response whose transaction label matches no previous
            // command is discarded (for example after an Abort cancelled it).
            self.counters.wrong_transaction_labels =
                self.counters.wrong_transaction_labels.saturating_add(1);
            warn!(
                "avdtp",
                "response discarded",
                text("no matching transaction")
            );
            return Ok(());
        };
        if pending.label != transaction {
            self.counters.wrong_transaction_labels =
                self.counters.wrong_transaction_labels.saturating_add(1);
            warn!(
                "avdtp",
                "response rejected",
                text("wrong transaction label")
            );
            self.emit(Event::ProtocolError {
                error: ProtocolError::BadHeaderFormat,
            });
            return Ok(());
        }
        if pending.signal != signal {
            warn!(
                "avdtp",
                "response rejected",
                text("response does not match the outstanding command")
            );
            self.emit(Event::ProtocolError {
                error: ProtocolError::BadHeaderFormat,
            });
            return Ok(());
        }
        self.pending_transaction = None;
        if self.settled_by_peer(&pending.context) {
            debug!(
                "avdtp",
                "answer to a crossed command",
                u8("signal", signal.as_raw())
            );
            return Ok(());
        }

        if message_type == MessageType::Reject {
            let (error, detail, accepted_short_form) =
                match signal::decode_body(signal, message_type, data) {
                    Ok(Body::Reject(reject)) => {
                        let short = matches!(reject, RejectBody::Error(_))
                            && matches!(
                                signal,
                                SignalId::SetConfiguration
                                    | SignalId::Reconfigure
                                    | SignalId::Start
                                    | SignalId::Suspend
                            );
                        (
                            ProtocolError::from_raw(reject.error()),
                            reject.detail(),
                            short,
                        )
                    }
                    _ => (ProtocolError::BadLength, None, false),
                };
            if accepted_short_form {
                self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
            }
            self.restore_state_after_rejection(pending.context);
            warn!(
                "avdtp",
                "command rejected by peer",
                u8("signal", signal.as_raw()),
                u8("error", error.as_raw())
            );
            self.emit(Event::Rejected {
                signal,
                error,
                detail,
            });
            return Ok(());
        }

        let body = match signal::decode_body(signal, message_type, data) {
            Ok(body) => body,
            Err(error) => {
                self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
                self.emit(Event::ProtocolError { error });
                return Ok(());
            }
        };
        if matches!(body, Body::Empty) && !data.is_empty() {
            // Empty-body Accepts tolerate a peer that echoes the ACP SEID;
            // account for the non-conforming trailing bytes.
            self.counters.malformed_packets = self.counters.malformed_packets.saturating_add(1);
        }

        match (pending.context, body) {
            (TxContext::Discover, Body::Discover(bytes)) => self.handle_discover_response(bytes),
            (
                TxContext::GetCapabilities { seid } | TxContext::GetAllCapabilities { seid },
                Body::Capabilities(bytes),
            ) => self.handle_capabilities_response(seid, bytes),
            (
                TxContext::SetConfiguration {
                    acp_seid,
                    int_seid,
                    capabilities,
                },
                Body::Empty,
            ) => {
                self.stream = Some(ActiveStream {
                    local_seid: int_seid,
                    remote_seid: acp_seid,
                    state: StreamState::Configured,
                    initiator: true,
                    capabilities,
                    media: MediaState::None,
                    media_cid: None,
                });
                if let Some(local) = self.local_seps.iter_mut().find(|sep| sep.seid == int_seid) {
                    local.state = StreamState::Configured;
                }
                self.emit(Event::Configured {
                    local_seid: int_seid,
                    remote_seid: acp_seid,
                });
                Ok(())
            }
            (TxContext::GetConfiguration { seid }, Body::Capabilities(capabilities)) => {
                self.handle_capabilities_response(seid, capabilities)
            }
            (TxContext::Reconfigure { seid, capabilities }, Body::Empty) => {
                let Some(stream) = self.stream else {
                    return self.protocol_failure(ProtocolError::BadState);
                };
                if stream.remote_seid != seid {
                    return self.protocol_failure(ProtocolError::BadAcpSeid);
                }
                let merged =
                    match merge_reconfigured_capabilities(&stream.capabilities, &capabilities) {
                        Ok(merged) => merged,
                        Err(error) => return self.protocol_failure(error),
                    };
                if let Some(stream) = self.stream.as_mut() {
                    stream.capabilities = merged;
                }
                self.emit(Event::Configured {
                    local_seid: stream.local_seid,
                    remote_seid: stream.remote_seid,
                });
                Ok(())
            }
            (TxContext::Open { seid }, Body::Empty) => self.handle_open_response(seid),
            (TxContext::Start { seid }, Body::Empty) => self.handle_start_response(seid),
            (TxContext::Close { seid, .. }, Body::Empty) => self.handle_close_response(seid),
            (TxContext::Suspend { seid }, Body::Empty) => self.handle_suspend_response(seid),
            (TxContext::Abort { seid, .. }, Body::Empty) => self.handle_abort_response(seid),
            (TxContext::DelayReporting { delay }, Body::Empty) => {
                self.emit(Event::DelayReportAccepted { delay });
                Ok(())
            }
            (_, _) => self.protocol_failure(ProtocolError::BadLength),
        }
    }

    pub(super) fn handle_rejection(
        &mut self,
        transaction: u8,
        signal: Option<SignalId>,
        data: &[u8],
    ) -> Result<(), Error> {
        let Some(pending) = self.pending_transaction else {
            self.counters.wrong_transaction_labels =
                self.counters.wrong_transaction_labels.saturating_add(1);
            return Ok(());
        };
        if pending.label != transaction {
            self.counters.wrong_transaction_labels =
                self.counters.wrong_transaction_labels.saturating_add(1);
            self.emit(Event::ProtocolError {
                error: ProtocolError::BadHeaderFormat,
            });
            return Ok(());
        }
        self.pending_transaction = None;
        if self.settled_by_peer(&pending.context) {
            return Ok(());
        }
        let error = match signal::decode_body(pending.signal, MessageType::GeneralReject, data) {
            Ok(Body::InvalidSignal(invalid)) => {
                warn!(
                    "avdtp",
                    "general reject received",
                    u8(
                        "signal",
                        signal.map_or(pending.signal.as_raw(), SignalId::as_raw)
                    ),
                    u8("invalid_signal", invalid.as_raw())
                );
                self.restore_state_after_rejection(pending.context);
                ProtocolError::NotSupportedCommand
            }
            _ => ProtocolError::BadLength,
        };
        self.emit(Event::Rejected {
            signal: signal.unwrap_or(pending.signal),
            error,
            detail: None,
        });
        Ok(())
    }

    pub(super) fn handle_discover_response(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if !bytes.len().is_multiple_of(signal::SEP_INFO_LEN) {
            return self.protocol_failure(ProtocolError::BadLength);
        }
        self.remote_seps.clear();
        let mut truncated = false;
        for chunk in bytes.as_chunks::<{ signal::SEP_INFO_LEN }>().0 {
            let info = match SepInfo::decode(chunk) {
                Ok(info) => info,
                Err(error) => {
                    self.remote_seps.clear();
                    return self.protocol_failure(error);
                }
            };
            // Tolerate a peer that repeats a SEID: keep the first entry
            // instead of failing discovery.
            if self.remote_seps.iter().any(|sep| sep.seid == info.seid) {
                continue;
            }
            if self.remote_seps.push(RemoteSep::new(info)).is_err() {
                // A peer may advertise more SEPs than this bounded cache
                // holds. Keep the endpoints that fit and flag the truncation
                // instead of failing discovery entirely.
                truncated = true;
            }
        }
        let count = self.remote_seps.len() as u8;
        let mut endpoints = [(0, MediaType::Audio, SepType::Source, false); MAX_REMOTE_SEPS];
        for (slot, sep) in endpoints.iter_mut().zip(self.remote_seps.iter()) {
            *slot = (sep.seid, sep.media_type, sep.tsep, sep.in_use);
        }
        for (seid, media_type, tsep, in_use) in endpoints[..self.remote_seps.len()].iter().copied()
        {
            self.emit(Event::EndpointDiscovered {
                seid,
                media_type,
                tsep,
                in_use,
            });
        }
        self.emit(Event::DiscoveryComplete { count, truncated });
        debug!(
            "avdtp",
            "discovery complete",
            u8("endpoints", count),
            bool("truncated", truncated)
        );
        Ok(())
    }

    pub(super) fn handle_capabilities_response(
        &mut self,
        seid: u8,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let Some(index) = self.remote_seps.iter().position(|sep| sep.seid == seid) else {
            return self.protocol_failure(ProtocolError::BadAcpSeid);
        };
        if let Err(error) = self.remote_seps[index].set_capabilities(bytes) {
            return self.protocol_failure(error);
        }
        self.emit(Event::CapabilitiesReceived { seid });
        Ok(())
    }

    pub(super) fn handle_open_response(&mut self, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.protocol_failure(ProtocolError::BadState);
        };
        if stream.remote_seid != seid || stream.state != StreamState::Configured {
            return self.protocol_failure(ProtocolError::BadState);
        }
        let (local_seid, remote_seid, initiator) =
            (stream.local_seid, stream.remote_seid, stream.initiator);
        if let Some(stream) = self.stream.as_mut() {
            stream.state = StreamState::Open;
        }
        if let Some(local) = self
            .local_seps
            .iter_mut()
            .find(|sep| sep.seid == local_seid)
        {
            local.state = StreamState::Open;
        }
        self.emit(Event::Opened {
            local_seid,
            remote_seid,
        });
        if initiator {
            self.open_media_outbound()
        } else {
            if let Some(stream) = self.stream.as_mut() {
                stream.media = MediaState::AwaitingInbound;
            }
            Ok(())
        }
    }

    pub(super) fn handle_start_response(&mut self, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.protocol_failure(ProtocolError::BadState);
        };
        if stream.remote_seid != seid || stream.state != StreamState::Open {
            return self.protocol_failure(ProtocolError::BadState);
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        if let Some(stream) = self.stream.as_mut() {
            stream.state = StreamState::Streaming;
        }
        if let Some(local) = self
            .local_seps
            .iter_mut()
            .find(|sep| sep.seid == local_seid)
        {
            local.state = StreamState::Streaming;
        }
        self.emit(Event::Started {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    pub(super) fn handle_suspend_response(&mut self, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.protocol_failure(ProtocolError::BadState);
        };
        if stream.remote_seid != seid || stream.state != StreamState::Streaming {
            return self.protocol_failure(ProtocolError::BadState);
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        if let Some(stream) = self.stream.as_mut() {
            stream.state = StreamState::Open;
        }
        if let Some(local) = self
            .local_seps
            .iter_mut()
            .find(|sep| sep.seid == local_seid)
        {
            local.state = StreamState::Open;
        }
        self.emit(Event::Suspended {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    pub(super) fn handle_close_response(&mut self, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            return self.protocol_failure(ProtocolError::BadState);
        };
        if stream.remote_seid != seid {
            return self.protocol_failure(ProtocolError::BadAcpSeid);
        }
        if stream.state != StreamState::Closing {
            return self.protocol_failure(ProtocolError::BadState);
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        self.teardown_stream(true)?;
        self.emit(Event::Closed {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    pub(super) fn handle_abort_response(&mut self, seid: u8) -> Result<(), Error> {
        let Some(stream) = self.stream else {
            // Abort sent in IDLE: there is no stream or transport channel.
            return Ok(());
        };
        if stream.remote_seid != seid {
            return self.protocol_failure(ProtocolError::BadAcpSeid);
        }
        if stream.state != StreamState::Aborting {
            return self.protocol_failure(ProtocolError::BadState);
        }
        let (local_seid, remote_seid) = (stream.local_seid, stream.remote_seid);
        self.teardown_stream(true)?;
        warn!(
            "avdtp",
            "stream abort complete",
            u8("local_seid", local_seid),
            u8("remote_seid", remote_seid)
        );
        self.emit(Event::Aborted {
            local_seid,
            remote_seid,
        });
        Ok(())
    }

    /// Returns whether the peer's own command already did what `context` asked.
    ///
    /// Either side may send Start, Suspend, or Close, so the two commands can
    /// cross on the air. Accepting the peer's moves the stream; whatever the
    /// peer then answers to ours, including a Bad State reject, changes nothing.
    pub(super) fn settled_by_peer(&self, context: &TxContext) -> bool {
        match (context, self.stream) {
            (TxContext::Start { seid }, Some(stream)) => {
                stream.remote_seid == *seid && stream.state == StreamState::Streaming
            }
            (TxContext::Suspend { seid }, Some(stream)) => {
                stream.remote_seid == *seid && stream.state == StreamState::Open
            }
            (TxContext::Close { .. }, None) => true,
            _ => false,
        }
    }

    /// Restores a stream state that was waiting for a response which the peer
    /// rejected or never sent.
    pub(super) fn restore_state_after_rejection(&mut self, context: TxContext) {
        match context {
            TxContext::Close { previous, .. } => {
                if let Some(stream) = self.stream
                    && stream.state == StreamState::Closing
                {
                    self.set_stream_state(previous);
                }
            }
            TxContext::Abort { seid, previous } => {
                if let Some(stream) = self.stream
                    && stream.remote_seid == seid
                    && stream.state == StreamState::Aborting
                {
                    match previous {
                        Some(previous) => self.set_stream_state(previous),
                        // An abort started after an unexpected media-channel
                        // loss has no valid state to restore: reset locally.
                        None => {
                            let _ = self.teardown_stream(false);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}
