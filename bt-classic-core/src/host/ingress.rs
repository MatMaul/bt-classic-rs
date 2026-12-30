use super::*;
use crate::hci::ScoHeader;
use bt_core::{debug, error, trace, warn};

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
    const SCO_MTU: usize,
    const MAX_DEVICES: usize,
> Host<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, ACL_MTU, L2CAP_MTU, MAX_EVENTS, SCO_MTU, MAX_DEVICES>
{
    /// Handles an HCI event.
    ///
    /// `code` is the one-octet `Event_Code` and `params` is the already-framed
    /// `Event_Parameter` payload, excluding the HCI Event packet header. The
    /// transport is responsible for reading `Parameter_Total_Length` and
    /// delivering exactly that many parameter octets (Vol 4 Part E §5.4.4); this
    /// method does not re-check the length. A slice too short for the event's
    /// fixed fields is malformed, while extra trailing octets are ignored.
    ///
    /// Malformed known events return [`Error::Malformed`] and leave protocol
    /// state unchanged. Unknown event codes are ignored.
    pub fn handle_hci_event(&mut self, now: Instant, code: u8, params: &[u8]) -> Result<(), Error> {
        self.now = now;
        trace!("hci", "rx event", |line| {
            line.u8("code", code);
            if crate::hci::event::carries_secret(code) {
                line.text("<redacted>");
            } else {
                line.hex(params);
            }
        });
        let Some(hci_event) = event::parse(code, params)? else {
            return Ok(());
        };

        match hci_event {
            HciEvent::CommandComplete {
                num_hci_command_packets,
                opcode,
                return_params,
            } => self.handle_command_complete(num_hci_command_packets, opcode, return_params),
            HciEvent::CommandStatus {
                status,
                num_hci_command_packets,
                opcode,
            } => self.handle_command_status(status, num_hci_command_packets, opcode),
            HciEvent::NumberOfCompletedPackets { handles } => {
                for (handle, completed) in handles {
                    let mut sco_ready = false;
                    if let Some(link) = self.sco.link_mut(handle) {
                        self.hci.sco_outstanding =
                            self.hci.sco_outstanding.saturating_sub(completed);
                        link.outstanding = link.outstanding.saturating_sub(completed);
                        if !link.credits_reported {
                            link.credits_reported = true;
                            debug!(
                                "hci",
                                "synchronous completions in use",
                                u16("handle", handle.raw())
                            );
                        }
                        sco_ready = true;
                    }

                    if sco_ready {
                        self.push_event(EventMeta::ScoTxReady { handle });
                        continue;
                    }

                    self.hci.acl_outstanding = self.hci.acl_outstanding.saturating_sub(completed);
                    if let Some(connection) = self.gap.connection_mut(handle) {
                        connection.outstanding_acl =
                            connection.outstanding_acl.saturating_sub(completed);
                    } else {
                        self.hci.unknown_completed_packets = self
                            .hci
                            .unknown_completed_packets
                            .saturating_add(u32::from(completed));
                    }
                }
                Ok(())
            }
            HciEvent::HardwareError { code } => {
                // A controller hardware failure (including the UART
                // synchronization error of Vol 4 Part A §4) leaves the
                // controller in an unknown state and makes it expect an
                // `HCI_Reset`. Surface the event, then stop the command channel
                // so the application recovers through `retry_init` instead of
                // issuing commands to a controller that is waiting for a reset.
                error!(
                    "hci",
                    "controller hardware error; controller must be reset",
                    u8("code", code)
                );
                self.push_event(EventMeta::HardwareError { code });
                self.enter_controller_fault();
                Ok(())
            }
            HciEvent::DataBufferOverflow { link_type } => {
                self.push_event(EventMeta::DataBufferOverflow { link_type });
                Ok(())
            }
            HciEvent::FlushOccurred { handle } => {
                // `Flush Occurred` reports that the controller removed the
                // pending user data for the handle; it is not a buffer
                // completion. A flushed packet is completed when the
                // controller frees its buffer, and the Controller still
                // reports that through `Number Of Completed Packets`
                // (Vol 4 Part E §4.1, §4.1.1, §7.7.17). Adjusting the credit
                // counters here would decrement the same buffers twice when
                // the completion event arrives, and resetting the per-link
                // count would also discard the fragments that were not flushed.
                // Leave the credit counters to the completion and disconnection
                // paths (Vol 4 Part E §4.3).
                let effects = self.l2cap.flush(handle, self.now);
                self.push_l2cap_effects(effects);
                self.push_event(EventMeta::FlushOccurred { handle });
                Ok(())
            }
            HciEvent::InquiryComplete { status } => {
                self.handle_inquiry_complete(status);
                Ok(())
            }
            HciEvent::InquiryResult { results } => {
                for result in results {
                    self.handle_inquiry_result(result);
                }
                Ok(())
            }
            HciEvent::InquiryResultWithRssi { results } => {
                for result in results {
                    self.handle_inquiry_result(result);
                }
                Ok(())
            }
            HciEvent::ExtendedInquiryResult {
                addr,
                page_scan_repetition_mode,
                class_of_device,
                clock_offset,
                rssi,
                eir,
            } => {
                self.handle_extended_inquiry_result(
                    addr,
                    page_scan_repetition_mode,
                    class_of_device,
                    clock_offset,
                    rssi,
                    eir,
                );
                Ok(())
            }
            HciEvent::PageScanRepetitionModeChange {
                addr,
                page_scan_repetition_mode,
            } => {
                self.handle_page_scan_repetition_mode_change(addr, page_scan_repetition_mode);
                Ok(())
            }
            HciEvent::ConnectionComplete {
                status,
                handle,
                addr,
                link_type,
                encryption,
            } => self.handle_connection_complete(status, handle, addr, link_type, encryption),
            HciEvent::SynchronousConnectionComplete {
                status,
                handle,
                addr,
                link_type,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
                air_mode,
            } => {
                self.handle_synchronous_connection_complete(
                    status,
                    handle,
                    addr,
                    link_type,
                    transmission_interval,
                    retransmission_window,
                    rx_packet_length,
                    tx_packet_length,
                    air_mode,
                );
                Ok(())
            }
            HciEvent::SynchronousConnectionChanged {
                status,
                handle,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            } => {
                self.handle_synchronous_connection_changed(
                    status,
                    handle,
                    transmission_interval,
                    retransmission_window,
                    rx_packet_length,
                    tx_packet_length,
                );
                Ok(())
            }
            HciEvent::ConnectionPacketTypeChanged {
                status,
                handle,
                packet_type,
            } => {
                self.handle_connection_packet_type_changed(status, handle, packet_type);
                Ok(())
            }
            HciEvent::ConnectionRequest {
                addr,
                class_of_device,
                link_type,
            } => self.handle_connection_request(addr, class_of_device, link_type),
            HciEvent::DisconnectionComplete {
                status,
                handle,
                reason,
            } => self.handle_disconnection_complete(status, handle, reason),
            HciEvent::RemoteNameRequestComplete { status, addr, name } => {
                self.handle_remote_name_complete(status, addr, name);
                Ok(())
            }
            HciEvent::ReadRemoteSupportedFeaturesComplete {
                status,
                handle,
                features,
            } => {
                self.handle_remote_supported_features_complete(status, handle, features);
                Ok(())
            }
            HciEvent::ReadRemoteExtendedFeaturesComplete {
                status,
                handle,
                page_number,
                max_page_number,
                features,
            } => {
                self.handle_remote_extended_features_complete(
                    status,
                    handle,
                    page_number,
                    max_page_number,
                    features,
                );
                Ok(())
            }
            HciEvent::ReadRemoteVersionInformationComplete {
                status,
                handle,
                version,
                manufacturer,
                subversion,
            } => {
                self.handle_remote_version_information_complete(
                    status,
                    handle,
                    version,
                    manufacturer,
                    subversion,
                );
                Ok(())
            }
            HciEvent::RoleChange {
                status,
                addr,
                new_role,
            } => {
                self.handle_role_change(status, addr, new_role);
                Ok(())
            }
            HciEvent::LinkKeyRequest { addr } => {
                self.handle_link_key_request(addr);
                Ok(())
            }
            HciEvent::LinkKeyNotification {
                addr,
                key,
                key_type,
            } => {
                self.handle_link_key_notification(addr, key, key_type);
                Ok(())
            }
            HciEvent::PinCodeRequest { addr } => {
                self.handle_pin_code_request(addr);
                Ok(())
            }
            HciEvent::IoCapabilityRequest { addr } => {
                self.handle_io_capability_request(addr);
                Ok(())
            }
            HciEvent::IoCapabilityResponse {
                addr,
                io_capability,
                oob_data_present,
                authentication_requirements,
            } => {
                self.handle_io_capability_response(
                    addr,
                    io_capability,
                    oob_data_present,
                    authentication_requirements,
                );
                Ok(())
            }
            HciEvent::UserConfirmationRequest {
                addr,
                numeric_value,
            } => {
                self.handle_user_confirmation_request(addr, numeric_value);
                Ok(())
            }
            HciEvent::UserPasskeyRequest { addr } => {
                self.handle_user_passkey_request(addr);
                Ok(())
            }
            HciEvent::UserPasskeyNotification { addr, passkey } => {
                self.push_event(EventMeta::UserPasskeyNotification { addr, passkey });
                Ok(())
            }
            HciEvent::RemoteOobDataRequest { addr } => {
                self.handle_remote_oob_data_request(addr);
                Ok(())
            }
            HciEvent::SimplePairingComplete { status, addr } => {
                self.handle_simple_pairing_complete(status, addr);
                Ok(())
            }
            HciEvent::KeypressNotification { .. } => Ok(()),
            HciEvent::AuthenticationComplete { status, handle } => {
                self.handle_authentication_complete(status, handle);
                Ok(())
            }
            HciEvent::EncryptionChange {
                status,
                handle,
                encryption,
                key_size,
            } => {
                self.handle_encryption_change(status, handle, encryption, key_size);
                Ok(())
            }
        }
    }

    /// Handles an HCI ACL packet.
    ///
    /// The payload is reassembled into an L2CAP PDU and routed to the
    /// signaling channel or to the target connection-oriented channel. A
    /// fragment that is too large for `ACL_MTU` or carries the reserved
    /// `Packet_Boundary_Flag` `0b11` is rejected and also aborts any partially
    /// reassembled L2CAP PDU on the same connection (Vol 4 Part E §5.4.2).
    pub fn handle_acl_data(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        pb: PbFlag,
        data: &[u8],
    ) -> Result<(), Error> {
        self.now = now;
        // The controller handed us one of its ACL buffers. Return it once the
        // packet has been copied into the stack, whether or not the payload is
        // accepted, or the controller stops delivering once the advertised
        // `host_acl_packets` count is exhausted.
        if self.hci.host_flow_control {
            if let Some(connection) = self.gap.connection_mut(handle) {
                connection.host_completions = connection.host_completions.saturating_add(1);
            } else {
                self.record_unknown_host_completion(handle);
            }
        }
        if data.len() > ACL_MTU {
            warn!(
                "hci",
                "acl packet too large",
                u16("handle", handle.raw()),
                u16("len", data.len().min(u16::MAX as usize) as u16)
            );
            self.l2cap.reject_acl_fragment(handle);
            return Err(Error::BufferTooSmall);
        }
        if pb.is_reserved() {
            // Vol 4 Part E §5.4.2: `0b11` is reserved on ACL-U. Never merge it
            // into an L2CAP reassembly stream, and discard any partial PDU
            // already buffered for this handle.
            warn!(
                "hci",
                "acl packet with reserved boundary flag",
                u16("handle", handle.raw()),
                u16("len", data.len().min(u16::MAX as usize) as u16)
            );
            self.l2cap.reject_acl_fragment(handle);
            return Ok(());
        }
        trace!(
            "hci",
            "rx acl",
            u16("handle", handle.raw()),
            text(if pb.is_first() { "first" } else { "continuing" }),
            hex(data)
        );
        let effects = self.l2cap.receive(handle, pb, data, now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Records an inbound ACL or synchronous buffer consumed for a handle with
    /// no live link, so the controller still gets the buffer back.
    fn record_unknown_host_completion(&mut self, handle: ConnHandle) {
        if let Some((_, count)) = self
            .hci
            .unknown_host_completions
            .iter_mut()
            .flatten()
            .find(|(entry, _)| *entry == handle)
        {
            *count = count.saturating_add(1);
            return;
        }
        if let Some(slot) = self
            .hci
            .unknown_host_completions
            .iter_mut()
            .find(|slot| slot.is_none())
        {
            *slot = Some((handle, 1));
            return;
        }
        // The bounded per-handle table is full. Aggregate the completion under
        // an unknown packet's handle so no controller buffer credit is lost;
        // these handles are all outside the live connection table, and the
        // controller's host-buffer accounting is a total per link type.
        match &mut self.hci.unknown_host_completion_overflow {
            Some((_, count)) => *count = count.saturating_add(1),
            None => self.hci.unknown_host_completion_overflow = Some((handle, 1)),
        }
    }

    /// Handles an HCI synchronous data packet.
    ///
    /// `header` is the decoded three-octet HCI Synchronous Data header. The
    /// controller may report any [`crate::hci::PacketStatusFlag`] value (Core
    /// spec, Vol 4, Part E, section 5.4.3); the decoded value is surfaced in
    /// [`Event::ScoData`]. Unknown handles are ignored and counted
    /// in [`Self::sco_protocol_errors`]. A payload larger than the host's
    /// effective synchronous payload limit (`SCO_MTU`, capped at the 255-octet
    /// one-octet HCI length maximum) is dropped, and one larger than the
    /// link's negotiated RX
    /// packet length (`rx_packet_length`, when non-zero) is dropped; both are
    /// counted in [`Self::sco_protocol_errors`] and return `Ok(())`. If the link's previous RX
    /// packet has not been consumed yet, the new packet is dropped and reported
    /// with [`Event::ScoRxOverrun`].
    ///
    /// For SCO links the controller reports `rx_packet_length == 0`
    /// (Vol 4 Part E §7.7.35) and does not report the selected HV1/HV2/HV3
    /// packet type, so only `SCO_MTU` bounds the inbound payload; the profile
    /// owns validating the payload against the negotiated SCO packet/voice
    /// format.
    pub fn handle_sco_data(
        &mut self,
        now: Instant,
        header: ScoHeader,
        data: &[u8],
    ) -> Result<(), Error> {
        self.now = now;
        let handle = header.handle;
        let packet_status = header.packet_status;
        trace!("hci", "rx sco", |line| {
            line.u16("handle", handle.raw());
            line.u8("status", packet_status.to_bits());
            line.u16("len", data.len().min(u16::MAX as usize) as u16);
        });
        // As for ACL data, the controller's synchronous buffer is free as soon
        // as the packet is copied into the link. Only return it when the
        // combined flow-control value enabled synchronous completions; an
        // ACL-only fallback must not report SCO handles.
        if self.hci.sco_host_flow_control {
            if let Some(link) = self.sco.link_mut(handle) {
                link.host_completions = link.host_completions.saturating_add(1);
            } else {
                // A packet consumed for a stale or unknown handle still frees a
                // controller buffer (Vol 4 Part E §4.2, §7.3.40).
                self.record_unknown_host_completion(handle);
            }
        }
        if data.len() > Self::SCO_PAYLOAD_CAPACITY {
            warn!(
                "hci",
                "sco packet too large",
                u16("handle", handle.raw()),
                u16("len", data.len().min(u16::MAX as usize) as u16)
            );
            self.sco.protocol_errors = self.sco.protocol_errors.saturating_add(1);
            return Ok(());
        }

        let Some((full, rx_packet_length)) = self
            .sco
            .link(handle)
            .map(|link| (link.rx.is_some() || link.rx_queued, link.rx_packet_length))
        else {
            warn!(
                "hci",
                "sco data for unknown link",
                u16("handle", handle.raw())
            );
            self.sco.protocol_errors = self.sco.protocol_errors.saturating_add(1);
            return Ok(());
        };

        if rx_packet_length != 0 && data.len() > usize::from(rx_packet_length) {
            // A well-formed controller packet that exceeds the payload length
            // negotiated for this direction is not valid audio; drop it instead
            // of surfacing it to the profile.
            warn!(
                "hci",
                "sco packet exceeds negotiated rx length",
                u16("handle", handle.raw()),
                u16("len", data.len().min(u16::MAX as usize) as u16),
                u16("limit", rx_packet_length)
            );
            self.sco.protocol_errors = self.sco.protocol_errors.saturating_add(1);
            return Ok(());
        }

        if full {
            warn!("hci", "sco receive overrun", u16("handle", handle.raw()));
            self.sco.rx_overruns = self.sco.rx_overruns.saturating_add(1);
            self.push_event(EventMeta::ScoRxOverrun { handle });
            return Ok(());
        }

        let len = data.len();
        let mut buffer = Vec::new();
        buffer
            .extend_from_slice(&data[..len])
            .map_err(|_| Error::BufferTooSmall)?;
        if let Some(link) = self.sco.link_mut(handle) {
            link.rx = Some(buffer);
            link.rx_status = packet_status;
            link.rx_queued = true;
        }

        if !self.push_event(EventMeta::ScoData { handle })
            && let Some(link) = self.sco.link_mut(handle)
        {
            link.rx = None;
            link.rx_queued = false;
        }
        Ok(())
    }

    /// Expires all timers that have reached their deadline.
    ///
    /// This also sets the clock from which [`Self::poll_command`] and requests
    /// without a `now` parameter take their deadlines. Call it after a wait
    /// without controller input even if no timer is due.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;

        let command_expired = self
            .in_flight
            .as_ref()
            .is_some_and(|in_flight| Instant::reached(now, in_flight.deadline));
        if command_expired && let Some(in_flight) = self.in_flight.take() {
            warn!("hci", "command timeout", u16("opcode", in_flight.opcode));
            // An initialization command has its own recovery path: `fail_init`
            // records the stage and emits `InitFailed`, and `retry_init` restarts
            // the sequence. A runtime command that timed out leaves the command
            // channel without the credit the controller never returned, so the
            // host enters an explicit fault rather than pretending the credit
            // came back.
            let is_init = matches!(in_flight.context, CommandContext::HciInit(_));
            self.expire_command(in_flight.context);
            if !is_init {
                self.enter_transport_fault(in_flight.opcode);
            }
        }

        // `Disconnect` is a two-event command: `Command Status` says the
        // controller accepted it, and the separate completion event reports the
        // teardown. If that event never arrives the link would stay marked as
        // disconnecting forever, so recover on the completion deadline by
        // treating the link as gone and reporting the timeout (Vol 4 Part E
        // §4.4).
        let mut index = 0;
        while index < self.gap.connections.len() {
            let expired = self.gap.connections[index]
                .as_ref()
                .and_then(|connection| connection.disconnect_deadline)
                .is_some_and(|deadline| Instant::reached(now, deadline));
            if expired {
                if let Some(handle) = self.gap.connections[index]
                    .as_ref()
                    .map(|connection| connection.handle)
                {
                    warn!(
                        "gap",
                        "disconnect completion timeout",
                        u16("handle", handle.raw())
                    );
                    self.drop_lost_link(handle, Status::HOST_TIMEOUT);
                }
            } else {
                index += 1;
            }
        }

        let mut index = 0;
        while index < self.sco.links.len() {
            let expired = self.sco.links[index]
                .as_ref()
                .and_then(|link| link.disconnect_deadline)
                .is_some_and(|deadline| Instant::reached(now, deadline));
            if expired {
                if let Some(handle) = self.sco.links[index].as_ref().map(|link| link.handle)
                    && self.remove_sco_link(handle).is_some()
                {
                    warn!(
                        "sco",
                        "disconnect completion timeout",
                        u16("handle", handle.raw())
                    );
                    self.push_event(EventMeta::ScoDisconnected {
                        handle,
                        reason: Status::HOST_TIMEOUT,
                    });
                }
            } else {
                index += 1;
            }
        }

        if let InquiryState::Active { deadline } = self.gap.inquiry
            && Instant::reached(now, deadline)
        {
            self.push_event(EventMeta::InquiryComplete {
                status: Status::HOST_TIMEOUT,
            });
            // Best-effort cleanup: stop the controller inquiry without
            // reporting a second completion when the cancel resolves. If the
            // command cannot be queued, return to Idle so late controller
            // events are ignored.
            if self
                .enqueue_command(CommandContext::GapInquiryCancel, Command::InquiryCancel)
                .is_ok()
            {
                self.gap.inquiry = InquiryState::Stopping;
            } else {
                self.gap.inquiry = InquiryState::Idle;
            }
        }

        let mut index = 0;
        while index < self.gap.pending_connects.len() {
            if Instant::reached(now, self.gap.pending_connects[index].deadline) {
                let pending = self.gap.pending_connects.swap_remove(index);
                self.push_event(EventMeta::ConnectionFailed {
                    addr: pending.addr,
                    status: Status::HOST_TIMEOUT,
                });
                let _ = self.enqueue_command(
                    CommandContext::GapConnectCancel(pending.addr),
                    Command::CreateConnectionCancel(pending.addr),
                );
            } else {
                index += 1;
            }
        }

        self.gap.expire_cancelled_connects(now);

        let mut index = 0;
        while index < self.gap.pending_incoming.len() {
            if Instant::reached(now, self.gap.pending_incoming[index].deadline) {
                let pending = self.gap.pending_incoming.swap_remove(index);
                match pending.state {
                    IncomingState::Pending => {
                        // The application never decided before the accept
                        // timeout; reject with a permitted Host Reject code.
                        let _ = self.enqueue_command(
                            CommandContext::GapReject(pending.addr),
                            Command::RejectConnectionRequest {
                                addr: pending.addr,
                                reason: HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
                            },
                        );
                    }
                    IncomingState::Accepted { .. } => {
                        // `Accept Connection Request` was already sent; never
                        // follow it with `Reject Connection Request`
                        // (Vol 4 Part E §7.1.8/§7.1.9). Fail the pending host
                        // wait locally and let the controller resolve the link.
                        self.push_event(EventMeta::ConnectionFailed {
                            addr: pending.addr,
                            status: Status::HOST_TIMEOUT,
                        });
                    }
                }
            } else {
                index += 1;
            }
        }

        if let Some(pending) = self.gap.pending_remote_name
            && Instant::reached(now, pending.deadline)
        {
            self.finish_remote_name(pending.addr, Status::HOST_TIMEOUT, true);
        }

        self.expire_security_procedures(now);
        for request in self.gap.expire_security_requests(now) {
            // An outstanding reply command reports its own failure when it is
            // dropped or times out; emitting here too would duplicate it.
            if self.security_reply_pending(request.addr, Some(request.kind)) {
                continue;
            }
            warn!(
                "security",
                "security prompt expired",
                text("addr"),
                hex(&request.addr.octets())
            );
            self.push_event(EventMeta::SecurityReplyFailed {
                addr: request.addr,
                kind: request.kind,
                status: Status::HOST_TIMEOUT,
                prompt_available: false,
            });
        }

        let mut index = 0;
        while index < self.sco.pending_setups.len() {
            if Instant::reached(now, self.sco.pending_setups[index].deadline) {
                let pending = self.sco.pending_setups.swap_remove(index);
                self.push_event(EventMeta::ScoConnectionFailed {
                    addr: pending.addr,
                    status: Status::HOST_TIMEOUT,
                });
            } else {
                index += 1;
            }
        }

        let mut index = 0;
        while index < self.sco.pending_incoming.len() {
            if Instant::reached(now, self.sco.pending_incoming[index].deadline) {
                let pending = self.sco.pending_incoming.swap_remove(index);
                if pending.params.is_some() {
                    // The accept command was already queued, so a Reject after
                    // Accept is forbidden (Vol 4 Part E §7.1.27/§7.1.46).
                    // Report the setup timeout locally and let the controller
                    // resolve any late completion.
                    self.push_event(EventMeta::ScoConnectionFailed {
                        addr: pending.addr,
                        status: Status::HOST_TIMEOUT,
                    });
                } else {
                    // The application never decided before the accept
                    // timeout; reject with a permitted Host Reject code.
                    let _ = self.enqueue_command(
                        CommandContext::ScoReject { addr: pending.addr },
                        Command::RejectSynchronousConnectionRequest {
                            addr: pending.addr,
                            reason: HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
                        },
                    );
                }
            } else {
                index += 1;
            }
        }

        let mut index = 0;
        while index < self.sco.links.len() {
            let expired = self.sco.links[index]
                .as_ref()
                .and_then(|link| link.pending_change.as_ref())
                .and_then(|change| change.deadline)
                .is_some_and(|deadline| Instant::reached(now, deadline));
            if expired {
                let Some(handle) = self.sco.links[index].as_ref().map(|link| link.handle) else {
                    index += 1;
                    continue;
                };
                let Some(change) = self
                    .sco
                    .link_mut(handle)
                    .and_then(|link| link.pending_change.take())
                else {
                    index += 1;
                    continue;
                };
                match change.kind {
                    ScoChangeKind::Setup(_) => {
                        self.push_sco_changed_snapshot(handle, Status::HOST_TIMEOUT);
                    }
                    ScoChangeKind::PacketType => {
                        self.push_packet_type_changed_snapshot(handle, Status::HOST_TIMEOUT);
                    }
                }
            }
            index += 1;
        }

        let effects = self.l2cap.handle_timeout(now);
        self.push_l2cap_effects(effects);

        let sdp_effects = self.sdp.handle_timeout(now);
        self.push_sdp_effects(sdp_effects);
    }

    /// Returns the next active timer deadline, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = self.in_flight.as_ref().map(|in_flight| in_flight.deadline);

        if let InquiryState::Active {
            deadline: inquiry_deadline,
        } = self.gap.inquiry
        {
            deadline = Self::earlier(deadline, inquiry_deadline);
        }
        for pending in &self.gap.pending_connects {
            deadline = Self::earlier(deadline, pending.deadline);
        }
        for pending in &self.gap.cancelled_connects {
            deadline = Self::earlier(deadline, pending.deadline);
        }
        for pending in &self.gap.pending_incoming {
            deadline = Self::earlier(deadline, pending.deadline);
        }
        if let Some(pending) = self.gap.pending_remote_name {
            deadline = Self::earlier(deadline, pending.deadline);
        }
        if let Some(security_deadline) = self.gap.security_deadline() {
            deadline = Self::earlier(deadline, security_deadline);
        }
        for connection in self.gap.connections.iter().flatten() {
            if let Some(disconnect_deadline) = connection.disconnect_deadline {
                deadline = Self::earlier(deadline, disconnect_deadline);
            }
        }
        for pending in &self.sco.pending_setups {
            deadline = Self::earlier(deadline, pending.deadline);
        }
        for link in self.sco.links.iter().flatten() {
            if let Some(disconnect_deadline) = link.disconnect_deadline {
                deadline = Self::earlier(deadline, disconnect_deadline);
            }
            if let Some(change_deadline) = link
                .pending_change
                .as_ref()
                .and_then(|change| change.deadline)
            {
                deadline = Self::earlier(deadline, change_deadline);
            }
        }
        for pending in &self.sco.pending_incoming {
            deadline = Self::earlier(deadline, pending.deadline);
        }
        if let Some(l2cap_deadline) = self.l2cap.next_deadline() {
            deadline = Self::earlier(deadline, l2cap_deadline);
        }
        if let Some(sdp_deadline) = self.sdp.next_deadline() {
            deadline = Self::earlier(deadline, sdp_deadline);
        }

        deadline
    }

    fn earlier(current: Option<Instant>, other: Instant) -> Option<Instant> {
        Some(match current {
            Some(current) => {
                if Instant::reached(other, current) {
                    current
                } else {
                    other
                }
            }
            None => other,
        })
    }
}
