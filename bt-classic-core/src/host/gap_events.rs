use super::*;
use bt_core::{debug, info, warn};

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
    pub(super) fn handle_inquiry_complete(&mut self, status: Status) {
        match self.gap.inquiry {
            InquiryState::Active { .. } => {
                self.gap.inquiry = InquiryState::Idle;
                self.push_event(EventMeta::InquiryComplete { status });
            }
            InquiryState::Stopping => {
                // The controller finished on its own before the cleanup
                // cancel took effect; no second completion is reported.
                self.gap.inquiry = InquiryState::Idle;
            }
            InquiryState::Idle => {
                // A late completion after a cancel or timeout is ignored.
            }
        }
    }

    pub(super) fn handle_inquiry_result(&mut self, result: InquiryResult) {
        let pinned = self.pinned_device_slots();
        let Some(slot) = self
            .gap
            .find_or_insert_device(result.addr, self.now, pinned)
        else {
            return;
        };

        if let Some(entry) = self.gap.devices[slot].as_mut() {
            entry.class_of_device = result.class_of_device;
            entry.page_scan_repetition_mode = result.page_scan_repetition_mode;
            entry.clock_offset = result.clock_offset;
            if let Some(rssi) = result.rssi {
                entry.rssi = Some(rssi);
            }
            // A plain inquiry result carries no EIR; keep any EIR cached from
            // an earlier extended result instead of discarding information the
            // peer already provided (Vol 3 Part C §8).
            entry.last_seen = self.now;
        }

        self.push_event(EventMeta::DeviceDiscovered { slot });
    }

    /// Applies a controller-reported page scan repetition mode change.
    ///
    /// The event only refreshes information about a device the host already
    /// knows; it is not a discovery response, so it never inserts a cache
    /// entry. Later page operations then use the most recent value, as
    /// required by Vol 4 Part E §7.1.5 and §7.1.19.
    pub(super) fn handle_page_scan_repetition_mode_change(
        &mut self,
        addr: BdAddr,
        page_scan_repetition_mode: u8,
    ) {
        let Some(index) = self.gap.find_device(addr) else {
            return;
        };
        if let Some(entry) = self.gap.devices[index].as_mut() {
            entry.page_scan_repetition_mode = page_scan_repetition_mode;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_extended_inquiry_result(
        &mut self,
        addr: BdAddr,
        page_scan_repetition_mode: u8,
        class_of_device: ClassOfDevice,
        clock_offset: u16,
        rssi: i8,
        eir: &[u8],
    ) {
        let pinned = self.pinned_device_slots();
        let Some(slot) = self.gap.find_or_insert_device(addr, self.now, pinned) else {
            return;
        };

        let eir_view = Eir::new(eir);
        let local_name = eir_view.local_name_with_kind();
        if let Some(entry) = self.gap.devices[slot].as_mut() {
            entry.class_of_device = class_of_device;
            entry.page_scan_repetition_mode = page_scan_repetition_mode;
            entry.clock_offset = clock_offset;
            entry.rssi = Some(rssi);
            entry.last_seen = self.now;

            // The controller reports an all-zero EIR when it set the EIR bit
            // but did not receive the response (Vol 4 Part E §7.7.38). Treat
            // any EIR with no parseable records as absent instead of replacing
            // a previously cached EIR with 240 zero octets.
            if !eir_view.is_empty() {
                entry.eir.clear();
                let len = eir.len().min(MAX_EIR_LEN);
                let _ = entry.eir.extend_from_slice(&eir[..len]);
            }

            if let Some((kind, name)) = local_name {
                let origin = match kind {
                    NameKind::Complete => NameOrigin::CompleteEir,
                    NameKind::Shortened => NameOrigin::ShortenedEir,
                };
                entry.set_name(name, origin);
            }
        }

        self.push_event(EventMeta::DeviceDiscovered { slot });
    }

    pub(super) fn handle_connection_request(
        &mut self,
        addr: BdAddr,
        class_of_device: ClassOfDevice,
        link_type: u8,
    ) -> Result<(), Error> {
        if link_type == SCO_LINK_TYPE || link_type == ESCO_LINK_TYPE {
            return self.handle_sco_connection_request(addr, link_type);
        }

        if link_type != ACL_LINK_TYPE {
            let _ = self.enqueue_command(
                CommandContext::GapReject(addr),
                Command::RejectConnectionRequest {
                    addr,
                    reason: HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
                },
            );
            return Ok(());
        }

        let reserved = self.gap.connection_count()
            + self.gap.pending_incoming.len()
            + self.gap.pending_connects.len();
        if !self.config.scan_enable.page_scan() || reserved >= MAX_CONNECTIONS {
            let _ = self.enqueue_command(
                CommandContext::GapReject(addr),
                Command::RejectConnectionRequest {
                    addr,
                    reason: HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
                },
            );
            return Ok(());
        }

        if self
            .gap
            .pending_incoming
            .iter()
            .any(|pending| pending.addr == addr)
        {
            return Ok(());
        }

        let pending = PendingIncoming {
            addr,
            class_of_device,
            state: IncomingState::Pending,
            observed_role: None,
            deadline: self
                .now
                .wrapping_add(self.timeout_from_slots(self.config.connection_accept_timeout)),
        };
        if self.gap.pending_incoming.push(pending).is_err() {
            let _ = self.enqueue_command(
                CommandContext::GapReject(addr),
                Command::RejectConnectionRequest {
                    addr,
                    reason: HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
                },
            );
            return Ok(());
        }
        debug!("gap", "inbound link request", |line| {
            line.text(if self.config.auto_accept_connections {
                "auto-accepted"
            } else {
                "forwarded to application"
            });
        });

        if self.config.auto_accept_connections {
            let role = self.config.accept_role;
            if self
                .enqueue_command(
                    CommandContext::GapAccept(addr),
                    Command::AcceptConnectionRequest { addr, role },
                )
                .is_ok()
            {
                let deadline = self.now.wrapping_add(self.config.connect_timeout);
                if let Some(pending) = self
                    .gap
                    .pending_incoming
                    .iter_mut()
                    .find(|pending| pending.addr == addr)
                {
                    pending.state = IncomingState::Accepted { role };
                    pending.deadline = deadline;
                }
            } else {
                let _ = self.gap.take_pending_incoming(addr);
                let _ = self.enqueue_command(
                    CommandContext::GapReject(addr),
                    Command::RejectConnectionRequest {
                        addr,
                        reason: HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
                    },
                );
            }
        } else {
            self.push_event(EventMeta::ConnectionRequest {
                addr,
                class_of_device,
            });
        }

        Ok(())
    }

    pub(super) fn handle_connection_complete(
        &mut self,
        status: Status,
        handle: ConnHandle,
        addr: BdAddr,
        link_type: u8,
        encryption: EncryptionEnabled,
    ) -> Result<(), Error> {
        if link_type == SCO_LINK_TYPE || link_type == ESCO_LINK_TYPE {
            // Some controllers report synchronous links through the generic
            // Connection Complete event. Route them to the synchronous path only
            // when a synchronous procedure is outstanding; otherwise treat the
            // link as unexpected and fail any ACL procedure for the address.
            let sco_pending = self
                .sco
                .pending_setups
                .iter()
                .any(|pending| pending.addr == addr)
                || self
                    .sco
                    .pending_incoming
                    .iter()
                    .any(|pending| pending.addr == addr);
            if sco_pending {
                self.handle_synchronous_connection_complete(
                    status, handle, addr, link_type, 0, 0, 0, 0, 0,
                );
                return Ok(());
            }
        }

        let pending_incoming = self.gap.take_pending_incoming(addr);
        let pending_connect = self.gap.take_pending_connect(addr);
        // A completion for an explicitly cancelled outbound connect is still
        // tolerated until that procedure's original deadline.
        let cancelled_connect = if pending_incoming.is_none() && pending_connect.is_none() {
            self.gap.take_cancelled_connect(addr)
        } else {
            None
        };

        if !status.is_success() {
            warn!(
                "gap",
                "connection failed",
                text("addr"),
                hex(&addr.octets()),
                u8("status", status.raw())
            );
            if pending_incoming.is_some() || pending_connect.is_some() {
                self.push_event(EventMeta::ConnectionFailed { addr, status });
            }
            return Ok(());
        }

        if link_type != ACL_LINK_TYPE {
            if pending_incoming.is_some() || pending_connect.is_some() {
                self.push_event(EventMeta::ConnectionFailed {
                    addr,
                    status: Status::UNSUPPORTED_FEATURE,
                });
            }
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: DisconnectReason::UNACCEPTABLE_CONNECTION_PARAMETERS,
                },
            );
            return Ok(());
        }

        // A successful Connection Complete only belongs to an outstanding
        // procedure: an outbound `Create Connection`, an inbound link the host
        // already accepted, or a tolerated late completion after an explicit
        // cancel. An inbound request still awaiting the application's decision
        // has no accepted state, so it does not count.
        let accepted_incoming_role =
            pending_incoming.and_then(|pending| pending.state.accepted_role());
        if accepted_incoming_role.is_none()
            && pending_connect.is_none()
            && cancelled_connect.is_none()
        {
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: DisconnectReason::UNACCEPTABLE_CONNECTION_PARAMETERS,
                },
            );
            return Ok(());
        }

        // An accepted inbound link uses the role the application requested.
        // Otherwise the matched procedure is outbound, and the paging device is
        // the Central. `Accept Connection Request` and `Create Connection`
        // only request a role, and a setup-time role switch may fail or change
        // an outbound link, so the controller's `Role Discovery` result is
        // authoritative when the request allowed a switch (Vol 4 Part E
        // §7.1.5, §7.1.8, §7.2.7).
        let (role, role_uncertain) = if let Some(role) = accepted_incoming_role {
            (role, role == Role::Central)
        } else if let Some(pending) = pending_connect.as_ref().or(cancelled_connect.as_ref()) {
            (Role::Central, pending.allow_role_switch)
        } else {
            // The earlier guard proved one of the procedures is present.
            return Ok(());
        };
        // A `Role Change` event that raced ahead of `Connection Complete`
        // already reports the controller's current role.
        let observed_role = pending_incoming
            .and_then(|pending| pending.observed_role)
            .or_else(|| pending_connect.and_then(|pending| pending.observed_role))
            .or_else(|| cancelled_connect.and_then(|pending| pending.observed_role));
        let (role, role_uncertain) = match observed_role {
            Some(role) => (role, false),
            None => (role, role_uncertain),
        };

        if self.gap.connection_count() >= MAX_CONNECTIONS {
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: DisconnectReason::REMOTE_DEVICE_TERMINATED_CONNECTION_LOW_RESOURCES,
                },
            );
            self.push_event(EventMeta::ConnectionFailed {
                addr,
                status: Status::MEMORY_CAPACITY_EXCEEDED,
            });
            return Ok(());
        }

        if self.gap.connection_by_addr(addr).is_some() || self.gap.connection(handle).is_some() {
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: DisconnectReason::UNACCEPTABLE_CONNECTION_PARAMETERS,
                },
            );
            return Ok(());
        }

        let security = SecurityState {
            encryption,
            // The Connection Complete event carries no key size. The key size
            // stays unknown until the automatic `Read Encryption Key Size`
            // query queued below or a v2 Encryption Change reports it.
            key_size: 0,
            ..SecurityState::NONE
        };
        let connection = Connection {
            handle,
            addr,
            role,
            encryption_enabled: encryption.is_enabled(),
            security,
            security_procedure: None,
            pairing_authorized: false,
            local_io_capability: None,
            local_authentication_requirements: None,
            local_oob_data_present: None,
            remote_io_capability: None,
            remote_oob_data_present: false,
            remote_authentication_requirements: AuthenticationRequirements::NONE,
            oob_reinitiate: false,
            features: None,
            extended_features: [None; MAX_FEATURE_PAGE as usize + 1],
            max_feature_page: 0,
            version: None,
            link_info: None,
            disconnecting: false,
            disconnect_deadline: None,
            outstanding_acl: 0,
            host_completions: 0,
            link_supervision_timeout: None,
        };

        if self.gap.insert_connection(connection).is_none() {
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: DisconnectReason::REMOTE_DEVICE_TERMINATED_CONNECTION_LOW_RESOURCES,
                },
            );
            self.push_event(EventMeta::ConnectionFailed {
                addr,
                status: Status::MEMORY_CAPACITY_EXCEEDED,
            });
            return Ok(());
        }

        if self.l2cap.add_connection(handle).is_err() {
            let _ = self.gap.remove_connection(handle);
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: DisconnectReason::REMOTE_DEVICE_TERMINATED_CONNECTION_LOW_RESOURCES,
                },
            );
            self.push_event(EventMeta::ConnectionFailed {
                addr,
                status: Status::MEMORY_CAPACITY_EXCEEDED,
            });
            return Ok(());
        }

        let effects = self.l2cap.set_security(handle, security, self.now);
        self.push_l2cap_effects(effects);
        // `Connection Complete` carries no key size (Vol 4 Part E §7.7.3). If
        // the link already came up encrypted, ask for the mandatory key size so
        // the stored security state can satisfy key-size policies without
        // application action (Vol 3 Part C §5.2.2.8, Vol 4 Part E §7.5.7).
        if security.encrypted() {
            match self.enqueue_encryption_key_size_query(handle) {
                Ok(()) | Err(Error::WouldBlock) => {}
                Err(_) => {
                    debug!(
                        "security",
                        "automatic encryption key size query not queued",
                        u16("handle", handle.raw())
                    );
                    self.report_key_size_query_failure(handle, Status::MEMORY_CAPACITY_EXCEEDED);
                }
            }
        }
        info!(
            "gap",
            "link connected",
            u16("handle", handle.raw()),
            text("addr"),
            hex(&addr.octets())
        );
        self.push_event(EventMeta::Connected {
            handle,
            addr,
            role,
            encryption,
        });
        if role_uncertain && self.controller_supports_role_discovery() {
            if self
                .enqueue_command(
                    CommandContext::GapRoleDiscovery(handle),
                    Command::RoleDiscovery(handle),
                )
                .is_err()
            {
                // A full queue must not leave the link without its link-info
                // and security setup; fall back to the requested role.
                self.finish_connection_setup(handle);
            }
        } else {
            // A controller that does not advertise `Role Discovery` cannot
            // resolve the assumed role; keep it and proceed with setup.
            self.finish_connection_setup(handle);
        }
        Ok(())
    }

    /// Queues the role-dependent setup work for a new ACL link.
    ///
    /// Called once the role is known (immediately when the setup could not
    /// switch roles, or after `Role Discovery` resolves the actual role).
    pub(super) fn finish_connection_setup(&mut self, handle: ConnHandle) {
        let Some(connection) = self.gap.connection_mut(handle) else {
            return;
        };
        if connection.link_info.is_some() {
            return;
        }
        connection.link_info = Some(LinkInfoStage::Features);
        let role = connection.role;

        // Only the Central may write the link supervision timeout for an ACL
        // link; a Peripheral write is guaranteed `Command Disallowed`
        // (Vol 4 Part E §7.3.42).
        if role == Role::Central
            && let Some(timeout) = self.config.link_supervision_timeout
            && self.enqueue_link_supervision(handle, timeout).is_err()
        {
            self.push_event(EventMeta::ConfigChanged {
                kind: ConfigKind::LinkSupervisionTimeout,
                status: Status::MEMORY_CAPACITY_EXCEEDED,
            });
        }
        self.queue_link_info(handle, LinkInfoStage::Features);
        self.start_auto_security(handle);
    }

    /// Applies the result of the `Role Discovery` query for a new link.
    ///
    /// Vol 4 Part E §7.2.7 returns `Current_Role` in the `Command Complete`.
    /// A role different from the requested/assumed one is reported through
    /// [`Event::RoleChanged`], which carries the controller's status.
    pub(super) fn finish_role_discovery(
        &mut self,
        handle: ConnHandle,
        discovered: Option<Role>,
        status: Status,
    ) {
        let Some(connection) = self.gap.connection_mut(handle) else {
            return;
        };
        let addr = connection.addr;
        if let Some(role) = discovered {
            if connection.role != role {
                connection.role = role;
                connection.link_supervision_timeout = None;
                self.push_event(EventMeta::RoleChanged {
                    handle,
                    addr,
                    role,
                    status: Status::SUCCESS,
                });
            }
        } else {
            warn!(
                "gap",
                "role discovery failed",
                u16("handle", handle.raw()),
                u8("status", status.raw())
            );
        }
        self.finish_connection_setup(handle);
    }

    /// Parses the `Role Discovery` `Command Complete` return parameters.
    ///
    /// Vol 4 Part E §7.2.7 defines `Status`, `Connection_Handle`, and
    /// `Current_Role`. A failed completion may carry only the status
    /// (§4.5.1); the assumed role is kept in that case.
    pub(super) fn handle_role_discovery_complete(
        &mut self,
        expected: ConnHandle,
        params: &[u8],
    ) -> Result<(), Error> {
        let Some(&raw_status) = params.first() else {
            return Err(Error::Malformed);
        };
        let status = Status::new(raw_status);
        if !status.is_success() {
            self.finish_role_discovery(expected, None, status);
            return Ok(());
        }
        let Some(handle_bytes) = params.get(1..3) else {
            return Err(Error::Malformed);
        };
        let returned =
            ConnHandle::from_bits(u16::from_le_bytes([handle_bytes[0], handle_bytes[1]]));
        let Some(&raw_role) = params.get(3) else {
            return Err(Error::Malformed);
        };
        let role = match raw_role {
            0x00 => Role::Central,
            0x01 => Role::Peripheral,
            other => {
                warn!(
                    "gap",
                    "role discovery returned reserved role",
                    u16("handle", expected.raw()),
                    u8("role", other)
                );
                self.finish_role_discovery(expected, None, Status::HOST_PROTOCOL_ERROR);
                return Ok(());
            }
        };
        if returned != expected {
            warn!(
                "gap",
                "role discovery handle mismatch",
                u16("expected", expected.raw()),
                u16("returned", returned.raw())
            );
            self.finish_role_discovery(expected, None, Status::HOST_PROTOCOL_ERROR);
            return Ok(());
        }
        self.finish_role_discovery(expected, Some(role), status);
        Ok(())
    }

    pub(super) fn handle_disconnection_complete(
        &mut self,
        status: Status,
        handle: ConnHandle,
        reason: Status,
    ) -> Result<(), Error> {
        if self.gap.connection(handle).is_some() {
            if status.is_success() {
                self.drop_lost_link(handle, reason);
            } else if let Some(connection) = self.gap.connection_mut(handle) {
                // The link is still up; allow the application to retry.
                connection.disconnecting = false;
                connection.disconnect_deadline = None;
            }
            return Ok(());
        }

        if self.sco.link(handle).is_some() {
            if status.is_success() {
                if self.remove_sco_link(handle).is_some() {
                    info!(
                        "sco",
                        "link disconnected",
                        u16("handle", handle.raw()),
                        u8("reason", reason.raw())
                    );
                    self.push_event(EventMeta::ScoDisconnected { handle, reason });
                }
            } else if let Some(link) = self.sco.link_mut(handle) {
                link.disconnecting = false;
                link.disconnect_deadline = None;
            }
        }
        Ok(())
    }

    /// Tears down the local state for an ACL link the controller no longer has.
    ///
    /// A peer can disappear without the controller reporting
    /// `Disconnection Complete`; a later `Disconnect` for the dead link then
    /// answers `Unknown Connection Identifier`. The host has to drop its own
    /// state in that case, otherwise it keeps a phantom connection and
    /// [`Self::connect`] reports `WouldBlock` for that address forever.
    pub(super) fn drop_lost_link(&mut self, handle: ConnHandle, reason: Status) {
        let effects = self.l2cap.remove_connection(handle, reason);
        self.push_l2cap_effects(effects);

        if let Some(link) = self.remove_sco_for_acl(handle) {
            self.push_event(EventMeta::ScoDisconnected {
                handle: link.handle,
                reason,
            });
        }
        self.fail_pending_sco_for_acl(handle, reason);

        if let Some(connection) = self.gap.remove_connection(handle) {
            // The controller frees the buffers for a disconnected handle and
            // will not report those fragments in `Number Of Completed
            // Packets` (Core Vol 4 Part E §4.3), so return the credit here.
            self.hci.acl_outstanding = self
                .hci
                .acl_outstanding
                .saturating_sub(connection.outstanding_acl);
            self.gap.remove_security_requests(connection.addr);
            self.consume_pairing_authentication_requirements(connection.addr);
            info!(
                "gap",
                "link lost",
                u16("handle", handle.raw()),
                text("addr"),
                hex(&connection.addr.octets()),
                u8("reason", reason.raw())
            );
            self.push_event(EventMeta::Disconnected {
                handle,
                addr: connection.addr,
                reason,
            });
        }
    }

    pub(super) fn handle_remote_name_complete(
        &mut self,
        status: Status,
        addr: BdAddr,
        name: &[u8],
    ) {
        let Some(pending) = self.gap.pending_remote_name else {
            return;
        };
        if pending.addr != addr {
            return;
        }

        self.gap.pending_remote_name = None;

        if status.is_success() {
            self.gap.remote_name_result.set(name);

            let pinned = self.pinned_device_slots();
            if let Some(slot) = self.gap.find_or_insert_device(addr, self.now, pinned)
                && let Some(entry) = self.gap.devices[slot].as_mut()
            {
                entry.set_name(name, NameOrigin::RemoteNameRequest);
                entry.last_seen = self.now;
            }
        } else {
            self.gap.remote_name_result.clear();
        }

        self.push_event(EventMeta::RemoteName { addr, status });
    }

    pub(super) fn finish_remote_name(
        &mut self,
        addr: BdAddr,
        status: Status,
        cancel_controller: bool,
    ) {
        let Some(pending) = self.gap.pending_remote_name else {
            return;
        };
        if pending.addr != addr {
            return;
        }

        self.gap.pending_remote_name = None;
        self.gap.remote_name_result.clear();
        self.push_event(EventMeta::RemoteName { addr, status });

        // Only a host timeout leaves the controller-side procedure running;
        // an application cancel already sent `Remote Name Request Cancel`.
        if cancel_controller && status == Status::HOST_TIMEOUT && !pending.cancelled {
            let _ = self.enqueue_command(
                CommandContext::GapRemoteNameCancel(addr),
                Command::RemoteNameRequestCancel(addr),
            );
        }
    }

    pub(super) fn handle_remote_supported_features_complete(
        &mut self,
        status: Status,
        handle: ConnHandle,
        features: [u8; 8],
    ) {
        let Some(connection) = self.gap.connection_mut(handle) else {
            return;
        };
        if connection.link_info != Some(LinkInfoStage::Features) {
            return;
        }
        if status.is_success() {
            connection.features = Some(features);
            connection.sync_remote_ssp_support();
        }

        self.advance_link_info(handle, LinkInfoStage::Features, status.is_success());
    }

    pub(super) fn handle_remote_extended_features_complete(
        &mut self,
        status: Status,
        handle: ConnHandle,
        page_number: u8,
        max_page_number: u8,
        features: [u8; 8],
    ) {
        let success = status.is_success();
        let expected_page = {
            let Some(connection) = self.gap.connection_mut(handle) else {
                return;
            };
            let Some(LinkInfoStage::ExtendedFeatures { page }) = connection.link_info else {
                return;
            };
            if page_number != page {
                // A reply for the wrong page cannot be stored in this stage's
                // slot, but it still completes the sequence so version/feature
                // discovery is not stalled for the link.
                warn!(
                    "gap",
                    "unexpected extended features page",
                    u8("expected", page),
                    u8("received", page_number)
                );
                page
            } else {
                if success {
                    connection.max_feature_page = max_page_number;
                    if let Some(slot) = connection
                        .extended_features
                        .get_mut(usize::from(page_number))
                    {
                        *slot = Some(features);
                    }
                    connection.sync_remote_ssp_support();
                }
                page
            }
        };

        self.advance_link_info(
            handle,
            LinkInfoStage::ExtendedFeatures {
                page: expected_page,
            },
            success && page_number == expected_page,
        );
    }

    pub(super) fn handle_remote_version_information_complete(
        &mut self,
        status: Status,
        handle: ConnHandle,
        version: u8,
        manufacturer: u16,
        subversion: u16,
    ) {
        let success = status.is_success();
        {
            let Some(connection) = self.gap.connection_mut(handle) else {
                return;
            };
            if connection.link_info != Some(LinkInfoStage::Version) {
                return;
            }
            if success {
                connection.version = Some(RemoteVersion {
                    lmp_version: version,
                    manufacturer,
                    lmp_subversion: subversion,
                });
            }
        }

        self.advance_link_info(handle, LinkInfoStage::Version, success);
    }

    pub(super) fn advance_link_info(
        &mut self,
        handle: ConnHandle,
        stage: LinkInfoStage,
        success: bool,
    ) {
        let next = {
            let Some(connection) = self.gap.connection_mut(handle) else {
                return;
            };
            if connection.link_info != Some(stage) {
                return;
            }

            let next = match stage {
                LinkInfoStage::Features => {
                    if success && connection.supports_extended_features() {
                        Some(LinkInfoStage::ExtendedFeatures { page: 0 })
                    } else {
                        Some(LinkInfoStage::Version)
                    }
                }
                LinkInfoStage::ExtendedFeatures { page } => {
                    // Page 0 carries the normal features; every later page up
                    // to the peer-reported maximum (and the last page the
                    // specification defines) is read in turn.
                    let last_page = connection.max_feature_page.min(MAX_FEATURE_PAGE);
                    if success && page < last_page {
                        Some(LinkInfoStage::ExtendedFeatures { page: page + 1 })
                    } else {
                        Some(LinkInfoStage::Version)
                    }
                }
                LinkInfoStage::Version => None,
            };

            connection.link_info = next;
            next
        };

        if let Some(next) = next {
            self.queue_link_info(handle, next);
        }
    }

    fn queue_link_info(&mut self, handle: ConnHandle, stage: LinkInfoStage) {
        let command = match stage {
            LinkInfoStage::Features => Command::ReadRemoteSupportedFeatures(handle),
            LinkInfoStage::ExtendedFeatures { page } => Command::ReadRemoteExtendedFeatures {
                handle,
                page_number: page,
            },
            LinkInfoStage::Version => Command::ReadRemoteVersionInformation(handle),
        };

        if self
            .enqueue_command(CommandContext::GapLinkInfo { handle, stage }, command)
            .is_err()
            && let Some(connection) = self.gap.connection_mut(handle)
        {
            connection.link_info = None;
        }
    }

    pub(super) fn handle_role_change(&mut self, status: Status, addr: BdAddr, new_role: Role) {
        let Some(connection) = self.gap.connection_mut_by_addr(addr) else {
            // The link is not registered yet. Record a successful setup-time
            // role change so `Connection Complete` starts from the
            // controller-reported role; otherwise `Role Discovery` resolves
            // it after the link is registered.
            if status.is_success() && matches!(new_role, Role::Central | Role::Peripheral) {
                if let Some(pending) = self
                    .gap
                    .pending_incoming
                    .iter_mut()
                    .find(|pending| pending.addr == addr)
                {
                    pending.observed_role = Some(new_role);
                } else if let Some(pending) = self
                    .gap
                    .pending_connects
                    .iter_mut()
                    .find(|pending| pending.addr == addr)
                {
                    pending.observed_role = Some(new_role);
                } else if let Some(pending) = self
                    .gap
                    .cancelled_connects
                    .iter_mut()
                    .find(|pending| pending.addr == addr)
                {
                    pending.observed_role = Some(new_role);
                }
            }
            return;
        };
        let handle = connection.handle;
        let mut changed = false;
        if status.is_success() {
            if !matches!(new_role, Role::Central | Role::Peripheral) {
                warn!(
                    "gap",
                    "role change with reserved new role",
                    text("addr"),
                    hex(&addr.octets()),
                    u8("role", new_role.to_hci())
                );
                return;
            }
            if connection.role != new_role {
                connection.role = new_role;
                // Vol 2 Part C §4.4.2: after a successful role switch the
                // link supervision timeout returns to the controller default.
                connection.link_supervision_timeout = None;
                changed = true;
            }
        }
        let role = connection.role;
        self.push_event(EventMeta::RoleChanged {
            handle,
            addr,
            role,
            status,
        });
        // Restore the configured per-link policy when the switch made the
        // local device the Central (Vol 4 Part E §7.3.42).
        if changed
            && role == Role::Central
            && let Some(timeout) = self.config.link_supervision_timeout
            && self.enqueue_link_supervision(handle, timeout).is_err()
        {
            self.push_event(EventMeta::ConfigChanged {
                kind: ConfigKind::LinkSupervisionTimeout,
                status: Status::MEMORY_CAPACITY_EXCEEDED,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestHost = Host<4, 8, 16, 672, 16>;

    fn test_host() -> TestHost {
        let mut host = Host::new(HostConfig::default());
        // Pretend initialization finished; these tests exercise connection
        // completion handling directly.
        host.init = InitState::Complete;
        host.hci.command_credits = 1;
        host
    }

    fn peer() -> BdAddr {
        BdAddr::new([0x06, 0x05, 0x04, 0x03, 0x02, 0x01])
    }

    fn handle() -> ConnHandle {
        ConnHandle::new(2).unwrap()
    }

    fn assert_disconnect(command: Command, wanted: ConnHandle) {
        match command {
            Command::Disconnect { handle, reason } => {
                assert_eq!(handle, wanted);
                assert_eq!(reason, DisconnectReason::UNACCEPTABLE_CONNECTION_PARAMETERS);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    fn command_status(opcode: u16, status: Status) -> [u8; 4] {
        let mut params = [0u8; 4];
        params[0] = status.raw();
        params[1] = 1; // Num_HCI_Command_Packets
        params[2..].copy_from_slice(&opcode.to_le_bytes());
        params
    }

    fn complete_role_discovery(
        host: &mut TestHost,
        wanted: ConnHandle,
        role: Role,
        status: Status,
    ) {
        let command = host.poll_command().expect("queued role-discovery command");
        assert!(
            matches!(command, Command::RoleDiscovery(handle) if handle == wanted),
            "unexpected command: {command:?}"
        );
        let mut params = [0u8; 4];
        params[0] = status.raw();
        params[1..3].copy_from_slice(&wanted.raw().to_le_bytes());
        params[3] = role.to_hci();
        host.handle_command_complete(1, command.opcode(), &params)
            .unwrap();
    }

    /// Asserts the queued command reads the given extended-features page and
    /// acknowledges it so the next command can be polled.
    fn expect_extended_page(host: &mut TestHost, wanted: ConnHandle, page: u8) {
        let command = host
            .poll_command()
            .expect("queued extended-features command");
        assert!(
            matches!(
                command,
                Command::ReadRemoteExtendedFeatures {
                    handle,
                    page_number,
                } if handle == wanted && page_number == page
            ),
            "unexpected command: {command:?}"
        );
        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::COMMAND_STATUS,
            &command_status(command.opcode(), Status::SUCCESS),
        )
        .unwrap();
    }

    fn complete_extended_features(
        host: &mut TestHost,
        wanted: ConnHandle,
        page: u8,
        max_page: u8,
        features: [u8; 8],
    ) {
        let mut params = [0u8; 13];
        params[0] = Status::SUCCESS.raw();
        params[1..3].copy_from_slice(&wanted.raw().to_le_bytes());
        params[3] = page;
        params[4] = max_page;
        params[5..].copy_from_slice(&features);
        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::READ_REMOTE_EXTENDED_FEATURES_COMPLETE,
            &params,
        )
        .unwrap();
    }

    #[test]
    fn page_scan_repetition_mode_change_updates_device_cache() {
        let mut host = test_host();
        host.handle_inquiry_result(InquiryResult {
            addr: peer(),
            page_scan_repetition_mode: 0x01,
            class_of_device: ClassOfDevice::UNSPECIFIED,
            clock_offset: 0x0123,
            rssi: Some(-40),
        });
        assert_eq!(host.gap.page_scan_info(peer()), (0x01, 0x8123));

        let mut params = [0u8; 7];
        params[..6].copy_from_slice(&peer().octets());
        params[6] = 0x02;
        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::PAGE_SCAN_REPETITION_MODE_CHANGE,
            &params,
        )
        .unwrap();

        // The clock offset is unchanged; only the repetition mode is refreshed.
        assert_eq!(host.gap.page_scan_info(peer()), (0x02, 0x8123));
    }

    #[test]
    fn zero_clock_offset_stays_invalid() {
        let mut host = test_host();
        host.handle_inquiry_result(InquiryResult {
            addr: peer(),
            page_scan_repetition_mode: 0x01,
            class_of_device: ClassOfDevice::UNSPECIFIED,
            clock_offset: 0,
            rssi: None,
        });
        // No offset was learned, so `Clock_Offset_Valid_Flag` stays clear.
        assert_eq!(host.gap.page_scan_info(peer()), (0x01, 0));
    }

    #[test]
    fn connect_marks_learned_clock_offset_valid() {
        let mut host = test_host();
        host.handle_inquiry_result(InquiryResult {
            addr: peer(),
            page_scan_repetition_mode: 0x01,
            class_of_device: ClassOfDevice::UNSPECIFIED,
            clock_offset: 0x0123,
            rssi: None,
        });
        let _ = host.poll_event();

        host.connect(Instant::ZERO, peer()).unwrap();
        let command = host
            .poll_command()
            .expect("queued create-connection command");
        assert!(matches!(
            command,
            Command::CreateConnection { clock_offset, .. } if clock_offset == 0x8123
        ));
    }

    #[test]
    fn page_scan_repetition_mode_change_ignores_unknown_device() {
        let mut host = test_host();

        let mut params = [0u8; 7];
        params[..6].copy_from_slice(&peer().octets());
        params[6] = 0x02;
        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::PAGE_SCAN_REPETITION_MODE_CHANGE,
            &params,
        )
        .unwrap();

        // The event is not a discovery response, so no cache entry is created.
        assert!(host.gap.find_device(peer()).is_none());
    }

    #[test]
    fn unsolicited_successful_completion_is_disconnected() {
        let mut host = test_host();
        let handle = handle();

        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();

        assert_eq!(host.poll_event(), None);
        assert_eq!(host.gap.connection_count(), 0);
        assert_disconnect(host.poll_command().expect("queued disconnect"), handle);
    }

    #[test]
    fn completion_after_reject_is_disconnected() {
        let mut host = test_host();
        host.config.scan_enable = ScanEnable::Both;
        let handle = handle();

        host.handle_connection_request(peer(), ClassOfDevice::UNSPECIFIED, ACL_LINK_TYPE)
            .unwrap();
        assert!(matches!(
            host.poll_event(),
            Some(Event::ConnectionRequest { .. })
        ));
        host.reject_connection(peer(), HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES)
            .unwrap();

        // The controller can still complete the link after the rejection.
        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();

        assert_eq!(host.poll_event(), None);
        assert_eq!(host.gap.connection_count(), 0);

        // Discard the queued reject so the next command is the automatic
        // disconnect for the unexpected link.
        let reject = host.poll_command().expect("queued reject");
        assert!(matches!(reject, Command::RejectConnectionRequest { .. }));
        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::COMMAND_STATUS,
            &command_status(reject.opcode(), Status::SUCCESS),
        )
        .unwrap();
        assert_disconnect(host.poll_command().expect("queued disconnect"), handle);
    }

    #[test]
    fn pending_outbound_connection_completes_as_central() {
        let mut host = test_host();
        let handle = handle();

        host.connect(Instant::ZERO, peer()).unwrap();
        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();

        assert_eq!(
            host.poll_event(),
            Some(Event::Connected {
                handle,
                addr: peer(),
                role: Role::Central,
                encryption: EncryptionEnabled::Off,
            })
        );
        assert_eq!(host.gap.connection_count(), 1);
        assert_eq!(host.gap.connection(handle).unwrap().role, Role::Central);
    }

    #[test]
    fn pending_incoming_connection_completes_with_accepted_role() {
        let mut host = test_host();
        host.config.scan_enable = ScanEnable::Both;
        let handle = handle();

        host.handle_connection_request(peer(), ClassOfDevice::UNSPECIFIED, ACL_LINK_TYPE)
            .unwrap();
        let _ = host.poll_event();
        host.accept_connection(peer(), Role::Peripheral).unwrap();

        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();

        assert_eq!(
            host.poll_event(),
            Some(Event::Connected {
                handle,
                addr: peer(),
                role: Role::Peripheral,
                encryption: EncryptionEnabled::Off,
            })
        );
        assert_eq!(host.gap.connection(handle).unwrap().role, Role::Peripheral);
    }

    #[test]
    fn link_supervision_timeout_is_not_written_for_peripheral_links() {
        let mut host = test_host();
        host.config.scan_enable = ScanEnable::Both;
        host.config.link_supervision_timeout = Some(0x2000);
        let handle = handle();

        host.handle_connection_request(peer(), ClassOfDevice::UNSPECIFIED, ACL_LINK_TYPE)
            .unwrap();
        let _ = host.poll_event();
        host.accept_connection(peer(), Role::Peripheral).unwrap();
        host.commands.clear();

        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();

        assert_eq!(
            host.poll_command().map(|command| command.opcode()),
            Some(bt_core::hci::codes::op::READ_REMOTE_SUPPORTED_FEATURES),
            "a Peripheral link must not queue Write Link Supervision Timeout"
        );
    }

    #[test]
    fn unaccepted_incoming_completion_is_disconnected() {
        let mut host = test_host();
        let handle = handle();
        host.gap
            .pending_incoming
            .push(PendingIncoming {
                addr: peer(),
                class_of_device: ClassOfDevice::UNSPECIFIED,
                state: IncomingState::Pending,
                observed_role: None,
                deadline: Instant::from_micros(0),
            })
            .unwrap();

        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();

        // An application that ignored `ConnectionRequest` has not accepted the
        // link, so the completion is unsolicited and the link is torn down.
        assert_eq!(host.poll_event(), None);
        assert_eq!(host.gap.connection_count(), 0);
        assert_disconnect(host.poll_command().expect("queued disconnect"), handle);
    }

    /// Drives a fresh link up to the supported-features result and returns the
    /// host with the next link-info command still queued.
    fn start_link_info(features: [u8; 8]) -> (TestHost, ConnHandle) {
        let mut host = test_host();
        host.config.link_supervision_timeout = None;
        let handle = handle();

        host.connect(Instant::ZERO, peer()).unwrap();
        let command = host
            .poll_command()
            .expect("queued create-connection command");
        assert_eq!(command.opcode(), bt_core::hci::codes::op::CREATE_CONNECTION);
        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::COMMAND_STATUS,
            &command_status(command.opcode(), Status::SUCCESS),
        )
        .unwrap();

        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();
        assert_eq!(
            host.poll_event(),
            Some(Event::Connected {
                handle,
                addr: peer(),
                role: Role::Central,
                encryption: EncryptionEnabled::Off,
            })
        );

        complete_role_discovery(&mut host, handle, Role::Central, Status::SUCCESS);
        let command = host
            .poll_command()
            .expect("queued supported-features command");
        assert!(matches!(
            command,
            Command::ReadRemoteSupportedFeatures(h) if h == handle
        ));
        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::COMMAND_STATUS,
            &command_status(command.opcode(), Status::SUCCESS),
        )
        .unwrap();

        let mut params = [0u8; 11];
        params[0] = Status::SUCCESS.raw();
        params[1..3].copy_from_slice(&handle.raw().to_le_bytes());
        params[3..].copy_from_slice(&features);
        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::READ_REMOTE_SUPPORTED_FEATURES_COMPLETE,
            &params,
        )
        .unwrap();

        (host, handle)
    }

    #[test]
    fn legacy_peer_skips_extended_features() {
        let (mut host, handle) = start_link_info([0u8; 8]);

        // Without LMP feature bit 63 the peer does not implement extended
        // features, so the version stage follows directly.
        let command = host.poll_command().expect("queued version command");
        assert!(matches!(
            command,
            Command::ReadRemoteVersionInformation(h) if h == handle
        ));
    }

    #[test]
    fn extended_features_capable_peer_reads_page_zero() {
        let mut features = [0u8; 8];
        features[7] = 0x80;
        let (mut host, handle) = start_link_info(features);

        let command = host
            .poll_command()
            .expect("queued extended-features command");
        assert!(matches!(
            command,
            Command::ReadRemoteExtendedFeatures {
                handle: h,
                page_number: 0,
            } if h == handle
        ));
    }

    #[test]
    fn extended_features_reads_every_peer_page() {
        let mut features = [0u8; 8];
        features[7] = 0x80;
        let (mut host, handle) = start_link_info(features);

        // Page 0 repeats the normal features, then pages 1 and 2 follow.
        expect_extended_page(&mut host, handle, 0);
        complete_extended_features(&mut host, handle, 0, 2, [0u8; 8]);
        expect_extended_page(&mut host, handle, 1);
        complete_extended_features(&mut host, handle, 1, 2, [0x01; 8]);
        expect_extended_page(&mut host, handle, 2);
        complete_extended_features(&mut host, handle, 2, 2, [0x02; 8]);

        // Page 2 is the last one the specification defines.
        let command = host.poll_command().expect("queued version command");
        assert!(matches!(
            command,
            Command::ReadRemoteVersionInformation(h) if h == handle
        ));

        let features = host
            .gap
            .connection(handle)
            .unwrap()
            .info()
            .features
            .unwrap();
        assert_eq!(features.page1, Some([0x01; 8]));
        assert_eq!(features.page2, Some([0x02; 8]));
    }

    #[test]
    fn mismatched_extended_features_page_still_reaches_version() {
        let mut features = [0u8; 8];
        features[7] = 0x80;
        let (mut host, handle) = start_link_info(features);

        expect_extended_page(&mut host, handle, 0);
        // The controller answers page 1 while page 0 is in flight.
        complete_extended_features(&mut host, handle, 1, 2, [0x01; 8]);

        let command = host.poll_command().expect("queued version command");
        assert!(matches!(
            command,
            Command::ReadRemoteVersionInformation(h) if h == handle
        ));
    }

    #[test]
    fn extended_features_stop_at_peer_maximum() {
        let mut features = [0u8; 8];
        features[7] = 0x80;
        let (mut host, handle) = start_link_info(features);

        expect_extended_page(&mut host, handle, 0);
        complete_extended_features(&mut host, handle, 0, 1, [0u8; 8]);
        expect_extended_page(&mut host, handle, 1);
        complete_extended_features(&mut host, handle, 1, 1, [0x01; 8]);

        // The peer only implements pages 0 and 1.
        let command = host.poll_command().expect("queued version command");
        assert!(matches!(
            command,
            Command::ReadRemoteVersionInformation(h) if h == handle
        ));

        let features = host
            .gap
            .connection(handle)
            .unwrap()
            .info()
            .features
            .unwrap();
        assert_eq!(features.page1, Some([0x01; 8]));
        assert_eq!(features.page2, None);
    }

    #[test]
    fn extended_features_maximum_page_is_clamped_to_defined_pages() {
        let mut features = [0u8; 8];
        features[7] = 0x80;
        let (mut host, handle) = start_link_info(features);

        expect_extended_page(&mut host, handle, 0);
        complete_extended_features(&mut host, handle, 0, u8::MAX, [0u8; 8]);
        expect_extended_page(&mut host, handle, 1);
        complete_extended_features(&mut host, handle, 1, u8::MAX, [0x01; 8]);
        expect_extended_page(&mut host, handle, 2);
        complete_extended_features(&mut host, handle, 2, u8::MAX, [0x02; 8]);

        // A bogus peer maximum does not make the host read page 3.
        let command = host.poll_command().expect("queued version command");
        assert!(matches!(
            command,
            Command::ReadRemoteVersionInformation(h) if h == handle
        ));
    }

    #[test]
    fn cancelled_connect_still_accepts_a_late_completion() {
        let mut host = test_host();
        let handle = handle();

        host.connect(Instant::ZERO, peer()).unwrap();
        host.cancel_connect(peer()).unwrap();
        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();

        assert_eq!(
            host.poll_event(),
            Some(Event::Connected {
                handle,
                addr: peer(),
                role: Role::Central,
                encryption: EncryptionEnabled::Off,
            })
        );
        assert_eq!(host.gap.connection_count(), 1);
    }

    #[test]
    fn role_change_updates_connection_and_emits_event() {
        let mut host = test_host();
        let handle = handle();

        host.connect(Instant::ZERO, peer()).unwrap();
        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();
        assert!(matches!(
            host.poll_event(),
            Some(Event::Connected {
                role: Role::Central,
                ..
            })
        ));

        host.handle_role_change(Status::SUCCESS, peer(), Role::Peripheral);

        assert_eq!(host.gap.connection(handle).unwrap().role, Role::Peripheral);
        assert_eq!(
            host.poll_event(),
            Some(Event::RoleChanged {
                handle,
                addr: peer(),
                role: Role::Peripheral,
                status: Status::SUCCESS,
            })
        );

        // A repeated report of the current role still carries the controller's
        // success status, so the application can observe the no-change result.
        host.handle_role_change(Status::SUCCESS, peer(), Role::Peripheral);
        assert_eq!(
            host.poll_event(),
            Some(Event::RoleChanged {
                handle,
                addr: peer(),
                role: Role::Peripheral,
                status: Status::SUCCESS,
            })
        );
    }

    #[test]
    fn failed_role_change_keeps_role_and_reports_status() {
        let mut host = test_host();
        let handle = handle();

        host.connect(Instant::ZERO, peer()).unwrap();
        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();
        assert!(matches!(host.poll_event(), Some(Event::Connected { .. })));

        host.handle_role_change(Status::ROLE_SWITCH_FAILED, peer(), Role::Peripheral);

        assert_eq!(host.gap.connection(handle).unwrap().role, Role::Central);
        assert_eq!(
            host.poll_event(),
            Some(Event::RoleChanged {
                handle,
                addr: peer(),
                role: Role::Central,
                status: Status::ROLE_SWITCH_FAILED,
            })
        );
    }

    #[test]
    fn role_discovery_reports_the_controller_role() {
        let mut host = test_host();
        let handle = handle();

        host.connect(Instant::ZERO, peer()).unwrap();
        let create = host.poll_command().expect("create connection");
        assert_eq!(create.opcode(), bt_core::hci::codes::op::CREATE_CONNECTION);
        host.handle_command_status(Status::SUCCESS, 1, create.opcode())
            .unwrap();
        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();
        assert!(matches!(
            host.poll_event(),
            Some(Event::Connected {
                role: Role::Central,
                ..
            })
        ));

        complete_role_discovery(&mut host, handle, Role::Peripheral, Status::SUCCESS);

        assert_eq!(host.gap.connection(handle).unwrap().role, Role::Peripheral);
        assert_eq!(
            host.poll_event(),
            Some(Event::RoleChanged {
                handle,
                addr: peer(),
                role: Role::Peripheral,
                status: Status::SUCCESS,
            })
        );
        assert!(matches!(
            host.poll_command(),
            Some(Command::ReadRemoteSupportedFeatures(h)) if h == handle
        ));
    }

    #[test]
    fn failed_role_discovery_keeps_assumed_role_and_finishes_setup() {
        let mut host = test_host();
        host.config.link_supervision_timeout = Some(0x2000);
        let handle = handle();

        host.connect(Instant::ZERO, peer()).unwrap();
        let create = host.poll_command().expect("create connection");
        host.handle_command_status(Status::SUCCESS, 1, create.opcode())
            .unwrap();
        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();
        let _ = host.poll_event();

        let command = host.poll_command().expect("role discovery");
        assert!(matches!(command, Command::RoleDiscovery(h) if h == handle));
        host.handle_command_complete(1, command.opcode(), &[Status::COMMAND_DISALLOWED.raw()])
            .unwrap();

        assert_eq!(host.gap.connection(handle).unwrap().role, Role::Central);
        assert!(host.poll_event().is_none());
        assert_eq!(
            host.poll_command().map(|command| command.opcode()),
            Some(bt_core::hci::codes::op::WRITE_LINK_SUPERVISION_TIMEOUT)
        );
    }

    #[test]
    fn controller_without_role_discovery_keeps_assumed_role_and_finishes_setup() {
        let mut host = test_host();
        // `Supported_Commands` with the `Role Discovery` bit (39) clear.
        host.hci.local_supported_commands = Some([0u8; 64]);
        host.config.link_supervision_timeout = Some(0x2000);
        let handle = handle();

        host.connect(Instant::ZERO, peer()).unwrap();
        let create = host.poll_command().expect("create connection");
        host.handle_command_status(Status::SUCCESS, 1, create.opcode())
            .unwrap();
        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();

        assert!(matches!(
            host.poll_event(),
            Some(Event::Connected {
                role: Role::Central,
                ..
            })
        ));
        assert_eq!(host.gap.connection(handle).unwrap().role, Role::Central);
        assert_eq!(
            host.poll_command().map(|command| command.opcode()),
            Some(bt_core::hci::codes::op::WRITE_LINK_SUPERVISION_TIMEOUT)
        );
    }

    #[test]
    fn role_change_before_connection_complete_sets_the_role() {
        let mut host = test_host();
        let handle = handle();

        host.connect(Instant::ZERO, peer()).unwrap();
        let create = host.poll_command().expect("create connection");
        host.handle_command_status(Status::SUCCESS, 1, create.opcode())
            .unwrap();
        host.handle_role_change(Status::SUCCESS, peer(), Role::Peripheral);
        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::Off,
        )
        .unwrap();

        assert_eq!(
            host.poll_event(),
            Some(Event::Connected {
                handle,
                addr: peer(),
                role: Role::Peripheral,
                encryption: EncryptionEnabled::Off,
            })
        );
        assert_eq!(host.gap.connection(handle).unwrap().role, Role::Peripheral);
        assert!(matches!(
            host.poll_command(),
            Some(Command::ReadRemoteSupportedFeatures(h)) if h == handle
        ));
    }

    #[test]
    fn connection_complete_encryption_is_reported_in_connected() {
        let mut host = test_host();
        let handle = handle();

        host.connect(Instant::ZERO, peer()).unwrap();
        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::On,
        )
        .unwrap();

        assert_eq!(
            host.poll_event(),
            Some(Event::Connected {
                handle,
                addr: peer(),
                role: Role::Central,
                encryption: EncryptionEnabled::On,
            })
        );
        assert_eq!(
            host.gap.connection(handle).unwrap().security.encryption,
            EncryptionEnabled::On
        );
    }

    #[test]
    fn cancelled_remote_name_still_reports_completion() {
        let mut host = test_host();

        host.remote_name(Instant::ZERO, peer()).unwrap();
        let command = host.poll_command().expect("remote name request");
        assert_eq!(
            command.opcode(),
            bt_core::hci::codes::op::REMOTE_NAME_REQUEST
        );
        host.handle_command_status(Status::SUCCESS, 1, command.opcode())
            .unwrap();

        host.cancel_remote_name(peer()).unwrap();
        let cancel = host.poll_command().expect("remote name cancel");
        assert_eq!(
            cancel.opcode(),
            bt_core::hci::codes::op::REMOTE_NAME_REQUEST_CANCEL
        );
        host.handle_command_complete(1, cancel.opcode(), &[Status::SUCCESS.raw()])
            .unwrap();

        let mut params = [0u8; 1 + 6 + 248];
        params[0] = Status::UNKNOWN_CONNECTION_IDENTIFIER.raw();
        params[1..7].copy_from_slice(&peer().octets());
        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::REMOTE_NAME_REQUEST_COMPLETE,
            &params,
        )
        .unwrap();

        assert_eq!(
            host.poll_event(),
            Some(Event::RemoteName {
                addr: peer(),
                status: Status::UNKNOWN_CONNECTION_IDENTIFIER,
                name: None,
                raw: &[],
            })
        );
    }

    #[test]
    fn cancelled_remote_name_preserves_a_racing_name() {
        let mut host = test_host();

        host.remote_name(Instant::ZERO, peer()).unwrap();
        let command = host.poll_command().expect("remote name request");
        host.handle_command_status(Status::SUCCESS, 1, command.opcode())
            .unwrap();
        host.cancel_remote_name(peer()).unwrap();

        let mut params = [0u8; 1 + 6 + 248];
        params[0] = Status::SUCCESS.raw();
        params[1..7].copy_from_slice(&peer().octets());
        params[7..16].copy_from_slice(b"Peer Name");
        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::REMOTE_NAME_REQUEST_COMPLETE,
            &params,
        )
        .unwrap();

        assert_eq!(
            host.poll_event(),
            Some(Event::RemoteName {
                addr: peer(),
                status: Status::SUCCESS,
                name: Some("Peer Name"),
                raw: b"Peer Name",
            })
        );
    }

    #[test]
    fn duplicate_incoming_decisions_are_rejected() {
        let mut host = test_host();
        host.config.scan_enable = ScanEnable::Both;
        host.handle_connection_request(peer(), ClassOfDevice::UNSPECIFIED, ACL_LINK_TYPE)
            .unwrap();
        assert!(matches!(
            host.poll_event(),
            Some(Event::ConnectionRequest { .. })
        ));

        host.accept_connection(peer(), Role::Peripheral).unwrap();
        assert_eq!(
            host.accept_connection(peer(), Role::Central),
            Err(Error::WouldBlock)
        );
        assert_eq!(
            host.reject_connection(peer(), HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES),
            Err(Error::WouldBlock)
        );

        let command = host.poll_command().expect("single accept command");
        assert!(matches!(
            command,
            Command::AcceptConnectionRequest { addr, role: Role::Peripheral } if addr == peer()
        ));
        assert!(
            host.poll_command().is_none(),
            "no duplicate accept or reject may be queued"
        );
    }

    #[test]
    fn auto_accept_refuses_a_second_application_decision() {
        let mut host = test_host();
        host.config.scan_enable = ScanEnable::Both;
        host.config.auto_accept_connections = true;
        host.handle_connection_request(peer(), ClassOfDevice::UNSPECIFIED, ACL_LINK_TYPE)
            .unwrap();
        assert!(host.poll_event().is_none());

        assert_eq!(
            host.accept_connection(peer(), Role::Peripheral),
            Err(Error::WouldBlock)
        );
        assert_eq!(
            host.reject_connection(peer(), HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES),
            Err(Error::WouldBlock)
        );
        let accept = host.poll_command().expect("auto accept");
        assert!(matches!(accept, Command::AcceptConnectionRequest { .. }));
        assert!(host.poll_command().is_none());
    }

    #[test]
    fn accepted_incoming_timeout_fails_locally_without_reject() {
        let mut host = test_host();
        host.config.scan_enable = ScanEnable::Both;
        host.config.connect_timeout = Duration::from_millis(100);
        host.handle_connection_request(peer(), ClassOfDevice::UNSPECIFIED, ACL_LINK_TYPE)
            .unwrap();
        let _ = host.poll_event();
        host.accept_connection(peer(), Role::Peripheral).unwrap();
        let accept = host.poll_command().expect("accept command");
        host.handle_command_status(Status::SUCCESS, 1, accept.opcode())
            .unwrap();

        let deadline = host.next_deadline().expect("accepted deadline");
        host.handle_timeout(deadline);

        assert_eq!(
            host.poll_event(),
            Some(Event::ConnectionFailed {
                addr: peer(),
                status: Status::HOST_TIMEOUT,
            })
        );
        assert!(
            host.poll_command().is_none(),
            "an accepted request must never be rejected on the wire"
        );
    }

    #[test]
    fn undecided_incoming_timeout_rejects_with_a_permitted_reason() {
        let mut host = test_host();
        host.config.scan_enable = ScanEnable::Both;
        host.handle_connection_request(peer(), ClassOfDevice::UNSPECIFIED, ACL_LINK_TYPE)
            .unwrap();
        let _ = host.poll_event();

        let deadline = host.next_deadline().expect("accept deadline");
        host.handle_timeout(deadline);

        let reject = host.poll_command().expect("queued reject");
        assert!(matches!(
            reject,
            Command::RejectConnectionRequest {
                addr,
                reason: HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
            } if addr == peer()
        ));
    }

    #[test]
    fn failed_inquiry_cancel_keeps_inquiry_active_until_controller_completion() {
        let mut host = test_host();
        host.start_inquiry(Instant::ZERO, InquiryParams::default())
            .unwrap();
        let inquiry = host.poll_command().expect("inquiry command");
        host.handle_command_status(Status::SUCCESS, 1, inquiry.opcode())
            .unwrap();

        host.cancel_inquiry().unwrap();
        let cancel = host.poll_command().expect("inquiry cancel command");
        assert_eq!(cancel.opcode(), bt_core::hci::codes::op::INQUIRY_CANCEL);
        host.handle_command_complete(1, cancel.opcode(), &[Status::COMMAND_DISALLOWED.raw()])
            .unwrap();

        assert!(host.gap.inquiry.is_active());
        assert!(
            host.poll_event().is_none(),
            "a failed cancel must not report the inquiry as ended"
        );

        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::INQUIRY_COMPLETE,
            &[Status::SUCCESS.raw()],
        )
        .unwrap();
        assert_eq!(
            host.poll_event(),
            Some(Event::InquiryComplete {
                status: Status::SUCCESS,
            })
        );
    }

    #[test]
    fn queued_inquiry_cancel_is_dropped_after_inquiry_failure() {
        let mut host = test_host();
        host.start_inquiry(Instant::ZERO, InquiryParams::default())
            .unwrap();
        let inquiry = host.poll_command().expect("inquiry command");
        host.cancel_inquiry().unwrap();

        host.handle_command_status(Status::COMMAND_DISALLOWED, 1, inquiry.opcode())
            .unwrap();
        assert_eq!(
            host.poll_event(),
            Some(Event::InquiryComplete {
                status: Status::COMMAND_DISALLOWED,
            })
        );
        assert!(
            host.poll_command().is_none(),
            "the queued cancel must be dropped once the inquiry is no longer active"
        );
        assert!(host.poll_event().is_none());
    }

    #[test]
    fn timed_out_inquiry_cancels_controller_without_second_completion() {
        let mut host = test_host();
        host.start_inquiry(Instant::ZERO, InquiryParams::default())
            .unwrap();
        let inquiry = host.poll_command().expect("inquiry command");
        host.handle_command_status(Status::SUCCESS, 1, inquiry.opcode())
            .unwrap();

        let deadline = host.next_deadline().expect("inquiry deadline");
        host.handle_timeout(deadline);
        assert_eq!(
            host.poll_event(),
            Some(Event::InquiryComplete {
                status: Status::HOST_TIMEOUT,
            })
        );
        assert_eq!(
            host.start_inquiry(Instant::ZERO, InquiryParams::default()),
            Err(Error::WouldBlock),
            "a new inquiry waits for the cleanup cancel to resolve"
        );

        let cancel = host.poll_command().expect("cleanup cancel");
        assert_eq!(cancel.opcode(), bt_core::hci::codes::op::INQUIRY_CANCEL);
        host.handle_command_complete(1, cancel.opcode(), &[Status::SUCCESS.raw()])
            .unwrap();
        assert!(
            host.poll_event().is_none(),
            "the cleanup cancel must not emit a second InquiryComplete"
        );

        host.handle_hci_event(
            Instant::ZERO,
            bt_core::hci::codes::event_code::INQUIRY_COMPLETE,
            &[Status::SUCCESS.raw()],
        )
        .unwrap();
        assert!(host.poll_event().is_none());
    }

    #[test]
    fn encrypted_connection_complete_queries_the_key_size() {
        let mut host = test_host();
        host.config.scan_enable = ScanEnable::Both;
        let handle = handle();

        host.handle_connection_request(peer(), ClassOfDevice::UNSPECIFIED, ACL_LINK_TYPE)
            .unwrap();
        let _ = host.poll_event();
        host.accept_connection(peer(), Role::Peripheral).unwrap();
        host.commands.clear();

        host.handle_connection_complete(
            Status::SUCCESS,
            handle,
            peer(),
            ACL_LINK_TYPE,
            EncryptionEnabled::On,
        )
        .unwrap();
        assert!(matches!(
            host.poll_event(),
            Some(Event::Connected {
                encryption: EncryptionEnabled::On,
                ..
            })
        ));
        assert_eq!(
            host.gap.connection(handle).unwrap().security.key_size,
            0,
            "the key size stays unknown until the query completes"
        );

        let command = host.poll_command().expect("key-size query");
        assert_eq!(
            command.opcode(),
            bt_core::hci::codes::op::READ_ENCRYPTION_KEY_SIZE
        );
        let mut params = [0u8; 4];
        params[0] = Status::SUCCESS.raw();
        params[1..3].copy_from_slice(&handle.raw().to_le_bytes());
        params[3] = 16;
        host.handle_command_complete(1, command.opcode(), &params)
            .unwrap();

        assert_eq!(host.gap.connection(handle).unwrap().security.key_size, 16);
        assert!(matches!(
            host.poll_event(),
            Some(Event::EncryptionChanged {
                key_size: Some(16),
                ..
            })
        ));
    }
}
