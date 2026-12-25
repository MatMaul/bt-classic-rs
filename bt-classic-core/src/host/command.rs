use super::*;
use bt_core::{trace, warn};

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
    /// Returns the next HCI command to send, if a command slot and controller
    /// credit are available.
    pub fn poll_command(&mut self) -> Option<Command> {
        // `Host Number Of Completed Packets` generates no completion event, so
        // it bypasses the single in-flight command slot and the command-credit
        // accounting (Vol 4 Part E §4.2). Return inbound buffers before the
        // controller stalls, even after a runtime command timeout: the command
        // needs no credit and may be the only way to unblock the controller.
        if let Some(command) = self.take_host_completion() {
            self.trace_command(&command);
            return Some(command);
        }

        // A timed-out command consumed a credit the controller never returned.
        // Until an explicit reset recovers the credit, the host must not emit
        // another regular command.
        if self.is_faulted() {
            return None;
        }

        if self.in_flight.is_some() || self.hci.command_credits == 0 {
            return None;
        }

        loop {
            let queued = self.commands.pop_front()?;
            if self.command_is_stale(queued.context) {
                self.report_abandoned_command(queued.context, Status::HOST_TIMEOUT);
                continue;
            }

            self.hci.command_credits -= 1;
            self.in_flight = Some(InFlight {
                opcode: queued.command.opcode(),
                context: queued.context,
                pending: queued.pending,
                deadline: self.now.wrapping_add(self.config.command_timeout),
            });
            self.trace_command(&queued.command);
            return Some(queued.command);
        }
    }

    /// Takes one pending controller-to-host completion into a command.
    ///
    /// One command can carry a count for a single handle, so each link keeps
    /// its own counter and the command drains it.
    fn take_host_completion(&mut self) -> Option<Command> {
        if !self.hci.host_flow_control {
            return None;
        }
        for slot in &mut self.gap.connections {
            let Some(connection) = slot.as_mut() else {
                continue;
            };
            if connection.host_completions != 0 {
                let count = connection.host_completions;
                connection.host_completions = 0;
                return Some(Command::HostNumberOfCompletedPackets {
                    handle: connection.handle,
                    count,
                });
            }
        }
        // Synchronous completions are only valid when the combined flow-control
        // value enabled them; an ACL-only fallback must not return SCO handles.
        if self.hci.sco_host_flow_control {
            for link in self.sco.links.iter_mut().flatten() {
                if link.host_completions != 0 {
                    let count = link.host_completions;
                    link.host_completions = 0;
                    return Some(Command::HostNumberOfCompletedPackets {
                        handle: link.handle,
                        count,
                    });
                }
            }
        }
        for slot in &mut self.hci.unknown_host_completions {
            if let Some((handle, count)) = slot {
                let chunk = (*count).min(u32::from(u16::MAX)) as u16;
                *count -= u32::from(chunk);
                let handle = *handle;
                if *count == 0 {
                    *slot = None;
                }
                return Some(Command::HostNumberOfCompletedPackets {
                    handle,
                    count: chunk,
                });
            }
        }
        if let Some((handle, count)) = self.hci.unknown_host_completion_overflow.as_mut() {
            let chunk = (*count).min(u32::from(u16::MAX)) as u16;
            *count -= u32::from(chunk);
            let handle = *handle;
            if *count == 0 {
                self.hci.unknown_host_completion_overflow = None;
            }
            return Some(Command::HostNumberOfCompletedPackets {
                handle,
                count: chunk,
            });
        }
        None
    }

    fn trace_command(&self, command: &Command) {
        trace!("hci", "tx command", |line| {
            line.u16("opcode", command.opcode());
            if command.carries_secret() {
                line.text("<redacted>");
            } else {
                let mut buffer = [0u8; 259];
                if let Ok(len) = command.encode(&mut buffer) {
                    line.hex(&buffer[3..len]);
                }
            }
        });
    }

    fn command_is_stale(&self, context: CommandContext) -> bool {
        match context {
            CommandContext::GapLinkInfo { handle, .. }
            | CommandContext::GapLinkSupervision(handle)
            | CommandContext::GapDisconnect(handle)
            | CommandContext::GapAuthenticate(handle)
            | CommandContext::GapEncrypt { handle, .. }
            | CommandContext::GapReadEncryptionKeySize(handle)
            | CommandContext::GapRoleDiscovery(handle) => self.gap.connection(handle).is_none(),
            CommandContext::GapAccept(addr) => !self.gap.pending_incoming.iter().any(|pending| {
                pending.addr == addr && matches!(pending.state, IncomingState::Accepted { .. })
            }),
            CommandContext::GapInquiryCancel => matches!(self.gap.inquiry, InquiryState::Idle),
            CommandContext::ScoSetup { acl_handle } => self.gap.connection(acl_handle).is_none(),
            CommandContext::ScoModify { handle }
            | CommandContext::ScoChangePacketType { handle } => self.sco.link(handle).is_none(),
            CommandContext::ScoAccept { addr } => {
                self.sco.pending_incoming_for_addr(addr).is_none()
            }
            CommandContext::ScoDisconnect { handle } => self.sco.link(handle).is_none(),
            // A reply whose pending request disappeared (the link was dropped)
            // must not reach the controller. The request is deliberately kept
            // while the command is queued or in flight, so this only matches a
            // request that a disconnect has already cleared.
            CommandContext::GapSecurity(SecurityReply::Request { addr, kind }) => {
                self.gap.security_request(addr, kind).is_none()
            }
            CommandContext::GapSecurity(SecurityReply::Pairing { addr, .. }) => !self
                .gap
                .pending_pairing
                .iter()
                .any(|pending| pending.addr == addr),
            _ => false,
        }
    }

    pub(super) fn enqueue_command(
        &mut self,
        context: CommandContext,
        command: Command,
    ) -> Result<(), Error> {
        self.enqueue_pending(context, None, command)
    }

    /// Queues a runtime configuration command together with the value to apply
    /// when the controller confirms it.
    pub(super) fn enqueue_config(
        &mut self,
        kind: ConfigKind,
        value: PendingConfig,
        command: Command,
    ) -> Result<(), Error> {
        self.enqueue_pending(CommandContext::GapConfig(kind), Some(value), command)
    }

    /// Queues a per-link `Write Link Supervision Timeout` and the value to cache
    /// for that link when the controller confirms it.
    ///
    /// The handle stays in the command context so a command queued for a link
    /// that disappears is dropped before it reaches the controller.
    pub(super) fn enqueue_link_supervision(
        &mut self,
        handle: ConnHandle,
        timeout: u16,
    ) -> Result<(), Error> {
        self.enqueue_pending(
            CommandContext::GapLinkSupervision(handle),
            Some(PendingConfig::LinkSupervisionTimeout { handle, timeout }),
            Command::WriteLinkSupervisionTimeout { handle, timeout },
        )
    }

    fn enqueue_pending(
        &mut self,
        context: CommandContext,
        pending: Option<PendingConfig>,
        command: Command,
    ) -> Result<(), Error> {
        self.commands
            .push_back(QueuedCommand {
                context,
                pending,
                command,
            })
            .map_err(|_| Error::NoResources)
    }

    /// Reports queued commands that will never reach the controller.
    ///
    /// Used when a transport fault or an initialization retry discards the
    /// command queue: a pending security request stays retryable, and a pending
    /// configuration command reports that it was never applied.
    pub(super) fn fail_queued_commands(&mut self) {
        while let Some(queued) = self.commands.pop_front() {
            self.report_abandoned_command(queued.context, Status::HOST_TIMEOUT);
        }
    }

    /// Reports the failure of a command that was accepted, sent, or queued but
    /// will not complete through a controller response.
    ///
    /// This is the common failure path for a timed-out command, a command
    /// discarded by a fault or reset, and a queued command whose target link or
    /// prompt disappeared before it could be emitted. It reports the outcome
    /// promised by the public API without starting follow-up protocol
    /// procedures (those belong to [`Self::expire_command`]).
    pub(super) fn report_abandoned_command(&mut self, context: CommandContext, status: Status) {
        match context {
            CommandContext::HciInit(stage) => self.fail_init(stage, status),
            CommandContext::GapInquiry => {
                if self.gap.inquiry.is_active() {
                    self.gap.inquiry = InquiryState::Idle;
                    self.push_event(EventMeta::InquiryComplete { status });
                }
            }
            CommandContext::GapInquiryCancel => match self.gap.inquiry {
                InquiryState::Active { .. } => {
                    // An abandoned cancel (transport fault or timeout) leaves
                    // the inquiry unresolved; report the failure.
                    self.gap.inquiry = InquiryState::Idle;
                    self.push_event(EventMeta::InquiryComplete { status });
                }
                InquiryState::Stopping => self.gap.inquiry = InquiryState::Idle,
                InquiryState::Idle => {}
            },
            CommandContext::GapRemoteName(addr) => {
                self.finish_remote_name(addr, status, false);
            }
            CommandContext::GapRemoteNameCancel(_) => {}
            CommandContext::GapConnect(addr) => {
                let _ = self.gap.take_pending_connect(addr);
                self.push_event(EventMeta::ConnectionFailed { addr, status });
            }
            CommandContext::GapConnectCancel(_) => {}
            CommandContext::GapAccept(addr) => {
                if self.gap.take_pending_incoming(addr).is_some() {
                    self.push_event(EventMeta::ConnectionFailed { addr, status });
                }
            }
            CommandContext::GapReject(_) => {}
            CommandContext::GapDisconnect(handle) => {
                if let Some(connection) = self.gap.connection_mut(handle) {
                    connection.disconnecting = false;
                    connection.disconnect_deadline = None;
                }
            }
            CommandContext::GapDisconnectRaw(_) => {}
            CommandContext::GapLinkInfo { .. } => {}
            CommandContext::GapLinkSupervision(_) => {
                self.push_event(EventMeta::ConfigChanged {
                    kind: ConfigKind::LinkSupervisionTimeout,
                    status,
                });
            }
            CommandContext::GapConfig(kind) => {
                self.push_event(EventMeta::ConfigChanged { kind, status });
            }
            CommandContext::GapAuthenticate(handle) => {
                self.clear_security_procedure(handle);
                self.emit_authentication_result(handle, status);
            }
            CommandContext::GapEncrypt { handle, .. } => {
                self.clear_security_procedure(handle);
                self.emit_encryption_state(handle, status);
            }
            CommandContext::GapSecurity(reply) => self.fail_security_reply(reply, status),
            CommandContext::GapRoleDiscovery(_) => {}
            CommandContext::GapReadEncryptionKeySize(handle) => {
                self.report_key_size_query_failure(handle, status);
            }
            CommandContext::ScoSetup { acl_handle } => {
                if let Some(index) = self.sco.pending_setup_for_acl(acl_handle) {
                    let pending = self.sco.pending_setups.swap_remove(index);
                    self.push_event(EventMeta::ScoConnectionFailed {
                        addr: pending.addr,
                        status,
                    });
                }
            }
            CommandContext::ScoAccept { addr } => {
                if let Some(index) = self.sco.pending_incoming_for_addr(addr) {
                    let _ = self.sco.pending_incoming.swap_remove(index);
                    self.push_event(EventMeta::ScoConnectionFailed { addr, status });
                }
            }
            CommandContext::ScoModify { handle } => {
                if let Some(link) = self.sco.link_mut(handle)
                    && matches!(
                        link.pending_change,
                        Some(PendingScoChange {
                            kind: ScoChangeKind::Setup(_),
                            ..
                        })
                    )
                {
                    link.pending_change = None;
                }
                self.push_sco_changed_snapshot(handle, status);
            }
            CommandContext::ScoChangePacketType { handle } => {
                if let Some(link) = self.sco.link_mut(handle)
                    && matches!(
                        link.pending_change,
                        Some(PendingScoChange {
                            kind: ScoChangeKind::PacketType,
                            ..
                        })
                    )
                {
                    link.pending_change = None;
                }
                self.push_packet_type_changed_snapshot(handle, status);
            }
            CommandContext::ScoReject { .. } | CommandContext::ScoDisconnectRaw(_) => {}
            CommandContext::ScoDisconnect { handle } => {
                if let Some(link) = self.sco.link_mut(handle) {
                    link.disconnecting = false;
                    link.disconnect_deadline = None;
                }
            }
        }
    }

    /// Returns whether a reply for `addr` and, when given, `kind` is already
    /// queued or in flight.
    ///
    /// This prevents a second reply for the same controller prompt from being
    /// queued while the first one is awaiting its command status.
    pub(super) fn security_reply_pending(
        &self,
        addr: BdAddr,
        kind: Option<SecurityRequestKind>,
    ) -> bool {
        if let Some(in_flight) = self.in_flight.as_ref()
            && Self::security_reply_matches(in_flight.context, addr, kind)
        {
            return true;
        }
        self.commands
            .iter()
            .any(|queued| Self::security_reply_matches(queued.context, addr, kind))
    }

    fn security_reply_matches(
        context: CommandContext,
        addr: BdAddr,
        kind: Option<SecurityRequestKind>,
    ) -> bool {
        match context {
            CommandContext::GapSecurity(reply) => {
                reply.addr() == Some(addr)
                    && match (reply, kind) {
                        (SecurityReply::Request { kind: sent, .. }, Some(expected))
                        | (SecurityReply::Pairing { kind: sent, .. }, Some(expected)) => {
                            sent == expected
                        }
                        (_, None) => true,
                        _ => false,
                    }
            }
            _ => false,
        }
    }

    /// Returns whether a key-size query for `handle` is already queued or in
    /// flight.
    pub(super) fn key_size_query_pending(&self, handle: ConnHandle) -> bool {
        if let Some(in_flight) = self.in_flight.as_ref()
            && matches!(
                in_flight.context,
                CommandContext::GapReadEncryptionKeySize(pending) if pending == handle
            )
        {
            return true;
        }
        self.commands.iter().any(|queued| {
            matches!(
                queued.context,
                CommandContext::GapReadEncryptionKeySize(pending) if pending == handle
            )
        })
    }

    /// Queues a `Read Encryption Key Size` query behind any outstanding work.
    ///
    /// The single in-flight command slot is preserved: this only appends to the
    /// command queue, so a security-sensitive command already queued ahead of
    /// it keeps its order.
    pub(super) fn enqueue_encryption_key_size_query(
        &mut self,
        handle: ConnHandle,
    ) -> Result<(), Error> {
        if self.key_size_query_pending(handle) {
            return Err(Error::WouldBlock);
        }
        self.enqueue_command(
            CommandContext::GapReadEncryptionKeySize(handle),
            Command::ReadEncryptionKeySize(handle),
        )
    }

    pub(super) fn expire_command(&mut self, context: CommandContext) {
        match context {
            CommandContext::GapRemoteName(addr) => {
                self.finish_remote_name(addr, Status::HOST_TIMEOUT, true)
            }
            CommandContext::GapLinkInfo { handle, stage } => {
                self.advance_link_info(handle, stage, false)
            }
            CommandContext::GapRoleDiscovery(handle) => {
                self.finish_role_discovery(handle, None, Status::HOST_TIMEOUT)
            }
            other => self.report_abandoned_command(other, Status::HOST_TIMEOUT),
        }
    }

    fn handle_command_result(
        &mut self,
        context: CommandContext,
        status: Status,
        pending: Option<PendingConfig>,
    ) {
        if status.is_success() {
            // A security reply only counts as answered once the controller
            // confirms the command. The pending request is kept until then so a
            // rejected or dropped reply can be retried.
            if let CommandContext::GapSecurity(reply) = context {
                self.clear_security_reply(reply);
            }
            // The controller does not send `Inquiry Complete` after a
            // successful `Inquiry Cancel`, so the command completion is the
            // only signal that ends the local inquiry procedure. A success for
            // the cleanup cancel after a host timeout only clears `Stopping`.
            if matches!(context, CommandContext::GapInquiryCancel) {
                match self.gap.inquiry {
                    InquiryState::Active { .. } => {
                        self.gap.inquiry = InquiryState::Idle;
                        self.push_event(EventMeta::InquiryComplete { status });
                    }
                    InquiryState::Stopping => self.gap.inquiry = InquiryState::Idle,
                    InquiryState::Idle => {}
                }
            }
            // A configuration command only becomes the cached value once the
            // controller accepts it. A rejection leaves the previous value in
            // place and is reported instead of silently discarded.
            match context {
                CommandContext::GapConfig(kind) => {
                    if let Some(pending) = pending {
                        self.apply_config(pending);
                    }
                    self.push_event(EventMeta::ConfigChanged { kind, status });
                    // The device name is mirrored in the EIR (Vol 3 Part C §8),
                    // so a rename has to rewrite the advertisement once the
                    // controller has accepted the new name.
                    if kind == ConfigKind::LocalName {
                        self.refresh_eir();
                    }
                }
                CommandContext::GapLinkSupervision(_) => {
                    if let Some(pending) = pending {
                        self.apply_config(pending);
                    }
                    self.push_event(EventMeta::ConfigChanged {
                        kind: ConfigKind::LinkSupervisionTimeout,
                        status,
                    });
                }
                CommandContext::GapRoleDiscovery(handle) => {
                    // A controller that answers the query with `Command Status`
                    // instead of the specified `Command Complete` still leaves
                    // the assumed role usable.
                    self.finish_role_discovery(handle, None, status);
                }
                CommandContext::GapReadEncryptionKeySize(handle) => {
                    // `Read Encryption Key Size` uses `Command Complete`.
                    // A `Command Status` success leaves the key size unknown,
                    // so report the query as failed rather than waiting for a
                    // completion that will not arrive.
                    self.report_key_size_query_failure(handle, Status::HOST_PROTOCOL_ERROR);
                }
                // `Disconnect` carries no return parameters in `Command Status`;
                // the link is gone only once the separate completion event
                // arrives. Start its deadline now so a lost completion cannot
                // wedge the link (Vol 4 Part E §4.4).
                CommandContext::GapDisconnect(handle) => {
                    if let Some(connection) = self.gap.connection_mut(handle) {
                        connection.disconnect_deadline =
                            Some(self.now.wrapping_add(self.config.disconnect_timeout));
                    }
                }
                CommandContext::ScoModify { handle } => {
                    if let Some(link) = self.sco.link_mut(handle)
                        && let Some(change) = link.pending_change.as_mut()
                        && matches!(change.kind, ScoChangeKind::Setup(_))
                    {
                        change.deadline = Some(self.now.wrapping_add(self.config.connect_timeout));
                    }
                }
                CommandContext::ScoChangePacketType { handle } => {
                    if let Some(link) = self.sco.link_mut(handle)
                        && let Some(change) = link.pending_change.as_mut()
                        && matches!(change.kind, ScoChangeKind::PacketType)
                    {
                        change.deadline = Some(self.now.wrapping_add(self.config.connect_timeout));
                    }
                }
                CommandContext::ScoDisconnect { handle } => {
                    if let Some(link) = self.sco.link_mut(handle) {
                        link.disconnect_deadline =
                            Some(self.now.wrapping_add(self.config.disconnect_timeout));
                    }
                }
                _ => {}
            }
            return;
        }

        match context {
            CommandContext::HciInit(stage) => {
                if Self::tolerate_init_error(stage, status) {
                    self.start_init_stage(stage.next());
                } else {
                    self.fail_init(stage, status);
                }
            }
            CommandContext::GapInquiry => {
                if self.gap.inquiry.is_active() {
                    self.gap.inquiry = InquiryState::Idle;
                    self.push_event(EventMeta::InquiryComplete { status });
                }
            }
            CommandContext::GapInquiryCancel => match self.gap.inquiry {
                InquiryState::Active { .. } => {
                    // A failed `Inquiry Cancel` leaves the controller
                    // inquiring (Vol 4 Part E §7.1.2); keep the inquiry open
                    // and wait for the real `Inquiry Complete` event.
                    warn!("gap", "inquiry cancel failed", u8("status", status.raw()));
                }
                InquiryState::Stopping => self.gap.inquiry = InquiryState::Idle,
                InquiryState::Idle => {}
            },
            CommandContext::GapRemoteName(addr) => self.finish_remote_name(addr, status, false),
            CommandContext::GapRemoteNameCancel(_) => {}
            CommandContext::GapConnect(addr) => {
                let _ = self.gap.take_pending_connect(addr);
                self.push_event(EventMeta::ConnectionFailed { addr, status });
            }
            CommandContext::GapConnectCancel(_) => {}
            CommandContext::GapAccept(addr) => {
                if self.gap.take_pending_incoming(addr).is_some() {
                    self.push_event(EventMeta::ConnectionFailed { addr, status });
                }
            }
            CommandContext::GapReject(_) => {}
            CommandContext::GapDisconnect(handle) => {
                // A link the controller already dropped can surface as a failed
                // `Disconnect` instead of `Disconnection Complete`. Other
                // statuses mean the link is still there, so keep it and let the
                // application retry: Intel controllers answer a teardown race
                // with `Invalid HCI Command Parameters` while the connection
                // still exists, and dropping it locally would leave the host
                // unable to page the peer again (`Connection Already Exists`).
                if status == Status::UNKNOWN_CONNECTION_IDENTIFIER {
                    self.drop_lost_link(handle, status);
                } else if let Some(connection) = self.gap.connection_mut(handle) {
                    connection.disconnecting = false;
                    connection.disconnect_deadline = None;
                }
            }
            CommandContext::GapDisconnectRaw(_) => {}
            CommandContext::GapLinkInfo { handle, stage } => {
                self.advance_link_info(handle, stage, false)
            }
            CommandContext::GapLinkSupervision(_) => {
                self.push_event(EventMeta::ConfigChanged {
                    kind: ConfigKind::LinkSupervisionTimeout,
                    status,
                });
            }
            CommandContext::GapConfig(kind) => {
                // The pending value is dropped without being cached: the
                // controller did not apply it.
                self.push_event(EventMeta::ConfigChanged { kind, status });
            }
            CommandContext::GapAuthenticate(handle) => {
                if status == Status::COMMAND_DISALLOWED {
                    // The controller refuses a second authentication while one
                    // is already in progress (the peer initiated it, or a
                    // controller-side procedure is still running). Do not treat
                    // that as an authentication failure: keep the procedure so
                    // the eventual completion, pairing event, or timeout drives
                    // it, and do not disconnect a link that is being
                    // authenticated.
                    if let Some(connection) = self.gap.connection_mut(handle)
                        && let Some(SecurityProcedure::Authenticate { deadline }) =
                            connection.security_procedure
                    {
                        connection.security_procedure =
                            Some(SecurityProcedure::AwaitPeerAuthentication { deadline });
                    }
                    trace!(
                        "security",
                        "authentication already in progress",
                        u16("handle", handle.raw())
                    );
                    return;
                }
                self.clear_security_procedure(handle);
                self.emit_authentication_result(handle, status);
            }
            CommandContext::GapEncrypt { handle, .. } => {
                self.clear_security_procedure(handle);
                self.emit_encryption_state(handle, status);
            }
            CommandContext::GapSecurity(reply) => self.fail_security_reply(reply, status),
            CommandContext::GapRoleDiscovery(handle) => {
                self.finish_role_discovery(handle, None, status)
            }
            CommandContext::GapReadEncryptionKeySize(handle) => {
                self.report_key_size_query_failure(handle, status);
            }
            CommandContext::ScoSetup { acl_handle } => {
                if let Some(index) = self.sco.pending_setup_for_acl(acl_handle) {
                    let pending = self.sco.pending_setups.swap_remove(index);
                    self.push_event(EventMeta::ScoConnectionFailed {
                        addr: pending.addr,
                        status,
                    });
                }
            }
            CommandContext::ScoAccept { addr } => {
                if let Some(index) = self.sco.pending_incoming_for_addr(addr) {
                    let _ = self.sco.pending_incoming.swap_remove(index);
                    self.push_event(EventMeta::ScoConnectionFailed { addr, status });
                }
            }
            CommandContext::ScoModify { handle } => {
                if let Some(link) = self.sco.link_mut(handle)
                    && matches!(
                        link.pending_change,
                        Some(PendingScoChange {
                            kind: ScoChangeKind::Setup(_),
                            ..
                        })
                    )
                {
                    link.pending_change = None;
                }
                self.push_sco_changed_snapshot(handle, status);
            }
            CommandContext::ScoChangePacketType { handle } => {
                if let Some(link) = self.sco.link_mut(handle)
                    && matches!(
                        link.pending_change,
                        Some(PendingScoChange {
                            kind: ScoChangeKind::PacketType,
                            ..
                        })
                    )
                {
                    link.pending_change = None;
                }
                self.push_packet_type_changed_snapshot(handle, status);
            }
            CommandContext::ScoReject { .. } | CommandContext::ScoDisconnectRaw(_) => {}
            CommandContext::ScoDisconnect { handle } => {
                if status == Status::UNKNOWN_CONNECTION_IDENTIFIER {
                    if self.remove_sco_link(handle).is_some() {
                        self.push_event(EventMeta::ScoDisconnected {
                            handle,
                            reason: status,
                        });
                    }
                } else if let Some(link) = self.sco.link_mut(handle) {
                    link.disconnecting = false;
                    link.disconnect_deadline = None;
                }
            }
        }
    }

    pub(super) fn handle_command_complete(
        &mut self,
        num_hci_command_packets: u8,
        opcode: u16,
        params: &[u8],
    ) -> Result<(), Error> {
        // While faulted the command has already timed out and no operation is
        // waiting for this response. Ignore it instead of letting a late
        // completion restore a credit or complete the same procedure twice.
        // The reset path re-reads the credit from the controller.
        if self.is_faulted() {
            warn!(
                "hci",
                "ignoring stale command completion while faulted",
                u16("opcode", opcode)
            );
            return Ok(());
        }

        self.hci.command_credits = num_hci_command_packets;

        let Some(in_flight) = self.in_flight.take() else {
            return Ok(());
        };
        if in_flight.opcode != opcode {
            self.in_flight = Some(in_flight);
            return Ok(());
        }

        let Some(&raw_status) = params.first() else {
            self.in_flight = Some(in_flight);
            return Err(Error::Malformed);
        };
        let status = Status::new(raw_status);

        match in_flight.context {
            CommandContext::HciInit(stage) => self.complete_init_stage(stage, status, params)?,
            CommandContext::GapReadEncryptionKeySize(expected) => {
                self.handle_read_encryption_key_size_complete(expected, params)?;
            }
            CommandContext::GapRoleDiscovery(expected) => {
                self.handle_role_discovery_complete(expected, params)?;
            }
            context => self.handle_command_result(context, status, in_flight.pending),
        }
        Ok(())
    }

    pub(super) fn handle_command_status(
        &mut self,
        status: Status,
        num_hci_command_packets: u8,
        opcode: u16,
    ) -> Result<(), Error> {
        // See `handle_command_complete`: a status that arrives after the
        // timeout is stale and must not be treated as a fresh credit.
        if self.is_faulted() {
            warn!(
                "hci",
                "ignoring stale command status while faulted",
                u16("opcode", opcode)
            );
            return Ok(());
        }

        self.hci.command_credits = num_hci_command_packets;

        let Some(in_flight) = self.in_flight.take() else {
            return Ok(());
        };
        if in_flight.opcode != opcode {
            self.in_flight = Some(in_flight);
            return Ok(());
        }

        match in_flight.context {
            CommandContext::HciInit(stage) => {
                if status.is_success() {
                    // The initialization commands are synchronous and must
                    // complete with Command Complete, which carries the return
                    // parameters. A success status alone is a protocol error.
                    self.fail_init(stage, Status::HOST_PROTOCOL_ERROR);
                } else {
                    self.handle_init_stage_failure(stage, status);
                }
            }
            context => self.handle_command_result(context, status, in_flight.pending),
        }
        Ok(())
    }

    /// Caches a configuration value the controller confirmed.
    fn apply_config(&mut self, pending: PendingConfig) {
        match pending {
            PendingConfig::LocalName(value) => self.config.local_name = value,
            PendingConfig::ClassOfDevice(value) => self.config.class_of_device = value,
            PendingConfig::ExtendedInquiryResponse(value) => self.config.eir = Some(value),
            PendingConfig::ScanEnable(value) => self.config.scan_enable = value,
            PendingConfig::InquiryScanActivity(value) => {
                self.config.inquiry_scan_activity = Some(value);
            }
            PendingConfig::PageScanActivity(value) => self.config.page_scan_activity = Some(value),
            PendingConfig::InquiryScanType(value) => self.config.inquiry_scan_type = Some(value),
            PendingConfig::PageScanType(value) => self.config.page_scan_type = Some(value),
            PendingConfig::PageTimeout(value) => self.config.page_timeout = value,
            PendingConfig::ConnectionAcceptTimeout(value) => {
                self.config.connection_accept_timeout = value;
            }
            PendingConfig::VoiceSetting(value) => self.config.voice_setting = Some(value),
            PendingConfig::LinkSupervisionTimeout { handle, timeout } => {
                // The link may have been torn down before the command completed;
                // the value then no longer describes any live connection.
                if let Some(connection) = self.gap.connection_mut(handle) {
                    connection.link_supervision_timeout = Some(timeout);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CommandContext {
    HciInit(InitStage),
    GapInquiry,
    GapInquiryCancel,
    GapRemoteName(BdAddr),
    GapRemoteNameCancel(BdAddr),
    GapConnect(BdAddr),
    GapConnectCancel(BdAddr),
    GapAccept(BdAddr),
    GapReject(BdAddr),
    GapDisconnect(ConnHandle),
    GapDisconnectRaw(ConnHandle),
    GapLinkInfo {
        handle: ConnHandle,
        stage: LinkInfoStage,
    },
    GapLinkSupervision(ConnHandle),
    GapConfig(ConfigKind),
    GapAuthenticate(ConnHandle),
    GapEncrypt {
        handle: ConnHandle,
        enable: bool,
    },
    GapSecurity(SecurityReply),
    GapRoleDiscovery(ConnHandle),
    GapReadEncryptionKeySize(ConnHandle),
    ScoSetup {
        acl_handle: ConnHandle,
    },
    ScoModify {
        handle: ConnHandle,
    },
    ScoChangePacketType {
        handle: ConnHandle,
    },
    ScoAccept {
        addr: BdAddr,
    },
    ScoReject {
        addr: BdAddr,
    },
    ScoDisconnect {
        handle: ConnHandle,
    },
    ScoDisconnectRaw(ConnHandle),
}

/// The pending state a security reply command answers.
///
/// Keeping this in the command context lets the completion path clear the
/// request only after the controller acknowledges the reply, instead of when
/// the command is merely enqueued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SecurityReply {
    /// A controller prompt recorded in [`GapState::pending_security`].
    Request {
        addr: BdAddr,
        kind: SecurityRequestKind,
    },
    /// A pairing prompt held in [`GapState::pending_pairing`].
    Pairing {
        addr: BdAddr,
        kind: SecurityRequestKind,
    },
    /// A reply that has no application-retryable pending state (Remote OOB).
    Untracked,
}

impl SecurityReply {
    /// Returns the address this reply is for, when it is tracked.
    pub(super) const fn addr(self) -> Option<BdAddr> {
        match self {
            Self::Request { addr, .. } | Self::Pairing { addr, .. } => Some(addr),
            Self::Untracked => None,
        }
    }
}

pub(super) struct QueuedCommand {
    context: CommandContext,
    pub(super) pending: Option<PendingConfig>,
    command: Command,
}

/// The configuration value a command will cache once the controller confirms it.
///
/// The value travels with the queued command so a delayed completion applies the
/// value that command actually carried, and a rejection or timeout leaves the
/// cached configuration untouched.
// The large variant stays inline because this crate also builds without an
// allocator, and only a handful of these values are queued at once.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum PendingConfig {
    LocalName(String<248>),
    ClassOfDevice(ClassOfDevice),
    ExtendedInquiryResponse(EirAdvertisement),
    ScanEnable(ScanEnable),
    InquiryScanActivity(ScanActivity),
    PageScanActivity(ScanActivity),
    InquiryScanType(ScanType),
    PageScanType(ScanType),
    PageTimeout(u16),
    ConnectionAcceptTimeout(u16),
    VoiceSetting(VoiceSetting),
    /// The per-link value confirmed by `Write Link Supervision Timeout`.
    LinkSupervisionTimeout {
        handle: ConnHandle,
        timeout: u16,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct InFlight {
    pub(super) opcode: u16,
    pub(super) context: CommandContext,
    pub(super) pending: Option<PendingConfig>,
    pub(super) deadline: Instant,
}
