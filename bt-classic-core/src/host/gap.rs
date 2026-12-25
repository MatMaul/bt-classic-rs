use super::*;
use crate::{
    gap::ACL_PACKET_DH1, gap::ACL_PACKET_DH3, gap::ACL_PACKET_DH5, gap::ACL_PACKET_DM1,
    gap::ACL_PACKET_DM3, gap::ACL_PACKET_DM5, gap::PeerOobData,
};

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
    pub(super) fn require_ready(&self) -> Result<(), Error> {
        if self.is_initialized() {
            Ok(())
        } else {
            Err(Error::NotInitialized)
        }
    }

    /// Starts an inquiry.
    ///
    /// The encoded inquiry length is at least T_GAP(100) (10.24 s); a shorter
    /// requested [`InquiryParams::duration`] is raised to that floor. To end
    /// the inquiry earlier once enough devices have been discovered, set
    /// [`InquiryParams::max_responses`] or call [`cancel_inquiry`](Self::cancel_inquiry).
    ///
    /// Returns [`Error::WouldBlock`] when an inquiry is already active and
    /// [`Error::NoResources`] when the command queue is full.
    pub fn start_inquiry(&mut self, now: Instant, params: InquiryParams) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;

        if !matches!(self.gap.inquiry, InquiryState::Idle) {
            return Err(Error::WouldBlock);
        }

        let units = params.duration_units();
        self.enqueue_command(
            CommandContext::GapInquiry,
            Command::Inquiry {
                lap: params.lap.lap(),
                duration: units,
                max_responses: params.max_responses,
            },
        )?;

        let duration = Duration::from_micros(u64::from(units) * 1_280_000);
        self.gap.inquiry = InquiryState::Active {
            deadline: now
                .wrapping_add(duration)
                .wrapping_add(self.config.command_timeout),
        };
        Ok(())
    }

    /// Cancels the active inquiry.
    ///
    /// A failed controller cancellation leaves the inquiry active so the real
    /// `Inquiry Complete` event can still end it (Vol 4 Part E §7.1.2).
    pub fn cancel_inquiry(&mut self) -> Result<(), Error> {
        self.require_ready()?;
        if !self.gap.inquiry.is_active() {
            return Err(Error::NotFound);
        }

        self.enqueue_command(CommandContext::GapInquiryCancel, Command::InquiryCancel)
    }

    /// Returns the ACL packet types to request for an outbound connection.
    ///
    /// DM1 and DH1 are mandatory for BR/EDR and are always requested. The
    /// 3-slot (DM3/DH3) and 5-slot (DM5/DH5) types are only requested when the
    /// controller advertises the corresponding LMP feature bit (0 and 1), so
    /// the Host never specifies a packet type the local Controller does not
    /// support (Vol 4 Part E §7.1.5, Vol 2 Part C §3.3).
    fn acl_packet_types(&self) -> u16 {
        let mut mask = ACL_PACKET_DM1 | ACL_PACKET_DH1;
        if self.local_feature(0) {
            mask |= ACL_PACKET_DM3 | ACL_PACKET_DH3;
        }
        if self.local_feature(1) {
            mask |= ACL_PACKET_DM5 | ACL_PACKET_DH5;
        }
        mask
    }

    /// Starts an outbound ACL connection to `addr`.
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;

        if self.bd_addr() == Some(addr) {
            return Err(Error::InvalidParameter);
        }
        if self.gap.connection_by_addr(addr).is_some()
            || self
                .gap
                .pending_connects
                .iter()
                .any(|pending| pending.addr == addr)
        {
            return Err(Error::WouldBlock);
        }
        if self.gap.connection_count() + self.gap.pending_connects.len() >= MAX_CONNECTIONS
            || self.gap.pending_connects.is_full()
        {
            return Err(Error::NoResources);
        }

        let (page_scan_repetition_mode, clock_offset) = self.gap.page_scan_info(addr);
        self.enqueue_command(
            CommandContext::GapConnect(addr),
            Command::CreateConnection {
                addr,
                packet_type: self.acl_packet_types(),
                page_scan_repetition_mode,
                clock_offset,
                allow_role_switch: self.config.allow_role_switch,
            },
        )?;

        // Capacity was checked above.
        let _ = self.gap.pending_connects.push(PendingConnect {
            addr,
            allow_role_switch: self.config.allow_role_switch,
            observed_role: None,
            deadline: now.wrapping_add(self.config.connect_timeout),
        });
        Ok(())
    }

    /// Cancels an outbound connection attempt.
    ///
    /// A late `Connection Complete` for the address is still handled; if the
    /// controller establishes the link, `Event::Connected` is emitted.
    pub fn cancel_connect(&mut self, addr: BdAddr) -> Result<(), Error> {
        self.require_ready()?;
        if !self
            .gap
            .pending_connects
            .iter()
            .any(|pending| pending.addr == addr)
        {
            return Err(Error::NotFound);
        }

        self.enqueue_command(
            CommandContext::GapConnectCancel(addr),
            Command::CreateConnectionCancel(addr),
        )?;
        if let Some(pending) = self.gap.take_pending_connect(addr) {
            // The controller may still complete the link after the cancel. Keep
            // the original deadline so that completion is accepted, but only
            // while the procedure would have been outstanding.
            self.gap.note_cancelled_connect(pending);
        }
        Ok(())
    }

    /// Accepts a pending incoming connection request with the requested local
    /// role.
    ///
    /// The request must still be undecided. A duplicate call after acceptance
    /// returns [`Error::WouldBlock`] without queueing a second command, and a
    /// request already rejected returns [`Error::NotFound`].
    pub fn accept_connection(&mut self, addr: BdAddr, role: Role) -> Result<(), Error> {
        self.require_ready()?;
        let Some(index) = self
            .gap
            .pending_incoming
            .iter()
            .position(|pending| pending.addr == addr)
        else {
            return Err(Error::NotFound);
        };
        if !matches!(
            self.gap.pending_incoming[index].state,
            IncomingState::Pending
        ) {
            return Err(Error::WouldBlock);
        }

        self.enqueue_command(
            CommandContext::GapAccept(addr),
            Command::AcceptConnectionRequest { addr, role },
        )?;

        // Once accepted, the completion is a connection procedure rather than
        // an accept-decision deadline, so bound it by `connect_timeout`.
        let deadline = self.now.wrapping_add(self.config.connect_timeout);
        let pending = &mut self.gap.pending_incoming[index];
        pending.state = IncomingState::Accepted { role };
        pending.deadline = deadline;
        Ok(())
    }

    /// Rejects a pending incoming connection request.
    ///
    /// Only an undecided request can be rejected. After acceptance the request
    /// returns [`Error::WouldBlock`] without sending a conflicting command.
    pub fn reject_connection(
        &mut self,
        addr: BdAddr,
        reason: HostRejectReason,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let Some(index) = self
            .gap
            .pending_incoming
            .iter()
            .position(|pending| pending.addr == addr)
        else {
            return Err(Error::NotFound);
        };
        if !matches!(
            self.gap.pending_incoming[index].state,
            IncomingState::Pending
        ) {
            return Err(Error::WouldBlock);
        }

        self.enqueue_command(
            CommandContext::GapReject(addr),
            Command::RejectConnectionRequest { addr, reason },
        )?;
        let _ = self.gap.pending_incoming.swap_remove(index);
        Ok(())
    }

    /// Disconnects an established ACL link.
    pub fn disconnect(
        &mut self,
        handle: ConnHandle,
        reason: DisconnectReason,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let Some(connection) = self.gap.connection(handle) else {
            return Err(Error::NotFound);
        };
        if connection.disconnecting {
            return Err(Error::WouldBlock);
        }

        self.enqueue_command(
            CommandContext::GapDisconnect(handle),
            Command::Disconnect { handle, reason },
        )?;
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.disconnecting = true;
        }
        Ok(())
    }

    /// Requests the remote device name.
    pub fn remote_name(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;

        if self.gap.pending_remote_name.is_some() || self.remote_name_event_pending() {
            return Err(Error::WouldBlock);
        }

        let (page_scan_repetition_mode, clock_offset) = self.gap.page_scan_info(addr);
        self.enqueue_command(
            CommandContext::GapRemoteName(addr),
            Command::RemoteNameRequest {
                addr,
                page_scan_repetition_mode,
                clock_offset,
            },
        )?;

        self.gap.pending_remote_name = Some(PendingRemoteName {
            addr,
            deadline: now.wrapping_add(self.timeout_from_slots(self.config.page_timeout)),
            cancelled: false,
        });
        Ok(())
    }

    /// Cancels an outstanding remote name request.
    ///
    /// The controller still sends `Remote Name Request Complete` after the
    /// cancel completes, with `Unknown Connection Identifier` (0x02) when the
    /// cancellation took effect or the request's own result when it raced the
    /// cancel (Vol 4 Part E §7.1.20). The pending request is therefore kept
    /// until that event arrives and the outcome is still reported through
    /// [`Event::RemoteName`]. Returns [`Error::WouldBlock`] when a cancellation
    /// is already outstanding.
    pub fn cancel_remote_name(&mut self, addr: BdAddr) -> Result<(), Error> {
        self.require_ready()?;
        let Some(pending) = self.gap.pending_remote_name else {
            return Err(Error::NotFound);
        };
        if pending.addr != addr {
            return Err(Error::NotFound);
        }
        if pending.cancelled {
            return Err(Error::WouldBlock);
        }

        self.enqueue_command(
            CommandContext::GapRemoteNameCancel(addr),
            Command::RemoteNameRequestCancel(addr),
        )?;
        if let Some(pending) = self.gap.pending_remote_name.as_mut() {
            pending.cancelled = true;
        }
        Ok(())
    }

    /// Updates the local device name and queues `Write Local Name`.
    ///
    /// Returns `Ok` once the command is queued. The name is cached only after
    /// the controller accepts it; the outcome is reported by
    /// [`Event::ConfigChanged`]. If an EIR is configured, the host then rewrites
    /// it so its name record matches, which reports a second
    /// [`Event::ConfigChanged`] for [`ConfigKind::ExtendedInquiryResponse`].
    pub fn set_local_name(&mut self, name: &str) -> Result<(), Error> {
        self.require_ready()?;
        if name.len() > 248 {
            return Err(Error::InvalidParameter);
        }

        let mut value = String::new();
        value.push_str(name).map_err(|_| Error::InvalidParameter)?;
        self.enqueue_config(
            ConfigKind::LocalName,
            PendingConfig::LocalName(value.clone()),
            Command::WriteLocalName(value),
        )
    }

    /// Updates the local Class of Device and queues `Write Class Of Device`.
    ///
    /// Returns `Ok` once the command is queued. The value is cached only after
    /// the controller accepts it; the outcome is reported by
    /// [`Event::ConfigChanged`].
    pub fn set_class_of_device(&mut self, class_of_device: ClassOfDevice) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_config(
            ConfigKind::ClassOfDevice,
            PendingConfig::ClassOfDevice(class_of_device),
            Command::WriteClassOfDevice(class_of_device),
        )
    }

    /// Returns the configured local Extended Inquiry Response records.
    ///
    /// The device name is not part of this value: it is taken from
    /// [`HostConfig::local_name`](crate::HostConfig::local_name) and added when
    /// the advertisement is written to the controller (Vol 3 Part C §8).
    pub const fn eir(&self) -> Option<&EirAdvertisement> {
        self.config.eir.as_ref()
    }

    /// Builds the `Write Extended Inquiry Response` command for `eir`.
    ///
    /// The local name is host-managed: any name record in the caller's
    /// advertisement is dropped and a fresh one is appended from
    /// [`HostConfig::local_name`](crate::HostConfig::local_name), so the name in
    /// the EIR cannot drift from the name written with `Write Local Name`.
    fn eir_command(&self, eir: &EirAdvertisement) -> Command {
        let effective = eir.with_local_name(&self.config.local_name);
        let mut data = [0u8; MAX_EIR_LEN];
        let bytes = effective.as_bytes();
        data[..bytes.len()].copy_from_slice(bytes);
        Command::WriteExtendedInquiryResponse {
            fec_required: effective.fec_required(),
            data,
        }
    }

    /// Builds the configured advertisement command, if an advertisement is
    /// configured.
    pub(super) fn configured_eir_command(&self) -> Option<Command> {
        self.config.eir.as_ref().map(|eir| self.eir_command(eir))
    }

    /// Re-queues `Write Extended Inquiry Response` after a rename so the name
    /// record inside the EIR follows [`HostConfig::local_name`].
    ///
    /// [`HostConfig::local_name`]: crate::HostConfig::local_name
    pub(super) fn refresh_eir(&mut self) {
        let Some(eir) = self.config.eir else {
            return;
        };
        let command = self.eir_command(&eir);
        if self
            .enqueue_config(
                ConfigKind::ExtendedInquiryResponse,
                PendingConfig::ExtendedInquiryResponse(eir),
                command,
            )
            .is_err()
        {
            self.push_event(EventMeta::ConfigChanged {
                kind: ConfigKind::ExtendedInquiryResponse,
                status: Status::MEMORY_CAPACITY_EXCEEDED,
            });
        }
    }

    /// Returns the security configuration.
    ///
    /// This is the single source of truth for the local IO capability, used
    /// both by the automatic reply path and by
    /// [`crate::SecurityManager`] when it answers on the application's behalf.
    #[must_use]
    pub const fn security_config(&self) -> &SecurityConfig {
        &self.config.security
    }

    /// Stores the out-of-band authentication data for `entry`'s peer.
    ///
    /// This provisions OOB data at runtime, for example after the stack
    /// discarded a stale entry following a failed pairing attempt (Vol 3 Part C
    /// §5.2.2.7) and the application obtained fresh values over the OOB channel.
    /// An existing entry for the same peer is replaced, and any OOB discard
    /// recorded for the peer is cleared so the fresh values are advertised
    /// again.
    ///
    /// Returns [`Error::WouldBlock`] when the bounded table is full and the peer
    /// has no existing entry to replace.
    pub fn set_oob_data(&mut self, entry: PeerOobData) -> Result<(), Error> {
        self.config.security.set_oob_data(entry)
    }

    /// Discards the out-of-band authentication data configured for `addr`.
    ///
    /// Returns whether OOB data was configured for the peer. Discarding removes
    /// any per-peer entry and suppresses advertisement for that peer, so a
    /// configured global [`SecurityConfig::oob_data_present`] flag does not
    /// keep advertising OOB data the host no longer holds. Fresh values
    /// provisioned with [`Self::set_oob_data`] clear the discard.
    ///
    /// Vol 3 Part C §5.2.2.7 requires both devices to discard the OOB
    /// authentication data when Secure Simple Pairing fails with OOB data
    /// present.
    pub fn remove_oob_data(&mut self, addr: BdAddr) -> bool {
        self.config.security.remove_oob_data(addr)
    }

    /// Returns the `OOB_Data_Present` value to report for `addr`.
    ///
    /// This applies the Secure Connections P-192/P-256 filtering and per-peer
    /// discard state of [`SecurityConfig::reported_oob_data_present_for`].
    pub(super) fn reported_oob_data_present_for(&self, addr: BdAddr) -> OobDataPresent {
        self.config
            .security
            .reported_oob_data_present_for(addr, self.hci.secure_connections_host_support)
    }

    /// Updates the local Extended Inquiry Response and queues
    /// `Write Extended Inquiry Response`.
    ///
    /// Returns `Ok` once the command is queued. The advertisement is cached only
    /// after the controller accepts it; the outcome is reported by
    /// [`Event::ConfigChanged`].
    ///
    /// Local EIR advertisement is optional; SDP discovery remains the supported
    /// service-discovery path when the controller does not support the command.
    ///
    /// The device-name record is host-managed: any name record in `eir` is
    /// replaced by the one built from
    /// [`HostConfig::local_name`](crate::HostConfig::local_name) when the
    /// advertisement is written (Vol 3 Part C §8). [`Self::eir`] still returns
    /// the advertisement as configured, without that injected record.
    pub fn set_eir(&mut self, eir: EirAdvertisement) -> Result<(), Error> {
        self.require_ready()?;
        let command = self.eir_command(&eir);
        self.enqueue_config(
            ConfigKind::ExtendedInquiryResponse,
            PendingConfig::ExtendedInquiryResponse(eir),
            command,
        )
    }

    /// Updates the scan enable setting and queues `Write Scan Enable`.
    ///
    /// Returns `Ok` once the command is queued. The setting is cached only after
    /// the controller accepts it; the outcome is reported by
    /// [`Event::ConfigChanged`].
    pub fn set_scan_enable(&mut self, scan_enable: ScanEnable) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_config(
            ConfigKind::ScanEnable,
            PendingConfig::ScanEnable(scan_enable),
            Command::WriteScanEnable(scan_enable),
        )
    }

    /// Updates the inquiry scan interval and window and queues
    /// `Write Inquiry Scan Activity`.
    ///
    /// Returns `Ok` once the command is queued. The setting is cached only after
    /// the controller accepts it; the outcome is reported by
    /// [`Event::ConfigChanged`].
    pub fn set_inquiry_scan_activity(&mut self, activity: ScanActivity) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_config(
            ConfigKind::InquiryScanActivity,
            PendingConfig::InquiryScanActivity(activity),
            Command::WriteInquiryScanActivity(activity),
        )
    }

    /// Updates the page scan interval and window and queues
    /// `Write Page Scan Activity`.
    ///
    /// Returns `Ok` once the command is queued. The setting is cached only after
    /// the controller accepts it; the outcome is reported by
    /// [`Event::ConfigChanged`].
    pub fn set_page_scan_activity(&mut self, activity: ScanActivity) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_config(
            ConfigKind::PageScanActivity,
            PendingConfig::PageScanActivity(activity),
            Command::WritePageScanActivity(activity),
        )
    }

    /// Updates the inquiry scan type and queues `Write Inquiry Scan Type`.
    ///
    /// Returns `Ok` once the command is queued. The setting is cached only after
    /// the controller accepts it; the outcome is reported by
    /// [`Event::ConfigChanged`]. Interlaced scan is optional in the controller,
    /// so a rejection leaves the previous type in place.
    pub fn set_inquiry_scan_type(&mut self, scan_type: ScanType) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_config(
            ConfigKind::InquiryScanType,
            PendingConfig::InquiryScanType(scan_type),
            Command::WriteInquiryScanType(scan_type),
        )
    }

    /// Updates the page scan type and queues `Write Page Scan Type`.
    ///
    /// Returns `Ok` once the command is queued. The setting is cached only after
    /// the controller accepts it; the outcome is reported by
    /// [`Event::ConfigChanged`]. Interlaced scan is optional in the controller,
    /// so a rejection leaves the previous type in place.
    pub fn set_page_scan_type(&mut self, scan_type: ScanType) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_config(
            ConfigKind::PageScanType,
            PendingConfig::PageScanType(scan_type),
            Command::WritePageScanType(scan_type),
        )
    }

    /// Returns the scan enable value the newest outstanding request targets.
    fn requested_scan_enable(&self) -> ScanEnable {
        let mut scan_enable = self.config.scan_enable;
        if let Some(in_flight) = self.in_flight.as_ref()
            && let Some(PendingConfig::ScanEnable(value)) = in_flight.pending.as_ref()
        {
            scan_enable = *value;
        }
        for queued in &self.commands {
            if let Some(PendingConfig::ScanEnable(value)) = queued.pending.as_ref() {
                scan_enable = *value;
            }
        }
        scan_enable
    }

    /// Enables or disables general discoverability.
    pub fn set_discoverable(&mut self, discoverable: bool) -> Result<(), Error> {
        self.set_scan_enable(self.requested_scan_enable().with_inquiry_scan(discoverable))
    }

    /// Enables or disables connectability (page scan).
    pub fn set_connectable(&mut self, connectable: bool) -> Result<(), Error> {
        self.set_scan_enable(self.requested_scan_enable().with_page_scan(connectable))
    }

    /// Updates the page timeout and queues `Write Page Timeout`.
    ///
    /// `timeout` is in 0.625 ms baseband slots and must be in `0x0001..=0xFFFF`
    /// (Vol 4 Part E §7.3.16); zero is rejected locally.
    ///
    /// Returns `Ok` once the command is queued. The value is cached only after
    /// the controller accepts it; the outcome is reported by
    /// [`Event::ConfigChanged`].
    pub fn set_page_timeout(&mut self, timeout: u16) -> Result<(), Error> {
        self.require_ready()?;
        if timeout < PAGE_TIMEOUT_MIN {
            return Err(Error::InvalidParameter);
        }
        self.enqueue_config(
            ConfigKind::PageTimeout,
            PendingConfig::PageTimeout(timeout),
            Command::WritePageTimeout(timeout),
        )
    }

    /// Updates the connection accept timeout and queues
    /// `Write Connection Accept Timeout`.
    ///
    /// `timeout` is in 0.625 ms baseband slots and must be in `0x0001..=0xB540`
    /// (Vol 4 Part E §7.3.14); out-of-range values are rejected locally.
    ///
    /// Returns `Ok` once the command is queued. The value is cached only after
    /// the controller accepts it; the outcome is reported by
    /// [`Event::ConfigChanged`].
    pub fn set_connection_accept_timeout(&mut self, timeout: u16) -> Result<(), Error> {
        self.require_ready()?;
        if !(CONNECTION_ACCEPT_TIMEOUT_MIN..=CONNECTION_ACCEPT_TIMEOUT_MAX).contains(&timeout) {
            return Err(Error::InvalidParameter);
        }
        self.enqueue_config(
            ConfigKind::ConnectionAcceptTimeout,
            PendingConfig::ConnectionAcceptTimeout(timeout),
            Command::WriteConnectionAcceptTimeout(timeout),
        )
    }

    /// Sets the link supervision timeout of an established ACL link and queues
    /// `Write Link Supervision Timeout`.
    ///
    /// `timeout` is in 0.625 ms units: `0` means no timeout, and every other
    /// `u16` value is in the HCI range `0x0001..=0xFFFF` (Vol 4 Part E
    /// §7.3.42). The controller answers `Parameter Out Of Mandatory Range` for
    /// values below its mandatory `0x0190` floor, which is reported through
    /// [`Event::ConfigChanged`] rather than rejected locally. Only the Central
    /// may write this value for an ACL link; a Peripheral link returns
    /// [`Error::Unsupported`].
    ///
    /// This applies to the given link only. Set
    /// [`HostConfig::link_supervision_timeout`] to apply a timeout to every new
    /// ACL link. Returns `Ok` once the command is queued; the controller's
    /// answer is reported by [`Event::ConfigChanged`] with
    /// [`ConfigKind::LinkSupervisionTimeout`]. A rejection or timeout leaves the
    /// link usable with the controller's previous value.
    pub fn set_link_supervision_timeout(
        &mut self,
        handle: ConnHandle,
        timeout: u16,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let Some(connection) = self.gap.connection(handle) else {
            return Err(Error::NotFound);
        };
        if connection.role != Role::Central {
            return Err(Error::Unsupported);
        }
        self.enqueue_link_supervision(handle, timeout)
    }

    /// Updates the voice setting used for synchronous links and queues
    /// `Write Voice Setting`.
    ///
    /// Bits 10–15 are reserved and input coding format `3` is reserved for
    /// future use (Vol 4 Part E §6.12), so a value that sets either is rejected
    /// locally.
    ///
    /// Returns `Ok` once the command is queued. The value is cached only after
    /// the controller accepts it; the outcome is reported by
    /// [`Event::ConfigChanged`].
    pub fn set_voice_setting(&mut self, voice_setting: VoiceSetting) -> Result<(), Error> {
        self.require_ready()?;
        voice_setting.validate()?;
        self.enqueue_config(
            ConfigKind::VoiceSetting,
            PendingConfig::VoiceSetting(voice_setting),
            Command::WriteVoiceSetting(voice_setting),
        )
    }

    /// Converts a baseband timeout in 0.625 ms slots to a host safety deadline
    /// with the command timeout as margin.
    pub(super) fn timeout_from_slots(&self, slots: u16) -> Duration {
        Duration::from_micros(u64::from(slots) * 625 + self.config.command_timeout.as_micros())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gap::BR_EDR_ACL_PACKET_TYPES;

    type TestHost = Host<4, 8, 1024, 672, 16, 64>;

    fn host() -> TestHost {
        TestHost::new(HostConfig::default())
    }

    #[test]
    fn acl_packet_types_match_the_full_br_set_when_features_allow_it() {
        let mut stack = host();
        stack.hci.local_feature_pages[0] = Some([0xff; 8]);
        assert_eq!(stack.acl_packet_types(), BR_EDR_ACL_PACKET_TYPES);
    }

    #[test]
    fn acl_packet_types_follow_the_controller_slot_features() {
        let mut stack = host();

        // Neither 3-slot nor 5-slot support: only the mandatory 1-slot types.
        stack.hci.local_feature_pages[0] = Some([0; 8]);
        assert_eq!(
            stack.acl_packet_types(),
            ACL_PACKET_DM1 | ACL_PACKET_DH1,
            "a restricted controller must not be sent unsupported types"
        );

        // LMP feature bit 0: 3-slot packets (DM3/DH3).
        stack.hci.local_feature_pages[0].as_mut().unwrap()[0] = 0x01;
        assert_eq!(
            stack.acl_packet_types(),
            ACL_PACKET_DM1 | ACL_PACKET_DH1 | ACL_PACKET_DM3 | ACL_PACKET_DH3
        );

        // LMP feature bit 1: 5-slot packets (DM5/DH5).
        stack.hci.local_feature_pages[0].as_mut().unwrap()[0] = 0x02;
        assert_eq!(
            stack.acl_packet_types(),
            ACL_PACKET_DM1 | ACL_PACKET_DH1 | ACL_PACKET_DM5 | ACL_PACKET_DH5
        );
    }
}
