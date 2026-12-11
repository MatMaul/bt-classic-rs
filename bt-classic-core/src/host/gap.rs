use super::*;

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
    /// Returns [`Error::WouldBlock`] when an inquiry is already active and
    /// [`Error::NoResources`] when the command queue is full.
    pub fn start_inquiry(&mut self, now: Instant, params: InquiryParams) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;

        if self.gap.inquiry.active {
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
        self.gap.inquiry = InquiryState {
            active: true,
            deadline: now
                .wrapping_add(duration)
                .wrapping_add(self.config.command_timeout),
        };
        Ok(())
    }

    /// Cancels the active inquiry.
    pub fn cancel_inquiry(&mut self) -> Result<(), Error> {
        self.require_ready()?;
        if !self.gap.inquiry.active {
            return Err(Error::NotFound);
        }

        self.enqueue_command(CommandContext::GapInquiryCancel, Command::InquiryCancel)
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
                packet_type: 0xcc18,
                page_scan_repetition_mode,
                clock_offset,
                allow_role_switch: self.config.allow_role_switch,
            },
        )?;

        // Capacity was checked above.
        let _ = self.gap.pending_connects.push(PendingConnect {
            addr,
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

        self.enqueue_command(
            CommandContext::GapAccept(addr),
            Command::AcceptConnectionRequest { addr, role },
        )?;

        let deadline = self
            .now
            .wrapping_add(self.timeout_from_slots(self.config.connection_accept_timeout));
        let pending = &mut self.gap.pending_incoming[index];
        pending.role = Some(role);
        pending.deadline = deadline;
        Ok(())
    }

    /// Rejects a pending incoming connection request.
    pub fn reject_connection(&mut self, addr: BdAddr, reason: RejectReason) -> Result<(), Error> {
        self.require_ready()?;
        let Some(index) = self
            .gap
            .pending_incoming
            .iter()
            .position(|pending| pending.addr == addr)
        else {
            return Err(Error::NotFound);
        };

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
        });
        Ok(())
    }

    /// Cancels an outstanding remote name request.
    pub fn cancel_remote_name(&mut self, addr: BdAddr) -> Result<(), Error> {
        self.require_ready()?;
        let Some(pending) = self.gap.pending_remote_name else {
            return Err(Error::NotFound);
        };
        if pending.addr != addr {
            return Err(Error::NotFound);
        }

        self.enqueue_command(
            CommandContext::GapRemoteNameCancel(addr),
            Command::RemoteNameRequestCancel(addr),
        )?;
        self.gap.pending_remote_name = None;
        Ok(())
    }

    /// Updates the local device name and queues `Write Local Name`.
    pub fn set_local_name(&mut self, name: &str) -> Result<(), Error> {
        self.require_ready()?;
        if name.len() > 248 {
            return Err(Error::InvalidParameter);
        }

        let mut value = String::new();
        value.push_str(name).map_err(|_| Error::InvalidParameter)?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::LocalName),
            Command::WriteLocalName(value.clone()),
        )?;
        self.config.local_name = value;
        Ok(())
    }

    /// Updates the local Class of Device and queues `Write Class Of Device`.
    pub fn set_class_of_device(&mut self, class_of_device: ClassOfDevice) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::ClassOfDevice),
            Command::WriteClassOfDevice(class_of_device),
        )?;
        self.config.class_of_device = class_of_device;
        Ok(())
    }

    /// Returns the configured local Extended Inquiry Response.
    pub const fn eir(&self) -> Option<&EirAdvertisement> {
        self.config.eir.as_ref()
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

    /// Updates the local Extended Inquiry Response and queues
    /// `Write Extended Inquiry Response`.
    ///
    /// Local EIR advertisement is optional; SDP discovery remains the supported
    /// service-discovery path when the controller does not support the command.
    pub fn set_eir(&mut self, eir: EirAdvertisement) -> Result<(), Error> {
        self.require_ready()?;
        let mut data = [0u8; MAX_EIR_LEN];
        let bytes = eir.as_bytes();
        data[..bytes.len()].copy_from_slice(bytes);
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::ExtendedInquiryResponse),
            Command::WriteExtendedInquiryResponse {
                fec_required: eir.fec_required(),
                data,
            },
        )?;
        self.config.eir = Some(eir);
        Ok(())
    }

    /// Updates the scan enable setting and queues `Write Scan Enable`.
    pub fn set_scan_enable(&mut self, scan_enable: ScanEnable) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::ScanEnable),
            Command::WriteScanEnable(scan_enable),
        )?;
        self.config.scan_enable = scan_enable;
        Ok(())
    }

    /// Enables or disables general discoverability.
    pub fn set_discoverable(&mut self, discoverable: bool) -> Result<(), Error> {
        self.set_scan_enable(self.config.scan_enable.with_inquiry_scan(discoverable))
    }

    /// Enables or disables connectability (page scan).
    pub fn set_connectable(&mut self, connectable: bool) -> Result<(), Error> {
        self.set_scan_enable(self.config.scan_enable.with_page_scan(connectable))
    }

    /// Updates the page timeout and queues `Write Page Timeout`.
    pub fn set_page_timeout(&mut self, timeout: u16) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::PageTimeout),
            Command::WritePageTimeout(timeout),
        )?;
        self.config.page_timeout = timeout;
        Ok(())
    }

    /// Updates the connection accept timeout and queues
    /// `Write Connection Accept Timeout`.
    pub fn set_connection_accept_timeout(&mut self, timeout: u16) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::ConnectionAcceptTimeout),
            Command::WriteConnectionAcceptTimeout(timeout),
        )?;
        self.config.connection_accept_timeout = timeout;
        Ok(())
    }

    /// Sets the link supervision timeout of an established ACL link and queues
    /// `Write Link Supervision Timeout`.
    ///
    /// `timeout` is in 0.625 ms units and must be non-zero. The controller
    /// terminates the link when it has not heard from the peer for that long,
    /// which is the only way to make a dead link go away when the peer vanished
    /// without a `Disconnection Complete`.
    ///
    /// This applies to the given link only. Set
    /// [`HostConfig::link_supervision_timeout`] to apply a timeout to every new
    /// ACL link. Failure to apply the command is not reported; the link stays
    /// usable with the controller's previous value.
    pub fn set_link_supervision_timeout(
        &mut self,
        handle: ConnHandle,
        timeout: u16,
    ) -> Result<(), Error> {
        self.require_ready()?;
        if timeout == 0 {
            return Err(Error::InvalidParameter);
        }
        if self.gap.connection(handle).is_none() {
            return Err(Error::NotFound);
        }
        self.enqueue_command(
            CommandContext::GapLinkSupervision(handle),
            Command::WriteLinkSupervisionTimeout { handle, timeout },
        )
    }

    /// Updates the voice setting used for synchronous links and queues
    /// `Write Voice Setting`.
    pub fn set_voice_setting(&mut self, voice_setting: VoiceSetting) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::VoiceSetting),
            Command::WriteVoiceSetting(voice_setting),
        )?;
        self.config.voice_setting = Some(voice_setting);
        Ok(())
    }

    /// Converts a baseband timeout in 0.625 ms slots to a host safety deadline
    /// with the command timeout as margin.
    pub(super) fn timeout_from_slots(&self, slots: u16) -> Duration {
        Duration::from_micros(u64::from(slots) * 625 + self.config.command_timeout.as_micros())
    }
}
