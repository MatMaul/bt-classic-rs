use super::*;
use bt_core::{debug, error, info, warn};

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
    /// Starts the HCI initialization sequence.
    ///
    /// Repeated calls are ignored. The controller is ready when
    /// [`Event::Ready`] is returned from [`Self::poll_event`]. A failed attempt,
    /// a runtime transport fault, or a controller hardware error is recovered
    /// with [`Self::retry_init`], not by calling this method again.
    pub fn init(&mut self, now: Instant) {
        self.now = now;
        if matches!(self.init, InitState::Idle) {
            info!("hci", "initialization started", text("controller reset"));
            self.start_init_stage(InitStage::Reset);
        }
    }

    /// Restarts the HCI initialization sequence after a failed attempt, a
    /// transport fault, or a controller hardware error.
    ///
    /// [`Self::init`] ignores repeated calls, so a failed attempt otherwise
    /// leaves the controller uninitialized for the lifetime of the stack, with
    /// a power cycle as the only way out. A host command that times out after
    /// [`Event::Ready`] leaves the host in the same position: the controller
    /// never returned the command credit, and Vol 4 Part E §4.4 forbids the host
    /// from using a credit the controller did not grant. [`Self::is_faulted`]
    /// reports that state while [`Self::poll_command`] refuses to emit anything.
    ///
    /// The sequence is synchronous and starts with `HCI_Reset`, so running it
    /// again is the controller's own recovery path: the reset discards whatever
    /// state the failed attempt or fault left behind. The host discards its own
    /// link state at the same time, because the controller drops every link on
    /// reset without emitting `Disconnection Complete` (Vol 4 Part E §7.3.2);
    /// established connections are torn down through the normal lost-link path
    /// so the application still observes `Disconnected`. The cached command
    /// credit is discarded and replaced by the one-credit bootstrap the reset
    /// needs; the reset response then reports the controller's real credit again.
    ///
    /// Returns whether initialization was restarted. `false` means the stack is
    /// neither failed nor faulted, so a caller that only wants to recover can
    /// use the return value as a retry gate without tracking the state itself.
    #[must_use]
    pub fn retry_init(&mut self, now: Instant) -> bool {
        if !matches!(self.init, InitState::Failed(_) | InitState::Faulted) {
            return false;
        }

        self.now = now;

        // The controller forgets every link when it executes the reset below,
        // and never reports those links as disconnected. Drop the matching host
        // state first so no connection, L2CAP channel, or SCO link outlives the
        // controller session that owned it.
        self.forget_controller_state(Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);

        // Drop what the failed attempt or fault left behind: the command whose
        // reply will never arrive, and anything queued behind it. A queued
        // configuration command reports that it was not applied. Security
        // prompts were already invalidated by `forget_controller_state`, so a
        // queued reply no longer has a controller prompt to answer.
        if let Some(in_flight) = self.in_flight.take() {
            self.report_abandoned_command(in_flight.context, Status::HOST_TIMEOUT);
        }
        self.fail_queued_commands();

        // `HCI_Reset` returns the controller to its defaults, so the cached
        // view of it has to be discarded too: a stale ACL buffer count, flow
        // control flag, or command credit would gate traffic on numbers the
        // controller no longer reports. `HciState::new` starts with the single
        // command credit the reset needs.
        self.hci = HciState::new();

        info!("hci", "initialization restarted", text("controller reset"));
        self.start_init_stage(InitStage::Reset);
        true
    }

    /// Drops every link-scoped record after the controller is reset.
    ///
    /// `HCI_Reset` returns the controller to its defaults and discards every
    /// link, but it does not emit `Disconnection Complete` for them (Vol 4 Part
    /// E §7.3.2). Without this teardown the host keeps connections, L2CAP
    /// channels, and SCO links for handles the controller has already freed and
    /// may reassign.
    ///
    /// Established links go through [`Self::drop_lost_link`] so the normal
    /// teardown effects still fire: L2CAP channels report `ChannelClosed`,
    /// outstanding ACL/SCO credits are refunded, and the application observes
    /// `Disconnected`/`ScoDisconnected`. Connection attempts and security
    /// prompts from the old controller session are cancelled, and link-scoped
    /// queued events are drained because they may describe links that no longer
    /// exist. Unconsumed command outcome failures are kept so the application
    /// still observes them after recovery.
    fn forget_controller_state(&mut self, reason: Status) {
        // Drop link-scoped events queued for the old controller session, but
        // preserve command outcome failures the application has not observed
        // yet (for example a command abandoned by a fault before `retry_init`).
        let mut kept: Deque<EventMeta, MAX_EVENTS> = Deque::new();
        while let Some(event) = self.events.pop_front() {
            let keep = match event {
                EventMeta::ConfigChanged { status, .. } => !status.is_success(),
                EventMeta::InitFailed { .. }
                | EventMeta::SecurityReplyFailed { .. }
                | EventMeta::HardwareError { .. } => true,
                _ => false,
            };
            if keep {
                let _ = kept.push_back(event);
            }
        }
        self.events = kept;
        self.pending_payload = None;
        self.sco_delivered = None;

        // `drop_lost_link` removes the connection table entry, so walk the
        // slots by index instead of an iterator that would hold a borrow.
        let mut index = 0;
        while index < self.gap.connections.len() {
            if let Some(handle) = self.gap.connections[index]
                .as_ref()
                .map(|connection| connection.handle)
            {
                self.drop_lost_link(handle, reason);
            }
            index += 1;
        }

        // Sweep link-scoped records that were not reachable from a connection
        // table entry: an orphaned channel, or an effect whose reply was lost
        // with the reset. Registered PSMs and timing parameters survive.
        self.l2cap.reset_links();

        let mut index = 0;
        while index < self.sco.links.len() {
            if let Some(handle) = self.sco.links[index].as_ref().map(|link| link.handle)
                && self.remove_sco_link(handle).is_some()
            {
                self.push_event(EventMeta::ScoDisconnected { handle, reason });
            }
            index += 1;
        }

        for pending in core::mem::take(&mut self.sco.pending_setups) {
            self.push_event(EventMeta::ScoConnectionFailed {
                addr: pending.addr,
                status: reason,
            });
        }
        for pending in core::mem::take(&mut self.sco.pending_incoming) {
            self.push_event(EventMeta::ScoConnectionFailed {
                addr: pending.addr,
                status: reason,
            });
        }

        for pending in core::mem::take(&mut self.gap.pending_connects) {
            self.push_event(EventMeta::ConnectionFailed {
                addr: pending.addr,
                status: reason,
            });
        }
        for pending in core::mem::take(&mut self.gap.pending_incoming) {
            self.push_event(EventMeta::ConnectionFailed {
                addr: pending.addr,
                status: reason,
            });
        }

        self.gap.cancelled_connects.clear();
        self.gap.pending_remote_name = None;
        self.gap.remote_name_result.clear();
        self.gap.pending_security.clear();
        self.gap.pending_pairing.clear();
        self.gap.inquiry = InquiryState::Idle;

        // Raw ACL messages are bound to the controller session and its
        // connection handles. `HCI_Reset` discards every link on the
        // controller, so queued raw fragments (including mid-message
        // continuations) must not leak into the new session.
        #[cfg(feature = "raw-acl")]
        self.acl_tx.clear();
    }

    pub(super) fn start_init_stage(&mut self, mut stage: InitStage) {
        loop {
            if matches!(stage, InitStage::Ready) {
                self.init = InitState::Complete;
                self.push_event(EventMeta::Ready {
                    bd_addr: self.hci.bd_addr,
                    acl_mtu: self.hci.acl_mtu,
                });
                return;
            }

            self.init = InitState::Running(stage);
            if self.init_stage_applicable(stage) {
                let command = self.command_for_stage(stage);
                if let Some(command) = command {
                    if !self.stage_command_supported(stage) {
                        debug!(
                            "hci",
                            "optional init stage unsupported by controller",
                            text(stage.name())
                        );
                        stage = stage.next();
                        continue;
                    }
                    debug!("hci", "init stage", text(stage.name()));
                    if self
                        .enqueue_command(CommandContext::HciInit(stage), command)
                        .is_err()
                    {
                        self.fail_init(stage, Status::MEMORY_CAPACITY_EXCEEDED);
                    }
                    return;
                }
            }

            stage = stage.next();
        }
    }

    /// Returns whether the `Supported_Commands` bit `bit` is set.
    ///
    /// When the controller did not provide the supported-command mask, every
    /// command is assumed supported so initialization keeps its tolerance
    /// fallback.
    pub(super) fn supported_command_bit_set(&self, bit: u16) -> bool {
        let Some(commands) = self.hci.local_supported_commands else {
            return true;
        };
        let Some(byte) = commands.get(usize::from(bit / 8)) else {
            return false;
        };
        byte & (1u8 << (bit % 8)) != 0
    }

    /// Returns whether the controller advertises `Role Discovery` in its
    /// `Supported_Commands` mask (Vol 4 Part E §6.27, bit 39).
    ///
    /// A controller that does not advertise the command must not be sent it:
    /// the query would never complete and the host would fault the command
    /// channel waiting for a response.
    pub(super) fn controller_supports_role_discovery(&self) -> bool {
        self.supported_command_bit_set(39)
    }

    /// Returns whether an optional initialization stage's command is advertised
    /// in the controller's `Supported_Commands` mask.
    fn stage_command_supported(&self, stage: InitStage) -> bool {
        if !stage.is_optional() {
            return true;
        }
        let Some(bit) = stage_supported_command_bit(stage) else {
            return true;
        };
        self.supported_command_bit_set(bit)
    }

    /// Returns whether SCO/eSCO is routed over HCI and the controller reports
    /// support for it.
    ///
    /// `Read Buffer Size` runs before every stage that uses this, so the
    /// controller's synchronous buffer report is authoritative. Vol 4 Part E
    /// §7.4.5: `Total_Num_Synchronous_Data_Packets == 0x0000` means the
    /// controller does not support SCO or eSCO over HCI.
    fn sco_over_hci_active(&self) -> bool {
        self.config.sco_over_hci && self.hci.controller_supports_sco_over_hci()
    }

    fn init_stage_applicable(&self, stage: InitStage) -> bool {
        let lmp_version = self
            .hci
            .local_version
            .map(|version| version.lmp_version)
            .unwrap_or(0);

        match stage {
            // `Read Local Extended Features` is only meaningful for a
            // controller with Extended Features (page 0 bit 63). When the
            // supported-command mask is available it is the direct signal.
            InitStage::ReadLocalExtendedFeatures => match self.hci.local_supported_commands {
                Some(_) => self.supported_command_bit_set(118),
                None => self.local_feature(63),
            },
            // Secure Simple Pairing (Controller Support) is page 0 LMP feature
            // bit 51. The version is only a proxy: a higher LMP version does
            // not imply the feature (Vol 2 Part C §3.3), so use the feature
            // bit the controller actually reports.
            InitStage::WriteSimplePairingMode => self.local_feature(51),
            // Secure Connections (Controller Support) is page 2 LMP feature bit
            // 136. When page 2 was read, it is authoritative. When the
            // controller did not provide extended features, keep the LMP
            // version as a fallback: a controller without the feature rejects
            // the optional command, which is tolerated below.
            InitStage::WriteSecureConnectionsHostSupport => {
                let controller_supports_secure_connections = if self.local_feature_page(2).is_some()
                {
                    self.local_feature(136)
                } else {
                    lmp_version >= 0x07
                };
                self.config.security.secure_connections && controller_supports_secure_connections
            }
            InitStage::WriteAuthenticationEnable => self.config.security.authentication,
            InitStage::WriteExtendedInquiryResponse => self.config.eir.is_some(),
            InitStage::WriteInquiryMode => self.config.inquiry_mode.is_some(),
            InitStage::WriteInquiryScanActivity => self.config.inquiry_scan_activity.is_some(),
            InitStage::WritePageScanActivity => self.config.page_scan_activity.is_some(),
            InitStage::WriteInquiryScanType => self.config.inquiry_scan_type.is_some(),
            InitStage::WritePageScanType => self.config.page_scan_type.is_some(),
            // Controller-to-host flow control is only useful when the
            // controller also accepts `Host Buffer Size`. Enabling it without
            // an accepted buffer advertisement would violate §7.3.39 and leave
            // the controller expecting completions the host never sends, so a
            // controller that does not advertise bit 86 (bit 85) skips the
            // whole flow-control setup and keeps the default no-flow-control
            // mode.
            InitStage::SetControllerToHostFlowControl => {
                self.config.controller_to_host_flow_control && self.supported_command_bit_set(86)
            }
            // The host's buffers are bounded by `ACL_MTU`/`SCO_MTU` whether or
            // not controller-to-host flow control is enabled. Vol 4 Part E
            // §7.3.39 only leaves the controller free to send packets of any
            // length when flow control is off *and* `Host Buffer Size` was
            // never issued; a bounded host that stays silent then rejects
            // oversized packets with `BufferTooSmall`. Advertise the length
            // bound in both modes. The advertised packet counts stay
            // effectively unlimited when the host will not return completions
            // (see `host_acl_packet_count`).
            InitStage::HostBufferSize => true,
            // `Write Synchronous Flow Control Enable` controls whether the
            // controller reports completions for the synchronous packets the
            // host sends (Vol 4 Part E §7.3.37). That host-to-controller
            // direction is independent of controller-to-host flow control, so
            // it is enabled whenever the host routes SCO over HCI and the
            // controller supports it: the `Read Buffer Size` synchronous
            // buffer count is a hard credit limit that only these completions
            // replenish (§4.1.1).
            InitStage::WriteSynchronousFlowControlEnable => self.sco_over_hci_active(),
            InitStage::WriteScoRouting => {
                if !self.sco_over_hci_active() {
                    return false;
                }
                let Some(version) = self.hci.local_version else {
                    return false;
                };
                matches!(
                    version.manufacturer,
                    manufacturer::BROADCOM | manufacturer::CYPRESS | manufacturer::INFINEON
                )
            }
            InitStage::WriteVoiceSetting => self.config.voice_setting.is_some(),
            _ => true,
        }
    }

    fn command_for_stage(&self, stage: InitStage) -> Option<Command> {
        let command = match stage {
            InitStage::Reset => Command::Reset,
            InitStage::ReadLocalVersionInformation => Command::ReadLocalVersionInformation,
            InitStage::ReadBdAddr => Command::ReadBdAddr,
            InitStage::ReadBufferSize => Command::ReadBufferSize,
            InitStage::ReadLocalSupportedFeatures => Command::ReadLocalSupportedFeatures,
            InitStage::ReadLocalSupportedCommands => Command::ReadLocalSupportedCommands,
            InitStage::ReadLocalExtendedFeatures => Command::ReadLocalExtendedFeatures {
                // Page 2 carries Secure Connections (Controller Support) at bit
                // 136 (Vol 2 Part C Table 3.4).
                page_number: 2,
            },
            InitStage::SetEventMask => Command::SetEventMask(EVENT_MASK_DEFAULT),
            InitStage::SetEventMaskPage2 => Command::SetEventMaskPage2(EVENT_MASK_PAGE_2_DEFAULT),
            InitStage::WriteLocalName => Command::WriteLocalName(self.config.local_name.clone()),
            InitStage::WriteClassOfDevice => {
                Command::WriteClassOfDevice(self.config.class_of_device)
            }
            InitStage::WriteExtendedInquiryResponse => self.configured_eir_command()?,
            InitStage::WriteInquiryMode => Command::WriteInquiryMode(
                self.config
                    .inquiry_mode
                    .unwrap_or(InquiryMode::RssiAndExtended),
            ),
            InitStage::WriteInquiryScanActivity => {
                Command::WriteInquiryScanActivity(self.config.inquiry_scan_activity?)
            }
            InitStage::WritePageScanActivity => {
                Command::WritePageScanActivity(self.config.page_scan_activity?)
            }
            InitStage::WriteInquiryScanType => {
                Command::WriteInquiryScanType(self.config.inquiry_scan_type?)
            }
            InitStage::WritePageScanType => Command::WritePageScanType(self.config.page_scan_type?),
            InitStage::WriteScanEnable => Command::WriteScanEnable(self.config.scan_enable),
            InitStage::WritePageTimeout => {
                Command::WritePageTimeout(self.config.page_timeout.max(PAGE_TIMEOUT_MIN))
            }
            InitStage::WriteConnectionAcceptTimeout => Command::WriteConnectionAcceptTimeout(
                self.config
                    .connection_accept_timeout
                    .clamp(CONNECTION_ACCEPT_TIMEOUT_MIN, CONNECTION_ACCEPT_TIMEOUT_MAX),
            ),
            InitStage::WriteSimplePairingMode => Command::WriteSimplePairingMode(true),
            InitStage::WriteSecureConnectionsHostSupport => {
                Command::WriteSecureConnectionsHostSupport(true)
            }
            InitStage::WriteAuthenticationEnable => Command::WriteAuthenticationEnable(true),
            InitStage::SetControllerToHostFlowControl => {
                // Bit 0 enables ACL flow control and bit 1 synchronous flow
                // control (Vol 4 Part E §7.3.38). The synchronous bit is only
                // meaningful when the host actually consumes SCO/eSCO over
                // HCI. Asking for it otherwise makes controllers that do not
                // route synchronous data over HCI reject the whole command,
                // which would also disable ACL flow control. When the combined
                // value is rejected, `sco_flow_control_fallback` makes the
                // retry use ACL-only.
                let enable = if self.sco_over_hci_active() && !self.hci.sco_flow_control_fallback {
                    FlowControlEnable::Both
                } else {
                    FlowControlEnable::Acl
                };
                Command::SetControllerToHostFlowControl(enable)
            }
            InitStage::HostBufferSize => {
                // Advertise buffers no longer than the host can actually
                // receive (the `ACL_MTU`/`SCO_MTU` const generics) nor than
                // the controller reported in `Read Buffer Size`. Some
                // controllers reject a `Host Buffer Size` that exceeds the
                // lengths they reported; the static capacities are the
                // fallback when the controller reported nothing. Vol 4 Part E
                // §7.3.39 also excludes zero lengths, so the result is never
                // below one.
                Command::HostBufferSize {
                    acl_mtu: self.host_acl_packet_length(),
                    sco_mtu: self.host_sco_packet_length(),
                    acl_packets: self.host_acl_packet_count(),
                    sco_packets: self.host_sco_packet_count(),
                }
            }
            InitStage::WriteSynchronousFlowControlEnable => {
                Command::WriteSynchronousFlowControlEnable(true)
            }
            InitStage::WriteScoRouting => {
                Command::WriteScoPcmIntParam(ScoPcmIntParams::HCI_TRANSPORT)
            }
            InitStage::WriteVoiceSetting => {
                Command::WriteVoiceSetting(self.config.voice_setting.unwrap_or_default())
            }
            InitStage::Ready => return None,
        };
        Some(command)
    }

    /// Returns the `Host_ACL_Data_Packet_Length` to advertise.
    ///
    /// The host reassembly buffer is bounded by `ACL_MTU`
    /// ([`super::Host::handle_acl_data`] rejects larger packets with
    /// [`Error::BufferTooSmall`]), so advertising anything larger promises the
    /// controller a packet the host cannot accept. The value is clamped to the
    /// controller's own `Read Buffer Size` length, the configured
    /// [`HostConfig::host_acl_mtu`], and `ACL_MTU`, and is at least one as
    /// Vol 4 Part E §7.3.39 requires (`0x0001..=0xFFFF`).
    fn host_acl_packet_length(&self) -> u16 {
        let capacity = ACL_MTU.min(usize::from(u16::MAX)) as u16;
        // A controller that reported zero has no usable limit yet; fall back
        // to the host capacity.
        let controller = if self.hci.acl_mtu == 0 {
            capacity
        } else {
            self.hci.acl_mtu
        };
        // A configured zero is outside the command's range; treat it as "use
        // the host capacity" rather than emitting an invalid length.
        let configured = if self.config.host_acl_mtu == 0 {
            capacity
        } else {
            self.config.host_acl_mtu
        };
        let advertised = configured.min(controller).min(capacity);
        if configured > capacity {
            // The configured value exceeds what this build can receive: that is
            // a configuration error the caller should see.
            warn!(
                "hci",
                "host acl buffer length exceeds ACL_MTU",
                u16("configured", configured),
                u16("advertised", advertised)
            );
        } else if advertised < configured {
            // Clamping to the controller's own length is expected.
            debug!(
                "hci",
                "host acl buffer length clamped to controller",
                u16("configured", configured),
                u16("advertised", advertised)
            );
        }
        advertised.max(1)
    }

    /// Returns the `Host_Total_Num_ACL_Data_Packets` to advertise.
    ///
    /// The host only returns `Host Number Of Completed Packets` while
    /// controller-to-host flow control is enabled. Advertising a finite count
    /// without returning completions would let the controller exhaust its
    /// credit and stop delivering data (Vol 4 Part E §4.2), so the count is the
    /// maximum otherwise — the same "unlimited" assumption §7.3.39 makes when
    /// the command is not issued at all.
    fn host_acl_packet_count(&self) -> u16 {
        if self.hci.host_flow_control {
            // Vol 4 Part E §7.3.39: the range starts at one.
            self.config.host_acl_packets.max(1)
        } else {
            u16::MAX
        }
    }

    /// Returns the `Host_Synchronous_Data_Packet_Length` to advertise.
    ///
    /// Same bound as [`Self::host_acl_packet_length`], using `SCO_MTU`, the
    /// controller's synchronous length, and
    /// [`HostConfig::host_sco_mtu`]. The range is `0x01..=0xFF`; the length is
    /// ignored by the controller when the synchronous packet count is zero.
    fn host_sco_packet_length(&self) -> u8 {
        let capacity = SCO_MTU.min(usize::from(u8::MAX)) as u8;
        let controller = if self.hci.sco_mtu == 0 {
            capacity
        } else {
            self.hci.sco_mtu
        };
        let configured = if self.config.host_sco_mtu == 0 {
            capacity
        } else {
            self.config.host_sco_mtu
        };
        let advertised = configured.min(controller).min(capacity);
        if configured > capacity {
            warn!(
                "hci",
                "host sco buffer length exceeds SCO_MTU",
                u8("configured", configured),
                u8("advertised", advertised)
            );
        } else if advertised < configured {
            debug!(
                "hci",
                "host sco buffer length clamped to controller",
                u8("configured", configured),
                u8("advertised", advertised)
            );
        }
        advertised.max(1)
    }

    /// Returns the `Host_Total_Num_Synchronous_Data_Packets` to advertise.
    ///
    /// Vol 4 Part E §7.3.39 defines this as the *total* number of HCI
    /// Synchronous Data packets the host can store across all handles, not a
    /// per-link count. Each synchronous link slot owns one inbound packet
    /// buffer (`ScoLink::rx`, moved to `delivered` while its event is being
    /// consumed), so the host advertises the `MAX_CONNECTIONS` link capacity.
    fn host_sco_packet_count(&self) -> u16 {
        if self.hci.sco_host_flow_control {
            // The combined flow-control value was accepted, so the host reports
            // synchronous completions. Each link slot has one inbound packet
            // buffer and the table holds `MAX_CONNECTIONS` links; §7.3.39
            // reserves zero for "no SCO over HCI", so clamp to at least one.
            MAX_CONNECTIONS.clamp(1, usize::from(u16::MAX)) as u16
        } else if self.sco_over_hci_active() && !self.hci.host_flow_control {
            // SCO is routed over HCI but controller-to-host flow control is
            // off entirely: no completion will be returned, so the count is
            // effectively unlimited. Zero would tell the controller the host
            // does not support SCO over HCI and stop synchronous data.
            u16::MAX
        } else {
            // Either SCO is not routed over HCI, the controller does not
            // support it, or the controller rejected the combined
            // flow-control value: advertise no synchronous buffers.
            0
        }
    }

    pub(super) fn complete_init_stage(
        &mut self,
        stage: InitStage,
        status: Status,
        params: &[u8],
    ) -> Result<(), Error> {
        if status.is_success() {
            if self.apply_init_return(stage, params).is_err() {
                self.fail_init(stage, Status::HOST_PROTOCOL_ERROR);
                return Ok(());
            }
            self.start_init_stage(stage.next());
            return Ok(());
        }

        self.handle_init_stage_failure(stage, status);
        Ok(())
    }

    /// Applies the recovery policy for a rejected initialization stage.
    ///
    /// Shared by the `Command Complete` and `Command Status` paths so both
    /// apply the same optional-stage tolerance and flow-control bookkeeping.
    pub(super) fn handle_init_stage_failure(&mut self, stage: InitStage, status: Status) {
        if self.retry_acl_only_flow_control(stage, status) {
            return;
        }

        // Vol 4 Part E §7.3.38, §7.3.39, and §7.3.40: once
        // `Set Controller To Host Flow Control` has succeeded the controller
        // has controller-to-host flow control enabled and requires the host's
        // buffer advertisement before the first `Host Number Of Completed
        // Packets`. A rejected `Host Buffer Size` cannot be reconciled by
        // clearing local flags: the controller is still in the enabled mode,
        // so the only safe recovery is an explicit controller reset through
        // `retry_init`. With flow control disabled the command is only a
        // length-bound advertisement and optional tolerance still applies.
        if stage == InitStage::HostBufferSize && self.hci.host_flow_control {
            warn!(
                "hci",
                "host buffer size rejected after enabling controller-to-host flow control",
                u8("status", status.raw())
            );
            self.fail_init(stage, status);
            return;
        }

        if Self::tolerate_init_error(stage, status) {
            warn!(
                "hci",
                "optional init stage failed",
                text(stage.name()),
                u8("status", status.raw())
            );
            self.start_init_stage(stage.next());
        } else {
            self.fail_init(stage, status);
        }
    }

    /// Re-queues `Set Controller To Host Flow Control` with ACL-only flow
    /// control after the controller rejected the combined value.
    ///
    /// Returns whether a retry was queued. The caller then waits for the new
    /// command instead of treating the rejection as a final optional-stage
    /// failure; if the ACL-only value is rejected too, the normal optional
    /// handling applies.
    pub(super) fn retry_acl_only_flow_control(&mut self, stage: InitStage, status: Status) -> bool {
        if stage != InitStage::SetControllerToHostFlowControl
            || !self.sco_over_hci_active()
            || self.hci.sco_flow_control_fallback
        {
            return false;
        }

        warn!(
            "hci",
            "synchronous flow control rejected; retrying ACL only",
            u8("status", status.raw())
        );
        self.hci.sco_flow_control_fallback = true;
        self.start_init_stage(stage);
        true
    }

    fn apply_init_return(&mut self, stage: InitStage, params: &[u8]) -> Result<(), Error> {
        let payload = params.get(1..).ok_or(Error::Malformed)?;

        match stage {
            InitStage::ReadLocalVersionInformation => {
                let bytes = payload.get(..8).ok_or(Error::Malformed)?;
                self.hci.local_version = Some(LocalVersion {
                    hci_version: bytes[0],
                    hci_revision: u16::from_le_bytes([bytes[1], bytes[2]]),
                    lmp_version: bytes[3],
                    manufacturer: u16::from_le_bytes([bytes[4], bytes[5]]),
                    lmp_subversion: u16::from_le_bytes([bytes[6], bytes[7]]),
                });
            }
            InitStage::ReadBdAddr => {
                let bytes = payload.get(..6).ok_or(Error::Malformed)?;
                let mut addr = [0u8; 6];
                addr.copy_from_slice(bytes);
                self.hci.bd_addr = BdAddr::new(addr);
                self.hci.has_bd_addr = true;
            }
            InitStage::ReadBufferSize => {
                let bytes = payload.get(..7).ok_or(Error::Malformed)?;
                let acl_mtu = u16::from_le_bytes([bytes[0], bytes[1]]);
                let sco_mtu = bytes[2];
                let acl_total_packets = u16::from_le_bytes([bytes[3], bytes[4]]);
                let sco_total_packets = u16::from_le_bytes([bytes[5], bytes[6]]);
                // Vol 4 Part E §4.1.1 and §7.4.5: a BR/EDR controller shall not
                // return zero for the ACL packet length or count, and a
                // controller supporting SCO/eSCO over HCI shall not return zero
                // for the synchronous length when its packet count is non-zero.
                // A zero would silently stop all ACL (or SCO) transmission, so
                // treat it as a controller protocol error instead.
                if acl_mtu == 0 || acl_total_packets == 0 {
                    warn!(
                        "hci",
                        "read buffer size returned zero acl limits",
                        u16("acl_mtu", acl_mtu),
                        u16("acl_packets", acl_total_packets)
                    );
                    return Err(Error::Malformed);
                }
                if sco_total_packets != 0 && sco_mtu == 0 {
                    warn!(
                        "hci",
                        "read buffer size returned zero sco length",
                        u16("sco_packets", sco_total_packets)
                    );
                    return Err(Error::Malformed);
                }
                // Vol 4 Part E §7.4.5: a zero synchronous packet count means
                // the controller does not support SCO or eSCO over HCI, and
                // the Host shall ignore `Synchronous_Data_Packet_Length`.
                // Store zero so capability checks and `max_sco_packet` cannot
                // mistake the ignored length for usable SCO support.
                let sco_supported = sco_total_packets != 0 && sco_mtu != 0;
                if !sco_supported && self.config.sco_over_hci {
                    warn!(
                        "hci",
                        "controller does not support sco over hci",
                        text("sco_over_hci configured")
                    );
                }
                self.hci.acl_mtu = acl_mtu;
                self.hci.sco_mtu = if sco_supported { sco_mtu } else { 0 };
                self.hci.acl_total_packets = acl_total_packets;
                self.hci.sco_total_packets = sco_total_packets;
                // Host-to-controller ACL credits are active as soon as the
                // controller's buffer count is known.
                self.hci.acl_flow_control = true;
            }
            InitStage::ReadLocalSupportedFeatures => {
                let bytes = payload.get(..8).ok_or(Error::Malformed)?;
                let mut features = [0u8; 8];
                features.copy_from_slice(bytes);
                self.hci.local_feature_pages[0] = Some(features);
            }
            InitStage::ReadLocalSupportedCommands => {
                let bytes = payload.get(..64).ok_or(Error::Malformed)?;
                let mut commands = [0u8; 64];
                commands.copy_from_slice(bytes);
                self.hci.local_supported_commands = Some(commands);
            }
            InitStage::ReadLocalExtendedFeatures => {
                let complete = event::ReadLocalExtendedFeaturesComplete::parse(params)?;
                if complete.page_number != 2 {
                    // Vol 4 Part E §7.4.4 does not define the response to a
                    // page above `Max_Page_Number`, and this is an optional
                    // stage: a success response that returns another page (for
                    // example page 0 or a clamped maximum) leaves page 2
                    // unknown instead of failing the whole initialization.
                    warn!(
                        "hci",
                        "read local extended features returned another page",
                        u8("page", complete.page_number),
                        u8("max_page", complete.max_page_number)
                    );
                    return Ok(());
                }
                let features = complete.features.ok_or(Error::Malformed)?;
                debug!(
                    "hci",
                    "local extended features",
                    u8("page", complete.page_number),
                    u8("max_page", complete.max_page_number)
                );
                self.hci.local_feature_pages[2] = Some(features);
            }
            InitStage::SetControllerToHostFlowControl => {
                // This command enables flow control from the controller to the
                // host. Host-to-controller ACL credits from `Read Buffer Size`
                // are independent and are always enforced.
                self.hci.host_flow_control = true;
                // Only the combined value enables synchronous completions in the
                // controller-to-host direction; an ACL-only fallback leaves
                // them off. The host-to-controller direction is controlled
                // separately by `Write Synchronous Flow Control Enable`.
                let sco_host_flow_control =
                    self.sco_over_hci_active() && !self.hci.sco_flow_control_fallback;
                self.hci.sco_host_flow_control = sco_host_flow_control;
            }
            InitStage::WriteSynchronousFlowControlEnable => {
                // `apply_init_return` only runs for a successful command. This
                // is the state that makes the controller report completions
                // for synchronous packets sent from the host, which replenish
                // the `Total_Num_Synchronous_Data_Packets` credit. A rejected
                // command leaves it false, so the host keeps the credit budget
                // fixed and exposes the reduced capability through
                // `Host::sco_host_to_controller_flow_control`.
                self.hci.sco_flow_control_enabled = true;
            }
            InitStage::WriteSecureConnectionsHostSupport => {
                // The optional stage is only sent when the controller looks
                // capable, but a controller may still reject it. Record the
                // accepted state so the OOB reply path knows both sides
                // support Secure Connections (Vol 4 Part E §7.7.44).
                self.hci.secure_connections_host_support = true;
            }
            _ => {}
        }

        Ok(())
    }

    pub(super) fn tolerate_init_error(stage: InitStage, status: Status) -> bool {
        stage.is_optional() && matches!(status.raw(), 0x01 | 0x0c | 0x11 | 0x12)
    }

    pub(super) fn fail_init(&mut self, stage: InitStage, status: Status) {
        error!(
            "hci",
            "initialization failed",
            text(stage.name()),
            u8("status", status.raw())
        );
        self.init = InitState::Failed(stage);
        self.push_event(EventMeta::InitFailed { stage, status });
    }

    /// Stops the command channel after a runtime command timed out.
    ///
    /// The timed-out command consumed a credit that never came back, and the
    /// controller may be unresponsive. Vol 4 Part E §4.4 permits sending only
    /// while `Num_HCI_Command_Packets` is non-zero, so the host enters an
    /// explicit fault instead of fabricating a credit. Recovery is the
    /// documented [`Self::retry_init`] path.
    pub(super) fn enter_transport_fault(&mut self, opcode: u16) {
        error!(
            "hci",
            "transport fault; controller must be reset",
            u16("opcode", opcode)
        );
        self.enter_controller_fault();
    }

    /// Stops the command channel until the controller is reset.
    ///
    /// Both a runtime command timeout and a controller `Hardware Error` leave
    /// the controller in a state where the host must not emit anything until an
    /// `HCI_Reset` rebuilds it: the former because the command credit is gone
    /// (Vol 4 Part E §4.4), the latter because the controller is in an unknown
    /// state and expects a reset (Vol 4 Part E §7.7.16, Vol 4 Part A §4).
    /// [`Self::retry_init`] is the recovery path in both cases.
    ///
    /// An idle host has no controller session to protect, and [`Self::init`]
    /// already starts with `HCI_Reset`; a failed attempt or an existing fault is
    /// already recoverable, and keeping its recorded stage is more useful than
    /// flattening it. Only a session that completed or is still running has to
    /// be declared faulted.
    pub(super) fn enter_controller_fault(&mut self) {
        match self.init {
            InitState::Complete | InitState::Running(_) => {
                // The in-flight command will never receive its response. Report
                // its outcome now so recovery through `retry_init` is
                // deterministic instead of depending on which deadline expires
                // first.
                if let Some(in_flight) = self.in_flight.take() {
                    self.report_abandoned_command(in_flight.context, Status::HOST_TIMEOUT);
                }
                self.init = InitState::Faulted;
                // Queued commands belong to the old controller session. The
                // reset path replaces them rather than retrying completions
                // that may have been lost. Security replies still keep their
                // pending prompts and report the dropped command, and
                // configuration commands report that they were not applied.
                self.fail_queued_commands();
            }
            InitState::Idle | InitState::Failed(_) | InitState::Faulted => {}
        }
    }
}

/// Returns the `Supported_Commands` bit (Vol 4 Part E §6.27) for the command an
/// optional initialization stage issues, if the Core assignment defines one.
///
/// Vendor commands and the `Read Local Supported Commands` stage have no spec
/// bit here and are left to their existing applicability checks and tolerance.
const fn stage_supported_command_bit(stage: InitStage) -> Option<u16> {
    match stage {
        InitStage::WritePageScanActivity => Some(65),
        InitStage::WriteInquiryScanActivity => Some(67),
        InitStage::WriteAuthenticationEnable => Some(69),
        InitStage::WriteVoiceSetting => Some(75),
        InitStage::WriteSynchronousFlowControlEnable => Some(84),
        InitStage::SetControllerToHostFlowControl => Some(85),
        InitStage::HostBufferSize => Some(86),
        InitStage::WriteInquiryScanType => Some(101),
        InitStage::WriteInquiryMode => Some(103),
        InitStage::WritePageScanType => Some(105),
        InitStage::ReadLocalExtendedFeatures => Some(118),
        InitStage::WriteExtendedInquiryResponse => Some(137),
        InitStage::WriteSimplePairingMode => Some(142),
        InitStage::SetEventMaskPage2 => Some(178),
        InitStage::WriteSecureConnectionsHostSupport => Some(259),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InitState {
    Idle,
    Running(InitStage),
    Complete,
    Failed(InitStage),
    /// The controller must be reset before any further command is emitted:
    /// either a runtime command timed out (the host has no credit to prove the
    /// controller is still listening) or the controller reported a hardware
    /// error. No command is emitted until [`super::Host::retry_init`] resets
    /// it.
    Faulted,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow_control_enable(config: HostConfig) -> u8 {
        let mut stack: Host = Host::new(config);
        // A controller that reported synchronous buffers during `Read Buffer
        // Size`.
        stack.hci.sco_mtu = 60;
        stack.hci.sco_total_packets = 4;
        let command = stack
            .command_for_stage(InitStage::SetControllerToHostFlowControl)
            .expect("the flow-control stage has a command");
        let mut buffer = [0u8; 259];
        let len = command
            .encode(&mut buffer)
            .expect("command buffer too small");
        assert_eq!(len, 4);
        buffer[3]
    }

    #[test]
    fn rejected_host_buffer_size_after_flow_control_fails_initialization() {
        let config = HostConfig {
            controller_to_host_flow_control: true,
            sco_over_hci: true,
            ..HostConfig::default()
        };
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(config);
        stack.hci.host_flow_control = true;
        stack.hci.sco_host_flow_control = true;

        stack.handle_init_stage_failure(InitStage::HostBufferSize, Status::COMMAND_DISALLOWED);

        // The controller still has controller-to-host flow control enabled
        // from `Set Controller To Host Flow Control`; without an accepted
        // buffer advertisement the host cannot safely continue.
        assert!(matches!(
            stack.init,
            InitState::Failed(InitStage::HostBufferSize)
        ));
        assert_eq!(
            stack.poll_event(),
            Some(Event::InitFailed {
                stage: InitStage::HostBufferSize,
                status: Status::COMMAND_DISALLOWED,
            })
        );
    }

    #[test]
    fn rejected_host_buffer_size_without_flow_control_is_tolerated() {
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig::default());

        stack.handle_init_stage_failure(InitStage::HostBufferSize, Status::COMMAND_DISALLOWED);

        assert!(!matches!(stack.init, InitState::Failed(_)));
        assert!(!stack.hci.host_flow_control);
    }

    #[test]
    fn controller_to_host_flow_control_requires_host_buffer_size_support() {
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig {
            controller_to_host_flow_control: true,
            ..HostConfig::default()
        });
        let mut commands = [0u8; 64];
        commands[10] &= !(1 << 6); // Clear `Host Buffer Size` (bit 86).
        stack.hci.local_supported_commands = Some(commands);

        assert!(!stack.init_stage_applicable(InitStage::SetControllerToHostFlowControl));
    }

    #[test]
    fn flow_control_is_acl_only_when_sco_is_not_routed_over_hci() {
        let config = HostConfig {
            controller_to_host_flow_control: true,
            sco_over_hci: false,
            ..HostConfig::default()
        };
        assert_eq!(flow_control_enable(config), 0x01);
    }

    #[test]
    fn flow_control_includes_synchronous_when_sco_is_routed_over_hci() {
        let config = HostConfig {
            controller_to_host_flow_control: true,
            sco_over_hci: true,
            ..HostConfig::default()
        };
        assert_eq!(flow_control_enable(config), 0x03);
    }

    #[test]
    fn flow_control_is_acl_only_without_controller_sco_support() {
        // `Read Buffer Size` reported zero synchronous packets, so requesting
        // synchronous controller-to-host flow control would contradict the
        // controller's capability report (Vol 4 Part E §7.4.5).
        let mut stack: Host = Host::new(HostConfig {
            controller_to_host_flow_control: true,
            sco_over_hci: true,
            ..HostConfig::default()
        });
        stack.hci.sco_mtu = 0;
        stack.hci.sco_total_packets = 0;
        let command = stack
            .command_for_stage(InitStage::SetControllerToHostFlowControl)
            .expect("the flow-control stage has a command");
        let mut buffer = [0u8; 259];
        let len = command
            .encode(&mut buffer)
            .expect("command buffer too small");
        assert_eq!(len, 4);
        assert_eq!(buffer[3], 0x01);
    }

    #[test]
    fn synchronous_flow_control_is_enabled_whenever_sco_is_routed_over_hci() {
        // `Write Synchronous Flow Control Enable` covers host-to-controller
        // completions and must not be gated on controller-to-host flow control
        // (Vol 4 Part E §4.1.1, §7.3.37).
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig {
            controller_to_host_flow_control: false,
            sco_over_hci: true,
            ..HostConfig::default()
        });
        stack.hci.sco_mtu = 60;
        stack.hci.sco_total_packets = 4;
        assert!(stack.init_stage_applicable(InitStage::WriteSynchronousFlowControlEnable));
    }

    #[test]
    fn synchronous_flow_control_is_skipped_without_controller_sco_support() {
        // A controller that reported zero synchronous buffers does not support
        // SCO or eSCO over HCI (Vol 4 Part E §7.4.5), so the stack must not
        // enable synchronous flow control or SCO routing on it.
        let stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig {
            controller_to_host_flow_control: true,
            sco_over_hci: true,
            ..HostConfig::default()
        });
        assert!(!stack.init_stage_applicable(InitStage::WriteSynchronousFlowControlEnable));
        assert!(!stack.init_stage_applicable(InitStage::WriteScoRouting));
    }

    #[test]
    fn synchronous_flow_control_is_skipped_without_sco_over_hci() {
        let stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig {
            controller_to_host_flow_control: true,
            sco_over_hci: false,
            ..HostConfig::default()
        });
        assert!(!stack.init_stage_applicable(InitStage::WriteSynchronousFlowControlEnable));
    }

    fn host_buffer_size_params<const ACL_MTU: usize, const SCO_MTU: usize>(
        stack: &Host<4, 8, ACL_MTU, 672, 16, SCO_MTU>,
    ) -> [u8; 7] {
        let command = stack
            .command_for_stage(InitStage::HostBufferSize)
            .expect("the host buffer size stage has a command");
        let mut buffer = [0u8; 259];
        let len = command
            .encode(&mut buffer)
            .expect("command buffer too small");
        assert_eq!(len, 10);
        let mut params = [0u8; 7];
        params.copy_from_slice(&buffer[3..len]);
        params
    }

    #[test]
    fn host_buffer_size_is_sent_without_controller_to_host_flow_control() {
        // The host's buffers are bounded even when inbound flow control is off,
        // so the advertisement must not be skipped (CORE-HOST-006).
        let stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig::default());
        assert!(stack.init_stage_applicable(InitStage::HostBufferSize));
    }

    #[test]
    fn host_buffer_size_clamps_to_the_const_capacities() {
        let config = HostConfig {
            controller_to_host_flow_control: true,
            ..HostConfig::default()
        };
        let mut stack: Host<4, 8, 512, 672, 16, 32> = Host::new(config);
        // The controller reports more than the host can receive; the defaults
        // (`host_acl_mtu = 1024`, `host_sco_mtu = 64`) are also too large.
        stack.hci.acl_mtu = 1024;
        stack.hci.sco_mtu = 60;
        stack.hci.host_flow_control = true;
        stack.hci.sco_host_flow_control = true;

        assert_eq!(
            host_buffer_size_params(&stack),
            [0x00, 0x02, 32, 0x08, 0x00, 0x04, 0x00],
            "ACL length is ACL_MTU (512) and SCO length is SCO_MTU (32); total SCO slots = MAX_CONNECTIONS (4)"
        );
    }

    #[test]
    fn host_buffer_size_respects_the_controller_limits() {
        let config = HostConfig {
            controller_to_host_flow_control: true,
            ..HostConfig::default()
        };
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(config);
        stack.hci.acl_mtu = 128;
        stack.hci.sco_mtu = 20;
        stack.hci.host_flow_control = true;
        stack.hci.sco_host_flow_control = true;

        assert_eq!(
            host_buffer_size_params(&stack),
            [0x80, 0x00, 20, 0x08, 0x00, 0x04, 0x00]
        );
    }

    #[test]
    fn host_buffer_size_advertises_total_sco_rx_capacity() {
        // Vol 4 Part E §7.3.39 defines the synchronous packet count as the
        // total across all handles. Each of the `MAX_CONNECTIONS` link slots
        // owns one inbound `ScoLink::rx` buffer, so a four-connection host
        // advertises four.
        let config = HostConfig {
            controller_to_host_flow_control: true,
            sco_over_hci: true,
            ..HostConfig::default()
        };
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(config);
        stack.hci.host_flow_control = true;
        stack.hci.sco_host_flow_control = true;

        let params = host_buffer_size_params(&stack);
        assert_eq!(u16::from_le_bytes([params[5], params[6]]), 4);
    }

    #[test]
    fn host_buffer_size_repairs_zero_lengths_and_counts() {
        let config = HostConfig {
            controller_to_host_flow_control: true,
            host_acl_mtu: 0,
            host_acl_packets: 0,
            host_sco_mtu: 0,
            ..HostConfig::default()
        };
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(config);
        stack.hci.acl_mtu = 1024;
        stack.hci.sco_mtu = 60;
        stack.hci.host_flow_control = true;
        stack.hci.sco_host_flow_control = true;

        // Zero lengths fall back to the host capacities and a zero ACL count is
        // repaired to the spec's minimum of one (Vol 4 Part E §7.3.39). The SCO
        // count is the total inbound slot capacity across the link table.
        assert_eq!(
            host_buffer_size_params(&stack),
            [0x00, 0x04, 60, 0x01, 0x00, 0x04, 0x00]
        );
    }

    #[test]
    fn host_buffer_size_without_flow_control_advertises_unlimited_counts() {
        let config = HostConfig::default();
        let mut stack: Host<4, 8, 512, 672, 16, 32> = Host::new(config);
        stack.hci.acl_mtu = 1024;
        stack.hci.sco_mtu = 60;

        // The lengths stay clamped, but the host cannot return completions,
        // so a finite count would let the controller stall.
        assert_eq!(
            host_buffer_size_params(&stack),
            [0x00, 0x02, 32, 0xFF, 0xFF, 0x00, 0x00]
        );
    }

    #[test]
    fn host_buffer_size_keeps_sco_open_without_flow_control() {
        let config = HostConfig {
            sco_over_hci: true,
            ..HostConfig::default()
        };
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(config);
        stack.hci.acl_mtu = 1024;
        stack.hci.sco_mtu = 60;
        stack.hci.sco_total_packets = 4;

        // Zero synchronous packets would tell the controller the host does not
        // support SCO over HCI and block audio entirely.
        assert_eq!(
            host_buffer_size_params(&stack),
            [0x00, 0x04, 60, 0xFF, 0xFF, 0xFF, 0xFF]
        );
    }

    #[test]
    fn write_synchronous_flow_control_success_is_recorded() {
        let config = HostConfig {
            controller_to_host_flow_control: true,
            sco_over_hci: true,
            ..HostConfig::default()
        };
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(config);
        stack.hci.sco_host_flow_control = true;
        assert!(!stack.sco_host_to_controller_flow_control());

        stack
            .complete_init_stage(
                InitStage::WriteSynchronousFlowControlEnable,
                Status::SUCCESS,
                &[Status::SUCCESS.raw()],
            )
            .unwrap();

        assert!(stack.sco_host_to_controller_flow_control());
    }

    #[test]
    fn rejected_synchronous_flow_control_stays_off() {
        let config = HostConfig {
            controller_to_host_flow_control: true,
            sco_over_hci: true,
            ..HostConfig::default()
        };
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(config);
        stack.hci.sco_host_flow_control = true;

        // The stage is optional, so a rejection continues initialization while
        // leaving host-to-controller synchronous flow control off.
        stack
            .complete_init_stage(
                InitStage::WriteSynchronousFlowControlEnable,
                Status::COMMAND_DISALLOWED,
                &[Status::COMMAND_DISALLOWED.raw()],
            )
            .unwrap();

        assert!(!stack.sco_host_to_controller_flow_control());
        assert!(stack.sco_controller_to_host_flow_control());
    }

    fn init_stage_stack(lmp_version: u8, local_features: [u8; 8]) -> Host<4, 8, 1024, 672, 16, 64> {
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig::default());
        stack.hci.local_version = Some(LocalVersion {
            hci_version: 0x0b,
            hci_revision: 0,
            lmp_version,
            manufacturer: 0,
            lmp_subversion: 0,
        });
        stack.hci.local_feature_pages[0] = Some(local_features);
        stack
    }

    #[test]
    fn simple_pairing_mode_requires_the_controller_feature_bit() {
        // LMP 5.2 with page 0 bit 51 clear: a higher version does not imply SSP
        // (Vol 2 Part C §3.3).
        let mut features = [0xffu8; 8];
        features[6] &= !0x08;
        let stack = init_stage_stack(0x0b, features);
        assert!(!stack.init_stage_applicable(InitStage::WriteSimplePairingMode));
    }

    #[test]
    fn simple_pairing_mode_does_not_depend_on_the_lmp_version() {
        // Page 0 bit 51 is authoritative even when the version looks too old.
        let mut features = [0u8; 8];
        features[6] |= 0x08;
        let stack = init_stage_stack(0x03, features);
        assert!(stack.init_stage_applicable(InitStage::WriteSimplePairingMode));
    }

    #[test]
    fn read_buffer_size_rejects_zero_mandatory_values() {
        for (acl_mtu, sco_mtu, acl_packets, sco_packets) in
            [(0u16, 60u8, 8u16, 4u16), (1024, 60, 0, 4), (1024, 0, 8, 4)]
        {
            let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig::default());
            let mut params = [Status::SUCCESS.raw(); 8];
            params[1..3].copy_from_slice(&acl_mtu.to_le_bytes());
            params[3] = sco_mtu;
            params[4..6].copy_from_slice(&acl_packets.to_le_bytes());
            params[6..8].copy_from_slice(&sco_packets.to_le_bytes());

            stack
                .complete_init_stage(InitStage::ReadBufferSize, Status::SUCCESS, &params)
                .unwrap();

            assert!(matches!(
                stack.init,
                InitState::Failed(InitStage::ReadBufferSize)
            ));
            assert_eq!(
                stack.poll_event(),
                Some(Event::InitFailed {
                    stage: InitStage::ReadBufferSize,
                    status: Status::HOST_PROTOCOL_ERROR,
                })
            );
        }
    }

    #[test]
    fn read_buffer_size_accepts_zero_sco_support() {
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig::default());
        let mut params = [Status::SUCCESS.raw(); 8];
        params[1..3].copy_from_slice(&1024u16.to_le_bytes());
        params[3] = 0;
        params[4..6].copy_from_slice(&8u16.to_le_bytes());
        params[6..8].copy_from_slice(&0u16.to_le_bytes());

        stack
            .complete_init_stage(InitStage::ReadBufferSize, Status::SUCCESS, &params)
            .unwrap();

        assert!(!matches!(stack.init, InitState::Failed(_)));
        assert_eq!(stack.hci.acl_mtu, 1024);
        assert_eq!(stack.controller_sco_mtu(), 0);
        assert_eq!(stack.controller_sco_packets(), 0);
        assert!(!stack.controller_supports_sco_over_hci());
        assert_eq!(stack.max_sco_packet(), 0);
    }

    #[test]
    fn read_buffer_size_ignores_sco_length_when_packet_count_is_zero() {
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig::default());
        let mut params = [Status::SUCCESS.raw(); 8];
        params[1..3].copy_from_slice(&1024u16.to_le_bytes());
        params[3] = 60;
        params[4..6].copy_from_slice(&8u16.to_le_bytes());
        params[6..8].copy_from_slice(&0u16.to_le_bytes());

        stack
            .complete_init_stage(InitStage::ReadBufferSize, Status::SUCCESS, &params)
            .unwrap();

        // Vol 4 Part E §7.4.5: zero synchronous packets means the controller
        // does not support SCO/eSCO over HCI and the length shall be ignored.
        assert!(!matches!(stack.init, InitState::Failed(_)));
        assert_eq!(stack.controller_sco_mtu(), 0);
        assert_eq!(stack.controller_sco_packets(), 0);
        assert!(!stack.controller_supports_sco_over_hci());
    }

    #[test]
    fn secure_connections_falls_back_to_the_lmp_version_without_page_2() {
        let stack = init_stage_stack(0x07, [0; 8]);
        assert!(stack.init_stage_applicable(InitStage::WriteSecureConnectionsHostSupport));

        let stack = init_stage_stack(0x06, [0; 8]);
        assert!(!stack.init_stage_applicable(InitStage::WriteSecureConnectionsHostSupport));
    }

    #[test]
    fn secure_connections_uses_local_feature_bit_136_when_page_2_was_read() {
        // Bit 136 is page 2 byte 1 bit 0. With page 2 cached, the feature bit
        // overrides the LMP version proxy in both directions.
        let mut stack = init_stage_stack(0x06, [0; 8]);
        let mut page2 = [0u8; 8];
        page2[1] = 0x01;
        stack.hci.local_feature_pages[2] = Some(page2);
        assert!(stack.local_feature(136));
        assert!(stack.init_stage_applicable(InitStage::WriteSecureConnectionsHostSupport));

        let mut stack = init_stage_stack(0x0b, [0; 8]);
        stack.hci.local_feature_pages[2] = Some([0; 8]);
        assert!(!stack.local_feature(136));
        assert!(!stack.init_stage_applicable(InitStage::WriteSecureConnectionsHostSupport));
    }

    #[test]
    fn read_local_extended_features_caches_page_2() {
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig::default());
        let mut params = [0u8; 12];
        params[0] = Status::SUCCESS.raw();
        params[1] = 2;
        params[2] = 2;
        params[4] = 0x01; // bit 136
        stack
            .complete_init_stage(
                InitStage::ReadLocalExtendedFeatures,
                Status::SUCCESS,
                &params,
            )
            .unwrap();

        assert_eq!(
            stack.local_feature_page(2),
            Some([0, 0x01, 0, 0, 0, 0, 0, 0])
        );
        assert!(stack.local_feature(136));
        assert!(!stack.local_feature(135));
    }

    #[test]
    fn read_local_extended_features_tolerates_a_mismatched_page() {
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig::default());
        let mut params = [0u8; 12];
        params[1] = 1;
        params[2] = 2;
        stack
            .complete_init_stage(
                InitStage::ReadLocalExtendedFeatures,
                Status::SUCCESS,
                &params,
            )
            .unwrap();
        assert!(!matches!(stack.init, InitState::Failed(_)));
        assert_eq!(stack.local_feature_page(2), None);
        assert!(matches!(
            stack.init,
            InitState::Running(InitStage::SetEventMask)
        ));
    }

    #[test]
    fn read_local_supported_commands_caches_the_mask() {
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig::default());
        let mut params = [0u8; 65];
        params[0] = Status::SUCCESS.raw();
        params[1 + 22] = 1 << 2; // Set Event Mask Page 2 (bit 178)
        stack
            .complete_init_stage(
                InitStage::ReadLocalSupportedCommands,
                Status::SUCCESS,
                &params,
            )
            .unwrap();

        assert_eq!(stack.local_supported_commands().unwrap()[22], 1 << 2);
        assert!(stack.stage_command_supported(InitStage::SetEventMaskPage2));
        assert!(!stack.stage_command_supported(InitStage::HostBufferSize));
        assert!(stack.stage_command_supported(InitStage::WriteLocalName));
    }

    #[test]
    fn unsupported_optional_stages_are_skipped() {
        let mut stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig::default());
        let mut commands = [0u8; 64];
        // Advertise only Set Event Mask (bit 46); no optional stage is set.
        commands[5] = 1 << 6;
        stack.hci.local_supported_commands = Some(commands);
        assert!(stack.stage_command_supported(InitStage::SetEventMask));
        assert!(!stack.stage_command_supported(InitStage::SetEventMaskPage2));
        assert!(!stack.stage_command_supported(InitStage::HostBufferSize));
        assert!(stack.stage_command_supported(InitStage::WriteScoRouting));
    }

    #[test]
    fn supported_commands_fallback_keeps_optional_stages_enabled() {
        let stack: Host<4, 8, 1024, 672, 16, 64> = Host::new(HostConfig::default());
        assert!(stack.hci.local_supported_commands.is_none());
        assert!(stack.stage_command_supported(InitStage::SetEventMaskPage2));
        assert!(stack.stage_command_supported(InitStage::HostBufferSize));
    }
}
