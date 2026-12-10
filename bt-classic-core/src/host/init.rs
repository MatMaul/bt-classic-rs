use super::*;
use crate::{debug, error, info, warn};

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
    /// [`Event::Ready`] is returned from [`Self::poll_event`]. A failed attempt
    /// or a runtime transport fault is recovered with [`Self::retry_init`], not
    /// by calling this method again.
    pub fn init(&mut self, now: Instant) {
        self.now = now;
        if matches!(self.init, InitState::Idle) {
            info!("hci", "initialization started", text("controller reset"));
            self.start_init_stage(InitStage::Reset);
        }
    }

    /// Restarts the HCI initialization sequence after a failed attempt or a
    /// transport fault.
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
    /// state the failed attempt or fault left behind. The cached command credit
    /// is discarded and replaced by the one-credit bootstrap the reset needs;
    /// the reset response then reports the controller's real credit again.
    ///
    /// Returns whether initialization was restarted. `false` means the stack is
    /// neither failed nor faulted, so a caller that only wants to recover can use
    /// the return value as a retry gate without tracking the state itself.
    #[must_use]
    pub fn retry_init(&mut self, now: Instant) -> bool {
        if !matches!(self.init, InitState::Failed(_) | InitState::Faulted) {
            return false;
        }

        self.now = now;

        // Drop what the failed attempt or fault left behind: the command whose
        // reply will never arrive, and anything queued behind it.
        self.in_flight = None;
        self.commands.clear();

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

    fn init_stage_applicable(&self, stage: InitStage) -> bool {
        let lmp_version = self
            .hci
            .local_version
            .map(|version| version.lmp_version)
            .unwrap_or(0);

        match stage {
            InitStage::WriteSimplePairingMode => {
                self.config.security.simple_pairing && lmp_version >= 0x04
            }
            InitStage::WriteSecureConnectionsHostSupport => {
                self.config.security.secure_connections && lmp_version >= 0x07
            }
            InitStage::WriteAuthenticationEnable => self.config.security.authentication,
            InitStage::WriteExtendedInquiryResponse => self.config.eir.is_some(),
            InitStage::WriteInquiryMode => self.config.inquiry_mode.is_some(),
            InitStage::SetControllerToHostFlowControl | InitStage::HostBufferSize => {
                self.config.controller_to_host_flow_control
            }
            InitStage::WriteSynchronousFlowControlEnable => {
                // Only enable the controller's synchronous completion reporting
                // when the combined flow-control command actually enabled
                // synchronous flow control. Falling back to ACL-only leaves it
                // off.
                self.hci.sco_host_flow_control
            }
            InitStage::WriteScoRouting => {
                if !self.config.sco_over_hci {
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
            InitStage::SetEventMask => Command::SetEventMask(EVENT_MASK_DEFAULT),
            InitStage::SetEventMaskPage2 => Command::SetEventMaskPage2(EVENT_MASK_PAGE_2_DEFAULT),
            InitStage::WriteLocalName => Command::WriteLocalName(self.config.local_name.clone()),
            InitStage::WriteClassOfDevice => {
                Command::WriteClassOfDevice(self.config.class_of_device)
            }
            InitStage::WriteExtendedInquiryResponse => {
                let eir = self.config.eir?;
                let mut data = [0u8; MAX_EIR_LEN];
                let bytes = eir.as_bytes();
                data[..bytes.len()].copy_from_slice(bytes);
                Command::WriteExtendedInquiryResponse {
                    fec_required: eir.fec_required(),
                    data,
                }
            }
            InitStage::WriteInquiryMode => Command::WriteInquiryMode(
                self.config
                    .inquiry_mode
                    .unwrap_or(InquiryMode::RssiAndExtended),
            ),
            InitStage::WriteScanEnable => Command::WriteScanEnable(self.config.scan_enable),
            InitStage::WritePageTimeout => Command::WritePageTimeout(self.config.page_timeout),
            InitStage::WriteConnectionAcceptTimeout => {
                Command::WriteConnectionAcceptTimeout(self.config.connection_accept_timeout)
            }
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
                let enable = if self.config.sco_over_hci && !self.hci.sco_flow_control_fallback {
                    0x03
                } else {
                    0x01
                };
                Command::SetControllerToHostFlowControl(enable)
            }
            InitStage::HostBufferSize => {
                // Advertise host buffers no longer than the controller's own
                // data packet lengths. Some controllers reject a
                // `Host Buffer Size` that exceeds the values they reported in
                // `Read Buffer Size`; the static capacities are the fallback
                // when the controller reported nothing.
                let acl_limit = if self.hci.acl_mtu == 0 {
                    ACL_MTU.min(usize::from(u16::MAX)) as u16
                } else {
                    self.hci.acl_mtu
                };
                let sco_limit = if self.hci.sco_mtu == 0 {
                    SCO_MTU.min(usize::from(u8::MAX)) as u8
                } else {
                    self.hci.sco_mtu
                };
                // Vol 4 Part E §7.3.39: a host that does not support SCO/eSCO
                // over HCI advertises zero synchronous buffers, and the
                // controller then ignores the synchronous length. Keep the
                // length clamped so the command stays valid either way.
                let sco_packets = if self.hci.sco_host_flow_control {
                    self.config.host_sco_packets
                } else {
                    0
                };
                Command::HostBufferSize {
                    acl_mtu: self.config.host_acl_mtu.min(acl_limit),
                    sco_mtu: self.config.host_sco_mtu.min(sco_limit),
                    acl_packets: self.config.host_acl_packets,
                    sco_packets,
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

        if self.retry_acl_only_flow_control(stage, status) {
            return Ok(());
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
        Ok(())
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
            || !self.config.sco_over_hci
            || self.hci.sco_flow_control_fallback
        {
            return false;
        }

        // Without a logging backend the macro expands to nothing.
        let _ = status;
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
                self.hci.acl_mtu = u16::from_le_bytes([bytes[0], bytes[1]]);
                self.hci.sco_mtu = bytes[2];
                self.hci.acl_total_packets = u16::from_le_bytes([bytes[3], bytes[4]]);
                self.hci.sco_total_packets = u16::from_le_bytes([bytes[5], bytes[6]]);
                // Host-to-controller ACL credits are active as soon as the
                // controller's buffer count is known.
                self.hci.acl_flow_control = true;
            }
            InitStage::ReadLocalSupportedFeatures => {
                let bytes = payload.get(..8).ok_or(Error::Malformed)?;
                self.hci.local_features.copy_from_slice(bytes);
            }
            InitStage::SetControllerToHostFlowControl => {
                // This command enables flow control from the controller to the
                // host. Host-to-controller ACL credits from `Read Buffer Size`
                // are independent and are always enforced.
                self.hci.host_flow_control = true;
                // Only the combined value enables synchronous completions; an
                // ACL-only fallback leaves them off.
                self.hci.sco_host_flow_control =
                    self.config.sco_over_hci && !self.hci.sco_flow_control_fallback;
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
        // Without a logging backend the macro expands to nothing.
        let _ = opcode;
        error!(
            "hci",
            "transport fault; controller must be reset",
            u16("opcode", opcode)
        );
        self.init = InitState::Faulted;
        // Queued commands belong to the old controller session. The reset
        // path replaces them rather than retrying completions that may have
        // been lost with the credit.
        self.commands.clear();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InitState {
    Idle,
    Running(InitStage),
    Complete,
    Failed(InitStage),
    /// A command timed out after initialization. The controller may still be
    /// running, but the host has no command credit to prove it, so no command
    /// is emitted until [`super::Host::retry_init`] resets it.
    Faulted,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow_control_enable(config: HostConfig) -> u8 {
        let stack: Host = Host::new(config);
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
}
