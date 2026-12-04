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
> Stack<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, ACL_MTU, L2CAP_MTU, MAX_EVENTS, SCO_MTU, MAX_DEVICES>
{
    /// Starts the HCI initialization sequence.
    ///
    /// Repeated calls are ignored. The controller is ready when
    /// [`Event::Ready`] is returned from [`Self::poll_event`].
    pub fn init(&mut self, now: Instant) {
        self.now = now;
        if matches!(self.init, InitState::Idle) {
            info!("hci", "initialization started", text("controller reset"));
            self.start_init_stage(InitStage::Reset);
        }
    }

    /// Restarts the HCI initialization sequence after a failed attempt.
    ///
    /// [`Self::init`] ignores repeated calls, so a failed attempt otherwise
    /// leaves the controller uninitialized for the lifetime of the stack, with
    /// a power cycle as the only way out. The sequence is synchronous and
    /// starts with `HCI_Reset`, so running it again is the controller's own
    /// recovery path: the reset discards whatever state the failed attempt left
    /// behind.
    ///
    /// Returns whether initialization was restarted. `false` means the stack is
    /// not in the failed state, so a caller that only wants to recover can use
    /// the return value as a retry gate without tracking the state itself.
    #[must_use]
    pub fn retry_init(&mut self, now: Instant) -> bool {
        if !matches!(self.init, InitState::Failed(_)) {
            return false;
        }

        self.now = now;

        // Drop what the failed attempt left behind: the command whose reply
        // will never arrive, and anything queued behind it.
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
                self.config.sco_over_hci && self.config.controller_to_host_flow_control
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
                // control. Without the synchronous bit the controller does not
                // report `NumberOfCompletedPackets` for SCO/eSCO packets, so
                // the host's SCO credits never return and audio stalls after a
                // few packets. A controller may reject the combined value with
                // `Command Disallowed`; the stage is optional, and the
                // advertised buffer counts then stop acting as credit limits
                // for both ACL and synchronous traffic.
                Command::SetControllerToHostFlowControl(0x03)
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
                Command::HostBufferSize {
                    acl_mtu: self.config.host_acl_mtu.min(acl_limit),
                    sco_mtu: self.config.host_sco_mtu.min(sco_limit),
                    acl_packets: self.config.host_acl_packets,
                    sco_packets: self.config.host_sco_packets,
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
        } else if Self::tolerate_init_error(stage, status) {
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
            }
            InitStage::ReadLocalSupportedFeatures => {
                let bytes = payload.get(..8).ok_or(Error::Malformed)?;
                self.hci.local_features.copy_from_slice(bytes);
            }
            InitStage::SetControllerToHostFlowControl => {
                // The controller now reports `NumberOfCompletedPackets` for
                // outbound ACL traffic, and expects `Host Number Of Completed
                // Packets` for the inbound direction. Both flags are set by
                // this stage; without the second command the controller stalls
                // inbound data after the advertised host buffer count.
                self.hci.acl_flow_control = true;
                self.hci.host_flow_control = true;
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InitState {
    Idle,
    Running(InitStage),
    Complete,
    Failed(InitStage),
}
