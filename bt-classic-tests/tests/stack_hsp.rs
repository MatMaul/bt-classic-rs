//! Two-stack HSP tests: SDP discovery, RFCOMM AT exchange, volume control,
//! ring/answer, SCO audio, security gating, and teardown.

mod support;

use std::collections::VecDeque;

use bt_classic_core::{
    AttributeList, BdAddr, ChannelDirection, ChannelId, ConnHandle, DefaultStack, Duration,
    Event as CoreEvent, Instant, PsmPolicy, ScoLinkType, ScoParams, SdpConfig,
    SecurityRequirements, SecurityState, ServiceRecord, StackConfig, Status, VoiceSetting,
    hci::codes::op, sdp::well_known,
};
use bt_classic_hfp::{
    DefaultHspHeadset, HspAudioGateway, HspHeadset,
    hsp::{HspAction, HspConfig, HspEvent, HspFacade, HspInput},
};
use bt_classic_rfcomm::sdp::server_channel_from_record;
use support::fake_controller::FakeController;
use support::stack::{PEER_A, PEER_B, Pair, initialized_with};

const RFCOMM_PSM: u16 = 0x0003;
const SERVER_CHANNEL: u8 = 3;

static AG_RECORDS: [ServiceRecord; 1] = *bt_classic_hfp::hsp_audio_gateway_record!(SERVER_CHANNEL);
static AG_DATABASE: &[ServiceRecord] = &AG_RECORDS;

#[derive(Clone, Debug)]
enum Forwarded {
    Connected {
        handle: ConnHandle,
        addr: BdAddr,
    },
    Request {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    },
    Opened {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    },
    Data {
        handle: ConnHandle,
        cid: ChannelId,
        data: Vec<u8>,
    },
    Closed {
        handle: ConnHandle,
        cid: ChannelId,
        reason: Status,
    },
    TxReady {
        cid: ChannelId,
    },
    SecurityRequired {
        handle: ConnHandle,
        requirements: SecurityRequirements,
    },
    Disconnected {
        handle: ConnHandle,
        reason: Status,
    },
    SdpRecord {
        handle: ConnHandle,
        record_handle: u32,
        attributes: Vec<u8>,
    },
    SdpComplete {
        handle: ConnHandle,
        total_records: u16,
    },
    SdpMore {
        handle: ConnHandle,
    },
    SdpError {
        handle: ConnHandle,
        error: bt_classic_core::SdpError,
    },
    ScoRequest {
        addr: BdAddr,
        link_type: ScoLinkType,
    },
    ScoConnected {
        handle: ConnHandle,
        acl_handle: ConnHandle,
        addr: BdAddr,
        link_type: ScoLinkType,
    },
    ScoFailed {
        addr: BdAddr,
        status: Status,
    },
    ScoDisconnected {
        handle: ConnHandle,
        reason: Status,
    },
    ScoData {
        handle: ConnHandle,
        packet_status: u8,
        data: Vec<u8>,
    },
    ScoTxReady {
        handle: ConnHandle,
    },
}

impl Forwarded {
    fn as_input(&self) -> HspInput<'_> {
        match self {
            Self::Connected { handle, addr } => HspInput::Connected {
                handle: *handle,
                addr: *addr,
            },
            Self::Request { handle, cid, psm } => HspInput::L2capChannelRequest {
                handle: *handle,
                cid: *cid,
                psm: *psm,
            },
            Self::Opened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => HspInput::L2capChannelOpened {
                handle: *handle,
                cid: *cid,
                psm: *psm,
                mtu: *mtu,
                direction: *direction,
            },
            Self::Data { handle, cid, data } => HspInput::L2capData {
                handle: *handle,
                cid: *cid,
                data,
            },
            Self::Closed {
                handle,
                cid,
                reason,
            } => HspInput::L2capChannelClosed {
                handle: *handle,
                cid: *cid,
                reason: *reason,
            },
            Self::TxReady { cid } => HspInput::L2capTxReady { cid: *cid },
            Self::SecurityRequired {
                handle,
                requirements,
            } => HspInput::SecurityRequired {
                handle: *handle,
                requirements: *requirements,
            },
            Self::Disconnected { handle, reason } => HspInput::Disconnected {
                handle: *handle,
                reason: *reason,
            },
            Self::SdpRecord {
                handle,
                record_handle,
                attributes,
            } => HspInput::SdpServiceRecord {
                handle: *handle,
                record_handle: *record_handle,
                attributes: AttributeList::new(attributes),
            },
            Self::SdpComplete {
                handle,
                total_records,
            } => HspInput::SdpComplete {
                handle: *handle,
                total_records: *total_records,
            },
            Self::SdpMore { handle } => HspInput::SdpMore { handle: *handle },
            Self::SdpError { handle, error } => HspInput::SdpError {
                handle: *handle,
                error: *error,
            },
            Self::ScoRequest { addr, link_type } => HspInput::ScoConnectionRequest {
                addr: *addr,
                link_type: *link_type,
            },
            Self::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            } => HspInput::ScoConnected {
                handle: *handle,
                acl_handle: *acl_handle,
                addr: *addr,
                link_type: *link_type,
            },
            Self::ScoFailed { addr, status } => HspInput::ScoConnectionFailed {
                addr: *addr,
                status: *status,
            },
            Self::ScoDisconnected { handle, reason } => HspInput::ScoDisconnected {
                handle: *handle,
                reason: *reason,
            },
            Self::ScoData {
                handle,
                packet_status,
                data,
            } => HspInput::ScoData {
                handle: *handle,
                packet_status: *packet_status,
                data,
            },
            Self::ScoTxReady { handle } => HspInput::ScoTxReady { handle: *handle },
        }
    }
}

fn drain_core(stack: &mut DefaultStack) -> Vec<Forwarded> {
    let mut forwarded = Vec::new();
    while let Some(event) = stack.poll_event() {
        match event {
            CoreEvent::Connected { handle, addr, .. } => {
                forwarded.push(Forwarded::Connected { handle, addr })
            }
            CoreEvent::L2capChannelRequest { handle, cid, psm } => {
                forwarded.push(Forwarded::Request { handle, cid, psm })
            }
            CoreEvent::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => forwarded.push(Forwarded::Opened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            }),
            CoreEvent::L2capData { handle, cid, data } => forwarded.push(Forwarded::Data {
                handle,
                cid,
                data: data.to_vec(),
            }),
            CoreEvent::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => forwarded.push(Forwarded::Closed {
                handle,
                cid,
                reason,
            }),
            CoreEvent::L2capTxReady { cid } => forwarded.push(Forwarded::TxReady { cid }),
            CoreEvent::SecurityRequired {
                handle,
                requirements,
                ..
            } => forwarded.push(Forwarded::SecurityRequired {
                handle,
                requirements,
            }),
            CoreEvent::Disconnected { handle, reason, .. } => {
                forwarded.push(Forwarded::Disconnected { handle, reason })
            }
            CoreEvent::SdpServiceRecord {
                handle,
                record_handle,
                attributes,
            } => forwarded.push(Forwarded::SdpRecord {
                handle,
                record_handle,
                attributes: attributes.as_bytes().to_vec(),
            }),
            CoreEvent::SdpComplete {
                handle,
                total_records,
            } => forwarded.push(Forwarded::SdpComplete {
                handle,
                total_records,
            }),
            CoreEvent::SdpMore { handle } => forwarded.push(Forwarded::SdpMore { handle }),
            CoreEvent::SdpError { handle, error } => {
                forwarded.push(Forwarded::SdpError { handle, error })
            }
            CoreEvent::ScoConnectionRequest { addr, link_type } => {
                forwarded.push(Forwarded::ScoRequest { addr, link_type })
            }
            CoreEvent::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            } => forwarded.push(Forwarded::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            }),
            CoreEvent::ScoConnectionFailed { addr, status } => {
                forwarded.push(Forwarded::ScoFailed { addr, status })
            }
            CoreEvent::ScoDisconnected { handle, reason } => {
                forwarded.push(Forwarded::ScoDisconnected { handle, reason })
            }
            CoreEvent::ScoData {
                handle,
                packet_status,
                data,
            } => forwarded.push(Forwarded::ScoData {
                handle,
                packet_status,
                data: data.to_vec(),
            }),
            CoreEvent::ScoTxReady { handle } => forwarded.push(Forwarded::ScoTxReady { handle }),
            _ => {}
        }
    }
    forwarded
}

struct Harness {
    pair: Pair,
    agent: HspAudioGateway,
    headset: HspHeadset,
    agent_events: Vec<HspEvent>,
    headset_events: Vec<HspEvent>,
    retry_a: VecDeque<(ChannelId, Vec<u8>)>,
    retry_b: VecDeque<(ChannelId, Vec<u8>)>,
    retry_connect_a: VecDeque<(ConnHandle, u16, bt_classic_core::L2capChannelParams)>,
    retry_connect_b: VecDeque<(ConnHandle, u16, bt_classic_core::L2capChannelParams)>,
    audio_in_flight: VecDeque<Vec<u8>>,
    sco_handle: ConnHandle,
    headset_audio: bool,
}

impl Harness {
    fn new() -> Self {
        Self::with_configs(
            HspConfig::audio_gateway(SERVER_CHANNEL),
            HspConfig::headset(),
        )
    }

    fn with_configs(agent_config: HspConfig, headset_config: HspConfig) -> Self {
        let mut agent_stack = StackConfig::default();
        agent_stack.sdp.server = Some(AG_DATABASE);

        let mut pair = Pair::with_configs(1024, agent_stack, StackConfig::default());
        pair.a
            .register_psm(RFCOMM_PSM, PsmPolicy::manual(672))
            .unwrap();
        pair.b
            .register_psm(RFCOMM_PSM, PsmPolicy::manual(672))
            .unwrap();

        let handle = pair.handle;
        let now = pair.now;
        let mut agent = HspAudioGateway::new(agent_config).unwrap();
        let mut headset = HspHeadset::new(headset_config).unwrap();

        agent
            .handle_core_event(
                now,
                HspInput::Connected {
                    handle,
                    addr: PEER_A,
                },
            )
            .unwrap();
        headset
            .handle_core_event(
                now,
                HspInput::Connected {
                    handle,
                    addr: PEER_B,
                },
            )
            .unwrap();
        agent.listen(now).unwrap();
        headset.connect(now, PEER_B).unwrap();

        let mut harness = Self {
            pair,
            agent,
            headset,
            agent_events: Vec::new(),
            headset_events: Vec::new(),
            retry_a: VecDeque::new(),
            retry_b: VecDeque::new(),
            retry_connect_a: VecDeque::new(),
            retry_connect_b: VecDeque::new(),
            audio_in_flight: VecDeque::new(),
            sco_handle: ConnHandle::new(2).unwrap(),
            headset_audio: false,
        };
        harness.drain_initial_events();
        harness
    }

    fn drain_initial_events(&mut self) {
        while self.agent.poll_event().is_some() {}
        while self.headset.poll_event().is_some() {}
    }

    fn forward(&mut self) {
        let now = self.pair.now;
        for event in drain_core(&mut self.pair.a) {
            let input = event.as_input();
            if self.agent.handle_core_event(now, input).is_err() {
                // Errors are reported through the event queue.
            }
        }
        for event in drain_core(&mut self.pair.b) {
            let input = event.as_input();
            if self.headset.handle_core_event(now, input).is_err() {}
        }

        // The simulated link does not carry SCO packets between the two
        // stacks, so mirror the audio link state on the headset side.
        if self.agent.is_audio_active() && !self.headset_audio {
            self.headset_audio = true;
            self.headset
                .handle_core_event(
                    now,
                    HspInput::ScoConnected {
                        handle: self.sco_handle,
                        acl_handle: self.pair.handle,
                        addr: PEER_B,
                        link_type: ScoLinkType::Sco,
                    },
                )
                .unwrap();
        } else if !self.agent.is_audio_active() && self.headset_audio {
            self.headset_audio = false;
            self.headset
                .handle_core_event(
                    now,
                    HspInput::ScoDisconnected {
                        handle: self.sco_handle,
                        reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                    },
                )
                .unwrap();
        }
    }

    fn apply_actions(&mut self) {
        let now = self.pair.now;

        self.retry_connect_a.retain(|(handle, psm, params)| {
            matches!(
                self.pair
                    .a
                    .l2cap_connect_with_params(now, *handle, *psm, *params),
                Err(bt_classic_core::Error::WouldBlock)
            )
        });
        self.retry_connect_b.retain(|(handle, psm, params)| {
            matches!(
                self.pair
                    .b
                    .l2cap_connect_with_params(now, *handle, *psm, *params),
                Err(bt_classic_core::Error::WouldBlock)
            )
        });

        self.retry_a.retain(|(cid, data)| {
            self.pair.a.l2cap_send(*cid, data) == Err(bt_classic_core::Error::WouldBlock)
        });
        self.retry_b.retain(|(cid, data)| {
            self.pair.b.l2cap_send(*cid, data) == Err(bt_classic_core::Error::WouldBlock)
        });

        while let Some(action) = self.agent.poll_action() {
            apply_agent_action(
                action,
                &mut self.pair.a,
                &mut self.retry_a,
                &mut self.retry_connect_a,
                &mut self.audio_in_flight,
                now,
            );
        }
        while let Some(action) = self.headset.poll_action() {
            apply_headset_action(
                action,
                &mut self.pair.b,
                &mut self.retry_b,
                &mut self.retry_connect_b,
                &mut self.audio_in_flight,
                now,
            );
        }

        while let Some(data) = self.audio_in_flight.pop_front() {
            self.headset
                .handle_core_event(
                    now,
                    HspInput::ScoData {
                        handle: self.sco_handle,
                        packet_status: 0,
                        data: &data,
                    },
                )
                .unwrap();
        }
    }

    fn service_hci(&mut self) {
        self.service_hci_side(true);
        self.service_hci_side(false);
    }

    fn service_hci_side(&mut self, agent_side: bool) {
        let now = self.pair.now;
        let (stack, controller, peer) = if agent_side {
            (&mut self.pair.a, &mut self.pair.ca, PEER_A)
        } else {
            (&mut self.pair.b, &mut self.pair.cb, PEER_B)
        };
        for command in controller.poll_commands(stack) {
            match command.opcode {
                op::SETUP_SYNCHRONOUS_CONNECTION => {
                    // The controller performs CVSD; the host supplies 8-bit
                    // linear PCM. Verify the facade selected the CVSD voice
                    // setting and HV3 packet type rather than transparent eSCO.
                    assert_eq!(command.packet[2], 17);
                    assert_eq!(
                        u16::from_le_bytes([command.packet[15], command.packet[16]]),
                        VoiceSetting::CVSD.raw(),
                    );
                    assert_eq!(&command.packet[5..9], &8_000u32.to_le_bytes());
                    assert_eq!(&command.packet[9..13], &8_000u32.to_le_bytes());
                    assert_eq!(
                        u16::from_le_bytes([command.packet[18], command.packet[19]]),
                        ScoParams::SCO_PACKET_HV3,
                    );
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                    controller.synchronous_connection_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        self.sco_handle,
                        peer,
                        ScoLinkType::Sco.to_hci(),
                        0x0c,
                        0x04,
                        60,
                        60,
                        0x02,
                    );
                }
                op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION => {
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                    controller.synchronous_connection_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        self.sco_handle,
                        peer,
                        ScoLinkType::Sco.to_hci(),
                        0x0c,
                        0x04,
                        60,
                        60,
                        0x02,
                    );
                }
                op::DISCONNECT => {
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                    controller.disconnection_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        self.sco_handle,
                        Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                    );
                }
                other => panic!("unexpected HCI command 0x{other:04x}"),
            }
        }
    }

    fn collect_events(&mut self) {
        while let Some(event) = self.agent.poll_event() {
            self.agent_events.push(event);
        }
        while let Some(event) = self.headset.poll_event() {
            self.headset_events.push(event);
        }
    }

    fn drive(&mut self) {
        let mut idle = 0;
        for _ in 0..512 {
            let before_a = self.agent_events.len();
            let before_b = self.headset_events.len();
            self.forward();
            self.apply_actions();
            self.service_hci();
            self.pair.pump();
            self.forward();
            let now = self.pair.now;
            self.agent.handle_timeout(now);
            self.headset.handle_timeout(now);
            self.collect_events();

            let progressed = self.agent_events.len() != before_a
                || self.headset_events.len() != before_b
                || !self.retry_a.is_empty()
                || !self.retry_b.is_empty()
                || !self.retry_connect_a.is_empty()
                || !self.retry_connect_b.is_empty()
                || !self.audio_in_flight.is_empty();
            if progressed {
                idle = 0;
            } else {
                idle += 1;
                if idle >= 3 {
                    return;
                }
            }
        }
        panic!("HSP simulation did not settle");
    }

    fn advance(&mut self, duration: Duration) {
        self.pair.now = self.pair.now.wrapping_add(duration);
    }

    fn wait_for_slc(&mut self) {
        for _ in 0..64 {
            self.drive();
            if self.agent.is_connected() && self.headset.is_connected() {
                return;
            }
            self.advance(Duration::from_millis(5));
        }
        panic!(
            "HSP service connection did not open: agent {:?} headset {:?} events {:?} {:?}",
            self.agent.state(),
            self.headset.state(),
            self.agent_events,
            self.headset_events
        );
    }

    fn wait_for_audio(&mut self) {
        for _ in 0..64 {
            self.drive();
            if self.agent.is_audio_active() && self.headset.is_audio_active() {
                return;
            }
            self.advance(Duration::from_millis(5));
        }
        panic!(
            "HSP audio did not start: agent {:?} headset {:?} events {:?} {:?}",
            self.agent.state(),
            self.headset.state(),
            self.agent_events,
            self.headset_events
        );
    }
}

fn apply_agent_action(
    action: HspAction<'_>,
    stack: &mut DefaultStack,
    retry: &mut VecDeque<(ChannelId, Vec<u8>)>,
    retry_connect: &mut VecDeque<(ConnHandle, u16, bt_classic_core::L2capChannelParams)>,
    audio: &mut VecDeque<Vec<u8>>,
    now: Instant,
) {
    match action {
        HspAction::Rfcomm(action) => apply_rfcomm(stack, action, now, retry, retry_connect),
        HspAction::SdpConnect { handle } => {
            let _ = stack.sdp_connect(now, handle);
        }
        HspAction::SdpSearch {
            handle,
            pattern,
            attributes,
            max_bytes,
        } => {
            let _ = stack.sdp_search_attributes(handle, pattern, attributes, max_bytes);
        }
        HspAction::SdpContinue { handle } => {
            let _ = stack.sdp_continue(handle);
        }
        HspAction::SdpDisconnect { handle } => {
            let _ = stack.sdp_disconnect(handle);
        }
        HspAction::SetupSco { handle, params } => {
            let _ = stack.setup_sco(now, handle, params);
        }
        HspAction::AcceptSco { handle, params } => {
            let _ = stack.accept_sco(now, handle, params);
        }
        HspAction::RejectSco { handle, reason } => {
            let _ = stack.reject_sco(handle, reason);
        }
        HspAction::SendSco { handle, data } => {
            if stack.sco_send(handle, data).is_ok() {
                audio.push_back(data.to_vec());
            }
        }
        HspAction::DisconnectSco { handle } => {
            let _ = stack.disconnect_sco(handle);
        }
    }
}

fn apply_headset_action(
    action: HspAction<'_>,
    stack: &mut DefaultStack,
    retry: &mut VecDeque<(ChannelId, Vec<u8>)>,
    retry_connect: &mut VecDeque<(ConnHandle, u16, bt_classic_core::L2capChannelParams)>,
    audio: &mut VecDeque<Vec<u8>>,
    now: Instant,
) {
    apply_agent_action(action, stack, retry, retry_connect, audio, now);
}

fn apply_rfcomm(
    stack: &mut DefaultStack,
    action: bt_classic_rfcomm::RfcommAction<'_>,
    now: Instant,
    retry: &mut VecDeque<(ChannelId, Vec<u8>)>,
    retry_connect: &mut VecDeque<(ConnHandle, u16, bt_classic_core::L2capChannelParams)>,
) {
    use bt_classic_rfcomm::RfcommAction;
    match action {
        RfcommAction::L2capConnect {
            handle,
            psm,
            params,
        } => {
            if stack.l2cap_connect_with_params(now, handle, psm, params)
                == Err(bt_classic_core::Error::WouldBlock)
            {
                retry_connect.push_back((handle, psm, params));
            }
        }
        RfcommAction::L2capAccept { cid, .. } => {
            stack.l2cap_accept(cid).unwrap();
        }
        RfcommAction::L2capReject { cid, result } => {
            stack.l2cap_reject(cid, result).unwrap();
        }
        RfcommAction::L2capSend { cid, data } => {
            if stack.l2cap_send(cid, data) == Err(bt_classic_core::Error::WouldBlock) {
                retry.push_back((cid, data.to_vec()));
            }
        }
        RfcommAction::L2capDisconnect { cid } => {
            let _ = stack.l2cap_disconnect(cid);
        }
    }
}

#[test]
fn headset_and_gateway_run_the_full_hsp_flow() {
    let mut harness = Harness::new();
    harness.wait_for_slc();

    assert!(harness.agent.is_connected());
    assert!(harness.headset.is_connected());
    assert!(
        harness
            .headset_events
            .iter()
            .any(|event| matches!(event, HspEvent::ServiceLevelConnection { .. }))
    );
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HspEvent::ServiceLevelConnection { .. }))
    );

    // Audio Gateway rings the headset.
    harness.agent.ring(harness.pair.now).unwrap();
    harness.drive();
    assert!(
        harness
            .headset_events
            .iter()
            .any(|event| matches!(event, HspEvent::Ring { .. })),
        "headset must see RING: {:?}",
        harness.headset_events
    );

    // Headset presses the answer button.
    harness.headset.press_button(harness.pair.now, 200).unwrap();
    harness.drive();
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HspEvent::ButtonPressed { duration: 200, .. })),
        "gateway must see AT+CKPD: {:?}",
        harness.agent_events
    );

    // Volume control in both directions.
    harness.agent.set_speaker_gain(harness.pair.now, 5).unwrap();
    harness.drive();
    assert!(
        harness
            .headset_events
            .iter()
            .any(|event| matches!(event, HspEvent::Volume { speaker: 5, .. })),
        "headset must see +VGS: {:?}",
        harness.headset_events
    );
    assert_eq!(harness.headset.peer_gains().0, 5);

    harness
        .headset
        .set_microphone_gain(harness.pair.now, 12)
        .unwrap();
    harness.drive();
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HspEvent::Volume { microphone: 12, .. })),
        "gateway must see AT+VGM: {:?}",
        harness.agent_events
    );
    assert_eq!(harness.agent.peer_gains().1, 12);

    // Answering sets up SCO audio.
    harness.agent.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();
    assert!(harness.agent.is_audio_active());
    assert!(harness.headset.is_audio_active());
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HspEvent::AudioConnected { .. }))
    );
    assert!(
        harness
            .headset_events
            .iter()
            .any(|event| matches!(event, HspEvent::AudioConnected { .. }))
    );

    // One audio packet travels gateway -> headset.
    let samples: Vec<i8> = (0..60).map(|index| (index as i8).wrapping_mul(3)).collect();
    assert_eq!(harness.agent.write_pcm(&samples).unwrap(), samples.len());
    let mut received = [0i8; 64];
    let mut read = 0;
    for _ in 0..8 {
        harness.advance(Duration::from_millis(10));
        harness.drive();
        read = harness.headset.read_pcm(&mut received);
        if read == samples.len() {
            break;
        }
    }
    assert_eq!(&received[..read], &samples[..]);

    // The receive ring drains; a short read reports an underrun once.
    let read = harness.headset.read_pcm(&mut received);
    assert_eq!(read, 0);
    harness.collect_events();
    assert!(
        harness
            .headset_events
            .iter()
            .any(|event| matches!(event, HspEvent::PcmUnderrun { .. }))
    );

    // Hang up tears down SCO on both sides.
    harness.agent.hang_up(harness.pair.now).unwrap();
    harness.drive();
    assert!(!harness.agent.is_audio_active());
    assert!(!harness.headset.is_audio_active());
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HspEvent::AudioDisconnected { .. }))
    );
    assert!(
        harness
            .headset_events
            .iter()
            .any(|event| matches!(event, HspEvent::AudioDisconnected { .. }))
    );

    // Closing the session tears down RFCOMM.
    harness.agent.disconnect(harness.pair.now).unwrap();
    harness.drive();
    assert!(!harness.agent.is_connected());
    assert!(!harness.headset.is_connected());
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HspEvent::Disconnected { .. }))
    );
    assert!(
        harness
            .headset_events
            .iter()
            .any(|event| matches!(event, HspEvent::Disconnected { .. }))
    );
}

#[test]
fn security_is_required_before_discovery() {
    let mut config = HspConfig::headset();
    config.security = Some(SecurityRequirements::encrypted());
    let mut headset: DefaultHspHeadset = HspHeadset::new(config).unwrap();
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);

    headset.connect(now, PEER_B).unwrap();
    headset
        .handle_core_event(
            now,
            HspInput::Connected {
                handle,
                addr: PEER_B,
            },
        )
        .unwrap();

    assert!(matches!(
        headset.poll_event(),
        Some(HspEvent::SecurityRequired { .. })
    ));
    assert!(headset.poll_action().is_none());

    let mut state = SecurityState::NONE;
    state.authenticated = true;
    state.encrypted = true;
    headset
        .handle_core_event(now, HspInput::SecurityState { handle, state })
        .unwrap();

    assert!(matches!(
        headset.poll_action(),
        Some(bt_classic_hfp::hsp::HspAction::SdpConnect { .. })
    ));
}

#[test]
fn hsp_records_are_valid_for_the_stack() {
    use bt_classic_core::sdp::{BLUETOOTH_PROFILE_DESCRIPTOR_LIST, Value};
    use bt_classic_hfp::hsp::sdp::{HSP_PROFILE, HSP_VERSION, REMOTE_AUDIO_VOLUME_CONTROL};

    static RECORDS: [ServiceRecord; 2] = *bt_classic_hfp::hsp_records!(SERVER_CHANNEL);
    static DATABASE: &[ServiceRecord] = &RECORDS;

    let headset = &RECORDS[0];
    let gateway = &RECORDS[1];
    assert!(
        headset
            .service_class_ids()
            .any(|uuid| uuid.matches(well_known::HEADSET))
    );
    assert!(
        gateway
            .service_class_ids()
            .any(|uuid| uuid.matches(well_known::HEADSET_AUDIO_GATEWAY))
    );
    assert_eq!(server_channel_from_record(headset), Some(SERVER_CHANNEL));
    assert_eq!(server_channel_from_record(gateway), Some(SERVER_CHANNEL));

    for record in [headset, gateway] {
        let attribute = record
            .attribute(BLUETOOTH_PROFILE_DESCRIPTOR_LIST)
            .expect("profile descriptor list");
        let Value::Sequence(profiles) = attribute.value else {
            panic!("profile descriptor list is not a sequence");
        };
        let Value::Sequence(fields) = profiles[0] else {
            panic!("profile descriptor is not a sequence");
        };
        assert!(matches!(fields[0], Value::Uuid(uuid) if uuid.matches(HSP_PROFILE)));
        assert_eq!(fields[1], Value::Uint16(HSP_VERSION));
        assert_eq!(
            record
                .attribute(REMOTE_AUDIO_VOLUME_CONTROL)
                .map(|attribute| attribute.value),
            Some(Value::Bool(true))
        );
    }

    let config = StackConfig {
        sdp: SdpConfig {
            server: Some(DATABASE),
            ..SdpConfig::default()
        },
        ..StackConfig::default()
    };
    let controller = FakeController::default();
    let stack = initialized_with(&controller, config, Instant::ZERO);
    assert_eq!(stack.sdp_config_error(), None);
}

#[test]
fn incoming_sco_request_is_accepted_or_rejected_by_policy() {
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);

    let mut headset: DefaultHspHeadset = HspHeadset::new(HspConfig::headset()).unwrap();
    headset
        .handle_core_event(
            now,
            HspInput::Connected {
                handle,
                addr: PEER_B,
            },
        )
        .unwrap();
    headset
        .handle_core_event(
            now,
            HspInput::ScoConnectionRequest {
                addr: PEER_B,
                link_type: ScoLinkType::Sco,
            },
        )
        .unwrap();
    assert!(matches!(
        headset.poll_action(),
        Some(HspAction::AcceptSco { handle: acl, .. }) if acl == handle
    ));

    let mut config = HspConfig::headset();
    config.accept_sco = false;
    let mut headset: DefaultHspHeadset = HspHeadset::new(config).unwrap();
    headset
        .handle_core_event(
            now,
            HspInput::Connected {
                handle,
                addr: PEER_B,
            },
        )
        .unwrap();
    headset
        .handle_core_event(
            now,
            HspInput::ScoConnectionRequest {
                addr: PEER_B,
                link_type: ScoLinkType::Sco,
            },
        )
        .unwrap();
    assert!(matches!(
        headset.poll_action(),
        Some(HspAction::RejectSco { handle: acl, .. }) if acl == handle
    ));
}

#[test]
fn transmit_underrun_is_reported_once() {
    let handle = ConnHandle::new(1).unwrap();
    let sco = ConnHandle::new(2).unwrap();
    let now = Instant::from_micros(0);
    let mut headset: DefaultHspHeadset = HspHeadset::new(HspConfig::headset()).unwrap();
    headset
        .handle_core_event(
            now,
            HspInput::Connected {
                handle,
                addr: PEER_B,
            },
        )
        .unwrap();
    headset
        .handle_core_event(
            now,
            HspInput::ScoConnected {
                handle: sco,
                acl_handle: handle,
                addr: PEER_B,
                link_type: ScoLinkType::Sco,
            },
        )
        .unwrap();
    while headset.poll_event().is_some() {}

    assert!(headset.poll_action().is_none());
    assert!(matches!(
        headset.poll_event(),
        Some(HspEvent::PcmUnderrun { .. })
    ));

    let deadline = headset.next_deadline().unwrap();
    headset.handle_timeout(deadline);
    assert!(headset.poll_action().is_none());
    assert!(headset.poll_event().is_none());
}

#[test]
fn pcm_overrun_is_reported() {
    let mut config = HspConfig::headset();
    config.security = None;
    let mut headset = HspHeadset::<8, 60, 16>::new(config).unwrap();
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);
    headset
        .handle_core_event(
            now,
            HspInput::Connected {
                handle,
                addr: PEER_B,
            },
        )
        .unwrap();
    headset
        .handle_core_event(
            now,
            HspInput::ScoConnected {
                handle: ConnHandle::new(2).unwrap(),
                acl_handle: handle,
                addr: PEER_B,
                link_type: ScoLinkType::Sco,
            },
        )
        .unwrap();

    assert_eq!(headset.write_pcm(&[1, 2, 3, 4, 5]).unwrap(), 5);
    assert_eq!(headset.write_pcm(&[6, 7, 8, 9]).unwrap(), 3);
    let mut events = Vec::new();
    while let Some(event) = headset.poll_event() {
        events.push(event);
    }
    assert!(
        events
            .iter()
            .any(|event| matches!(event, HspEvent::PcmOverrun { frames: 1, .. }))
    );
}
