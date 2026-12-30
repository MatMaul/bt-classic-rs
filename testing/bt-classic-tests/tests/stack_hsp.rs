//! Two-stack HSP tests: SDP discovery, RFCOMM AT exchange, volume control,
//! ring/answer, SCO audio, security gating, and teardown.

mod support;

use bt_classic_core::{
    EncryptionEnabled, Event, HostConfig, L2capAction, Listening, PacketStatusFlag, PsmPolicy,
    ScoLinkType, SdpConfig, SecurityRequirements, SecurityState, ServiceRecord, ServiceSet,
    VoiceSetting, sdp_services_from_records,
};
use bt_classic_hsp::{
    DefaultHspHeadset, HspAction, HspAudioGateway, HspConfig, HspEvent, HspFacade, HspHeadset,
};
use bt_classic_rfcomm::{ServerChannel, frame, sdp::server_channel_from_record};
use bt_classic_tests::support::{
    hsp as shared_hsp, pcm as shared_pcm,
    pending::{PendingL2cap, PendingSco},
    record::{CoreRecord, drain_core},
};
use bt_core::{ConnHandle, Duration, Instant, Role, Status, well_known};
use support::fake_controller::FakeController;
use support::stack::{PEER_A, PEER_B, Pair, initialized_with, service_sco_commands};

const RFCOMM_PSM: u16 = 0x0003;
const SERVER_CHANNEL: u8 = 3;
/// The Headset's own RFCOMM server channel, used when the Audio Gateway
/// initiates the SLC.
const HS_SERVER_CHANNEL: u8 = 7;

static AG_RECORDS: [ServiceRecord; 1] = [bt_classic_hsp::hsp_audio_gateway_record!(SERVER_CHANNEL)];
static AG_DATABASE: ServiceSet = sdp_services_from_records![AG_RECORDS[0]];
static HS_RECORDS: [ServiceRecord; 1] = [bt_classic_hsp::hsp_headset_record!(HS_SERVER_CHANNEL)];
static HS_DATABASE: ServiceSet = sdp_services_from_records![HS_RECORDS[0]];

struct Harness {
    pair: Pair,
    agent: HspAudioGateway<'static>,
    headset: HspHeadset<'static>,
    agent_events: Vec<HspEvent>,
    headset_events: Vec<HspEvent>,
    pending_a: PendingL2cap,
    pending_b: PendingL2cap,
    sco_a: PendingSco,
    sco_b: PendingSco,
    sco_handle: ConnHandle,
    headset_audio: bool,
    /// RFCOMM information fields the Audio Gateway sent to the Headset.
    agent_frames: Vec<Vec<u8>>,
}

impl Harness {
    fn new() -> Self {
        Self::with_configs(
            HspConfig::audio_gateway(ServerChannel::new(SERVER_CHANNEL).unwrap()),
            HspConfig::headset(),
        )
    }

    fn with_configs(agent_config: HspConfig, headset_config: HspConfig) -> Self {
        let mut agent_stack = HostConfig::default();
        agent_stack.sdp.services = AG_DATABASE;

        let mut pair = Pair::with_configs(1024, agent_stack, HostConfig::default());
        pair.a
            .register_psm(
                bt_classic_core::Psm::new(RFCOMM_PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .unwrap();
        pair.b
            .register_psm(
                bt_classic_core::Psm::new(RFCOMM_PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .unwrap();

        let handle = pair.handle;
        let now = pair.now;
        let mut agent = HspAudioGateway::new(agent_config, shared_pcm::pcm_u8()).unwrap();
        let mut headset = HspHeadset::new(headset_config, shared_pcm::pcm_u8()).unwrap();

        agent
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: PEER_A,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        headset
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: PEER_B,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        agent.listen(now).unwrap();
        headset.connect(now, PEER_B).unwrap();

        Self::assemble(pair, agent, headset)
    }

    /// An Audio Gateway that initiates the SLC to a listening Headset.
    fn ag_initiated() -> Self {
        let mut agent_stack = HostConfig::default();
        agent_stack.sdp.services = AG_DATABASE;
        let mut headset_stack = HostConfig::default();
        headset_stack.sdp.services = HS_DATABASE;

        let mut pair = Pair::with_configs(1024, agent_stack, headset_stack);
        pair.a
            .register_psm(
                bt_classic_core::Psm::new(RFCOMM_PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .unwrap();
        pair.b
            .register_psm(
                bt_classic_core::Psm::new(RFCOMM_PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .unwrap();

        let handle = pair.handle;
        let now = pair.now;
        let mut agent = HspAudioGateway::new(
            HspConfig::audio_gateway(ServerChannel::new(SERVER_CHANNEL).unwrap()),
            shared_pcm::pcm_u8(),
        )
        .unwrap();
        let mut headset = HspHeadset::new(
            HspConfig {
                server_channel: ServerChannel::new(HS_SERVER_CHANNEL).unwrap(),
                ..HspConfig::headset()
            },
            shared_pcm::pcm_u8(),
        )
        .unwrap();

        agent
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: PEER_A,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        headset
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: PEER_B,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        agent.listen(now).unwrap();
        headset.listen(now).unwrap();
        agent.connect(now, PEER_A).unwrap();

        Self::assemble(pair, agent, headset)
    }

    fn assemble(pair: Pair, agent: HspAudioGateway<'static>, headset: HspHeadset<'static>) -> Self {
        let mut harness = Self {
            pair,
            agent,
            headset,
            agent_events: Vec::new(),
            headset_events: Vec::new(),
            pending_a: PendingL2cap::default(),
            pending_b: PendingL2cap::default(),
            sco_a: PendingSco::new(true),
            sco_b: PendingSco::new(true),
            sco_handle: ConnHandle::new(2).unwrap(),
            headset_audio: false,
            agent_frames: Vec::new(),
        };
        harness.drain_initial_events();
        harness
    }

    fn drain_initial_events(&mut self) {
        while self.agent.poll_event().is_some() {}
        while self.headset.poll_event().is_some() {}
    }

    /// Records each RFCOMM information field the Audio Gateway sends.
    fn record_agent_frames(&mut self, data: &[u8]) {
        let mut rest = data;
        while let Ok((frame, used)) = frame::parse(rest) {
            if frame.frame_type.is_uih() && frame::is_data_dlci(frame.dlci) {
                self.agent_frames.push(frame.info.to_vec());
            }
            rest = &rest[used..];
        }
    }

    fn forward(&mut self) {
        let now = self.pair.now;
        for event in drain_core(&mut self.pair.a) {
            if let Some(input) = shared_hsp::input(&event)
                && self.agent.handle_core_event(now, &input).is_err()
            {
                // Errors are reported through the event queue.
            }
        }
        for event in drain_core(&mut self.pair.b) {
            if let CoreRecord::Data { data, .. } = &event {
                self.record_agent_frames(data);
            }
            if let Some(input) = shared_hsp::input(&event)
                && self.headset.handle_core_event(now, &input).is_err()
            {}
        }

        // The simulated link does not carry SCO packets between the two
        // stacks, so mirror the audio link state on the headset side.
        if self.agent.is_audio_active() && !self.headset_audio {
            self.headset_audio = true;
            self.headset
                .handle_core_event(
                    now,
                    &Event::ScoConnected {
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
                    &Event::ScoDisconnected {
                        handle: self.sco_handle,
                        reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                    },
                )
                .unwrap();
        }
    }

    fn apply_actions(&mut self) {
        let now = self.pair.now;

        self.pending_a
            .retry(&mut self.pair.a, now)
            .expect("retry Audio Gateway actions");
        self.pending_b
            .retry(&mut self.pair.b, now)
            .expect("retry Headset actions");
        self.sco_a.retry(&mut self.pair.a).expect("retry agent SCO");
        self.sco_b
            .retry(&mut self.pair.b)
            .expect("retry headset SCO");

        while let Some(action) = self.agent.poll_action() {
            shared_hsp::apply_action(
                &mut self.pair.a,
                now,
                action,
                &mut self.pending_a,
                &mut self.sco_a,
            )
            .expect("apply Audio Gateway action");
        }
        while let Some(action) = self.headset.poll_action() {
            shared_hsp::apply_action(
                &mut self.pair.b,
                now,
                action,
                &mut self.pending_b,
                &mut self.sco_b,
            )
            .expect("apply Headset action");
        }

        while let Some(data) = self.sco_a.captured.pop_front() {
            self.headset
                .handle_core_event(
                    now,
                    &Event::ScoData {
                        handle: self.sco_handle,
                        packet_status: PacketStatusFlag::CorrectlyReceived,
                        data: &data,
                    },
                )
                .unwrap();
        }
        while let Some(data) = self.sco_b.captured.pop_front() {
            self.headset
                .handle_core_event(
                    now,
                    &Event::ScoData {
                        handle: self.sco_handle,
                        packet_status: PacketStatusFlag::CorrectlyReceived,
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
        service_sco_commands(
            stack,
            controller,
            now,
            peer,
            self.sco_handle,
            ScoLinkType::Sco,
        );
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
                || !self.pending_a.is_empty()
                || !self.pending_b.is_empty()
                || !self.sco_a.is_empty()
                || !self.sco_b.is_empty();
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

#[test]
fn audio_gateway_can_initiate_the_slc() {
    let mut harness = Harness::ag_initiated();
    harness.wait_for_slc();

    assert!(harness.agent.is_connected());
    assert!(harness.headset.is_connected());
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HspEvent::ServiceLevelConnection { .. }))
    );
    assert!(
        harness
            .headset_events
            .iter()
            .any(|event| matches!(event, HspEvent::ServiceLevelConnection { .. }))
    );

    // The Audio Gateway still drives the profile on the resulting session.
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
}

#[test]
fn headset_and_gateway_run_the_full_hsp_flow() {
    let mut harness = Harness::new();
    harness.wait_for_slc();

    assert!(Listening::is_listening(&harness.agent));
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
    let samples: Vec<i8> = (0..30).map(|index| (index as i8).wrapping_mul(3)).collect();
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
    let mut headset: DefaultHspHeadset<'static> =
        HspHeadset::new(config, shared_pcm::pcm_u8()).unwrap();
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);

    headset.connect(now, PEER_B).unwrap();
    headset
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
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
    state.encryption = EncryptionEnabled::OnAesCcm;
    state.key_size = 16;
    headset
        .handle_core_event(
            now,
            &Event::AuthenticationComplete {
                handle: Some(handle),
                addr: PEER_B,
                status: Status::SUCCESS,
                security: state,
            },
        )
        .unwrap();

    assert!(matches!(
        headset.poll_action(),
        Some(bt_classic_hsp::HspAction::L2cap(
            L2capAction::SdpConnect { .. }
        ))
    ));
}

#[test]
fn hsp_records_are_valid_for_the_stack() {
    use bt_classic_core::{sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST, sdp::Value};
    use bt_classic_hsp::sdp::{HSP_PROFILE, HSP_VERSION, REMOTE_AUDIO_VOLUME_CONTROL};

    static RECORDS: [ServiceRecord; 2] = *bt_classic_hsp::hsp_records!(SERVER_CHANNEL);
    static DATABASE: ServiceSet = sdp_services_from_records![RECORDS[0], RECORDS[1]];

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
    assert_eq!(
        server_channel_from_record(headset),
        Some(ServerChannel::new(SERVER_CHANNEL).unwrap())
    );
    assert_eq!(
        server_channel_from_record(gateway),
        Some(ServerChannel::new(SERVER_CHANNEL).unwrap())
    );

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

    let config = HostConfig {
        sdp: SdpConfig {
            services: DATABASE,
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    };
    let controller = FakeController::default();
    let stack = initialized_with(&controller, config, Instant::ZERO);
    assert_eq!(stack.sdp_config_error(), None);
}

#[test]
fn incoming_sco_request_is_accepted_or_rejected_by_policy() {
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);

    let mut headset: DefaultHspHeadset<'static> =
        HspHeadset::new(HspConfig::headset(), shared_pcm::pcm_u8()).unwrap();
    headset
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    headset
        .handle_core_event(
            now,
            &Event::ScoConnectionRequest {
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
    let mut headset: DefaultHspHeadset<'static> =
        HspHeadset::new(config, shared_pcm::pcm_u8()).unwrap();
    headset
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    headset
        .handle_core_event(
            now,
            &Event::ScoConnectionRequest {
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
fn cvsd_payloads_have_the_sample_size_of_the_voice_setting() {
    let handle = ConnHandle::new(1).unwrap();
    let sco = ConnHandle::new(2).unwrap();
    let now = Instant::from_micros(0);
    // The voice setting, two samples on the wire, and the same samples read back.
    for (voice_setting, wire, read) in [
        (
            VoiceSetting::CVSD,
            &[0x00, 0x12, 0x00, 0x80][..],
            [0x12, -0x80],
        ),
        (VoiceSetting::new(0x0040), &[0x12, 0x80][..], [0x12, -0x80]),
    ] {
        let mut config = HspConfig::headset();
        config.sco.voice_setting = voice_setting;
        config.sco_packet_len = wire.len() as u16;
        let mut headset = HspHeadset::<60, 16>::new(config, shared_pcm::pcm_u8()).unwrap();
        let connected = Event::Connected {
            handle,
            addr: PEER_B,
            role: Role::Central,
            encryption: Default::default(),
        };
        let requested = Event::ScoConnectionRequest {
            addr: PEER_B,
            link_type: ScoLinkType::Sco,
        };
        headset.handle_core_event(now, &connected).unwrap();
        headset.handle_core_event(now, &requested).unwrap();
        assert!(matches!(
            headset.poll_action(),
            Some(HspAction::AcceptSco { params, .. }) if params.voice_setting == voice_setting
        ));
        let audio = Event::ScoConnected {
            handle: sco,
            acl_handle: handle,
            addr: PEER_B,
            link_type: ScoLinkType::Sco,
        };
        headset.handle_core_event(now, &audio).unwrap();

        headset.write_pcm(&[0x12, -0x80]).unwrap();
        assert!(matches!(
            headset.poll_action(),
            Some(HspAction::SendSco { data, .. }) if data == wire
        ));
        // Two samples last 250 us, whatever their size.
        let next = now.wrapping_add(Duration::from_micros(250));
        assert_eq!(headset.next_deadline(), Some(next));

        let received = Event::ScoData {
            handle: sco,
            packet_status: PacketStatusFlag::CorrectlyReceived,
            data: wire,
        };
        headset.handle_core_event(now, &received).unwrap();
        let mut pcm = [0i8; 4];
        assert_eq!(headset.read_pcm(&mut pcm), 2);
        assert_eq!(pcm[..2], read);
    }

    let config = HspConfig::headset();
    let too_small = HspHeadset::<1, 16>::new(config, shared_pcm::pcm_u8());
    assert_eq!(
        too_small.err(),
        Some(bt_classic_hsp::Error::InvalidParameter)
    );
}

#[test]
fn transmit_underrun_is_reported_once() {
    let handle = ConnHandle::new(1).unwrap();
    let sco = ConnHandle::new(2).unwrap();
    let now = Instant::from_micros(0);
    let mut headset: DefaultHspHeadset<'static> =
        HspHeadset::new(HspConfig::headset(), shared_pcm::pcm_u8()).unwrap();
    headset
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    headset
        .handle_core_event(
            now,
            &Event::ScoConnected {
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
    let mut headset = HspHeadset::<60, 16>::new(config, shared_pcm::pcm_u8_sized(8)).unwrap();
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);
    headset
        .handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: PEER_B,
                role: Role::Central,
                encryption: Default::default(),
            },
        )
        .unwrap();
    headset
        .handle_core_event(
            now,
            &Event::ScoConnected {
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

#[test]
fn gateway_emits_one_at_line_per_rfcomm_frame() {
    let mut harness = Harness::new();
    harness.wait_for_slc();

    // Exhaust the initial seven-credit window so later lines are queued
    // behind one that is still waiting for credits.
    for _ in 0..9 {
        harness.agent.ring(harness.pair.now).unwrap();
    }
    harness.drive();

    let rings: Vec<&Vec<u8>> = harness
        .agent_frames
        .iter()
        .filter(|info| info.windows(5).any(|window| window == &b"RING\r"[..]))
        .collect();
    assert_eq!(
        rings.len(),
        9,
        "each RING must occupy its own frame: {:?}",
        harness.agent_frames
    );
    for info in rings {
        assert_eq!(
            info.windows(5)
                .filter(|window| *window == &b"RING\r"[..])
                .count(),
            1,
            "a frame carried more than one AT line: {info:?}"
        );
    }
}
