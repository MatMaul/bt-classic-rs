//! Two-stack HFP tests: SLC establishment, indicators, call lifecycle, codec
//! negotiation, SCO/eSCO audio, mSBC, security gating, and teardown.

mod support;

use bt_classic_core::{
    Attribute, CodingFormat, EncryptionEnabled, Event, HostConfig, L2capAction, Listening,
    PacketStatusFlag, PendingActions, PsmPolicy, ScoLinkType, ScoParams, SdpConfig,
    SecurityRequirements, SecurityState, ServiceRecord, ServiceSet, Value, drive,
    sdp_services_from_records,
};
use bt_classic_hfp::ServerChannel;
use bt_classic_hfp::{
    AudioCodec, CallState, DefaultHfpHandsFree, HfpAction, HfpAudioGateway, HfpConfig, HfpEvent,
    HfpFacade, HfpHandsFree, Indicators, PhoneNumber, hfp_hands_free_record,
    sdp::SUPPORTED_FEATURES,
};
use bt_classic_rfcomm::{
    frame,
    sdp::{l2cap_protocol, rfcomm_protocol, server_channel_from_record},
};
use bt_classic_tests::support::{
    hfp as shared_hfp, pcm as shared_pcm,
    pending::{PendingL2cap, PendingSco},
    record::{CoreRecord, drain_core},
};
use bt_core::{ConnHandle, Duration, Instant, Role, Status, hci::codes::op, well_known};
use support::fake_controller::FakeController;
use support::stack::{PEER_A, PEER_B, Pair, initialized_with, service_sco_commands};

const RFCOMM_PSM: u16 = 0x0003;
const SERVER_CHANNEL: u8 = 3;
/// The Hands-Free unit's own RFCOMM server channel, used when the Audio
/// Gateway initiates the SLC.
const HF_SERVER_CHANNEL: u8 = 7;

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}
const CVSD_HF_FEATURES: u16 = 0x0077;
const CVSD_AG_FEATURES: u16 = 0x01eb;
const WIDEBAND_AG_FEATURES: u16 = 0x0beb;
const WIDEBAND_HF_FEATURES: u16 = 0x02f7;

static AG_RECORDS: [ServiceRecord; 1] = [bt_classic_hfp::hfp_audio_gateway_record!(
    SERVER_CHANNEL,
    CVSD_AG_FEATURES,
    0x0105
)];
static AG_DATABASE: ServiceSet = sdp_services_from_records![AG_RECORDS[0]];
static WIDEBAND_AG_RECORDS: [ServiceRecord; 1] = [bt_classic_hfp::hfp_audio_gateway_record!(
    SERVER_CHANNEL,
    WIDEBAND_AG_FEATURES,
    0x0106
)];
static WIDEBAND_AG_DATABASE: ServiceSet = sdp_services_from_records![WIDEBAND_AG_RECORDS[0]];
static HFP_096_AG_RECORDS: [ServiceRecord; 1] = [bt_classic_hfp::hfp_audio_gateway_record!(
    SERVER_CHANNEL,
    CVSD_AG_FEATURES,
    0x0096
)];
static HFP_096_AG_DATABASE: ServiceSet = sdp_services_from_records![HFP_096_AG_RECORDS[0]];
static HF_RECORDS: [ServiceRecord; 1] = [hfp_hands_free_record!(
    HF_SERVER_CHANNEL,
    CVSD_HF_FEATURES,
    0x0105
)];
static HF_DATABASE: ServiceSet = sdp_services_from_records![HF_RECORDS[0]];

// Bumble's Audio Gateway record puts the Audio Gateway service UUID in
// `BluetoothProfileDescriptorList`, so a lookup of the Hands-Free profile UUID
// finds no version. The record is otherwise valid and must still drive the
// feature exchange.
const BUMBLE_AG_HANDLE: u32 = bt_classic_hfp::sdp::AUDIO_GATEWAY_HANDLE;
static BUMBLE_AG_L2CAP: [Value<'static>; 2] = l2cap_protocol();
static BUMBLE_AG_RFCOMM: [Value<'static>; 2] =
    rfcomm_protocol(ServerChannel::new(SERVER_CHANNEL).unwrap());
static BUMBLE_AG_PROTOCOLS: [Value<'static>; 2] = [
    Value::Sequence(&BUMBLE_AG_L2CAP),
    Value::Sequence(&BUMBLE_AG_RFCOMM),
];
static BUMBLE_AG_CLASSES: [Value<'static>; 1] = [Value::Uuid(well_known::HANDS_FREE_AUDIO_GATEWAY)];
static BUMBLE_AG_PROFILE: [Value<'static>; 2] = [
    Value::Uuid(well_known::HANDS_FREE_AUDIO_GATEWAY),
    Value::Uint16(0x0108),
];
static BUMBLE_AG_PROFILES: [Value<'static>; 1] = [Value::Sequence(&BUMBLE_AG_PROFILE)];
static BUMBLE_AG_ATTRIBUTES: [Attribute; 5] = [
    Attribute {
        id: bt_classic_core::sdp::SERVICE_RECORD_HANDLE,
        value: Value::Uint(BUMBLE_AG_HANDLE as u64),
    },
    Attribute {
        id: bt_classic_core::sdp::SERVICE_CLASS_ID_LIST,
        value: Value::Sequence(&BUMBLE_AG_CLASSES),
    },
    Attribute {
        id: bt_classic_core::sdp::PROTOCOL_DESCRIPTOR_LIST,
        value: Value::Sequence(&BUMBLE_AG_PROTOCOLS),
    },
    Attribute {
        id: bt_classic_core::sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST,
        value: Value::Sequence(&BUMBLE_AG_PROFILES),
    },
    Attribute {
        id: SUPPORTED_FEATURES,
        value: Value::Uint16(CVSD_AG_FEATURES),
    },
];
static BUMBLE_AG_RECORD: ServiceRecord =
    ServiceRecord::new(BUMBLE_AG_HANDLE, &BUMBLE_AG_ATTRIBUTES);
static BUMBLE_AG_RECORDS: [ServiceRecord; 1] = [BUMBLE_AG_RECORD];
static BUMBLE_AG_DATABASE: ServiceSet = sdp_services_from_records![BUMBLE_AG_RECORDS[0]];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AtOrigin {
    AudioGateway,
    HandsFree,
}

struct Harness {
    pair: Pair,
    agent: HfpAudioGateway<'static>,
    hands_free: HfpHandsFree<'static>,
    agent_events: Vec<HfpEvent>,
    hands_free_events: Vec<HfpEvent>,
    pending_a: PendingL2cap,
    pending_b: PendingL2cap,
    sco_a: PendingSco,
    sco_b: PendingSco,
    at_trace: Vec<(AtOrigin, Vec<u8>)>,
    sco_handle: ConnHandle,
    hands_free_audio: bool,
    /// Drop Hands-Free commands containing this pattern before the Audio
    /// Gateway facade sees them, emulating a gateway that never answers.
    suppress_agent_input: Option<Vec<u8>>,
}

impl Harness {
    fn new() -> Self {
        Self::with_configs(
            HfpConfig::audio_gateway(channel(SERVER_CHANNEL)),
            HfpConfig::hands_free(),
            AG_DATABASE,
        )
    }

    fn wideband() -> Self {
        Self::with_configs(
            HfpConfig::audio_gateway(channel(SERVER_CHANNEL)).with_wideband(true),
            HfpConfig::hands_free().with_wideband(true),
            WIDEBAND_AG_DATABASE,
        )
    }

    /// An Audio Gateway that advertises HFP 0.96 in SDP.
    fn with_old_gateway() -> Self {
        Self::with_configs(
            HfpConfig::audio_gateway(channel(SERVER_CHANNEL)),
            HfpConfig::hands_free(),
            HFP_096_AG_DATABASE,
        )
    }

    fn with_configs(
        agent_config: HfpConfig,
        hands_free_config: HfpConfig,
        database: ServiceSet,
    ) -> Self {
        let mut agent_stack = HostConfig::default();
        agent_stack.sdp.services = database;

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
        let mut agent = HfpAudioGateway::new(agent_config, shared_pcm::pcm_i16()).unwrap();
        let mut hands_free = HfpHandsFree::new(hands_free_config, shared_pcm::pcm_i16()).unwrap();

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
        hands_free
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
        hands_free.connect(now, PEER_B).unwrap();

        Self::assemble(pair, agent, hands_free)
    }

    /// An Audio Gateway that initiates the SLC to a listening Hands-Free unit.
    fn ag_initiated() -> Self {
        let mut agent_stack = HostConfig::default();
        agent_stack.sdp.services = AG_DATABASE;
        let mut hands_free_stack = HostConfig::default();
        hands_free_stack.sdp.services = HF_DATABASE;

        let mut pair = Pair::with_configs(1024, agent_stack, hands_free_stack);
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
        let mut agent = HfpAudioGateway::new(
            HfpConfig::audio_gateway(channel(SERVER_CHANNEL)),
            shared_pcm::pcm_i16(),
        )
        .unwrap();
        let mut hands_free = HfpHandsFree::new(
            HfpConfig {
                server_channel: channel(HF_SERVER_CHANNEL),
                ..HfpConfig::hands_free()
            },
            shared_pcm::pcm_i16(),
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
        hands_free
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
        hands_free.listen(now).unwrap();
        agent.connect(now, PEER_A).unwrap();

        Self::assemble(pair, agent, hands_free)
    }

    fn assemble(
        pair: Pair,
        agent: HfpAudioGateway<'static>,
        hands_free: HfpHandsFree<'static>,
    ) -> Self {
        let mut harness = Self {
            pair,
            agent,
            hands_free,
            agent_events: Vec::new(),
            hands_free_events: Vec::new(),
            pending_a: PendingL2cap::default(),
            pending_b: PendingL2cap::default(),
            sco_a: PendingSco::new(true),
            sco_b: PendingSco::new(true),
            at_trace: Vec::new(),
            sco_handle: ConnHandle::new(2).unwrap(),
            hands_free_audio: false,
            suppress_agent_input: None,
        };
        harness.drain_initial_events();
        harness
    }

    fn drain_initial_events(&mut self) {
        while self.agent.poll_event().is_some() {}
        while self.hands_free.poll_event().is_some() {}
    }

    fn forward(&mut self) {
        let now = self.pair.now;
        for event in drain_core(&mut self.pair.a) {
            if let CoreRecord::Data { data, .. } = &event {
                // Data delivered to the Audio Gateway was sent by the Hands-Free
                // unit.
                self.record_at(AtOrigin::HandsFree, data);
                if self
                    .suppress_agent_input
                    .as_ref()
                    .is_some_and(|pattern| data.windows(pattern.len()).any(|w| w == pattern))
                {
                    continue;
                }
            }
            if let Some(input) = shared_hfp::input(&event)
                && self.agent.handle_core_event(now, &input).is_err()
            {
                // Errors are reported through the event queue.
            }
        }
        for event in drain_core(&mut self.pair.b) {
            if let CoreRecord::Data { data, .. } = &event {
                // Data delivered to the Hands-Free unit was sent by the Audio
                // Gateway.
                self.record_at(AtOrigin::AudioGateway, data);
            }
            if let Some(input) = shared_hfp::input(&event)
                && self.hands_free.handle_core_event(now, &input).is_err()
            {}
        }

        // The simulated link does not carry SCO packets between the two
        // stacks, so mirror the audio link state on the hands-free side.
        let link_type = if self.agent.codec() == AudioCodec::Msbc {
            ScoLinkType::Esco
        } else {
            ScoLinkType::Sco
        };
        if self.agent.is_audio_active() && !self.hands_free_audio {
            self.hands_free_audio = true;
            self.hands_free
                .handle_core_event(
                    now,
                    &Event::ScoConnected {
                        handle: self.sco_handle,
                        acl_handle: self.pair.handle,
                        addr: PEER_B,
                        link_type,
                    },
                )
                .unwrap();
        } else if !self.agent.is_audio_active() && self.hands_free_audio {
            self.hands_free_audio = false;
            self.hands_free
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
            .expect("retry Hands-Free actions");
        self.sco_a.retry(&mut self.pair.a).expect("retry agent SCO");
        self.sco_b
            .retry(&mut self.pair.b)
            .expect("retry hands-free SCO");

        while let Some(action) = self.agent.poll_action() {
            shared_hfp::apply_action(
                &mut self.pair.a,
                now,
                action,
                &mut self.pending_a,
                &mut self.sco_a,
            )
            .expect("apply Audio Gateway action");
        }
        while let Some(action) = self.hands_free.poll_action() {
            shared_hfp::apply_action(
                &mut self.pair.b,
                now,
                action,
                &mut self.pending_b,
                &mut self.sco_b,
            )
            .expect("apply Hands-Free action");
        }

        while let Some(data) = self.sco_a.captured.pop_front() {
            self.hands_free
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
            self.agent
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
            ScoLinkType::Esco,
        );
        // The runner drains the controller's synchronous queue; here the
        // payloads are mirrored to the peer by `PendingSco`, so take them out
        // of the stack without delivering them again. Report each completion so
        // the host's advertised synchronous buffer credits are replenished;
        // without that the conformant credit gate stops the link after the
        // controller's buffer count.
        let mut buffer = [0u8; 1024];
        while let Some(handle) = stack.poll_sco(&mut buffer).map(|tx| tx.header.handle) {
            controller.completed_packets(stack, now, handle, 1);
        }
    }

    /// Records the AT lines carried by an RFCOMM data channel.
    fn record_at(&mut self, origin: AtOrigin, data: &[u8]) {
        let mut rest = data;
        while let Ok((frame, used)) = frame::parse(rest) {
            if frame.frame_type.is_uih() && frame::is_data_dlci(frame.dlci) {
                for line in frame.info.split(|byte| *byte == b'\r' || *byte == b'\n') {
                    if !line.is_empty() {
                        self.at_trace.push((origin, line.to_vec()));
                    }
                }
            }
            rest = &rest[used..];
        }
    }

    fn at_position(&self, origin: AtOrigin, line: &[u8]) -> Option<usize> {
        self.at_trace
            .iter()
            .position(|(from, bytes)| *from == origin && bytes.as_slice() == line)
    }

    fn at_lines(&self, origin: AtOrigin) -> impl Iterator<Item = &[u8]> + '_ {
        self.at_trace
            .iter()
            .filter(move |(from, _)| *from == origin)
            .map(|(_, line)| line.as_slice())
    }

    fn collect_events(&mut self) {
        while let Some(event) = self.agent.poll_event() {
            self.agent_events.push(event);
        }
        while let Some(event) = self.hands_free.poll_event() {
            self.hands_free_events.push(event);
        }
    }

    fn drive(&mut self) {
        let mut idle = 0;
        for _ in 0..512 {
            let before_a = self.agent_events.len();
            let before_b = self.hands_free_events.len();
            self.forward();
            self.apply_actions();
            self.service_hci();
            self.pair.pump();
            self.forward();
            let now = self.pair.now;
            self.agent.handle_timeout(now);
            self.hands_free.handle_timeout(now);
            self.collect_events();

            let progressed = self.agent_events.len() != before_a
                || self.hands_free_events.len() != before_b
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
        panic!("HFP simulation did not settle");
    }

    fn advance(&mut self, duration: Duration) {
        self.pair.now = self.pair.now.wrapping_add(duration);
    }

    fn wait_for_slc(&mut self) {
        for _ in 0..64 {
            self.drive();
            if self.agent.is_connected() && self.hands_free.is_connected() {
                return;
            }
            self.advance(Duration::from_millis(5));
        }
        panic!(
            "HFP SLC did not open: agent {:?} hands-free {:?} events {:?} {:?}",
            self.agent.state(),
            self.hands_free.state(),
            self.agent_events,
            self.hands_free_events
        );
    }

    /// Drives the session until `line` appears in the AT trace.
    fn drive_until_line(&mut self, origin: AtOrigin, line: &[u8]) {
        for _ in 0..64 {
            self.drive();
            if self.at_position(origin, line).is_some() {
                return;
            }
            self.advance(Duration::from_millis(5));
        }
        panic!("AT line {line:?} was not observed: {:?}", self.at_trace);
    }

    /// Sends one raw AT line from the Audio Gateway to the Hands-Free unit.
    fn inject_at_from_agent(&mut self, line: &[u8]) {
        let cid = self
            .pair
            .a
            .l2cap_channels()
            .find(|channel| channel.psm == RFCOMM_PSM)
            .map(|channel| channel.local_cid)
            .expect("the Audio Gateway RFCOMM channel must be open");
        let dlci = self
            .agent
            .dlci()
            .expect("the Audio Gateway DLC must be open");
        let mut buffer = [0u8; 64];
        let len = frame::encode(
            &mut buffer,
            dlci,
            false,
            frame::control(frame::FrameType::Uih, false),
            None,
            line,
        )
        .expect("the injected AT line must fit one frame");
        self.pair
            .a
            .l2cap_send(cid, &buffer[..len])
            .expect("inject the AT line");
    }

    /// Sends one raw AT line from the Hands-Free unit to the Audio Gateway.
    fn inject_at_from_hands_free(&mut self, line: &[u8]) {
        let cid = self
            .pair
            .b
            .l2cap_channels()
            .find(|channel| channel.psm == RFCOMM_PSM)
            .map(|channel| channel.local_cid)
            .expect("the Hands-Free RFCOMM channel must be open");
        let dlci = self
            .hands_free
            .dlci()
            .expect("the Hands-Free DLC must be open");
        let mut buffer = [0u8; 64];
        let len = frame::encode(
            &mut buffer,
            dlci,
            true,
            frame::control(frame::FrameType::Uih, false),
            None,
            line,
        )
        .expect("the injected AT line must fit one frame");
        self.pair
            .b
            .l2cap_send(cid, &buffer[..len])
            .expect("inject the AT line");
    }

    fn wait_for_audio(&mut self) {
        for _ in 0..64 {
            self.drive();
            if self.agent.is_audio_active() && self.hands_free.is_audio_active() {
                return;
            }
            self.advance(Duration::from_millis(5));
        }
        panic!(
            "HFP audio did not start: agent {:?} hands-free {:?} events {:?} {:?}",
            self.agent.state(),
            self.hands_free.state(),
            self.agent_events,
            self.hands_free_events
        );
    }

    fn transfer_samples(&mut self, expected: usize) -> Vec<i16> {
        let mut received = Vec::new();
        let mut buffer = [0i16; 256];
        for _ in 0..64 {
            self.advance(Duration::from_millis(10));
            self.drive();
            loop {
                let read = self.hands_free.read_pcm_i16(&mut buffer);
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
            if received.len() >= expected {
                received.truncate(expected);
                break;
            }
        }
        received
    }
}

#[test]
fn hands_free_and_gateway_run_the_full_cvsd_flow() {
    let mut harness = Harness::new();
    harness.wait_for_slc();

    assert!(Listening::is_listening(&harness.agent));
    assert!(harness.agent.is_connected());
    assert!(harness.hands_free.is_connected());
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::ServiceLevelConnection { .. }))
    );
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::ServiceLevelConnection { .. }))
    );

    // Feature exchange must have populated both feature masks.
    assert_ne!(harness.hands_free.peer_features(), 0);
    assert_eq!(harness.hands_free.peer_features() as u16, CVSD_AG_FEATURES);
    assert_eq!(harness.agent.peer_features() as u16, 0x0077);

    // The Audio Gateway publishes indicators.
    harness.agent.set_service(harness.pair.now, 1).unwrap();
    harness.agent.set_signal(harness.pair.now, 4).unwrap();
    harness.agent.set_battery(harness.pair.now, 3).unwrap();
    harness.drive();
    let indicators = harness.hands_free.indicators();
    assert_eq!(indicators.service, 1);
    assert_eq!(indicators.signal, 4);
    assert_eq!(indicators.battery, 3);
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Indicators { .. }))
    );

    // Volume control works in both directions.
    harness.agent.set_speaker_gain(harness.pair.now, 6).unwrap();
    harness.drive();
    assert_eq!(harness.hands_free.peer_gains().0, 6);
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Volume { speaker: 6, .. }))
    );
    harness
        .hands_free
        .set_microphone_gain(harness.pair.now, 11)
        .unwrap();
    harness.drive();
    assert_eq!(harness.agent.peer_gains().1, 11);
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Volume { microphone: 11, .. }))
    );

    // An incoming call is announced with +CIEV, +CLIP, and RING.
    let number = PhoneNumber::from_bytes(b"+331234").unwrap();
    harness
        .agent
        .incoming_call(harness.pair.now, Some(number))
        .unwrap();
    harness.drive();
    assert_eq!(harness.hands_free.call_state(), CallState::Incoming);
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Ring { .. }))
    );
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Clip { number: seen, .. } if *seen == number))
    );

    // The Hands-Free unit answers.
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.agent.call_state(), CallState::Active);
    assert_eq!(harness.hands_free.call_state(), CallState::Active);
    assert_eq!(harness.agent.codec(), AudioCodec::Cvsd);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Cvsd);
    assert!(harness.agent_events.iter().any(|event| matches!(
        event,
        HfpEvent::AudioConnected {
            codec: AudioCodec::Cvsd,
            ..
        }
    )));
    assert!(harness.hands_free_events.iter().any(|event| matches!(
        event,
        HfpEvent::AudioConnected {
            codec: AudioCodec::Cvsd,
            ..
        }
    )));

    // One narrowband packet travels in each direction.
    let samples: Vec<i8> = (0..60).map(|index| (index as i8).wrapping_mul(3)).collect();
    assert_eq!(harness.agent.write_pcm(&samples).unwrap(), samples.len());
    let mut received = [0i8; 60];
    let mut read = 0;
    for _ in 0..8 {
        harness.advance(Duration::from_millis(10));
        harness.drive();
        read = harness.hands_free.read_pcm(&mut received);
        if read == samples.len() {
            break;
        }
    }
    assert_eq!(&received[..read], &samples[..]);

    let samples: Vec<i8> = (0..60)
        .map(|index| 100i8.wrapping_sub(index as i8))
        .collect();
    assert_eq!(
        harness.hands_free.write_pcm(&samples).unwrap(),
        samples.len()
    );
    let mut received = [0i8; 60];
    let mut read = 0;
    for _ in 0..8 {
        harness.advance(Duration::from_millis(10));
        harness.drive();
        read = harness.agent.read_pcm(&mut received);
        if read == samples.len() {
            break;
        }
    }
    assert_eq!(&received[..read], &samples[..]);

    // Hanging up tears down SCO and returns both sides to idle.
    harness.hands_free.hang_up(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(harness.agent.call_state(), CallState::Idle);
    assert!(!harness.agent.is_audio_active());
    assert!(!harness.hands_free.is_audio_active());
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::AudioDisconnected { .. }))
    );
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::AudioDisconnected { .. }))
    );

    // Closing the session tears down RFCOMM.
    harness.agent.disconnect(harness.pair.now).unwrap();
    harness.drive();
    assert!(!harness.agent.is_connected());
    assert!(!harness.hands_free.is_connected());
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Disconnected { .. }))
    );
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Disconnected { .. }))
    );

    assert_eq!(harness.agent.protocol_errors(), 0);
    assert_eq!(harness.hands_free.protocol_errors(), 0);
}

#[test]
fn audio_gateway_can_initiate_the_slc() {
    let mut harness = Harness::ag_initiated();
    harness.wait_for_slc();

    assert!(harness.agent.is_connected());
    assert!(harness.hands_free.is_connected());
    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::ServiceLevelConnection { .. }))
    );
    assert!(
        harness
            .hands_free_events
            .iter()
            .any(|event| matches!(event, HfpEvent::ServiceLevelConnection { .. }))
    );

    // The Hands-Free unit still drives the feature exchange over the DLC the
    // Audio Gateway opened.
    assert!(
        harness
            .at_position(AtOrigin::HandsFree, b"AT+BRSF=119")
            .is_some(),
        "the Hands-Free unit must run the SLC exchange: {:?}",
        harness.at_trace
    );
    assert_eq!(harness.hands_free.peer_features() as u16, CVSD_AG_FEATURES);
    assert_eq!(harness.agent.peer_features() as u16, CVSD_HF_FEATURES);

    // The Audio Gateway still owns call control on the resulting session.
    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    assert_eq!(harness.hands_free.call_state(), CallState::Incoming);
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.agent.call_state(), CallState::Active);
}

#[test]
fn wideband_codec_negotiation_uses_msbc() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    assert_eq!(
        harness.hands_free.peer_features() as u16,
        WIDEBAND_AG_FEATURES
    );
    assert_eq!(harness.agent.peer_features() as u16, WIDEBAND_HF_FEATURES);

    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();

    assert_eq!(harness.agent.codec(), AudioCodec::Msbc);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc);
    assert!(harness.agent_events.iter().any(|event| matches!(
        event,
        HfpEvent::AudioConnected {
            codec: AudioCodec::Msbc,
            ..
        }
    )));
    assert!(harness.hands_free_events.iter().any(|event| matches!(
        event,
        HfpEvent::AudioConnected {
            codec: AudioCodec::Msbc,
            ..
        }
    )));

    // Feed two mSBC frames through the encoder and decoder.
    let samples: Vec<i16> = (0..240)
        .map(|index| ((index as i16) * 40).wrapping_sub(4000))
        .collect();
    assert_eq!(
        harness.agent.write_pcm_i16(&samples).unwrap(),
        samples.len()
    );
    let received = harness.transfer_samples(240);
    assert_eq!(received.len(), 240);
    assert!(
        received.iter().any(|sample| *sample != 0),
        "the mSBC decoder produced silence"
    );

    // The reverse direction exercises the Hands-Free unit's encoder.
    let samples: Vec<i16> = (0..240)
        .map(|index| 3000i16.wrapping_sub((index as i16) * 25))
        .collect();
    assert_eq!(
        harness.hands_free.write_pcm_i16(&samples).unwrap(),
        samples.len()
    );
    let mut received = Vec::new();
    let mut buffer = [0i16; 256];
    for _ in 0..64 {
        harness.advance(Duration::from_millis(10));
        harness.drive();
        loop {
            let read = harness.agent.read_pcm_i16(&mut buffer);
            if read == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..read]);
        }
        if received.len() >= 240 {
            break;
        }
    }
    assert_eq!(received.len(), 240);
    assert!(received.iter().any(|sample| *sample != 0));

    harness.agent.disconnect(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(harness.agent.protocol_errors(), 0);
    assert_eq!(harness.hands_free.protocol_errors(), 0);
}

#[test]
fn wideband_pcm_round_trip_keeps_the_tone() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.agent.codec(), AudioCodec::Msbc);

    // Feed a tone at the mSBC rate. The Hands-Free unit must decode the same
    // pitch from the H2-framed stream: a `+BCS` exchange whose link carries
    // noise would show up here as broadband energy instead. The period divides
    // one 120-sample packet, so repeating the block keeps the tone continuous.
    let rate = AudioCodec::Msbc.sample_rate() as f32;
    let tone_hz = 5.0 * rate / 120.0;
    let step = core::f32::consts::TAU * tone_hz / rate;
    let mut phase = 0.0f32;
    let mut tone = [0i16; 120];
    for sample in &mut tone {
        *sample = (phase.sin() * 8_000.0) as i16;
        phase += step;
    }

    let mut received = Vec::new();
    let mut buffer = [0i16; 256];
    for _ in 0..40 {
        let _ = harness.agent.write_pcm_i16(&tone);
        harness.advance(Duration::from_millis(10));
        harness.drive();
        loop {
            let read = harness.hands_free.read_pcm_i16(&mut buffer);
            if read == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..read]);
        }
        if received.len() >= 480 {
            break;
        }
    }
    assert!(received.len() >= 480, "decoded {} samples", received.len());

    // Skip the codec's start-up frames, then estimate the pitch from the zero
    // crossings of a 240-sample window (15 ms, about 10 periods).
    let window = &received[240..480];
    let crossings = window
        .windows(2)
        .filter(|pair| (pair[0] >= 0) != (pair[1] >= 0))
        .count();
    let hertz = crossings as f32 * rate / (2.0 * window.len() as f32);
    assert!(
        (hertz - tone_hz).abs() < 120.0,
        "the decoded tone is {hertz:.0} Hz, expected about {tone_hz:.0} Hz"
    );
}

#[test]
fn enhanced_setup_rejection_falls_back_to_the_legacy_command() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    // A controller that advertises `Enhanced Setup Synchronous Connection` can
    // still reject its codec parameters; the Audio Gateway must retry with the
    // legacy command instead of failing the call.
    harness.pair.ca.set_status(
        op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION,
        Status::INVALID_HCI_COMMAND_PARAMETERS.raw(),
    );

    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();

    assert_eq!(harness.agent.codec(), AudioCodec::Msbc);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc);
    assert!(
        !harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Error(_))),
        "the fallback must not surface the enhanced-setup rejection"
    );
}

#[test]
fn wideband_codec_negotiation_follows_the_hfp_message_directions() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    // Both sides advertise their codec lists with AT+BAC: the Hands-Free unit
    // right after the feature exchange, and the Audio Gateway once the SLC is
    // up (HFP 1.6 section 4.11.1, which is what BlueZ, BTstack, and Zephyr do).
    let brsf = harness
        .at_position(AtOrigin::HandsFree, b"AT+BRSF=759")
        .expect("the Hands-Free unit must report its features");
    let bac = harness
        .at_position(AtOrigin::HandsFree, b"AT+BAC=1,2")
        .expect("the Hands-Free unit must advertise CVSD and mSBC with AT+BAC");
    let cind = harness
        .at_position(AtOrigin::HandsFree, b"AT+CIND=?")
        .expect("the Hands-Free unit must query the indicators");
    assert!(brsf < bac, "AT+BAC must follow AT+BRSF");
    assert!(bac < cind, "AT+BAC must precede AT+CIND=?");

    let ag_bac = harness
        .at_position(AtOrigin::AudioGateway, b"AT+BAC=1,2")
        .expect("the Audio Gateway must advertise its codecs with AT+BAC");
    let ag_cmer = harness
        .at_position(AtOrigin::AudioGateway, b"+CIND: 1,0,0,0,5,0,5")
        .expect("the Audio Gateway must report its indicators");
    assert!(
        ag_bac > ag_cmer,
        "the Audio Gateway advertises its codecs after the SLC is up"
    );

    // The Audio Gateway never sends Hands-Free commands. It selects a codec
    // with the `+BCS` unsolicited result instead of AT+BCC/AT+BCS.
    assert!(
        harness
            .at_lines(AtOrigin::AudioGateway)
            .all(|line| { line != &b"AT+BCC"[..] && !line.starts_with(b"AT+BCS=") }),
        "the Audio Gateway sent a Hands-Free command: {:?}",
        harness.at_lines(AtOrigin::AudioGateway).collect::<Vec<_>>()
    );
    assert!(
        harness
            .at_lines(AtOrigin::HandsFree)
            .all(|line| !line.starts_with(b"+BCS:")),
        "the Hands-Free unit sent an Audio Gateway result"
    );

    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();

    // The Audio Gateway offers mSBC with `+BCS`, and the Hands-Free unit
    // confirms with `AT+BCS`.
    let offer = harness
        .at_position(AtOrigin::AudioGateway, b"+BCS: 2")
        .expect("the Audio Gateway must offer mSBC with +BCS");
    let confirmation = harness
        .at_position(AtOrigin::HandsFree, b"AT+BCS=2")
        .expect("the Hands-Free unit must confirm the codec with AT+BCS");
    assert!(offer < confirmation, "+BCS must precede AT+BCS");
    assert!(
        ag_bac < offer,
        "the Audio Gateway must advertise its codecs before offering one"
    );

    assert_eq!(harness.agent.codec(), AudioCodec::Msbc);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc);
}

#[test]
fn hands_free_requests_audio_with_bcc() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    harness.hands_free.start_audio(harness.pair.now).unwrap();
    harness.wait_for_audio();

    // The Audio Gateway answers the Hands-Free unit's AT+BCC with OK and then
    // offers its codec using `+BCS`; the Hands-Free unit confirms with AT+BCS.
    let request = harness
        .at_position(AtOrigin::HandsFree, b"AT+BCC")
        .expect("the Hands-Free unit must request codec setup with AT+BCC");
    let offer = harness
        .at_position(AtOrigin::AudioGateway, b"+BCS: 2")
        .expect("the Audio Gateway must offer mSBC with +BCS");
    let confirmation = harness
        .at_position(AtOrigin::HandsFree, b"AT+BCS=2")
        .expect("the Hands-Free unit must confirm the codec with AT+BCS");
    assert!(request < offer, "AT+BCC must precede +BCS");
    assert!(offer < confirmation, "+BCS must precede AT+BCS");

    assert_eq!(harness.agent.codec(), AudioCodec::Msbc);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Msbc);
}

#[test]
fn failed_wideband_setup_falls_back_to_cvsd() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    harness.pair.ca.set_status(
        op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION,
        Status::UNSUPPORTED_FEATURE.raw(),
    );

    harness
        .agent
        .set_call_state(harness.pair.now, CallState::Active)
        .unwrap();
    harness.wait_for_audio();

    // The gateway offers CVSD once the mSBC link has failed.
    let offers: Vec<_> = harness
        .at_lines(AtOrigin::AudioGateway)
        .filter(|line| line.starts_with(b"+BCS"))
        .collect();
    assert_eq!(offers, [b"+BCS: 2", b"+BCS: 1"]);
    assert_eq!(harness.agent.codec(), AudioCodec::Cvsd);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Cvsd);
}

#[test]
fn a_call_that_ended_during_the_setup_gets_no_fallback() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();
    harness.pair.ca.set_status(
        op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION,
        Status::UNSUPPORTED_FEATURE.raw(),
    );
    let now = harness.pair.now;
    harness
        .agent
        .set_call_state(now, CallState::Active)
        .unwrap();
    for _ in 0..64 {
        harness.apply_actions();
        if harness
            .at_position(AtOrigin::HandsFree, b"AT+BCS=2")
            .is_some()
        {
            break;
        }
        harness.service_hci();
        harness.pair.pump();
        harness.forward();
    }

    // The setup command is out, and its failure has not arrived yet.
    harness.agent.hang_up(now).unwrap();
    harness.drive();
    assert_eq!(
        harness.at_position(AtOrigin::AudioGateway, b"+BCS: 1"),
        None,
        "{:?}",
        harness.at_trace
    );
    assert!(!harness.agent.is_audio_active());
}

#[test]
fn narrowband_peer_falls_back_to_cvsd() {
    let mut harness = Harness::with_configs(
        HfpConfig::audio_gateway(channel(SERVER_CHANNEL)).with_wideband(true),
        HfpConfig::hands_free(),
        WIDEBAND_AG_DATABASE,
    );
    harness.wait_for_slc();

    harness.agent.incoming_call(harness.pair.now, None).unwrap();
    harness.drive();
    harness.hands_free.answer(harness.pair.now).unwrap();
    harness.wait_for_audio();

    assert_eq!(harness.agent.codec(), AudioCodec::Cvsd);
    assert_eq!(harness.hands_free.codec(), AudioCodec::Cvsd);
}

#[test]
fn hands_free_dials_a_number() {
    let mut harness = Harness::new();
    harness.wait_for_slc();

    let number = PhoneNumber::from_bytes(b"0123456789").unwrap();
    harness.hands_free.dial(harness.pair.now, number).unwrap();
    harness.drive();

    assert!(
        harness
            .agent_events
            .iter()
            .any(|event| matches!(event, HfpEvent::Dial { number: seen, .. } if *seen == number))
    );
    assert_eq!(harness.agent.call_state(), CallState::Dialing);

    harness
        .agent
        .set_call_state(harness.pair.now, CallState::Active)
        .unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.agent.call_state(), CallState::Active);

    // Hold and release exercise AT+CHLD.
    harness.hands_free.hold(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(harness.agent.call_state(), CallState::Held);
    assert!(!harness.agent.is_audio_active());
    harness.hands_free.release(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(harness.agent.call_state(), CallState::Idle);
}

#[test]
fn security_is_required_before_discovery() {
    let mut config = HfpConfig::hands_free();
    config.security = Some(SecurityRequirements::encrypted());
    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(config, shared_pcm::pcm_i16()).unwrap();
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);

    hands_free.connect(now, PEER_B).unwrap();
    hands_free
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
        hands_free.poll_event(),
        Some(HfpEvent::SecurityRequired { .. })
    ));
    assert!(hands_free.poll_action().is_none());

    let mut state = SecurityState::NONE;
    state.authenticated = true;
    state.encryption = EncryptionEnabled::OnAesCcm;
    state.key_size = 16;
    hands_free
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
        hands_free.poll_action(),
        Some(HfpAction::L2cap(L2capAction::SdpConnect { .. }))
    ));
}

#[test]
fn hfp_records_are_valid_for_the_stack() {
    use bt_classic_core::{sdp::BLUETOOTH_PROFILE_DESCRIPTOR_LIST, sdp::Value};
    use bt_classic_hfp::sdp::{HFP_PROFILE, HFP_VERSION_CVSD, HFP_VERSION_WIDEBAND};

    static RECORDS: [ServiceRecord; 2] = *bt_classic_hfp::hfp_records!(
        SERVER_CHANNEL,
        0x0077,
        WIDEBAND_AG_FEATURES,
        HFP_VERSION_WIDEBAND
    );
    static DATABASE: ServiceSet = sdp_services_from_records![RECORDS[0], RECORDS[1]];

    let hands_free = &RECORDS[0];
    let gateway = &RECORDS[1];
    assert!(
        hands_free
            .service_class_ids()
            .any(|uuid| uuid.matches(well_known::HANDS_FREE))
    );
    assert!(
        gateway
            .service_class_ids()
            .any(|uuid| uuid.matches(well_known::HANDS_FREE_AUDIO_GATEWAY))
    );
    assert_eq!(
        server_channel_from_record(hands_free),
        Some(ServerChannel::new(SERVER_CHANNEL).unwrap())
    );
    assert_eq!(
        server_channel_from_record(gateway),
        Some(ServerChannel::new(SERVER_CHANNEL).unwrap())
    );
    assert_eq!(
        hands_free.attribute(SUPPORTED_FEATURES).unwrap().value,
        Value::Uint16(0x0077)
    );
    assert_eq!(
        gateway.attribute(SUPPORTED_FEATURES).unwrap().value,
        Value::Uint16(WIDEBAND_AG_FEATURES)
    );

    for record in [hands_free, gateway] {
        let attribute = record
            .attribute(BLUETOOTH_PROFILE_DESCRIPTOR_LIST)
            .expect("profile descriptor list");
        let Value::Sequence(profiles) = attribute.value else {
            panic!("profile descriptor list is not a sequence");
        };
        let Value::Sequence(fields) = profiles[0] else {
            panic!("profile descriptor is not a sequence");
        };
        assert!(matches!(fields[0], Value::Uuid(uuid) if uuid.matches(HFP_PROFILE)));
        assert_eq!(fields[1], Value::Uint16(HFP_VERSION_WIDEBAND));
    }

    // The narrowband record advertises 1.5.
    static NARROWBAND: [ServiceRecord; 1] = [hfp_hands_free_record!(
        SERVER_CHANNEL,
        0x0077,
        HFP_VERSION_CVSD
    )];
    let attribute = NARROWBAND[0]
        .attribute(BLUETOOTH_PROFILE_DESCRIPTOR_LIST)
        .unwrap();
    let Value::Sequence(profiles) = attribute.value else {
        panic!("profile descriptor list is not a sequence");
    };
    let Value::Sequence(fields) = profiles[0] else {
        panic!("profile descriptor is not a sequence");
    };
    assert_eq!(fields[1], Value::Uint16(HFP_VERSION_CVSD));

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

    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(HfpConfig::hands_free(), shared_pcm::pcm_i16()).unwrap();
    hands_free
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
    hands_free
        .handle_core_event(
            now,
            &Event::ScoConnectionRequest {
                addr: PEER_B,
                link_type: ScoLinkType::Sco,
            },
        )
        .unwrap();
    assert!(matches!(
        hands_free.poll_action(),
        Some(HfpAction::AcceptSco { handle: acl, .. }) if acl == handle
    ));

    let mut config = HfpConfig::hands_free();
    config.accept_sco = false;
    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(config, shared_pcm::pcm_i16()).unwrap();
    hands_free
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
    hands_free
        .handle_core_event(
            now,
            &Event::ScoConnectionRequest {
                addr: PEER_B,
                link_type: ScoLinkType::Sco,
            },
        )
        .unwrap();
    assert!(matches!(
        hands_free.poll_action(),
        Some(HfpAction::RejectSco { handle: acl, .. }) if acl == handle
    ));
}

#[test]
fn incoming_esco_request_accepts_with_cvsd_esco_parameters() {
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);

    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(HfpConfig::hands_free(), shared_pcm::pcm_i16()).unwrap();
    hands_free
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
    // A peer Audio Gateway may request eSCO even for narrowband CVSD. The
    // accept must then carry an eSCO block, not the basic SCO HV3 packet type.
    hands_free
        .handle_core_event(
            now,
            &Event::ScoConnectionRequest {
                addr: PEER_B,
                link_type: ScoLinkType::Esco,
            },
        )
        .unwrap();
    let Some(HfpAction::AcceptSco { params, .. }) = hands_free.poll_action() else {
        panic!("expected an accept action");
    };
    assert_eq!(params.link_type, ScoLinkType::Esco);
    let esco = params.esco.expect("the CVSD accept needs eSCO parameters");
    assert_eq!(esco.transmit_coding_format, CodingFormat::CVSD);
    assert_eq!(esco.receive_coding_format, CodingFormat::CVSD);
    assert_ne!(
        params.packet_type & ScoParams::packet_type_mask(ScoLinkType::Esco),
        0,
        "the accept must select an eSCO packet type"
    );
}

#[test]
fn transmit_underrun_is_reported_once() {
    let handle = ConnHandle::new(1).unwrap();
    let sco = ConnHandle::new(2).unwrap();
    let now = Instant::from_micros(0);
    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(HfpConfig::hands_free(), shared_pcm::pcm_i16()).unwrap();
    hands_free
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
    hands_free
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
    while hands_free.poll_event().is_some() {}

    assert!(hands_free.poll_action().is_none());
    assert!(matches!(
        hands_free.poll_event(),
        Some(HfpEvent::PcmUnderrun { .. })
    ));

    let deadline = hands_free.next_deadline().unwrap();
    hands_free.handle_timeout(deadline);
    assert!(hands_free.poll_action().is_none());
    assert!(hands_free.poll_event().is_none());
}

#[test]
fn late_service_does_not_slow_the_transmit_audio() {
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);
    let mut hands_free: DefaultHfpHandsFree<'static> =
        HfpHandsFree::new(HfpConfig::hands_free(), shared_pcm::pcm_i16()).unwrap();
    hands_free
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
    hands_free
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

    // Every deadline is serviced one millisecond late for ten seconds.
    let mut octets = 0;
    loop {
        let deadline = hands_free.next_deadline().unwrap();
        if deadline.as_micros() >= 10_000_000 {
            break;
        }
        hands_free.write_pcm(&[0; 60]).unwrap();
        hands_free.handle_timeout(deadline.wrapping_add(Duration::from_millis(1)));
        while let Some(action) = hands_free.poll_action() {
            if let HfpAction::SendSco { data, .. } = action {
                octets += data.len();
            }
        }
    }
    assert!(octets >= 79_900, "sent {octets} of 80000 octets");
}

#[test]
fn pcm_overrun_is_reported() {
    let mut config = HfpConfig::hands_free();
    config.security = None;
    let mut hands_free = HfpHandsFree::<60, 16>::new(config, shared_pcm::pcm_i16_sized(8)).unwrap();
    let handle = ConnHandle::new(1).unwrap();
    let now = Instant::from_micros(0);
    hands_free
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
    hands_free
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

    assert_eq!(hands_free.write_pcm(&[1, 2, 3, 4, 5]).unwrap(), 5);
    assert_eq!(hands_free.write_pcm(&[6, 7, 8, 9]).unwrap(), 3);
    let mut events = Vec::new();
    while let Some(event) = hands_free.poll_event() {
        events.push(event);
    }
    assert!(
        events
            .iter()
            .any(|event| matches!(event, HfpEvent::PcmOverrun { frames: 1, .. }))
    );
}

#[test]
fn default_indicators_match_the_ag_layout() {
    assert_eq!(Indicators::DEFAULT.service, 1);
    assert_eq!(Indicators::DEFAULT.call, 0);
    assert_eq!(Indicators::DEFAULT.call_setup, 0);
    assert_eq!(Indicators::DEFAULT.call_held, 0);
    assert_eq!(Indicators::DEFAULT.signal, 5);
    assert_eq!(Indicators::DEFAULT.roam, 0);
    assert_eq!(Indicators::DEFAULT.battery, 5);
    assert_eq!(
        CallState::from_indicators(CallState::Incoming.apply(Indicators::DEFAULT)),
        CallState::Incoming
    );
    assert_eq!(
        CallState::from_indicators(CallState::ActiveAndHeld.apply(Indicators::DEFAULT)),
        CallState::ActiveAndHeld
    );
}

#[test]
fn a_gateway_advertising_hfp_096_skips_the_feature_exchange() {
    let mut harness = Harness::with_old_gateway();
    harness.wait_for_slc();

    assert!(harness.agent.is_connected());
    assert!(harness.hands_free.is_connected());
    assert!(
        !harness
            .at_lines(AtOrigin::HandsFree)
            .any(|line| line.starts_with(b"AT+BRSF")),
        "an HFP 0.96 gateway must not receive AT+BRSF: {:?}",
        harness.at_trace
    );
    assert!(
        harness
            .at_lines(AtOrigin::HandsFree)
            .any(|line| line == &b"AT+CIND=?"[..]),
        "the SLC must continue with the indicator setup: {:?}",
        harness.at_trace
    );
    assert_eq!(
        harness.hands_free.peer_features() as u16,
        CVSD_AG_FEATURES & 0x1f,
        "the SDP features replace the unsupported feature exchange"
    );
}

#[test]
fn a_gateway_that_rejects_the_feature_exchange_still_completes_the_slc() {
    let mut harness = Harness::new();
    harness.suppress_agent_input = Some(b"AT+BRSF".to_vec());
    harness.drive_until_line(AtOrigin::HandsFree, b"AT+BRSF=119");

    // The gateway never answers, so send the rejection it should have sent.
    harness.inject_at_from_agent(b"\r\nERROR\r\n");
    harness.wait_for_slc();

    assert!(harness.agent.is_connected());
    assert!(harness.hands_free.is_connected());
    assert!(
        harness
            .at_lines(AtOrigin::HandsFree)
            .any(|line| line == &b"AT+CIND=?"[..]),
        "the SLC must continue with the indicator setup: {:?}",
        harness.at_trace
    );
    assert_eq!(harness.hands_free.protocol_errors(), 0);
}

#[test]
fn a_gateway_with_an_ag_uuid_profile_descriptor_still_exchanges_features() {
    // Bumble's Audio Gateway record describes the profile with the AG service
    // UUID, so the Hands-Free version lookup finds nothing. This must not be
    // mistaken for an HFP 0.96 gateway.
    let mut harness = Harness::with_configs(
        HfpConfig::audio_gateway(channel(SERVER_CHANNEL)),
        HfpConfig::hands_free(),
        BUMBLE_AG_DATABASE,
    );
    harness.wait_for_slc();

    assert!(
        harness
            .at_lines(AtOrigin::HandsFree)
            .any(|line| line.starts_with(b"AT+BRSF")),
        "a missing profile version must not skip AT+BRSF: {:?}",
        harness.at_trace
    );
    assert_eq!(
        harness.hands_free.peer_features() as u16,
        CVSD_AG_FEATURES,
        "the feature exchange must supply the AG features"
    );
}

#[test]
fn gateway_accepts_call_waiting_with_a_service_class() {
    let mut harness = Harness::new();
    harness.wait_for_slc();

    // Some units append the 3GPP service class after the HFP parameter.
    harness.inject_at_from_hands_free(b"AT+CCWA=1,1\r");
    harness.drive();

    assert!(
        harness
            .at_lines(AtOrigin::AudioGateway)
            .any(|line| line == &b"OK"[..]),
        "the gateway must accept the command: {:?}",
        harness.at_trace
    );
    assert_eq!(harness.agent.protocol_errors(), 0);
}

#[test]
fn an_unsupported_codec_offer_makes_the_hands_free_re_advertise() {
    let mut harness = Harness::wideband();
    harness.wait_for_slc();

    let before = harness
        .at_lines(AtOrigin::HandsFree)
        .filter(|line| *line == &b"AT+BAC=1,2"[..])
        .count();
    assert_eq!(before, 1, "the SLC advertises the codec list once");

    // A codec this implementation does not know must be rejected by
    // re-advertising the supported list, not by silently ignoring it.
    harness.inject_at_from_agent(b"\r\n+BCS: 3\r\n");
    harness.drive();

    let after = harness
        .at_lines(AtOrigin::HandsFree)
        .filter(|line| *line == &b"AT+BAC=1,2"[..])
        .count();
    assert_eq!(
        after, 2,
        "the Hands-Free unit must re-advertise its codecs: {:?}",
        harness.at_trace
    );
}

/// A controller may stop taking audio, for example because it does not report
/// completed packets. Its clock may also be slower than the clock of the host,
/// which fills the queues in a long call. Both cost packets, not the call.
#[test]
fn a_controller_that_takes_no_audio_does_not_end_the_call() {
    let mut harness = Harness::new();
    harness.wait_for_slc();
    let start = harness.pair.now;
    harness.agent.start_audio(start).unwrap();
    harness.wait_for_audio();
    let sco = harness.sco_handle;
    let mut pending = PendingActions::new();
    let mut buffer = [0; 256];
    let mut sent = [0_u16; 2];
    for ms in 0..1_000 {
        let now = harness.pair.now.wrapping_add(Duration::from_millis(ms));
        let resumed = usize::from(ms >= 500);
        let _ = harness.agent.write_pcm(&[0; 60]);
        harness.agent.handle_timeout(now);
        drive(&mut harness.agent, &mut harness.pair.a, now, &mut pending).unwrap();
        while harness.pair.a.poll_sco(&mut buffer).is_some() {
            sent[resumed] += 1;
        }
        if resumed == 1 {
            let outstanding = harness.pair.a.outstanding_sco_packets();
            harness
                .pair
                .ca
                .completed_packets(&mut harness.pair.a, now, sco, outstanding);
        }
        while harness.pair.a.poll_event().is_some() {}
    }
    assert!(pending.sco.dropped_sends() > 50, "{pending:?}");
    assert!(sent[1] > 60, "{sent:?} packets");
}
