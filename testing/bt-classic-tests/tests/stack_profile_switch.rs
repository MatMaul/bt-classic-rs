//! End-to-end A2DP-to-HFP profile switch over one simulated ACL link.
//!
//! One side is an Audio Gateway: it is also the A2DP source, so it streams
//! media first, suspends the stream, and then opens the HFP service-level
//! connection to the same device. The other side is an A2DP sink that is also
//! an HFP Hands-Free unit. Both profiles share one ACL link and one core stack
//! on each side, the way the `audio_source` example composes them.
//!
//! The test asserts media decodes during the A2DP phase, that the switch
//! suspends the stream without tearing it down, that SCO audio flows in both
//! directions during the HFP call, and that A2DP can resume afterwards.

mod support;

use bt_classic_a2dp::{
    A2dpEvent, A2dpSink, A2dpSource, SinkConfig, SinkState, SourceConfig, SourceState,
    sdp as a2dp_sdp,
};
use bt_classic_core::{
    ConnHandle, Duration, PsmPolicy, ScoLinkType, ScoParams, ServiceRecord, Status, VoiceSetting,
    hci::codes::op, sdp_records,
};
use bt_classic_hfp::{
    CallState, HfpAudioGateway, HfpConfig, HfpEvent, HfpFacade, HfpHandsFree, HfpInput,
};
use bt_classic_tests::support::{
    a2dp as shared_a2dp, hfp as shared_hfp,
    pending::{PendingL2cap, PendingSco},
    record::drain_core,
};
use support::stack::{PEER_A, PEER_B, Pair};

const RFCOMM_PSM: u16 = 0x0003;
/// The Audio Gateway's RFCOMM server channel.
const AG_CHANNEL: u8 = 3;
/// The Hands-Free unit's own RFCOMM server channel, used for the AG-initiated
/// SLC.
const HF_CHANNEL: u8 = 7;
const AG_FEATURES: u16 = 0x01eb;
const HF_FEATURES: u16 = 0x0077;
const AG_VERSION: u16 = 0x0105;

static AG_HFP_RECORDS: [ServiceRecord; 1] =
    *bt_classic_hfp::hfp_audio_gateway_record!(AG_CHANNEL, AG_FEATURES, AG_VERSION);
static HF_RECORDS: [ServiceRecord; 1] =
    *bt_classic_hfp::hfp_hands_free_record!(HF_CHANNEL, HF_FEATURES, AG_VERSION);

/// The Audio Gateway advertises the A2DP source it streams from and the HFP
/// Audio Gateway it becomes when a call arrives.
static AG_DATABASE: &[ServiceRecord] =
    sdp_records![a2dp_sdp::AUDIO_SOURCE_RECORD, AG_HFP_RECORDS[0]];
/// The headset advertises the A2DP sink and the Hands-Free unit.
static HF_DATABASE: &[ServiceRecord] = sdp_records![a2dp_sdp::AUDIO_SINK_RECORD, HF_RECORDS[0]];

struct Harness {
    pair: Pair,
    /// Whether our side is the HFP Audio Gateway. The A2DP source always lives
    /// on the same side as the Audio Gateway.
    local_audio_gateway: bool,
    source: A2dpSource,
    sink: A2dpSink,
    agent: HfpAudioGateway,
    hands_free: HfpHandsFree,
    source_events: Vec<A2dpEvent>,
    sink_events: Vec<A2dpEvent>,
    agent_events: Vec<HfpEvent>,
    hands_free_events: Vec<HfpEvent>,
    pending_a: PendingL2cap,
    pending_b: PendingL2cap,
    sco_a: PendingSco,
    sco_b: PendingSco,
    sco_handle: ConnHandle,
    hands_free_audio: bool,
    phase: f32,
    channels: usize,
    sample_rate: u32,
}

impl Harness {
    /// Builds the two stacks. With `local_audio_gateway`, our side is the
    /// Audio Gateway and A2DP source; otherwise our side is the Hands-Free
    /// unit and A2DP sink, and the peer is the Audio Gateway and source.
    fn new(local_audio_gateway: bool) -> Self {
        let mut a_config = bt_classic_core::StackConfig::default();
        let mut b_config = bt_classic_core::StackConfig::default();
        if local_audio_gateway {
            a_config.sdp.server = Some(AG_DATABASE);
            b_config.sdp.server = Some(HF_DATABASE);
        } else {
            a_config.sdp.server = Some(HF_DATABASE);
            b_config.sdp.server = Some(AG_DATABASE);
        }

        let mut pair = Pair::with_configs(1024, a_config, b_config);
        pair.a
            .register_psm(shared_a2dp::PSM, shared_a2dp::policy())
            .unwrap();
        pair.b
            .register_psm(shared_a2dp::PSM, shared_a2dp::policy())
            .unwrap();
        pair.a
            .register_psm(RFCOMM_PSM, PsmPolicy::manual(672))
            .unwrap();
        pair.b
            .register_psm(RFCOMM_PSM, PsmPolicy::manual(672))
            .unwrap();

        let handle = pair.handle;
        let now = pair.now;
        let mut source = A2dpSource::new(SourceConfig::default()).unwrap();
        let mut sink = A2dpSink::new(SinkConfig::default()).unwrap();
        let mut agent = HfpAudioGateway::new(HfpConfig::audio_gateway(AG_CHANNEL)).unwrap();
        let mut hands_free = HfpHandsFree::new(HfpConfig {
            server_channel: HF_CHANNEL,
            ..HfpConfig::hands_free()
        })
        .unwrap();

        // Each stack's peer address follows the simulated link, not the
        // profile role: stack A talks to `PEER_A` and stack B to `PEER_B`.
        let (source_addr, sink_addr) = if local_audio_gateway {
            (PEER_A, PEER_B)
        } else {
            (PEER_B, PEER_A)
        };

        source
            .handle_core_event(
                now,
                bt_classic_a2dp::A2dpInput::Connected {
                    handle,
                    addr: source_addr,
                },
            )
            .unwrap();
        sink.handle_core_event(
            now,
            bt_classic_a2dp::A2dpInput::Connected {
                handle,
                addr: sink_addr,
            },
        )
        .unwrap();
        agent
            .handle_core_event(
                now,
                HfpInput::Connected {
                    handle,
                    addr: source_addr,
                },
            )
            .unwrap();
        hands_free
            .handle_core_event(
                now,
                HfpInput::Connected {
                    handle,
                    addr: sink_addr,
                },
            )
            .unwrap();

        sink.listen(now).unwrap();
        source.connect(now, source_addr).unwrap();
        if local_audio_gateway {
            // The Hands-Free unit listens so the Audio Gateway can initiate
            // the SLC once A2DP has been suspended.
            hands_free.listen(now).unwrap();
        } else {
            // The Audio Gateway listens so our Hands-Free unit can initiate
            // the SLC after the media stream is suspended.
            agent.listen(now).unwrap();
        }

        let mut harness = Self {
            pair,
            local_audio_gateway,
            source,
            sink,
            agent,
            hands_free,
            source_events: Vec::new(),
            sink_events: Vec::new(),
            agent_events: Vec::new(),
            hands_free_events: Vec::new(),
            pending_a: PendingL2cap::default(),
            pending_b: PendingL2cap::default(),
            sco_a: PendingSco::new(true),
            sco_b: PendingSco::new(true),
            sco_handle: ConnHandle::new(2).unwrap(),
            hands_free_audio: false,
            phase: 0.0,
            channels: 2,
            sample_rate: 44_100,
        };
        harness.wait_for_streaming();
        harness
    }

    fn forward(&mut self) {
        let now = self.pair.now;
        for record in drain_core(&mut self.pair.a) {
            if self.local_audio_gateway {
                if let Some(input) = shared_a2dp::input(&record) {
                    if self.source.handle_core_event(now, input).is_err() {
                        // Errors are reported through the event queue.
                    }
                }
                if let Some(input) = shared_hfp::input(&record) {
                    if self.agent.handle_core_event(now, input).is_err() {}
                }
            } else {
                if let Some(input) = shared_a2dp::input(&record) {
                    if self.sink.handle_core_event(now, input).is_err() {}
                }
                if let Some(input) = shared_hfp::input(&record) {
                    if self.hands_free.handle_core_event(now, input).is_err() {}
                }
            }
        }
        for record in drain_core(&mut self.pair.b) {
            if self.local_audio_gateway {
                if let Some(input) = shared_a2dp::input(&record) {
                    if self.sink.handle_core_event(now, input).is_err() {}
                }
                if let Some(input) = shared_hfp::input(&record) {
                    if self.hands_free.handle_core_event(now, input).is_err() {}
                }
            } else {
                if let Some(input) = shared_a2dp::input(&record) {
                    if self.source.handle_core_event(now, input).is_err() {}
                }
                if let Some(input) = shared_hfp::input(&record) {
                    if self.agent.handle_core_event(now, input).is_err() {}
                }
            }
        }

        // The simulated link does not carry SCO packets between the two stacks,
        // so mirror the audio link state on the Hands-Free side. The Hands-Free
        // unit sits on stack B when the AG is local and on stack A otherwise.
        let hands_free_addr = if self.local_audio_gateway {
            PEER_B
        } else {
            PEER_A
        };
        if self.agent.is_audio_active() && !self.hands_free_audio {
            self.hands_free_audio = true;
            self.hands_free
                .handle_core_event(
                    now,
                    HfpInput::ScoConnected {
                        handle: self.sco_handle,
                        acl_handle: self.pair.handle,
                        addr: hands_free_addr,
                        link_type: ScoLinkType::Sco,
                    },
                )
                .unwrap();
        } else if !self.agent.is_audio_active() && self.hands_free_audio {
            self.hands_free_audio = false;
            self.hands_free
                .handle_core_event(
                    now,
                    HfpInput::ScoDisconnected {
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
            .expect("retry headset actions");
        self.sco_a.retry(&mut self.pair.a).expect("retry agent SCO");
        self.sco_b
            .retry(&mut self.pair.b)
            .expect("retry headset SCO");

        if self.local_audio_gateway {
            while let Some(action) = self.source.poll_action() {
                shared_a2dp::apply_action(&mut self.pair.a, now, action, &mut self.pending_a)
                    .expect("apply A2DP source action");
            }
            while let Some(action) = self.sink.poll_action() {
                shared_a2dp::apply_action(&mut self.pair.b, now, action, &mut self.pending_b)
                    .expect("apply A2DP sink action");
            }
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
                        HfpInput::ScoData {
                            handle: self.sco_handle,
                            packet_status: 0,
                            data: &data,
                        },
                    )
                    .unwrap();
            }
            while let Some(data) = self.sco_b.captured.pop_front() {
                self.agent
                    .handle_core_event(
                        now,
                        HfpInput::ScoData {
                            handle: self.sco_handle,
                            packet_status: 0,
                            data: &data,
                        },
                    )
                    .unwrap();
            }
        } else {
            while let Some(action) = self.source.poll_action() {
                shared_a2dp::apply_action(&mut self.pair.b, now, action, &mut self.pending_b)
                    .expect("apply A2DP source action");
            }
            while let Some(action) = self.sink.poll_action() {
                shared_a2dp::apply_action(&mut self.pair.a, now, action, &mut self.pending_a)
                    .expect("apply A2DP sink action");
            }
            while let Some(action) = self.agent.poll_action() {
                shared_hfp::apply_action(
                    &mut self.pair.b,
                    now,
                    action,
                    &mut self.pending_b,
                    &mut self.sco_b,
                )
                .expect("apply Audio Gateway action");
            }
            while let Some(action) = self.hands_free.poll_action() {
                shared_hfp::apply_action(
                    &mut self.pair.a,
                    now,
                    action,
                    &mut self.pending_a,
                    &mut self.sco_a,
                )
                .expect("apply Hands-Free action");
            }

            while let Some(data) = self.sco_b.captured.pop_front() {
                self.hands_free
                    .handle_core_event(
                        now,
                        HfpInput::ScoData {
                            handle: self.sco_handle,
                            packet_status: 0,
                            data: &data,
                        },
                    )
                    .unwrap();
            }
            while let Some(data) = self.sco_a.captured.pop_front() {
                self.agent
                    .handle_core_event(
                        now,
                        HfpInput::ScoData {
                            handle: self.sco_handle,
                            packet_status: 0,
                            data: &data,
                        },
                    )
                    .unwrap();
            }
        }
    }

    /// Completes the synchronous-connection HCI commands the two fake
    /// controllers receive.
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
                    assert_eq!(
                        u16::from_le_bytes([command.packet[15], command.packet[16]]),
                        VoiceSetting::CVSD.raw(),
                    );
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
                        ScoLinkType::Esco.to_hci(),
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
        while let Some(event) = self.source.poll_event() {
            self.source_events.push(event);
        }
        while let Some(event) = self.sink.poll_event() {
            self.sink_events.push(event);
        }
        while let Some(event) = self.agent.poll_event() {
            self.agent_events.push(event);
        }
        while let Some(event) = self.hands_free.poll_event() {
            self.hands_free_events.push(event);
        }
    }

    fn event_count(&self) -> usize {
        self.source_events.len()
            + self.sink_events.len()
            + self.agent_events.len()
            + self.hands_free_events.len()
    }

    fn drive(&mut self) {
        let mut idle = 0;
        for _ in 0..512 {
            let before = self.event_count();
            self.forward();
            self.apply_actions();
            self.service_hci();
            self.pair.pump();
            self.forward();

            let now = self.pair.now;
            self.source.handle_timeout(now);
            self.sink.handle_timeout(now);
            self.agent.handle_timeout(now);
            self.hands_free.handle_timeout(now);
            self.collect_events();

            let progressed = self.event_count() != before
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
        panic!("A2DP/HFP simulation did not settle");
    }

    fn advance(&mut self, duration: Duration) {
        self.pair.now = self.pair.now.wrapping_add(duration);
    }

    fn wait_until(&mut self, mut predicate: impl FnMut(&Self) -> bool, message: &str) {
        for _ in 0..128 {
            self.drive();
            if predicate(self) {
                return;
            }
            self.advance(Duration::from_millis(5));
        }
        panic!("{message}");
    }

    fn wait_for_streaming(&mut self) {
        self.wait_until(
            |harness| {
                harness.source.state() == SourceState::Streaming
                    && harness.sink.state() == SinkState::Streaming
            },
            "the A2DP stream did not start",
        );
    }

    fn wait_for_suspended(&mut self) {
        self.wait_until(
            |harness| {
                harness.source.state() == SourceState::Suspended
                    && harness.sink.state() == SinkState::Suspended
            },
            "the A2DP stream did not suspend",
        );
    }

    fn wait_for_slc(&mut self) {
        self.wait_until(
            |harness| harness.agent.is_connected() && harness.hands_free.is_connected(),
            "the HFP service-level connection did not open",
        );
    }

    fn wait_for_audio(&mut self) {
        for _ in 0..128 {
            self.drive();
            if self.agent.is_audio_active() && self.hands_free.is_audio_active() {
                return;
            }
            self.advance(Duration::from_millis(5));
        }
        panic!(
            "the HFP audio link did not start: agent {:?} hands-free {:?}; \
             agent events {:?}; hands-free events {:?}",
            self.agent.state(),
            self.hands_free.state(),
            self.agent_events,
            self.hands_free_events,
        );
    }

    fn wait_for_audio_gone(&mut self) {
        self.wait_until(
            |harness| !harness.agent.is_audio_active() && !harness.hands_free.is_audio_active(),
            "the HFP audio link did not stop",
        );
    }

    /// Produces `packets` RTP media packets and returns the decoded PCM.
    fn stream_a2dp(&mut self, packets: usize) -> Vec<i16> {
        let mut decoded = Vec::new();
        let mut produced = 0usize;
        for _ in 0..256 {
            self.advance(Duration::from_millis(24));
            let now = self.pair.now;
            self.source.handle_timeout(now);
            self.sink.handle_timeout(now);
            self.forward();

            if self.source.buffered_frames() < 20 {
                self.fill_pcm();
            }
            if let Some(media) = self.source.poll_media() {
                let cid = media.cid;
                let data = media.data.to_vec();
                if self.local_audio_gateway {
                    self.pair
                        .a
                        .l2cap_send(cid, &data)
                        .expect("media packet fits the channel MTU");
                } else {
                    self.pair
                        .b
                        .l2cap_send(cid, &data)
                        .expect("media packet fits the channel MTU");
                }
                produced += 1;
            }

            self.apply_actions();
            self.pair.pump();
            self.forward();
            self.collect_events();

            let mut buffer = [0i16; 4096];
            let read = self.sink.read_pcm(&mut buffer);
            decoded.extend_from_slice(&buffer[..read]);

            if produced >= packets {
                break;
            }
        }
        assert!(
            produced >= packets,
            "the source produced {produced} of {packets} media packets"
        );
        assert!(
            decoded.iter().any(|sample| *sample != 0),
            "the A2DP sink decoded only silence"
        );
        decoded
    }

    fn fill_pcm(&mut self) {
        let mut pcm = [0i16; 2048];
        let channels = self.channels.max(1);
        let frames = pcm.len() / channels;
        let step = core::f32::consts::TAU * 1000.0 / self.sample_rate as f32;
        for frame in 0..frames {
            let sample = (self.phase.sin() * 6000.0) as i16;
            for channel in 0..channels {
                pcm[frame * channels + channel] = sample;
            }
            self.phase += step;
            if self.phase > core::f32::consts::TAU {
                self.phase -= core::f32::consts::TAU;
            }
        }
        let _ = self.source.write_pcm(&pcm);
    }

    fn transfer_from_agent(&mut self, expected: &[i8]) -> Vec<i8> {
        let mut received = Vec::new();
        let mut buffer = [0i8; 256];
        for _ in 0..64 {
            self.advance(Duration::from_millis(10));
            self.drive();
            loop {
                let read = self.hands_free.read_pcm(&mut buffer);
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
            if received.len() >= expected.len() {
                received.truncate(expected.len());
                break;
            }
        }
        received
    }

    fn transfer_from_hands_free(&mut self, expected: &[i8]) -> Vec<i8> {
        let mut received = Vec::new();
        let mut buffer = [0i8; 256];
        for _ in 0..64 {
            self.advance(Duration::from_millis(10));
            self.drive();
            loop {
                let read = self.agent.read_pcm(&mut buffer);
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
            if received.len() >= expected.len() {
                received.truncate(expected.len());
                break;
            }
        }
        received
    }
}

#[test]
fn a2dp_streams_then_switches_to_hfp_audio_both_ways() {
    let mut harness = Harness::new(true);

    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Configured { .. }))
    );
    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    );
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    );

    // Play a little media before switching profiles.
    let decoded = harness.stream_a2dp(12);
    assert!(
        decoded.len() > 1000,
        "the sink decoded only {} samples",
        decoded.len()
    );

    // Switching to HFP suspends the stream instead of tearing it down.
    let now = harness.pair.now;
    harness.source.suspend(now).unwrap();
    harness.wait_for_suspended();
    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Suspended { .. }))
    );
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Suspended { .. }))
    );
    assert_eq!(harness.source.state(), SourceState::Suspended);
    assert_eq!(harness.sink.state(), SinkState::Suspended);

    // The Audio Gateway opens the HFP SLC to the same device while the A2DP
    // stream stays suspended.
    let now = harness.pair.now;
    harness.agent.connect(now, PEER_A).unwrap();
    harness.wait_for_slc();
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
    assert_eq!(harness.agent.peer_features(), u32::from(HF_FEATURES));

    // A call takes over the link: the headset answers and SCO audio starts.
    let now = harness.pair.now;
    harness.agent.incoming_call(now, None).unwrap();
    harness.wait_until(
        |harness| {
            harness
                .hands_free_events
                .iter()
                .any(|event| matches!(event, HfpEvent::Ring { .. }))
        },
        "the headset did not receive RING",
    );
    let now = harness.pair.now;
    harness.hands_free.answer(now).unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.agent.call_state(), CallState::Active);
    assert_eq!(harness.hands_free.call_state(), CallState::Active);

    // PCM travels in both directions during the HFP call.
    let to_headset: Vec<i8> = (0..60).map(|index| (index as i8).wrapping_mul(3)).collect();
    assert_eq!(
        harness.agent.write_pcm(&to_headset).unwrap(),
        to_headset.len()
    );
    assert_eq!(harness.transfer_from_agent(&to_headset), to_headset);

    let to_gateway: Vec<i8> = (0..60)
        .map(|index| 100i8.wrapping_sub(index as i8))
        .collect();
    assert_eq!(
        harness.hands_free.write_pcm(&to_gateway).unwrap(),
        to_gateway.len()
    );
    assert_eq!(harness.transfer_from_hands_free(&to_gateway), to_gateway);

    // Hanging up tears down SCO and leaves the suspended A2DP stream intact.
    let now = harness.pair.now;
    harness.hands_free.hang_up(now).unwrap();
    harness.wait_for_audio_gone();
    assert_eq!(harness.agent.call_state(), CallState::Idle);
    assert_eq!(harness.source.state(), SourceState::Suspended);
    assert_eq!(harness.sink.state(), SinkState::Suspended);

    // The media stream can take the link back without a new ACL connection.
    let now = harness.pair.now;
    harness.source.resume(now).unwrap();
    harness.wait_for_streaming();
    let decoded = harness.stream_a2dp(4);
    assert!(!decoded.is_empty());
    assert!(
        harness
            .source_events
            .iter()
            .filter(|event| matches!(event, A2dpEvent::Streaming { .. }))
            .count()
            >= 2
    );

    // The HFP session can be closed while A2DP keeps streaming.
    let now = harness.pair.now;
    harness.agent.disconnect(now).unwrap();
    harness.drive();
    assert!(!harness.agent.is_connected());
    assert!(!harness.hands_free.is_connected());
    assert_eq!(harness.source.state(), SourceState::Streaming);
    assert_eq!(harness.sink.state(), SinkState::Streaming);

    assert_eq!(harness.agent.protocol_errors(), 0);
    assert_eq!(harness.hands_free.protocol_errors(), 0);
}

#[test]
fn a2dp_streams_then_switches_to_hfp_audio_with_the_gateway_on_the_peer() {
    let mut harness = Harness::new(false);

    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Configured { .. }))
    );
    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    );
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    );

    let decoded = harness.stream_a2dp(12);
    assert!(
        decoded.len() > 1000,
        "the sink decoded only {} samples",
        decoded.len()
    );

    // The peer is the Audio Gateway and A2DP source; our side is the
    // Hands-Free unit and sink. The source still suspends media for the call.
    let now = harness.pair.now;
    harness.source.suspend(now).unwrap();
    harness.wait_for_suspended();
    assert_eq!(harness.source.state(), SourceState::Suspended);
    assert_eq!(harness.sink.state(), SinkState::Suspended);

    // Our Hands-Free unit opens the SLC to the peer Audio Gateway.
    let now = harness.pair.now;
    harness.hands_free.connect(now, PEER_A).unwrap();
    harness.wait_for_slc();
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
    assert_eq!(harness.hands_free.peer_features(), u32::from(AG_FEATURES));
    assert_eq!(harness.agent.peer_features(), u32::from(HF_FEATURES));

    // The peer Audio Gateway rings; our unit answers and SCO audio starts.
    let now = harness.pair.now;
    harness.agent.incoming_call(now, None).unwrap();
    harness.wait_until(
        |harness| {
            harness
                .hands_free_events
                .iter()
                .any(|event| matches!(event, HfpEvent::Ring { .. }))
        },
        "the Hands-Free unit did not receive RING",
    );
    let now = harness.pair.now;
    harness.hands_free.answer(now).unwrap();
    harness.wait_for_audio();
    assert_eq!(harness.agent.call_state(), CallState::Active);
    assert_eq!(harness.hands_free.call_state(), CallState::Active);

    // PCM travels from our Hands-Free unit to the peer gateway and back.
    let to_gateway: Vec<i8> = (0..60).map(|index| (index as i8).wrapping_mul(3)).collect();
    assert_eq!(
        harness.hands_free.write_pcm(&to_gateway).unwrap(),
        to_gateway.len()
    );
    assert_eq!(harness.transfer_from_hands_free(&to_gateway), to_gateway);

    let to_hands_free: Vec<i8> = (0..60)
        .map(|index| 100i8.wrapping_sub(index as i8))
        .collect();
    assert_eq!(
        harness.agent.write_pcm(&to_hands_free).unwrap(),
        to_hands_free.len()
    );
    assert_eq!(harness.transfer_from_agent(&to_hands_free), to_hands_free);

    // Hanging up tears down SCO and leaves the suspended A2DP stream intact.
    let now = harness.pair.now;
    harness.hands_free.hang_up(now).unwrap();
    harness.wait_for_audio_gone();
    assert_eq!(harness.agent.call_state(), CallState::Idle);
    assert_eq!(harness.source.state(), SourceState::Suspended);
    assert_eq!(harness.sink.state(), SinkState::Suspended);

    // The media stream resumes without a new ACL connection.
    let now = harness.pair.now;
    harness.source.resume(now).unwrap();
    harness.wait_for_streaming();
    let decoded = harness.stream_a2dp(4);
    assert!(!decoded.is_empty());

    // Closing the SLC leaves A2DP streaming on the same link.
    let now = harness.pair.now;
    harness.hands_free.disconnect(now).unwrap();
    harness.drive();
    assert!(!harness.hands_free.is_connected());
    assert!(!harness.agent.is_connected());
    assert_eq!(harness.source.state(), SourceState::Streaming);
    assert_eq!(harness.sink.state(), SinkState::Streaming);

    assert_eq!(harness.hands_free.protocol_errors(), 0);
    assert_eq!(harness.agent.protocol_errors(), 0);
}
