//! Shared harness for the live A2DP interoperability tests.
//!
//! The Bumble, BTstack, and Zephyr peers all drive the same Rust-side A2DP
//! facades, so the transport setup, profile pumping, and state waiting helpers
//! live here. Peer-specific test logic stays in each `interop_*.rs` file.
#![allow(dead_code)]

use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::{A2dpEvent, A2dpInput, A2dpSink, A2dpSource, SinkConfig, SourceConfig, sdp};
use bt_classic_core::{
    ConnHandle, ErtmParams, Instant, L2capModeMask, PsmPolicy, ScanEnable, StackConfig,
};
use bt_classic_sbc::{
    AllocationMethod, BitpoolPolicy, Blocks, Capabilities, ChannelMode, Config as SbcConfig,
    Preferences, SamplingFrequency, Subbands,
};

use super::interop::{
    Clock, HciLink, InteropProfile, PEER_ADDR, Peer, PeerOptions, PeerRole, PeerScenario,
    connect_encrypted, forward_sink, forward_source,
};

/// The AVDTP PSM every live peer registers.
pub const A2DP_PSM: u16 = 0x0019;

/// The number of RTP packets each live streaming test exchanges.
pub const PACKETS: u32 = 60;

pub fn policy() -> PsmPolicy {
    PsmPolicy::manual(672)
        .with_accept_modes(L2capModeMask::BASIC.union(L2capModeMask::ENHANCED_RETRANSMISSION))
        .with_ertm(ErtmParams::default())
}

/// The stack configuration shared by the interop tests.
///
/// `incoming` enables page scanning so our sink can answer a peer-initiated
/// connection.
pub fn stack_config(incoming: bool) -> StackConfig {
    let mut config = StackConfig::default();
    config.sdp.server = Some(&sdp::A2DP_RECORDS);
    if incoming {
        config.scan_enable = ScanEnable::Page;
        config.auto_accept_connections = true;
    }
    config
}

/// The narrow SBC configuration matching the committed peer frames.
pub fn narrow_sbc_config() -> SbcConfig {
    SbcConfig {
        frequency: SamplingFrequency::Hz44100,
        channel_mode: ChannelMode::JointStereo,
        blocks: Blocks::Sixteen,
        subbands: Subbands::Four,
        allocation: AllocationMethod::Loudness,
        bitpool: 41,
    }
}

/// A sink locked to [`narrow_sbc_config`].
pub fn narrow_sink_config() -> SinkConfig {
    let config = narrow_sbc_config();
    SinkConfig {
        local_capabilities: Capabilities::from_config(config),
        preferences: Preferences {
            frequency: config.frequency,
            channel_mode: config.channel_mode,
            blocks: config.blocks,
            subbands: config.subbands,
            allocation: config.allocation,
            bitpool: BitpoolPolicy::Fixed(config.bitpool),
        },
        ..SinkConfig::default()
    }
}

/// Connects the peer's H4 socket and starts HCI initialization.
pub fn connect_link(peer: &Peer, incoming: bool, clock: &Clock) -> HciLink {
    let stream = std::os::unix::net::UnixStream::connect(peer.socket_path())
        .expect("connect to peer HCI socket");
    let mut link = HciLink::new(
        stream,
        bt_classic_core::DefaultStack::new(stack_config(incoming)),
    )
    .expect("wrap HCI socket");
    link.stack.init(clock.now());
    link
}

/// Services the link until the controller finishes initialization and then
/// registers the AVDTP PSM.
pub fn wait_initialized(
    link: &mut HciLink,
    clock: &Clock,
    timeout: StdDuration,
) -> Result<(), String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        let now = clock.now();
        link.service(now, |_, _| Ok(()))?;
        if link.stack.is_initialized() {
            link.stack
                .register_psm(A2DP_PSM, policy())
                .map_err(|error| format!("cannot register the AVDTP PSM: {error:?}"))?;
            return Ok(());
        }
        if link.is_closed() {
            return Err("peer closed the transport during initialization".into());
        }
    }
    Err(format!(
        "the stack did not initialize; stage {:?}",
        link.stack.init_stage()
    ))
}

/// A spawned peer together with the HCI link and clock that drive our stack.
pub struct InteropSession {
    pub peer: Peer,
    pub link: HciLink,
    pub clock: Clock,
}

/// Options for [`InteropSession::start_with`].
#[derive(Clone, Copy, Debug)]
pub struct SessionOptions {
    pub role: PeerRole,
    pub scenario: PeerScenario,
    pub packets: u32,
    pub duration: StdDuration,
    pub encrypt: bool,
    pub incoming: bool,
    pub ready_timeout: StdDuration,
    pub init_timeout: StdDuration,
}

impl SessionOptions {
    pub fn new(role: PeerRole, scenario: PeerScenario) -> Self {
        Self {
            role,
            scenario,
            packets: PACKETS,
            duration: StdDuration::from_secs(30),
            encrypt: false,
            incoming: false,
            ready_timeout: StdDuration::from_secs(20),
            init_timeout: StdDuration::from_secs(10),
        }
    }

    /// Starts the peer with `--encrypt`, so it accepts an encrypted link.
    pub fn encrypted(mut self) -> Self {
        self.encrypt = true;
        self
    }

    /// Enables page scanning so the peer can initiate the ACL connection.
    pub fn incoming(mut self) -> Self {
        self.incoming = true;
        self
    }

    pub fn packets(mut self, packets: u32) -> Self {
        self.packets = packets;
        self
    }

    pub fn duration(mut self, duration: StdDuration) -> Self {
        self.duration = duration;
        self
    }
}

impl InteropSession {
    /// Spawns a peer and brings up an initialized link to it.
    pub fn start(role: PeerRole, scenario: PeerScenario) -> Result<Self, String> {
        Self::start_with(SessionOptions::new(role, scenario))
    }

    /// Spawns a peer with non-default options and brings up an initialized link.
    ///
    /// The caller still owns the `rust-ready` handshake, because some
    /// scenarios must page or secure the link before the peer may proceed.
    pub fn start_with(options: SessionOptions) -> Result<Self, String> {
        let clock = Clock::new();
        let peer_options = PeerOptions {
            role: options.role,
            scenario: options.scenario,
            packets: options.packets,
            duration: options.duration,
            wideband: false,
        };
        let mut peer = if options.encrypt {
            Peer::spawn_encrypted(peer_options)
        } else {
            Peer::spawn(peer_options)
        }
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(options.ready_timeout)?;

        let mut link = connect_link(&peer, options.incoming, &clock);
        wait_initialized(&mut link, &clock, options.init_timeout)?;
        Ok(Self { peer, link, clock })
    }
}

/// Pages the peer and returns the ACL handle as soon as the link exists.
pub fn page_peer(
    link: &mut HciLink,
    clock: &Clock,
    timeout: StdDuration,
) -> Result<ConnHandle, String> {
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .map_err(|error| format!("cannot page the peer: {error:?}"))?;
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        link.service(clock.now(), |_, _| Ok(()))?;
        if let Some(connection) = link.stack.connections().next() {
            return Ok(connection.handle);
        }
        if link.is_closed() {
            return Err("peer closed the transport before the link was established".into());
        }
    }
    Err("the link was not established in time".into())
}

/// Services the link and applies the profile's actions for one iteration.
pub fn pump_source(
    link: &mut HciLink,
    source: &mut A2dpSource,
    now: Instant,
) -> Result<(), String> {
    link.service(now, |now, event| forward_source(source, now, event))?;
    while let Some(action) = source.poll_action() {
        link.apply(now, action)?;
    }
    source.handle_timeout(now);
    while let Some(event) = source.poll_event() {
        if let A2dpEvent::Error(error) = event {
            return Err(format!("source reported {error:?}"));
        }
    }
    Ok(())
}

/// Pumps the source while recording the application events it reports.
pub fn pump_source_recording(
    link: &mut HciLink,
    source: &mut A2dpSource,
    now: Instant,
    events: &mut Vec<A2dpEvent>,
) -> Result<(), String> {
    link.service(now, |now, event| forward_source(source, now, event))?;
    while let Some(action) = source.poll_action() {
        link.apply(now, action)?;
    }
    source.handle_timeout(now);
    while let Some(event) = source.poll_event() {
        match event {
            A2dpEvent::Error(error) => return Err(format!("source reported {error:?}")),
            other => events.push(other),
        }
    }
    Ok(())
}

/// Services the link and applies the sink's actions for one iteration.
pub fn pump_sink(link: &mut HciLink, sink: &mut A2dpSink, now: Instant) -> Result<(), String> {
    let mut events = Vec::new();
    pump_sink_recording(link, sink, now, &mut events)
}

/// Pumps the sink while recording the application events it reports.
pub fn pump_sink_recording(
    link: &mut HciLink,
    sink: &mut A2dpSink,
    now: Instant,
    events: &mut Vec<A2dpEvent>,
) -> Result<(), String> {
    link.service(now, |now, event| forward_sink(sink, now, event))?;
    while let Some(action) = sink.poll_action() {
        link.apply(now, action)?;
    }
    sink.handle_timeout(now);
    while let Some(event) = sink.poll_event() {
        if let A2dpEvent::Error(error) = event {
            return Err(format!("sink reported {error:?}"));
        }
        events.push(event);
    }
    Ok(())
}

/// Fills the source's PCM ring with a non-silent stereo tone.
pub fn fill_pcm(source: &mut A2dpSource, phase: &mut u32) {
    let Some(codec) = source.codec() else {
        return;
    };
    if source.buffered_frames() >= 128 {
        return;
    }

    let frames = 256;
    let channels = codec.channels();
    let step = core::f64::consts::TAU * 1000.0 / f64::from(codec.sample_rate());
    let mut samples = [0i16; 1024];
    for frame in 0..frames {
        let value = (f64::from(*phase) * step).sin() * 8000.0;
        *phase = phase.wrapping_add(1);
        for channel in 0..channels {
            samples[frame * channels + channel] = value as i16;
        }
    }
    let _ = source.write_pcm(&samples[..frames * channels]);
}

/// Sends one RTP packet if the source has one ready and the ACL has room.
///
/// Returns whether a packet was handed to the stack.
pub fn send_media(link: &mut HciLink, source: &mut A2dpSource) -> Result<bool, String> {
    if link.has_pending_sends() {
        return Ok(false);
    }
    let Some(tx) = source.poll_media() else {
        return Ok(false);
    };
    let cid = tx.cid;
    let data = tx.data.to_vec();
    link.send_media(cid, &data)?;
    Ok(true)
}

/// Pumps the source until it reports that audio is streaming.
pub fn wait_source_streaming(
    link: &mut HciLink,
    source: &mut A2dpSource,
    clock: &Clock,
    timeout: StdDuration,
) -> Result<(), String> {
    wait_source_state(
        link,
        source,
        clock,
        bt_classic_a2dp::SourceState::Streaming,
        timeout,
    )
}

/// Pumps the source until it reaches `desired`.
pub fn wait_source_state(
    link: &mut HciLink,
    source: &mut A2dpSource,
    clock: &Clock,
    desired: bt_classic_a2dp::SourceState,
    timeout: StdDuration,
) -> Result<(), String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        let now = clock.now();
        pump_source(link, source, now)?;
        if source.state() == desired {
            return Ok(());
        }
        if link.is_closed() {
            return Err("peer closed the transport before the source reached the state".into());
        }
    }
    Err(format!(
        "source did not reach {desired:?}; state={}",
        source.state_name()
    ))
}

/// Pumps our sink until it reports that audio is streaming.
pub fn wait_sink_streaming(
    link: &mut HciLink,
    sink: &mut A2dpSink,
    clock: &Clock,
    timeout: StdDuration,
) -> Result<Vec<A2dpEvent>, String> {
    let mut events = Vec::new();
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        let now = clock.now();
        pump_sink_recording(link, sink, now, &mut events)?;
        if sink.state() == bt_classic_a2dp::SinkState::Streaming {
            return Ok(events);
        }
        if link.is_closed() {
            return Err("peer closed the transport before streaming".into());
        }
    }
    Err(format!(
        "sink did not reach Streaming; state={:?}",
        sink.state()
    ))
}

/// Counts one named event in a peer's comma-separated `events` field.
pub fn event_count(events: &str, name: &str) -> usize {
    events.split(',').filter(|event| *event == name).count()
}

/// A source-to-peer-sink session that keeps producing media.
pub struct SourceHarness {
    pub session: InteropSession,
    pub source: A2dpSource,
    pub phase: u32,
    pub produced: u32,
}

impl SourceHarness {
    /// Starts a source against a streaming peer sink.
    ///
    /// `direct` skips SDP and opens AVDTP on an already established ACL link.
    /// `secure` spawns the peer with `--encrypt` and authenticates/encrypts the
    /// link before the source starts; peers that require link security (Zephyr)
    /// need this path even when the scenario itself does not involve security.
    pub fn start(
        scenario: PeerScenario,
        config: SourceConfig,
        packets: u32,
        direct: bool,
        secure: bool,
    ) -> Result<Self, String> {
        let mut options = SessionOptions::new(PeerRole::Sink, scenario).packets(packets);
        if secure {
            options = options.encrypted();
        }
        let mut session = InteropSession::start_with(options)?;
        session
            .peer
            .signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        let mut source =
            A2dpSource::new(config).map_err(|error| format!("create source: {error:?}"))?;
        if secure {
            let handle = connect_encrypted(
                &mut session.link,
                &session.clock,
                PEER_ADDR,
                StdDuration::from_secs(10),
            )?;
            let now = session.clock.now();
            source
                .connect(now, PEER_ADDR)
                .map_err(|error| format!("start source: {error:?}"))?;
            source
                .handle_core_event(
                    now,
                    A2dpInput::Connected {
                        handle,
                        addr: PEER_ADDR,
                    },
                )
                .map_err(|error| format!("deliver connected event: {error:?}"))?;
        } else if direct {
            let handle = page_peer(
                &mut session.link,
                &session.clock,
                StdDuration::from_secs(10),
            )?;
            source
                .connect_direct(session.clock.now(), handle, PEER_ADDR)
                .map_err(|error| format!("connect directly: {error:?}"))?;
        } else {
            source
                .connect(session.clock.now(), PEER_ADDR)
                .map_err(|error| format!("start source: {error:?}"))?;
            session
                .link
                .stack
                .connect(session.clock.now(), PEER_ADDR)
                .map_err(|error| format!("page the peer: {error:?}"))?;
        }
        wait_source_streaming(
            &mut session.link,
            &mut source,
            &session.clock,
            StdDuration::from_secs(15),
        )?;

        Ok(Self {
            session,
            source,
            phase: 0,
            produced: 0,
        })
    }

    /// Pumps the profile and sends at most one RTP packet.
    pub fn pump_media(&mut self) -> Result<(), String> {
        let now = self.session.clock.now();
        pump_source(&mut self.session.link, &mut self.source, now)?;
        fill_pcm(&mut self.source, &mut self.phase);
        if send_media(&mut self.session.link, &mut self.source)? {
            self.produced += 1;
        }
        Ok(())
    }

    /// Produces `packets` media packets or fails after the run deadline.
    pub fn run_to(&mut self, packets: u32) -> Result<(), String> {
        let deadline = StdInstant::now() + StdDuration::from_secs(20);
        while self.produced < packets {
            self.pump_media()?;
            if self.session.link.is_closed() {
                break;
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "source produced {} of {packets} packets",
                    self.produced
                ));
            }
        }
        Ok(())
    }

    /// Keeps servicing the link so queued media reaches the peer.
    pub fn drain(&mut self, duration: StdDuration) -> Result<(), String> {
        let grace = StdInstant::now() + duration;
        while StdInstant::now() < grace && !self.session.link.is_closed() {
            let now = self.session.clock.now();
            pump_source(&mut self.session.link, &mut self.source, now)?;
        }
        Ok(())
    }

    /// Waits for the peer to exit and returns its result.
    pub fn finish(mut self) -> Result<super::interop::PeerOutcome, String> {
        self.session.peer.finish(StdDuration::from_secs(10))
    }
}
