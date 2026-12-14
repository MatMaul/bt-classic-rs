//! Shared harness for the live Serial Port Profile interoperability tests.
//!
//! Each test spawns a peer that acts as an SPP server or client and drives our
//! [`Spp`] facade over a real HCI link. The peer-side implementations that
//! matter are SDP record publication/discovery and the RFCOMM data channel;
//! this harness asserts both, then exchanges the deterministic payload in both
//! directions.
//!
//! Only BTstack implements SPP among the pinned peers. Bumble and Zephyr expose
//! RFCOMM but no SPP profile, so their suites continue to cover the shared
//! RFCOMM harness instead.
#![allow(dead_code)]

use std::os::unix::net::UnixStream;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{
    DefaultHost, Event as CoreEvent, HostConfig, L2capChannelParams, PsmPolicy, ScanEnable,
    SdpConfig, ServiceRecord, ServiceSet, sdp_services_from_records,
};
use bt_classic_rfcomm::{PSM, ServerChannel};
use bt_classic_spp::{DefaultSpp, Error as SppError, SppConfig, SppEvent, spp_record};
use bt_classic_tests::support::{record::CoreRecord, spp as shared_spp};
use bt_core::{ConnHandle, Duration, Instant, Status};

use super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario,
    wait_initialized,
};

/// The RFCOMM server channel every SPP peer advertises and opens.
pub const SERVER_CHANNEL: u8 = 3;

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}

/// The size of one deterministic payload chunk.
pub const CHUNK_BYTES: usize = 64;

/// The number of chunks exchanged in each direction.
pub const CHUNKS: u32 = 8;

/// The total number of bytes each direction carries.
pub const EXCHANGE_BYTES: usize = CHUNK_BYTES * CHUNKS as usize;

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(15);
const EXCHANGE_TIMEOUT: StdDuration = StdDuration::from_secs(20);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(35);

static SPP_RECORDS: [ServiceRecord; 1] = [spp_record!(SERVER_CHANNEL)];
static SPP_DATABASE: ServiceSet = sdp_services_from_records![SPP_RECORDS[0]];

/// The deterministic payload both sides exchange.
pub fn exchange_payload() -> Vec<u8> {
    (0..EXCHANGE_BYTES).map(|index| index as u8).collect()
}

/// An application-level SPP event observed by the Rust side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SppTestEvent {
    Connected { dlci: u8, server_channel: u8 },
    Incoming(u8),
    Data { dlci: u8, data: Vec<u8> },
    WriteReady(u8),
    Disconnected(Status),
}

enum Step {
    Connected { dlci: u8, server_channel: u8 },
    Incoming(u8),
    Data { dlci: u8, data: Vec<u8> },
    WriteReady(u8),
    Disconnected(Status),
    SecurityRequired,
    Error(SppError),
}

/// A spawned SPP peer together with our facade and HCI link.
pub struct SppHarness {
    pub peer: Peer,
    pub link: HciLink,
    pub clock: Clock,
    pub spp: DefaultSpp,
    pub events: Vec<SppTestEvent>,
    handle: Option<ConnHandle>,
}

impl SppHarness {
    /// Spawns a peer and brings the SPP session up.
    pub fn start(role: PeerRole) -> Result<Self, String> {
        assert!(
            matches!(role, PeerRole::SppServer | PeerRole::SppClient),
            "SPP harness needs an SPP peer role"
        );
        let rust_is_server = role == PeerRole::SppClient;

        let clock = Clock::new();
        let mut peer = Peer::spawn(PeerOptions {
            role,
            scenario: PeerScenario::SppSession,
            packets: CHUNKS,
            duration: StdDuration::from_secs(30),
            wideband: false,
            acl_mtu: None,
            tuning: Default::default(),
        })
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultHost::new(host_config(rust_is_server)))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock, StdDuration::from_secs(10))?;
        link.stack
            .register_psm(
                bt_classic_core::Psm::new(PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .map_err(|error| format!("register the RFCOMM PSM: {error:?}"))?;

        let spp = DefaultSpp::new(config())
            .map_err(|error| format!("create the SPP facade: {error:?}"))?;
        let mut harness = Self {
            peer,
            link,
            clock,
            spp,
            events: Vec::new(),
            handle: None,
        };
        harness
            .spp
            .register_psms(&mut harness.link.stack, bt_classic_core::OwnerId::UNOWNED)
            .map_err(|error| format!("register the SPP PSM: {error:?}"))?;

        let now = harness.clock.now();
        if rust_is_server {
            harness
                .spp
                .listen(now)
                .map_err(|error| format!("start SPP listening: {error:?}"))?;
            harness
                .peer
                .signal_rust_ready()
                .map_err(|error| format!("signal rust ready: {error}"))?;
        } else {
            harness
                .spp
                .connect(now, PEER_ADDR)
                .map_err(|error| format!("start SPP discovery: {error:?}"))?;
            harness
                .peer
                .signal_rust_ready()
                .map_err(|error| format!("signal rust ready: {error}"))?;
            harness.page_peer()?;
        }

        harness.wait_connected()?;
        Ok(harness)
    }

    /// Returns the open DLCI, if one has been opened.
    pub fn opened_dlci(&self) -> Option<u8> {
        self.events.iter().find_map(|event| match event {
            SppTestEvent::Connected { dlci, .. } => Some(*dlci),
            _ => None,
        })
    }

    /// Returns the server channel reported by the SPP connection.
    pub fn connected_server_channel(&self) -> Option<u8> {
        self.events.iter().find_map(|event| match event {
            SppTestEvent::Connected { server_channel, .. } => Some(*server_channel),
            _ => None,
        })
    }

    /// Returns all payload bytes received on `dlci`.
    pub fn received_bytes(&self, dlci: u8) -> Vec<u8> {
        let mut bytes = Vec::new();
        for event in &self.events {
            if let SppTestEvent::Data {
                dlci: event_dlci,
                data,
            } = event
                && *event_dlci == dlci
            {
                bytes.extend_from_slice(data);
            }
        }
        bytes
    }

    /// Pages the peer and waits for the ACL connection.
    fn page_peer(&mut self) -> Result<(), String> {
        self.link
            .stack
            .connect(self.clock.now(), PEER_ADDR)
            .map_err(|error| format!("cannot page the peer: {error:?}"))?;
        self.wait_until(CONNECT_TIMEOUT, |harness| harness.handle.is_some())
            .map_err(|error| format!("the ACL link was not established: {error}"))
    }

    fn wait_connected(&mut self) -> Result<(), String> {
        self.wait_until(EXCHANGE_TIMEOUT, |harness| {
            harness.opened_dlci().is_some()
                && harness.connected_server_channel() == Some(SERVER_CHANNEL)
        })
        .map_err(|error| {
            format!(
                "the SPP session did not open on channel {SERVER_CHANNEL}: {error}; events: {:?}",
                self.events
            )
        })
    }

    /// Sends the deterministic payload and waits for the peer's echo.
    pub fn exchange(&mut self, dlci: u8) -> Result<(), String> {
        let payload = exchange_payload();
        let deadline = StdInstant::now() + EXCHANGE_TIMEOUT;
        let mut offset = 0;

        loop {
            while offset < payload.len() {
                match self.spp.send(&payload[offset..]) {
                    Ok(0) => break,
                    Ok(accepted) => offset += accepted,
                    Err(error) => return Err(format!("cannot send SPP data: {error:?}")),
                }
            }
            self.pump()?;
            if self.received_bytes(dlci).len() >= payload.len() {
                break;
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the peer echoed {} of {} bytes",
                    self.received_bytes(dlci).len(),
                    payload.len()
                ));
            }
            std::thread::sleep(StdDuration::from_millis(1));
        }

        let received = self.received_bytes(dlci);
        if received != payload {
            return Err(format!(
                "the peer echoed {} bytes that do not match the sent payload",
                received.len()
            ));
        }
        Ok(())
    }

    /// Closes the SPP data channel and multiplexer.
    pub fn close(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        self.spp
            .close(now)
            .map_err(|error| format!("cannot close the SPP channel: {error:?}"))?;
        self.wait_until(EXCHANGE_TIMEOUT, |harness| {
            harness
                .events
                .iter()
                .any(|event| matches!(event, SppTestEvent::Disconnected(_)))
        })
        .map_err(|error| format!("the SPP channel did not close: {error}"))?;

        self.spp
            .disconnect(self.clock.now())
            .map_err(|error| format!("cannot disconnect SPP: {error:?}"))?;
        self.pump()?;
        Ok(())
    }

    /// Waits for the peer to exit while continuing to service the link.
    pub fn finish(&mut self) -> Result<PeerOutcome, String> {
        let deadline = StdInstant::now() + FINISH_TIMEOUT;
        loop {
            if let Err(error) = self.pump() {
                if let Some(outcome) = self.peer.try_finish()? {
                    return Ok(outcome);
                }
                return Err(error);
            }
            if let Some(outcome) = self.peer.try_finish()? {
                return Ok(outcome);
            }
            if StdInstant::now() >= deadline {
                return Err(format!("peer did not exit; log:\n{}", self.peer.log_tail()));
            }
            std::thread::sleep(StdDuration::from_millis(5));
        }
    }

    /// Services the link and the SPP facade for one iteration.
    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link, spp, handle, ..
        } = self;

        let mut failure = None;
        link.service(now, |now, event| {
            match &event {
                CoreEvent::InitFailed { stage, status } => {
                    failure = Some(format!(
                        "HCI initialization failed at {stage:?}: {status:?}"
                    ));
                }
                CoreEvent::ConnectionFailed { addr, status } => {
                    failure = Some(format!("connection to {addr} failed: {status:?}"));
                }
                CoreEvent::Connected {
                    handle: connection, ..
                } => {
                    *handle = Some(*connection);
                }
                _ => {}
            }
            if let Some(record) = CoreRecord::from_core(event)
                && let Some(input) = shared_spp::input(&record)
            {
                spp.handle_core_event(now, &input)
                    .map_err(|error| format!("SPP rejected a core event: {error:?}"))?;
            }
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }

        apply_actions(link, spp, now)?;
        spp.handle_timeout(now);
        apply_actions(link, spp, now)?;
        self.drain_events(now)?;
        apply_actions(&mut self.link, &mut self.spp, now)?;
        Ok(())
    }

    fn drain_events(&mut self, now: Instant) -> Result<(), String> {
        loop {
            let step = match self.spp.poll_event() {
                Some(SppEvent::Connected {
                    dlci,
                    server_channel,
                    ..
                }) => Step::Connected {
                    dlci,
                    server_channel: server_channel.get(),
                },
                Some(SppEvent::Incoming { dlci, .. }) => Step::Incoming(dlci),
                Some(SppEvent::Data { dlci, data, .. }) => Step::Data {
                    dlci,
                    data: data.to_vec(),
                },
                Some(SppEvent::WriteReady { dlci, .. }) => Step::WriteReady(dlci),
                Some(SppEvent::Disconnected { reason, .. }) => Step::Disconnected(reason),
                Some(SppEvent::SecurityRequired { .. }) => Step::SecurityRequired,
                Some(SppEvent::Error(error)) => Step::Error(error),
                None => break,
            };
            match step {
                Step::Connected {
                    dlci,
                    server_channel,
                } => self.events.push(SppTestEvent::Connected {
                    dlci,
                    server_channel,
                }),
                Step::Incoming(dlci) => {
                    self.events.push(SppTestEvent::Incoming(dlci));
                    self.spp
                        .accept(now, dlci)
                        .map_err(|error| format!("cannot accept DLCI {dlci}: {error:?}"))?;
                }
                Step::Data { dlci, data } => self.events.push(SppTestEvent::Data { dlci, data }),
                Step::WriteReady(dlci) => self.events.push(SppTestEvent::WriteReady(dlci)),
                Step::Disconnected(reason) => {
                    self.events.push(SppTestEvent::Disconnected(reason));
                }
                Step::SecurityRequired => {
                    return Err("the SPP session unexpectedly requires security".into());
                }
                Step::Error(error) => return Err(format!("SPP session error: {error:?}")),
            }
        }
        Ok(())
    }

    fn wait_until<F>(&mut self, timeout: StdDuration, mut predicate: F) -> Result<(), String>
    where
        F: FnMut(&Self) -> bool,
    {
        let deadline = StdInstant::now() + timeout;
        loop {
            self.pump()?;
            if predicate(self) {
                return Ok(());
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "timed out after {timeout:?}; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            std::thread::sleep(StdDuration::from_millis(1));
        }
    }
}

fn config() -> SppConfig {
    let mut config = SppConfig::server(channel(SERVER_CHANNEL));
    config.rfcomm.l2cap_params = L2capChannelParams::basic(672);
    config.rfcomm.max_frame_size = 127;
    config.rfcomm.initial_credits = 7;
    config.rfcomm.response_timeout = Duration::from_secs(5);
    config
}

fn host_config(server: bool) -> HostConfig {
    if server {
        HostConfig {
            scan_enable: ScanEnable::Page,
            auto_accept_connections: true,
            sdp: SdpConfig {
                services: SPP_DATABASE,
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        }
    } else {
        HostConfig::default()
    }
}

fn apply_actions(link: &mut HciLink, spp: &mut DefaultSpp, now: Instant) -> Result<(), String> {
    while let Some(action) = spp.poll_action() {
        shared_spp::apply_action(&mut link.stack, now, action, &mut link.pending)?;
    }
    Ok(())
}

/// Runs the Rust SPP client against a peer SPP server.
pub fn client_exchanges_data_with_a_peer_server() -> Result<(), String> {
    let mut harness = SppHarness::start(PeerRole::SppServer)?;
    let dlci = harness
        .opened_dlci()
        .ok_or_else(|| "the peer server did not open an SPP channel".to_string())?;
    harness.exchange(dlci)?;
    harness.close()?;
    let outcome = harness.finish()?;
    assert_peer_exchange(&outcome)
}

/// Runs the Rust SPP server against a peer SPP client.
pub fn server_exchanges_data_with_a_peer_client() -> Result<(), String> {
    let mut harness = SppHarness::start(PeerRole::SppClient)?;
    let dlci = harness
        .opened_dlci()
        .ok_or_else(|| "the peer client did not open an SPP channel".to_string())?;
    harness.exchange(dlci)?;
    harness.close()?;
    let outcome = harness.finish()?;
    assert_peer_exchange(&outcome)
}

fn assert_peer_exchange(outcome: &PeerOutcome) -> Result<(), String> {
    outcome.require_success()?;
    if !outcome.bool("rfcomm_open")? {
        return Err(format!(
            "the peer never opened its SPP channel: {:?}",
            outcome.text("error")
        ));
    }
    if !outcome.bool("spp_valid")? {
        return Err(format!(
            "the peer rejected the SPP session: {:?}",
            outcome.text("error")
        ));
    }
    let channel = outcome.u32("spp_channel")?;
    if channel != u32::from(SERVER_CHANNEL) {
        return Err(format!(
            "the peer used SPP channel {channel} instead of {SERVER_CHANNEL}"
        ));
    }
    let expected = EXCHANGE_BYTES as u32;
    let received = outcome.u32("rfcomm_bytes_received")?;
    if received != expected {
        return Err(format!(
            "the peer received {received} bytes instead of {expected}"
        ));
    }
    let sent = outcome.u32("rfcomm_bytes_sent")?;
    if sent != expected {
        return Err(format!(
            "the peer echoed {sent} bytes instead of {expected}"
        ));
    }
    if !outcome.bool("rfcomm_valid")? {
        return Err(format!(
            "the peer rejected the echoed payload: {:?}",
            outcome.text("error")
        ));
    }
    Ok(())
}
