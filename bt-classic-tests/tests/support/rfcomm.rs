//! Shared harness for the live RFCOMM interoperability tests.
//!
//! Each test spawns a peer that acts as an RFCOMM server or client, drives our
//! [`RfcommSession`] over a real HCI link, and exchanges a deterministic
//! payload in both directions. The peer-independent bodies live here so the
//! Bumble, BTstack, and Zephyr suites all assert the same Rust-side behavior.
//!
//! The peers use a fixed server channel ([`SERVER_CHANNEL`]) instead of SDP
//! discovery: the point of these tests is the RFCOMM multiplexer and DLC state
//! machines, while SDP service discovery is already covered by the A2DP suite.
#![allow(dead_code)]

use std::os::unix::net::UnixStream;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{
    ChannelId, ConnHandle, DefaultStack, Duration, Event as CoreEvent, Instant, PsmPolicy,
    ScanEnable, StackConfig,
};
use bt_classic_rfcomm::{
    Error as RfcommError, PSM, RfcommAction, RfcommConfig, RfcommEvent, RfcommInput, RfcommSession,
};

use super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario,
};

/// The RFCOMM server channel every peer listens on or connects to.
pub const SERVER_CHANNEL: u8 = 3;

/// The size of one deterministic payload chunk.
pub const CHUNK_BYTES: usize = 64;

/// The number of chunks exchanged in each direction.
///
/// This is passed to the peer through `--packets`; RFCOMM treats it as a chunk
/// count instead of an RTP packet count.
pub const CHUNKS: u32 = 8;

/// The total number of bytes each direction carries.
pub const EXCHANGE_BYTES: usize = CHUNK_BYTES * CHUNKS as usize;

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(15);
const EXCHANGE_TIMEOUT: StdDuration = StdDuration::from_secs(20);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(35);

type Session = RfcommSession<8, 1024, 1024, 16>;

/// The deterministic payload both sides exchange.
///
/// The peers verify the bytes they receive and echo them unchanged, so the
/// Rust side checks the same sequence on the way back.
pub fn exchange_payload() -> Vec<u8> {
    (0..EXCHANGE_BYTES).map(|index| index as u8).collect()
}

/// An application-level RFCOMM event observed by the Rust side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RfcommTestEvent {
    Connected,
    Incoming(u8),
    Opened(u8),
    Data(u8, Vec<u8>),
    Closed(u8, bt_classic_core::Status),
    Credit(u8, u8),
}

/// A spawned RFCOMM peer together with our session and HCI link.
pub struct RfcommHarness {
    pub peer: Peer,
    pub link: HciLink,
    pub clock: Clock,
    pub session: Session,
    pub events: Vec<RfcommTestEvent>,
    handle: Option<ConnHandle>,
    listen_channel: Option<u8>,
}

impl RfcommHarness {
    /// Spawns a peer, brings up the HCI link, and reaches `ChannelOpened`.
    pub fn start(role: PeerRole, scenario: PeerScenario) -> Result<Self, String> {
        assert!(
            matches!(role, PeerRole::RfcommServer | PeerRole::RfcommClient),
            "RFCOMM harness needs an RFCOMM peer role"
        );
        assert_eq!(scenario, PeerScenario::RfcommExchange);

        let clock = Clock::new();
        let mut peer = Peer::spawn(PeerOptions {
            role,
            scenario,
            packets: CHUNKS,
            duration: StdDuration::from_secs(30),
            wideband: false,
        })
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(
            stream,
            DefaultStack::new(stack_config(role == PeerRole::RfcommClient)),
        )
        .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock)?;
        link.stack
            .register_psm(PSM, PsmPolicy::manual(672))
            .map_err(|error| format!("register the RFCOMM PSM: {error:?}"))?;

        let mut harness = Self {
            peer,
            link,
            clock,
            session: Session::new(config())
                .map_err(|error| format!("create the RFCOMM session: {error:?}"))?,
            events: Vec::new(),
            handle: None,
            listen_channel: None,
        };

        match role {
            PeerRole::RfcommServer => {
                harness
                    .peer
                    .signal_rust_ready()
                    .map_err(|error| format!("signal rust ready: {error}"))?;
                harness.page_peer()?;
                harness.open_outbound()?;
            }
            PeerRole::RfcommClient => {
                harness.listen_channel = Some(SERVER_CHANNEL);
                harness
                    .peer
                    .signal_rust_ready()
                    .map_err(|error| format!("signal rust ready: {error}"))?;
                harness.wait_channel_opened()?;
            }
            _ => unreachable!(),
        }

        Ok(harness)
    }

    /// Returns the open DLCI, if one has been opened.
    pub fn opened_dlci(&self) -> Option<u8> {
        self.events.iter().find_map(|event| match event {
            RfcommTestEvent::Opened(dlci) => Some(*dlci),
            _ => None,
        })
    }

    /// Returns all payload bytes received on `dlci`.
    pub fn received_bytes(&self, dlci: u8) -> Vec<u8> {
        let mut bytes = Vec::new();
        for event in &self.events {
            if let RfcommTestEvent::Data(event_dlci, data) = event {
                if *event_dlci == dlci {
                    bytes.extend_from_slice(data);
                }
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

    /// Opens the outbound RFCOMM DLC and waits for it to reach `Open`.
    fn open_outbound(&mut self) -> Result<(), String> {
        let handle = self
            .handle
            .ok_or_else(|| "the ACL link disappeared before RFCOMM started".to_string())?;
        self.session
            .connect(self.clock.now(), handle, SERVER_CHANNEL)
            .map_err(|error| format!("cannot open the RFCOMM channel: {error:?}"))?;
        self.wait_channel_opened()
    }

    fn wait_channel_opened(&mut self) -> Result<(), String> {
        self.wait_until(EXCHANGE_TIMEOUT, |harness| harness.opened_dlci().is_some())
            .map_err(|error| format!("the RFCOMM channel did not open: {error}"))
    }

    /// Sends the deterministic payload and waits for the peer's echo.
    pub fn exchange(&mut self, dlci: u8) -> Result<(), String> {
        let payload = exchange_payload();
        let deadline = StdInstant::now() + EXCHANGE_TIMEOUT;
        loop {
            match self.session.send(dlci, &payload) {
                Ok(()) => break,
                Err(RfcommError::WouldBlock) => {
                    self.pump()?;
                    if StdInstant::now() >= deadline {
                        return Err("the RFCOMM TX buffer never drained".into());
                    }
                }
                Err(error) => return Err(format!("cannot send RFCOMM data: {error:?}")),
            }
        }
        self.pump()?;

        self.wait_until(EXCHANGE_TIMEOUT, |harness| {
            harness.received_bytes(dlci).len() >= payload.len()
        })
        .map_err(|error| {
            format!(
                "the peer echoed {} of {} bytes: {error}",
                self.received_bytes(dlci).len(),
                payload.len()
            )
        })?;

        let received = self.received_bytes(dlci);
        if received != payload {
            return Err(format!(
                "the peer echoed {} bytes that do not match the sent payload",
                received.len()
            ));
        }
        Ok(())
    }

    /// Closes the DLC and waits for its `Closed` event.
    pub fn close_dlc(&mut self, dlci: u8) -> Result<(), String> {
        self.pump()?;
        self.session
            .close(dlci)
            .map_err(|error| format!("cannot close the RFCOMM channel: {error:?}"))?;
        self.pump()?;
        self.wait_closed(dlci)
    }

    /// Closes the multiplexer and waits for its `Closed` event.
    pub fn disconnect(&mut self) -> Result<(), String> {
        self.pump()?;
        self.session
            .disconnect(self.clock.now())
            .map_err(|error| format!("cannot disconnect RFCOMM: {error:?}"))?;
        self.pump()?;
        self.wait_closed(0)
    }

    /// Waits until `dlci` is reported closed.
    pub fn wait_closed(&mut self, dlci: u8) -> Result<(), String> {
        self.wait_until(EXCHANGE_TIMEOUT, |harness| {
            harness
                .events
                .iter()
                .any(|event| matches!(event, RfcommTestEvent::Closed(event_dlci, _) if *event_dlci == dlci))
        })
        .map_err(|error| format!("DLCI {dlci} did not close: {error}"))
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

    /// Services the link and the session for one iteration.
    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link,
            session,
            handle,
            listen_channel,
            ..
        } = self;

        let mut listen_error = None;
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
                    if let Some(channel) = listen_channel.take() {
                        if let Err(error) = session.listen(now, *connection, channel) {
                            listen_error =
                                Some(format!("cannot listen on the RFCOMM channel: {error:?}"));
                        }
                    }
                }
                _ => {}
            }
            if let Some(input) = rfcomm_input(event) {
                session
                    .handle_core_event(now, input)
                    .map_err(|error| format!("session rejected a core event: {error:?}"))?;
            }
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }
        if let Some(error) = listen_error {
            return Err(error);
        }

        apply_actions(link, session, now)?;
        session.handle_timeout(now);
        apply_actions(link, session, now)?;

        while let Some(event) = session.poll_event() {
            match event {
                RfcommEvent::Connected { .. } => {
                    self.events.push(RfcommTestEvent::Connected);
                }
                RfcommEvent::Incoming { dlci, .. } => {
                    self.events.push(RfcommTestEvent::Incoming(dlci));
                    session
                        .accept(now, dlci)
                        .map_err(|error| format!("cannot accept DLCI {dlci}: {error:?}"))?;
                }
                RfcommEvent::ChannelOpened { dlci, .. } => {
                    self.events.push(RfcommTestEvent::Opened(dlci));
                }
                RfcommEvent::Data { dlci, data, .. } => {
                    self.events.push(RfcommTestEvent::Data(dlci, data.to_vec()));
                }
                RfcommEvent::Closed { dlci, reason, .. } => {
                    self.events.push(RfcommTestEvent::Closed(dlci, reason));
                }
                RfcommEvent::Credit { dlci, credits, .. } => {
                    self.events.push(RfcommTestEvent::Credit(dlci, credits));
                }
                RfcommEvent::Error(error) => {
                    return Err(format!("RFCOMM session error: {error:?}"));
                }
            }
        }
        apply_actions(&mut self.link, &mut self.session, now)?;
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

fn config() -> RfcommConfig {
    RfcommConfig {
        l2cap_mtu: 672,
        max_frame_size: 127,
        initial_credits: 7,
        response_timeout: Duration::from_secs(5),
        max_retries: 3,
        auto_accept: false,
    }
}

fn stack_config(incoming: bool) -> StackConfig {
    let mut config = StackConfig::default();
    if incoming {
        config.scan_enable = ScanEnable::Page;
        config.auto_accept_connections = true;
    }
    config
}

fn wait_initialized(link: &mut HciLink, clock: &Clock) -> Result<(), String> {
    let deadline = StdInstant::now() + StdDuration::from_secs(10);
    while StdInstant::now() < deadline {
        let now = clock.now();
        link.service(now, |_, _| Ok(()))?;
        if link.stack.is_initialized() {
            return Ok(());
        }
        if link.is_closed() {
            return Err("the peer closed the transport during initialization".into());
        }
    }
    Err(format!(
        "the stack did not initialize; stage {:?}",
        link.stack.init_stage()
    ))
}

fn apply_actions(link: &mut HciLink, session: &mut Session, now: Instant) -> Result<(), String> {
    while let Some(action) = session.poll_action() {
        match action {
            RfcommAction::L2capConnect {
                handle,
                psm,
                params,
            } => match link
                .stack
                .l2cap_connect_with_params(now, handle, psm, params)
            {
                Ok(_) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => {
                    link.pending_connects.push((handle, psm, params));
                }
                Err(error) => return Err(format!("outbound L2CAP connect failed: {error:?}")),
            },
            RfcommAction::L2capAccept { cid, params } => {
                match link.stack.l2cap_accept_with_params(cid, params) {
                    Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
                    Err(error) => return Err(format!("inbound L2CAP accept failed: {error:?}")),
                }
            }
            RfcommAction::L2capReject { cid, result } => {
                let _ = link.stack.l2cap_reject(cid, result);
            }
            RfcommAction::L2capSend { cid, data } => {
                send_or_defer(link, cid, data)?;
            }
            RfcommAction::L2capDisconnect { cid } => match link.stack.l2cap_disconnect(cid) {
                Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => {
                    link.pending_disconnects.push(cid);
                }
                Err(error) => {
                    return Err(format!("L2CAP disconnect failed: {error:?}"));
                }
            },
        }
    }
    Ok(())
}

fn send_or_defer(link: &mut HciLink, cid: ChannelId, data: &[u8]) -> Result<(), String> {
    match link.stack.l2cap_send(cid, data) {
        Ok(()) | Err(bt_classic_core::Error::NotFound) => Ok(()),
        Err(bt_classic_core::Error::WouldBlock) => {
            link.pending_sends.push((cid, data.to_vec()));
            Ok(())
        }
        Err(error) => Err(format!("L2CAP send failed: {error:?}")),
    }
}

fn rfcomm_input<'a>(event: CoreEvent<'a>) -> Option<RfcommInput<'a>> {
    match event {
        CoreEvent::Connected { handle, .. } => Some(RfcommInput::Connected { handle }),
        CoreEvent::Disconnected { handle, reason, .. } => {
            Some(RfcommInput::Disconnected { handle, reason })
        }
        CoreEvent::L2capChannelRequest { handle, cid, psm } => {
            Some(RfcommInput::L2capChannelRequest { handle, cid, psm })
        }
        CoreEvent::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        } => Some(RfcommInput::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        }),
        CoreEvent::L2capData { handle, cid, data } => {
            Some(RfcommInput::L2capData { handle, cid, data })
        }
        CoreEvent::L2capChannelClosed {
            handle,
            cid,
            reason,
        } => Some(RfcommInput::L2capChannelClosed {
            handle,
            cid,
            reason,
        }),
        CoreEvent::L2capTxReady { cid } => Some(RfcommInput::L2capTxReady { cid }),
        _ => None,
    }
}

/// Runs the Rust client against a peer RFCOMM server.
pub fn client_exchanges_data_with_a_peer_server() -> Result<(), String> {
    let mut harness = RfcommHarness::start(PeerRole::RfcommServer, PeerScenario::RfcommExchange)?;
    let dlci = harness
        .opened_dlci()
        .ok_or_else(|| "the peer server did not open a DLC".to_string())?;
    harness.exchange(dlci)?;
    harness.close_dlc(dlci)?;
    harness.disconnect()?;
    let outcome = harness.finish()?;
    assert_peer_exchange(&outcome)
}

/// Runs the Rust server against a peer RFCOMM client.
pub fn server_exchanges_data_with_a_peer_client() -> Result<(), String> {
    let mut harness = RfcommHarness::start(PeerRole::RfcommClient, PeerScenario::RfcommExchange)?;
    let dlci = harness
        .opened_dlci()
        .ok_or_else(|| "the peer client did not open a DLC".to_string())?;
    harness.exchange(dlci)?;
    // As in the client direction, our side closes the DLC and multiplexer so
    // both roles exercise the outbound teardown against the live peer.
    harness.close_dlc(dlci)?;
    harness.disconnect()?;
    let outcome = harness.finish()?;
    assert_peer_exchange(&outcome)
}

fn assert_peer_exchange(outcome: &PeerOutcome) -> Result<(), String> {
    outcome.require_success()?;
    if !outcome.bool("rfcomm_open")? {
        return Err(format!(
            "the peer never opened its RFCOMM channel: {:?}",
            outcome.text("error")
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
