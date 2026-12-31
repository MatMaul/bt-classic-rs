//! Integration tests for the async and blocking runners.
//!
//! The fake transports speak the `bt-hci` `Transport` traits and answer HCI
//! commands like a minimal controller. The profile test drives a real
//! `A2dpSource` through the runner, using the same action/event adapters as the
//! simulated and live harnesses.

use std::cell::Cell;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Mutex;

use bt_classic_a2dp::{A2dpSource, SourceConfig};
use bt_classic_core::L2capAction;
use bt_classic_core::{
    AclTx, Command, DefaultHost, Event, HostConfig, PairingAuthorization, RoutedEvent, ScanEnable,
    ScoHeader, ScoTx, SecurityConfig,
};
use bt_classic_embassy::{Application, BlockingRunner, Error, HostAccess, HostAction, Runner};
use bt_classic_tests::support::{a2dp as a2dp_support, record::CoreRecord};
use bt_core::{
    BdAddr, ConnHandle, DisconnectReason, Error as CoreError, Instant, IoCapabilities,
    IoCapabilityNegativeReplyReason, PbFlag, Status, hci::codes::event_code, hci::codes::op,
};
use bt_hci::ReadHciError;
use bt_hci::transport::{PacketKind, PacketToController, PacketToHost, Transport};
use bt_hci_transport::blocking::TryError;
use embassy_futures::select::{Either, select};
use embassy_futures::yield_now;
use embassy_sync::blocking_mutex::raw::NoopRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, with_timeout};
use embedded_io::{ErrorType, Read as BlockingRead, Write as BlockingWrite};
use embedded_io_async::{Read as AsyncRead, Write as AsyncWrite};
use futures::executor::block_on;

const PEER: BdAddr = BdAddr::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
const ACL_HANDLE: u16 = 0x0001;

/// Fake-transport errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
enum FakeError {
    /// An HCI packet could not be parsed.
    #[display("HCI parse error")]
    Hci,
    /// A synthetic I/O failure.
    #[display("I/O error {_0}")]
    Io(u8),
}

impl core::error::Error for FakeError {}

impl embedded_io::Error for FakeError {
    fn kind(&self) -> embedded_io::ErrorKind {
        embedded_io::ErrorKind::Other
    }
}

impl From<ReadHciError<Infallible>> for FakeError {
    fn from(_: ReadHciError<Infallible>) -> Self {
        Self::Hci
    }
}

#[derive(Debug, Default)]
struct State {
    inbound: VecDeque<Vec<u8>>,
    outbound: Vec<(u8, Vec<u8>)>,
    /// Blocking reads that find nothing yet after each command.
    latency: usize,
    busy_reads: usize,
}

/// An in-memory async `bt-hci` transport.
struct FakeTransport {
    state: Mutex<State>,
    signal: Signal<NoopRawMutex, ()>,
}

impl FakeTransport {
    fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
            signal: Signal::new(),
        }
    }

    fn push(&self, packet: Vec<u8>) {
        self.state.lock().unwrap().inbound.push_back(packet);
        self.signal.signal(());
    }

    fn outbound(&self) -> Vec<(u8, Vec<u8>)> {
        self.state.lock().unwrap().outbound.clone()
    }

    fn respond(&self, command: &[u8]) {
        for response in responses_for_command(command) {
            self.push(response);
        }
    }
}

impl ErrorType for FakeTransport {
    type Error = FakeError;
}

impl Transport for FakeTransport {
    async fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, Self::Error> {
        loop {
            let packet = self.state.lock().unwrap().inbound.pop_front();
            let Some(packet) = packet else {
                self.signal.wait().await;
                continue;
            };
            let (kind, body) = packet.split_first().expect("H4 packet has an indicator");
            let Some(kind) = kind_from_u8(*kind) else {
                continue;
            };
            let mut reader = SliceReader::new(body);
            return P::read_hci_async(kind, &mut reader, rx)
                .await
                .map_err(FakeError::from);
        }
    }

    async fn write<P: PacketToController>(&self, tx: &P) -> Result<(), Self::Error> {
        let mut body = Vec::new();
        tx.write_hci_async(&mut VecWriter(&mut body))
            .await
            .unwrap_or_else(|never| match never {});
        self.state
            .lock()
            .unwrap()
            .outbound
            .push((P::KIND as u8, body.clone()));
        if P::KIND == PacketKind::Cmd {
            self.respond(&body);
        }
        Ok(())
    }
}

/// An in-memory blocking `bt-hci` transport.
struct BlockingFake {
    state: Mutex<State>,
}

impl BlockingFake {
    fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
        }
    }

    fn push(&self, packet: Vec<u8>) {
        self.state.lock().unwrap().inbound.push_back(packet);
    }
}

impl ErrorType for BlockingFake {
    type Error = FakeError;
}

impl bt_hci::transport::blocking::Transport for BlockingFake {
    fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, TryError<Self::Error>> {
        let mut state = self.state.lock().unwrap();
        if state.busy_reads > 0 {
            state.busy_reads -= 1;
            return Err(TryError::Busy);
        }
        let Some(packet) = state.inbound.pop_front() else {
            return Err(TryError::Busy);
        };
        let (kind, body) = packet.split_first().expect("H4 packet has an indicator");
        let kind = kind_from_u8(*kind).expect("valid packet indicator");
        let mut reader = SliceReader::new(body);
        P::read_hci(kind, &mut reader, rx).map_err(|error| TryError::Error(error.into()))
    }

    fn write<P: PacketToController>(&self, tx: &P) -> Result<(), TryError<Self::Error>> {
        let mut body = Vec::new();
        tx.write_hci(&mut VecWriter(&mut body))
            .unwrap_or_else(|never| match never {});
        self.state
            .lock()
            .unwrap()
            .outbound
            .push((P::KIND as u8, body.clone()));
        if P::KIND == PacketKind::Cmd {
            let mut state = self.state.lock().unwrap();
            state.busy_reads = state.latency;
            drop(state);
            for response in responses_for_command(&body) {
                self.push(response);
            }
        }
        Ok(())
    }
}

fn kind_from_u8(value: u8) -> Option<PacketKind> {
    match value {
        1 => Some(PacketKind::Cmd),
        2 => Some(PacketKind::AclData),
        3 => Some(PacketKind::SyncData),
        4 => Some(PacketKind::Event),
        5 => Some(PacketKind::IsoData),
        _ => None,
    }
}

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl ErrorType for SliceReader<'_> {
    type Error = Infallible;
}

impl BlockingRead for SliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let len = buf.len().min(self.data.len() - self.pos);
        buf[..len].copy_from_slice(&self.data[self.pos..self.pos + len]);
        self.pos += len;
        Ok(len)
    }
}

impl AsyncRead for SliceReader<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        BlockingRead::read(self, buf)
    }
}

struct VecWriter<'a>(&'a mut Vec<u8>);

impl ErrorType for VecWriter<'_> {
    type Error = Infallible;
}

impl BlockingWrite for VecWriter<'_> {
    fn write(&mut self, data: &[u8]) -> Result<usize, Self::Error> {
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl AsyncWrite for VecWriter<'_> {
    async fn write(&mut self, data: &[u8]) -> Result<usize, Self::Error> {
        BlockingWrite::write(self, data)
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn frame_event(code: u8, params: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(3 + params.len());
    packet.push(PacketKind::Event as u8);
    packet.push(code);
    packet.push(params.len() as u8);
    packet.extend_from_slice(params);
    packet
}

fn command_complete(opcode: u16, params: &[u8]) -> Vec<u8> {
    let mut event = Vec::with_capacity(3 + params.len());
    event.push(1); // Num_HCI_Command_Packets
    event.extend_from_slice(&opcode.to_le_bytes());
    event.extend_from_slice(params);
    frame_event(event_code::COMMAND_COMPLETE, &event)
}

fn command_status(opcode: u16) -> Vec<u8> {
    let params = [0x00, 1, (opcode & 0xff) as u8, (opcode >> 8) as u8];
    frame_event(event_code::COMMAND_STATUS, &params)
}

fn connection_request() -> Vec<u8> {
    let mut params = PEER.octets().to_vec();
    params.extend_from_slice(&[0, 0, 0]); // class of device
    params.push(0x01); // ACL link
    frame_event(event_code::CONNECTION_REQUEST, &params)
}

fn connection_complete() -> Vec<u8> {
    let mut params = vec![0x00];
    params.extend_from_slice(&ACL_HANDLE.to_le_bytes());
    params.extend_from_slice(&PEER.octets());
    params.push(0x01); // ACL link
    params.push(0x00); // encryption disabled
    frame_event(event_code::CONNECTION_COMPLETE, &params)
}

fn is_async_command(opcode: u16) -> bool {
    matches!(
        opcode,
        op::CREATE_CONNECTION
            | op::DISCONNECT
            | op::AUTHENTICATION_REQUESTED
            | op::SET_CONNECTION_ENCRYPTION
            | op::REMOTE_NAME_REQUEST
            | op::READ_REMOTE_SUPPORTED_FEATURES
            | op::READ_REMOTE_EXTENDED_FEATURES
            | op::READ_REMOTE_VERSION_INFORMATION
            | op::READ_CLOCK_OFFSET
            | op::SETUP_SYNCHRONOUS_CONNECTION
            | op::ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST
            | op::REJECT_SYNCHRONOUS_CONNECTION_REQUEST
            | op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION
            | op::ENHANCED_ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST
            | op::ACCEPT_CONNECTION_REQUEST
            | op::REJECT_CONNECTION_REQUEST
            | op::INQUIRY
            | op::INQUIRY_CANCEL
            | op::CREATE_CONNECTION_CANCEL
    )
}

fn responses_for_command(command: &[u8]) -> Vec<Vec<u8>> {
    if command.len() < 3 {
        return Vec::new();
    }
    let opcode = u16::from_le_bytes([command[0], command[1]]);
    let mut params = vec![0x00];
    match opcode {
        op::READ_LOCAL_VERSION_INFORMATION => {
            params.extend_from_slice(&[0x0b, 0x00, 0x00, 0x0b, 0x0f, 0x00, 0x00, 0x00]);
        }
        op::READ_BD_ADDR => params.extend_from_slice(&[0x66, 0x55, 0x44, 0x33, 0x22, 0x11]),
        op::READ_BUFFER_SIZE => {
            params.extend_from_slice(&1024u16.to_le_bytes());
            params.push(60);
            params.extend_from_slice(&8u16.to_le_bytes());
            params.extend_from_slice(&4u16.to_le_bytes());
        }
        op::READ_LOCAL_SUPPORTED_FEATURES => params.extend_from_slice(&[0xff; 8]),
        op::READ_LOCAL_SUPPORTED_COMMANDS => params.extend_from_slice(&[0xff; 64]),
        op::READ_LOCAL_EXTENDED_FEATURES => {
            params.extend_from_slice(&[0x02, 0x02]);
            params.extend_from_slice(&[0xff; 8]);
        }
        op::READ_VOICE_SETTING => params.extend_from_slice(&0x0060u16.to_le_bytes()),
        op::ROLE_DISCOVERY => {
            // Echo the handle and report the Central role.
            params.extend_from_slice(&command[3..5]);
            params.push(0x00);
        }
        _ => {}
    }

    let mut responses = Vec::new();
    if is_async_command(opcode) {
        responses.push(command_status(opcode));
        if opcode == op::CREATE_CONNECTION {
            responses.push(connection_complete());
        }
    } else {
        responses.push(command_complete(opcode, &params));
    }
    responses
}

/// Records initialization completion.
struct InitApp {
    ready: bool,
}

impl Application for InitApp {
    type Host = DefaultHost;

    fn handle_event(&mut self, _now: Instant, event: RoutedEvent<'_>) {
        if matches!(&event.event, Event::Ready { .. }) {
            self.ready = true;
        }
    }

    fn finished(&self) -> bool {
        self.ready
    }
}

#[test]
fn async_runner_initializes_the_stack() {
    let mut runner = Runner::new(
        DefaultHost::new(HostConfig::default()),
        FakeTransport::new(),
        InitApp { ready: false },
    );
    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");
    assert!(runner.app().ready);

    let commands = runner.transport().outbound();
    assert!(
        commands
            .iter()
            .any(|(kind, body)| *kind == PacketKind::Cmd as u8
                && body[0..2] == op::RESET.to_le_bytes()),
        "reset command was not written"
    );
}

/// An application that keeps reporting an already-expired deadline.
struct StaleDeadlineApp {
    ready: bool,
    timeouts: u32,
}

impl Application for StaleDeadlineApp {
    type Host = DefaultHost;

    fn handle_event(&mut self, _now: Instant, event: RoutedEvent<'_>) {
        if matches!(&event.event, Event::Ready { .. }) {
            self.ready = true;
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        Some(Instant::from_micros(0))
    }

    fn handle_timeout(&mut self, _now: Instant) {
        self.timeouts = self.timeouts.saturating_add(1);
    }

    fn finished(&self) -> bool {
        self.ready
    }
}

/// An expired application deadline must not starve controller input: the runner
/// has to keep reading the transport even when the timer never advances.
#[test]
fn async_runner_keeps_reading_with_a_stale_deadline() {
    let mut runner = Runner::new(
        DefaultHost::new(HostConfig::default()),
        FakeTransport::new(),
        StaleDeadlineApp {
            ready: false,
            timeouts: 0,
        },
    );
    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");
    assert!(
        runner.app().ready,
        "the runner stopped reading the transport while a deadline was due"
    );
    assert!(runner.app().timeouts > 0, "timers were not serviced");
}

/// An application whose deadline advances only from `service`, at the instant
/// `handle_timeout` last reported, like the A2DP media pacing deadline.
struct ServiceDeadlineApp {
    ready: bool,
    /// The instant the application last saw, as a facade would track it: events
    /// and timeouts update it, `service` only reads it.
    clock: Instant,
    deadline: Option<Instant>,
    passes: u32,
}

impl ServiceDeadlineApp {
    const fn new() -> Self {
        Self {
            ready: false,
            clock: Instant::from_micros(0),
            deadline: None,
            passes: 0,
        }
    }
}

impl Application for ServiceDeadlineApp {
    type Host = DefaultHost;

    fn handle_event(&mut self, now: Instant, event: RoutedEvent<'_>) {
        self.clock = now;
        if matches!(&event.event, Event::Ready { .. }) {
            self.ready = true;
            // Already due the first time it is reported.
            self.deadline = Some(now);
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.deadline
    }

    fn handle_timeout(&mut self, now: Instant) {
        // Deliberately leaves the deadline alone: only `service` advances it.
        self.clock = now;
    }

    fn service(&mut self, _now: Instant, _stack: &mut Self::Host) -> Result<(), bt_core::Error> {
        if self
            .deadline
            .is_some_and(|deadline| Instant::reached(self.clock, deadline))
        {
            self.passes = self.passes.saturating_add(1);
            self.deadline = Some(self.clock.wrapping_add(bt_core::Duration::from_millis(1)));
        }
        Ok(())
    }

    fn finished(&self) -> bool {
        self.passes >= 3
    }
}

/// A deadline that only `service` clears must not stop the runner: waiting for
/// input after `handle_timeout` would never run the pass that advances it, and
/// with no host deadline pending nothing would ever wake the runner again.
#[test]
fn async_runner_lets_service_advance_a_due_deadline() {
    let mut runner = Runner::new(
        DefaultHost::new(HostConfig::default()),
        FakeTransport::new(),
        ServiceDeadlineApp::new(),
    );
    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");
    assert!(runner.app().ready);
    assert!(
        runner.app().passes >= 3,
        "the runner stalled instead of running the pass that advances the deadline: {} pass(es)",
        runner.app().passes
    );
}

/// A byte-stream transport such as `bt-hci-serial`: once a read has taken the
/// first octets of a packet from the line, dropping its future loses them.
struct ByteStream(FakeTransport);

impl ErrorType for ByteStream {
    type Error = FakeError;
}

impl Transport for ByteStream {
    async fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, Self::Error> {
        let packet = loop {
            let packet = self.0.state.lock().unwrap().inbound.pop_front();
            match packet {
                Some(packet) => break packet,
                None => self.0.signal.wait().await,
            }
        };
        embassy_time::Timer::after(Duration::from_millis(3)).await;
        let kind = kind_from_u8(packet[0]).expect("valid packet indicator");
        P::read_hci_async(kind, &mut SliceReader::new(&packet[1..]), rx)
            .await
            .map_err(FakeError::from)
    }

    async fn write<P: PacketToController>(&self, tx: &P) -> Result<(), Self::Error> {
        self.0.write(tx).await
    }
}

/// A timer of the application fires in the middle of nearly every packet.
struct Blinker {
    next: Option<Instant>,
    ready: bool,
}

impl Application for Blinker {
    type Host = DefaultHost;

    fn handle_event(&mut self, _now: Instant, event: RoutedEvent<'_>) {
        self.ready |= matches!(&event.event, Event::Ready { .. });
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.next
    }

    fn handle_timeout(&mut self, now: Instant) {
        if self.next.is_some_and(|next| Instant::reached(now, next)) {
            self.next = Some(now.wrapping_add(bt_core::Duration::from_millis(2)));
        }
    }

    fn finished(&self) -> bool {
        self.ready
    }
}

#[test]
fn async_runner_keeps_a_started_read_across_deadlines() {
    let mut runner = Runner::new(
        DefaultHost::new(HostConfig::default()),
        ByteStream(FakeTransport::new()),
        Blinker {
            next: Some(Instant::ZERO),
            ready: false,
        },
    );
    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");
    assert!(runner.app().ready, "a controller packet was lost");
}

/// Starts a one-shot timer that is already due and does its work in `service`.
struct OneShot {
    at: Option<Instant>,
    started: bool,
    serviced: bool,
}

impl Application for OneShot {
    type Host = DefaultHost;

    fn handle_event(&mut self, now: Instant, event: RoutedEvent<'_>) {
        if matches!(&event.event, Event::Ready { .. }) {
            self.at = Some(now);
            self.started = true;
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.at
    }

    fn handle_timeout(&mut self, now: Instant) {
        if self.at.is_some_and(|at| Instant::reached(now, at)) {
            self.at = None;
        }
    }

    fn service(&mut self, _now: Instant, _host: &mut DefaultHost) -> Result<(), bt_core::Error> {
        self.serviced = self.started && self.at.is_none();
        Ok(())
    }

    fn finished(&self) -> bool {
        self.serviced
    }
}

#[test]
fn async_runner_services_a_cleared_one_shot_deadline() {
    let mut runner = Runner::new(
        DefaultHost::new(HostConfig::default()),
        FakeTransport::new(),
        OneShot {
            at: None,
            started: false,
            serviced: false,
        },
    );
    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");
}

/// A host that does what the test tells it to.
#[derive(Default)]
struct ScriptedHost {
    /// Queue an event in every pass, as during a transfer that the controller
    /// takes as fast as the application sends.
    busy: bool,
    /// Send a command in every pass.
    sends: bool,
    event: bool,
    command: bool,
    timer: Option<Instant>,
}

impl HostAccess for ScriptedHost {
    const MAX_CONTROLLER_PACKET: usize = 16;
    const MAX_COMMAND_LEN: usize = 16;
    const MAX_ACL_FRAGMENT: usize = 16;
    const MAX_SCO_PACKET: usize = 16;

    fn init(&mut self, _now: Instant) {}

    fn handle_hci_event(&mut self, _: Instant, _: u8, _: &[u8]) -> Result<(), CoreError> {
        Ok(())
    }

    fn handle_acl_data(
        &mut self,
        _: Instant,
        _: ConnHandle,
        _: PbFlag,
        _: &[u8],
    ) -> Result<(), CoreError> {
        Ok(())
    }

    fn handle_sco_data(&mut self, _: Instant, _: ScoHeader, _: &[u8]) -> Result<(), CoreError> {
        Ok(())
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.timer = self.timer.filter(|&at| !Instant::reached(now, at));
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.timer
    }

    fn poll_command(&mut self) -> Option<Command> {
        std::mem::take(&mut self.command).then_some(Command::Reset)
    }

    fn poll_acl<'a>(&'a mut self, _out: &'a mut [u8]) -> Option<AclTx<'a>> {
        self.event |= self.busy;
        self.command = self.sends;
        None
    }

    fn poll_sco<'a>(&'a mut self, _out: &'a mut [u8]) -> Option<ScoTx<'a>> {
        None
    }

    fn poll_event(&mut self) -> Option<Event<'_>> {
        None
    }

    fn poll_routed_event(&mut self) -> Option<RoutedEvent<'_>> {
        let event = Event::InquiryComplete {
            status: Status::SUCCESS,
        };
        std::mem::take(&mut self.event).then(|| RoutedEvent::new(event, None))
    }

    fn disconnect(&mut self, _: ConnHandle, _: DisconnectReason) -> Result<(), CoreError> {
        Ok(())
    }

    fn accept_pairing(&mut self, _: BdAddr) -> Result<(), CoreError> {
        Ok(())
    }

    fn reject_pairing(
        &mut self,
        _: BdAddr,
        _: IoCapabilityNegativeReplyReason,
    ) -> Result<(), CoreError> {
        Ok(())
    }
}

/// Counts how often its timer runs.
struct Ticker {
    next: Instant,
    ticks: u32,
}

impl Application for Ticker {
    type Host = ScriptedHost;

    fn handle_event(&mut self, _now: Instant, _event: RoutedEvent<'_>) {}

    fn next_deadline(&self) -> Option<Instant> {
        Some(self.next)
    }

    fn handle_timeout(&mut self, now: Instant) {
        if Instant::reached(now, self.next) {
            self.next = now.wrapping_add(bt_core::Duration::from_millis(1));
            self.ticks += 1;
        }
    }

    fn finished(&self) -> bool {
        self.ticks == 3
    }
}

#[test]
fn async_runner_serves_timers_while_events_keep_coming() {
    for host_timer_first in [false, true] {
        let now = embassy_time::Instant::now().as_micros();
        let host = ScriptedHost {
            busy: true,
            timer: host_timer_first.then_some(Instant::from_micros(now)),
            ..ScriptedHost::default()
        };
        let app = Ticker {
            next: Instant::from_micros(now + 20_000),
            ticks: 0,
        };
        let mut runner = Runner::new(host, FakeTransport::new(), app);
        let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
        assert!(
            matches!(result, Ok(Ok(()))),
            "host timer first {host_timer_first}: {result:?}"
        );
    }
}

/// Waits for another task.
struct Waiter<'a> {
    /// Due in every pass, if set.
    next: Option<Instant>,
    passes: u32,
    done: &'a Cell<bool>,
}

impl Application for Waiter<'_> {
    type Host = ScriptedHost;

    fn handle_event(&mut self, _now: Instant, _event: RoutedEvent<'_>) {}

    fn next_deadline(&self) -> Option<Instant> {
        self.next
    }

    fn handle_timeout(&mut self, _now: Instant) {
        let step = bt_core::Duration::from_micros(1);
        self.next = self.next.map(|next| next.wrapping_add(step));
    }

    fn service(&mut self, _now: Instant, _host: &mut ScriptedHost) -> Result<(), CoreError> {
        self.passes += 1;
        // Ends the test when nothing else gets a turn.
        if self.passes == 1_000 {
            return Err(CoreError::NoResources);
        }
        Ok(())
    }

    fn finished(&self) -> bool {
        self.done.get()
    }
}

#[test]
fn async_runner_gives_other_tasks_a_turn() {
    let long_ago = Instant::ZERO.wrapping_sub(bt_core::Duration::from_secs(1));
    // An event in every pass, and a timer that is due in every pass.
    for (busy, next) in [(true, None), (false, Some(long_ago))] {
        let done = Cell::new(false);
        let host = ScriptedHost {
            busy,
            ..ScriptedHost::default()
        };
        let app = Waiter {
            next,
            passes: 0,
            done: &done,
        };
        let mut runner = Runner::new(host, FakeTransport::new(), app);
        let other_task = async {
            yield_now().await;
            done.set(true);
            std::future::pending::<()>().await;
        };
        let run = with_timeout(Duration::from_secs(2), runner.run());
        let result = block_on(select(run, other_task));
        assert!(
            matches!(result, Either::First(Ok(Ok(())))),
            "busy {busy}: {result:?}"
        );
    }
}

/// Queues an event from `service` and waits for it.
struct Prompted {
    asked: bool,
    answered: bool,
}

impl Application for Prompted {
    type Host = ScriptedHost;

    fn handle_event(&mut self, _now: Instant, _event: RoutedEvent<'_>) {
        self.answered = true;
    }

    fn service(&mut self, _now: Instant, host: &mut ScriptedHost) -> Result<(), CoreError> {
        host.event = !std::mem::replace(&mut self.asked, true);
        Ok(())
    }

    fn finished(&self) -> bool {
        self.answered
    }
}

#[test]
fn async_runner_delivers_an_event_that_service_queued() {
    let app = Prompted {
        asked: false,
        answered: false,
    };
    let mut runner = Runner::new(ScriptedHost::default(), FakeTransport::new(), app);
    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");
}

/// A transport with one bus for both directions, such as SPI. A transfer locks
/// the bus. The controller always has another packet.
struct SharedBus(embassy_sync::mutex::Mutex<NoopRawMutex, ()>);

impl ErrorType for SharedBus {
    type Error = FakeError;
}

impl Transport for SharedBus {
    async fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, Self::Error> {
        let _transfer = self.0.lock().await;
        embassy_time::Timer::after_micros(100).await;
        let event = frame_event(event_code::INQUIRY_COMPLETE, &[0]);
        P::read_hci_async(PacketKind::Event, &mut SliceReader::new(&event[1..]), rx)
            .await
            .map_err(FakeError::from)
    }

    async fn write<P: PacketToController>(&self, _tx: &P) -> Result<(), Self::Error> {
        let _transfer = self.0.lock().await;
        Ok(())
    }
}

#[test]
fn async_runner_reads_while_it_writes() {
    let host = ScriptedHost {
        busy: true,
        sends: true,
        ..ScriptedHost::default()
    };
    let app = Ticker {
        next: Instant::ZERO,
        ticks: 0,
    };
    let bus = SharedBus(embassy_sync::mutex::Mutex::new(()));
    let mut runner = Runner::new(host, bus, app);
    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");
}

/// The controller answers before the write of the command is over.
struct QuickAnswer(FakeTransport);

impl ErrorType for QuickAnswer {
    type Error = FakeError;
}

impl Transport for QuickAnswer {
    async fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, Self::Error> {
        self.0.read(rx).await
    }

    async fn write<P: PacketToController>(&self, tx: &P) -> Result<(), Self::Error> {
        self.0.write(tx).await?;
        yield_now().await;
        Ok(())
    }
}

#[test]
fn async_runner_keeps_a_packet_that_arrives_during_the_last_write() {
    let transport = QuickAnswer(FakeTransport::new());
    let host = DefaultHost::new(HostConfig::default());
    let mut runner = Runner::new(host, transport, InitApp { ready: false });
    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");

    // The application is finished, so this call writes the command and returns.
    runner.host_mut().set_scan_enable(ScanEnable::Both).unwrap();
    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");

    // The next one waits. A command without an answer has a deadline.
    runner.app_mut().ready = false;
    let waits = block_on(with_timeout(Duration::from_millis(20), runner.run()));
    assert!(waits.is_err(), "{waits:?}");
    assert_eq!(runner.host().next_deadline(), None, "the answer was lost");

    // An error of the read is not lost either.
    runner.app_mut().ready = true;
    runner.host_mut().set_scan_enable(ScanEnable::None).unwrap();
    let cut_off = vec![PacketKind::Event as u8, event_code::COMMAND_COMPLETE, 4];
    runner.transport().0.push(cut_off);
    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(
        matches!(result, Ok(Err(Error::Transport(FakeError::Hci)))),
        "{result:?}"
    );
}

#[test]
fn blocking_runner_initializes_the_stack() {
    let mut runner = BlockingRunner::new(
        DefaultHost::new(HostConfig::default()),
        BlockingFake::new(),
        InitApp { ready: false },
    );
    let mut now = Instant::from_micros(0);
    let mut steps = 0;
    while !runner.is_finished() && steps < 1000 {
        runner.step(now).expect("blocking step");
        now = now.wrapping_add(bt_core::Duration::from_micros(1_000));
        steps += 1;
    }
    assert!(runner.is_finished(), "initialization did not finish");
    assert!(runner.app().ready);
}

const fn millis(count: u64) -> Instant {
    Instant::from_micros(count * 1_000)
}

/// Returns a blocking runner after a second of steps, with the host initialized
/// and nothing left to read.
fn idle_runner<A: Application<Host = DefaultHost>>(
    config: HostConfig,
    app: A,
) -> BlockingRunner<DefaultHost, BlockingFake, A> {
    let mut runner = BlockingRunner::new(DefaultHost::new(config), BlockingFake::new(), app);
    for step in 0..1_000 {
        runner.step(millis(step)).expect("blocking step");
    }
    assert!(runner.host().is_initialized());
    runner
}

/// A command takes its deadline from the host's clock, which must not stand
/// still while the controller is silent.
#[test]
fn blocking_runner_moves_the_clock_of_an_idle_host() {
    let mut runner = idle_runner(HostConfig::default(), InitApp { ready: false });
    // From here on the controller takes a few steps to answer.
    runner.transport().state.lock().unwrap().latency = 3;
    for step in 1_000..3_000 {
        runner.step(millis(step)).expect("blocking step");
    }

    runner.host_mut().set_discoverable(true).unwrap();
    for step in 3_000..3_010 {
        runner.step(millis(step)).expect("blocking step");
    }
    assert!(!runner.host().is_faulted(), "the command timed out at once");
}

/// A step reads one packet before it expires timers. If the loop comes back only
/// after the deadline of a command, the answer has to be that packet.
#[test]
fn blocking_runner_reads_one_packet_before_it_expires_a_command() {
    for packets_ahead in [0, 1] {
        let mut runner = idle_runner(HostConfig::default(), InitApp { ready: false });
        runner.host_mut().set_discoverable(true).unwrap();
        runner.step(millis(1_000)).expect("blocking step");
        for _ in 0..packets_ahead {
            let vendor_event = frame_event(0xff, &[0]);
            let mut state = runner.transport().state.lock().unwrap();
            state.inbound.push_front(vendor_event);
        }

        runner.step(millis(3_000)).expect("blocking step");
        assert_eq!(
            runner.host().is_faulted(),
            packets_ahead > 0,
            "{packets_ahead} packet(s) ahead of the answer"
        );
    }
}

/// Waits for an incoming link until a deadline, and accepts it in the service
/// pass once the user has agreed.
#[derive(Default)]
struct IncomingLinkApp {
    deadline: Option<Instant>,
    timed_out: bool,
    request: Option<BdAddr>,
    agreed: bool,
    failed: bool,
}

impl Application for IncomingLinkApp {
    type Host = DefaultHost;

    fn handle_event(&mut self, _now: Instant, event: RoutedEvent<'_>) {
        match event.event {
            Event::ConnectionRequest { addr, .. } => {
                self.deadline = None;
                self.request = Some(addr);
            }
            Event::ConnectionFailed { .. } => self.failed = true,
            _ => {}
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.deadline
    }

    fn handle_timeout(&mut self, now: Instant) {
        if self
            .deadline
            .is_some_and(|deadline| Instant::reached(now, deadline))
        {
            self.deadline = None;
            self.timed_out = true;
        }
    }

    fn service(&mut self, _now: Instant, host: &mut Self::Host) -> Result<(), bt_core::Error> {
        if self.agreed
            && let Some(addr) = self.request.take()
        {
            host.accept_connection(addr, bt_core::Role::Peripheral)?;
        }
        Ok(())
    }
}

/// `accept_connection` has no `now` argument. When the loop has slept since the
/// last step, the service pass must not take the time of that step for its
/// deadline.
#[test]
fn blocking_runner_sets_the_clock_before_the_service_pass() {
    let config = HostConfig {
        scan_enable: bt_classic_core::ScanEnable::Both,
        connect_timeout: bt_core::Duration::from_secs(2),
        ..HostConfig::default()
    };
    let mut runner = idle_runner(config, IncomingLinkApp::default());
    runner.transport().push(connection_request());
    for step in [1_000, 1_001] {
        runner.step(millis(step)).expect("blocking step");
    }
    assert_eq!(runner.app().request, Some(PEER));

    runner.app_mut().agreed = true;
    for step in [4_000, 4_001, 5_000] {
        runner.step(millis(step)).expect("blocking step");
    }
    assert_eq!(runner.app().request, None);
    assert!(!runner.app().failed, "the link timed out at once");
}

/// A late step reads the packet that the application waits for. The application
/// has to see it before its own timers expire.
#[test]
fn blocking_runner_delivers_an_event_before_application_timers() {
    let config = HostConfig {
        scan_enable: bt_classic_core::ScanEnable::Both,
        ..HostConfig::default()
    };
    let app = IncomingLinkApp {
        deadline: Some(millis(2_000)),
        ..IncomingLinkApp::default()
    };
    let mut runner = idle_runner(config, app);
    runner.transport().push(connection_request());
    runner.step(millis(3_000)).expect("blocking step");
    assert!(!runner.app().timed_out, "timed out with the event queued");
    assert_eq!(runner.app().request, Some(PEER));
}

/// `run` can be called again, with commands requested in between.
#[test]
fn async_runner_moves_the_clock_when_it_is_run_again() {
    let config = HostConfig {
        command_timeout: bt_core::Duration::from_millis(200),
        ..HostConfig::default()
    };
    let mut runner = Runner::new(
        DefaultHost::new(config),
        FakeTransport::new(),
        InitApp { ready: false },
    );
    let first = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(first, Ok(Ok(()))), "{first:?}");
    std::thread::sleep(std::time::Duration::from_millis(250));

    // The application is not finished now, so this ends with the timeout.
    runner.app_mut().ready = false;
    runner.host_mut().set_discoverable(true).unwrap();
    let again = block_on(with_timeout(Duration::from_millis(20), runner.run()));
    assert!(again.is_err(), "{again:?}");
    assert!(!runner.host().is_faulted(), "the command timed out at once");
}

struct A2dpApp {
    source: A2dpSource<'static>,
    pending: bt_classic_tests::support::pending::PendingL2cap,
    target: BdAddr,
    ready: bool,
    psm_registered: bool,
    acl_connect_requested: bool,
    connected: bool,
    profile_connect_requested: bool,
    sdp_started: bool,
}

impl A2dpApp {
    fn new(target: BdAddr) -> Self {
        Self {
            source: A2dpSource::new(
                SourceConfig::default(),
                bt_classic_tests::support::pcm::pcm_ring_i16(
                    bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES,
                ),
            )
            .expect("source config"),
            pending: Default::default(),
            target,
            ready: false,
            psm_registered: false,
            acl_connect_requested: false,
            connected: false,
            profile_connect_requested: false,
            sdp_started: false,
        }
    }
}

impl Application for A2dpApp {
    type Host = DefaultHost;

    fn handle_event(&mut self, now: Instant, event: RoutedEvent<'_>) {
        let RoutedEvent { event, .. } = event;
        let ready = matches!(&event, Event::Ready { .. });
        let connected = matches!(&event, Event::Connected { .. });

        if let Some(record) = CoreRecord::from_core(event)
            && let Some(input) = a2dp_support::input(&record)
        {
            let _ = self.source.handle_core_event(now, &input);
        }

        if ready {
            self.ready = true;
        }
        if connected {
            self.connected = true;
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.source.next_deadline()
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.source.handle_timeout(now);
    }

    fn service(&mut self, now: Instant, host: &mut Self::Host) -> Result<(), bt_core::Error> {
        if self.ready && !self.psm_registered {
            self.psm_registered = true;
            host.register_psm(
                bt_classic_core::Psm::new(a2dp_support::PSM).unwrap(),
                a2dp_support::policy(),
            )?;
        }
        if self.ready && !self.acl_connect_requested {
            self.acl_connect_requested = true;
            let _ = host.connect(now, self.target);
        }
        if self.connected && !self.profile_connect_requested {
            self.profile_connect_requested = true;
            let _ = self.source.connect(now, self.target);
        }

        while let Some(action) = self.source.poll_action() {
            if matches!(&action, L2capAction::SdpConnect { .. }) {
                self.sdp_started = true;
            }
            a2dp_support::apply_action(host, now, action, &mut self.pending)
                .expect("A2DP action applies");
        }
        Ok(())
    }

    fn finished(&self) -> bool {
        self.sdp_started
    }
}

#[test]
fn async_runner_drives_a2dp_sdp_discovery() {
    let transport = FakeTransport::new();
    let app = A2dpApp::new(PEER);
    let mut runner = Runner::new(DefaultHost::new(HostConfig::default()), transport, app);

    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");
    assert!(runner.app().sdp_started);

    let outbound = runner.transport().outbound();
    assert!(
        outbound
            .iter()
            .any(|(kind, _)| *kind == PacketKind::AclData as u8),
        "A2DP SDP did not emit an ACL packet: {outbound:?}"
    );
    assert!(
        outbound.iter().any(|(kind, body)| {
            *kind == PacketKind::Cmd as u8 && body[0..2] == op::CREATE_CONNECTION.to_le_bytes()
        }),
        "create connection was not written"
    );
}

/// Which decision the application makes for a reported pairing request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PairingDecision {
    Accept,
    Reject,
}

/// Drives the runner through a controller-initiated pairing attempt.
struct PairingApp {
    target: BdAddr,
    decision: PairingDecision,
    ready: bool,
    connect_requested: bool,
    connected: bool,
    /// Set once the fake controller has started pairing on the link.
    injected: bool,
    /// Queued for the runner to apply after `service`.
    action: Option<HostAction>,
    /// A host action was returned to the runner.
    action_returned: bool,
    /// Service passes run after the action was applied.
    settled_passes: u8,
    /// The accepted prompt reached the application.
    io_requested: bool,
    replied: bool,
    rejected: bool,
}

impl PairingApp {
    fn new(target: BdAddr, decision: PairingDecision) -> Self {
        Self {
            target,
            decision,
            ready: false,
            connect_requested: false,
            connected: false,
            injected: false,
            action: None,
            action_returned: false,
            settled_passes: 0,
            io_requested: false,
            replied: false,
            rejected: false,
        }
    }
}

impl Application for PairingApp {
    type Host = DefaultHost;

    fn handle_event(&mut self, _now: Instant, event: RoutedEvent<'_>) {
        let RoutedEvent { event, .. } = event;
        match &event {
            Event::Ready { .. } => self.ready = true,
            Event::Connected { .. } => self.connected = true,
            Event::PairingRequest { addr } => match self.decision {
                PairingDecision::Accept => {
                    self.action = Some(HostAction::AcceptPairing { addr: *addr });
                }
                PairingDecision::Reject => {
                    self.action = Some(HostAction::RejectPairing {
                        addr: *addr,
                        reason: IoCapabilityNegativeReplyReason::AUTHENTICATION_FAILURE,
                    });
                    self.rejected = true;
                }
            },
            Event::IoCapabilityRequest { .. } => self.io_requested = true,
            _ => {}
        }
    }

    fn service(&mut self, now: Instant, host: &mut Self::Host) -> Result<(), bt_core::Error> {
        if self.ready && !self.connect_requested && host.connect(now, self.target).is_ok() {
            self.connect_requested = true;
        }

        // Stand in for the controller: once the link is up, the peer starts
        // pairing by asking for the local IO capability. Feeding the event
        // through the runner's host exercises the real event path.
        if self.connected && !self.injected {
            self.injected = true;
            host.handle_hci_event(
                now,
                event_code::IO_CAPABILITY_REQUEST,
                &self.target.octets(),
            )
            .expect("IO capability request is accepted");
        }

        if self.io_requested && !self.replied {
            host.reply_io_capability(self.target, IoCapabilities::NoInputNoOutput)?;
            self.replied = true;
        }
        if self.action_returned {
            // Wait for the command-status round trip before finishing so the
            // reply queued by the action can be written.
            self.settled_passes = self.settled_passes.saturating_add(1);
        }
        Ok(())
    }

    fn poll_host_action(&mut self) -> Option<HostAction> {
        let action = self.action.take();
        if action.is_some() {
            self.action_returned = true;
        }
        action
    }

    fn finished(&self) -> bool {
        self.settled_passes >= 2
    }
}

fn pairing_config() -> HostConfig {
    HostConfig {
        security: SecurityConfig::new()
            .with_pairing_authorization(PairingAuthorization::AppDecision),
        ..HostConfig::default()
    }
}

#[test]
fn async_runner_accepts_an_authorized_pairing() {
    let transport = FakeTransport::new();
    let mut runner = Runner::new(
        DefaultHost::new(pairing_config()),
        transport,
        PairingApp::new(PEER, PairingDecision::Accept),
    );

    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");

    let app = runner.app();
    assert!(
        app.io_requested,
        "accepting did not release the held prompt"
    );
    assert!(app.replied, "the application never answered the prompt");

    let outbound = runner.transport().outbound();
    assert!(
        outbound.iter().any(|(kind, body)| {
            *kind == PacketKind::Cmd as u8
                && body[0..2] == op::IO_CAPABILITY_REQUEST_REPLY.to_le_bytes()
        }),
        "no IO capability reply was written: {outbound:?}"
    );
    assert!(
        !outbound.iter().any(|(kind, body)| {
            *kind == PacketKind::Cmd as u8
                && body[0..2] == op::IO_CAPABILITY_REQUEST_NEGATIVE_REPLY.to_le_bytes()
        }),
        "an accepted pairing was also rejected: {outbound:?}"
    );
}

#[test]
fn async_runner_rejects_an_unauthorized_pairing() {
    let transport = FakeTransport::new();
    let mut runner = Runner::new(
        DefaultHost::new(pairing_config()),
        transport,
        PairingApp::new(PEER, PairingDecision::Reject),
    );

    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(result, Ok(Ok(()))), "{result:?}");

    let app = runner.app();
    assert!(app.rejected, "the pairing request was never reported");
    assert!(
        !app.io_requested,
        "a rejected prompt must not reach the app"
    );

    let outbound = runner.transport().outbound();
    assert!(
        outbound.iter().any(|(kind, body)| {
            *kind == PacketKind::Cmd as u8
                && body[0..2] == op::IO_CAPABILITY_REQUEST_NEGATIVE_REPLY.to_le_bytes()
        }),
        "no IO capability negative reply was written: {outbound:?}"
    );
    assert!(
        !outbound.iter().any(|(kind, body)| {
            *kind == PacketKind::Cmd as u8
                && body[0..2] == op::IO_CAPABILITY_REQUEST_REPLY.to_le_bytes()
        }),
        "a rejected pairing was also answered: {outbound:?}"
    );
}

#[test]
fn runner_reports_transport_errors() {
    struct FailingTransport;

    impl ErrorType for FailingTransport {
        type Error = FakeError;
    }

    impl Transport for FailingTransport {
        async fn read<'a, P: PacketToHost<'a>>(&self, _rx: &'a mut [u8]) -> Result<P, Self::Error> {
            Err(FakeError::Io(7))
        }

        async fn write<P: PacketToController>(&self, _tx: &P) -> Result<(), Self::Error> {
            Err(FakeError::Io(9))
        }
    }

    let mut runner = Runner::new(
        DefaultHost::new(HostConfig::default()),
        FailingTransport,
        InitApp { ready: false },
    );
    let result = block_on(with_timeout(Duration::from_secs(2), runner.run()));
    assert!(matches!(
        result,
        Ok(Err(Error::Transport(FakeError::Io(9))))
    ));
}

type BusyState = (usize, Vec<(u8, Vec<u8>)>);

#[test]
fn blocking_runner_holds_a_busy_packet_until_it_is_written() {
    struct BusyThenReady {
        state: Mutex<BusyState>,
        busy_writes: usize,
    }

    impl ErrorType for BusyThenReady {
        type Error = Infallible;
    }

    impl bt_hci::transport::blocking::Transport for BusyThenReady {
        fn read<'a, P: PacketToHost<'a>>(
            &self,
            _rx: &'a mut [u8],
        ) -> Result<P, TryError<Self::Error>> {
            Err(TryError::Busy)
        }

        fn write<P: PacketToController>(&self, tx: &P) -> Result<(), TryError<Self::Error>> {
            let mut state = self.state.lock().unwrap();
            if state.0 < self.busy_writes {
                state.0 += 1;
                return Err(TryError::Busy);
            }
            let mut body = Vec::new();
            tx.write_hci(&mut VecWriter(&mut body))
                .unwrap_or_else(|never| match never {});
            state.1.push((P::KIND as u8, body));
            Ok(())
        }
    }

    let transport = BusyThenReady {
        state: Mutex::new((0, Vec::new())),
        busy_writes: 3,
    };
    let mut runner = BlockingRunner::new(
        DefaultHost::new(HostConfig::default()),
        transport,
        InitApp { ready: false },
    );

    let mut now = Instant::from_micros(0);
    for _ in 0..10 {
        runner.step(now).expect("step");
        now = now.wrapping_add(bt_core::Duration::from_micros(1_000));
    }

    // The first command (Reset) is delivered exactly once, after the busy
    // writes succeed, and the runner did not poll a second command meanwhile.
    let state = runner.transport().state.lock().unwrap();
    let resets: Vec<_> = state
        .1
        .iter()
        .filter(|(kind, body)| {
            *kind == PacketKind::Cmd as u8 && body[0..2] == op::RESET.to_le_bytes()
        })
        .collect();
    assert_eq!(resets.len(), 1, "Reset must be delivered exactly once");
}
