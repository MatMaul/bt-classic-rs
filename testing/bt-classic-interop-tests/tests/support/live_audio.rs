//! Shared scaffolding for the live audio-profile harnesses.
//!
//! The HFP and HSP interoperability tests both drive one facade over a spawned
//! peer and a real HCI link. The transport pumping, deadline handling, PCM
//! buffering, and peer diagnostics are identical, so they live here; each
//! profile module supplies the event mapping and action application through
//! [`LiveAudioDevice`].
#![allow(dead_code)]

use std::fmt;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{DefaultHost, Event as CoreEvent, HostConfig, PsmPolicy};
use bt_classic_rfcomm::PSM;
use bt_classic_tests::support::{pending::PendingSco, record::CoreRecord};
use bt_core::{ConnHandle, Instant};

use super::interop::{
    Clock, HciLink, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario, PeerTuning,
    wait_initialized,
};

/// How long a session waits for its service-level connection.
pub const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
/// How long a session waits for an application event.
pub const EVENT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(40);
const PEER_DURATION: StdDuration = StdDuration::from_secs(60);
const READY_TIMEOUT: StdDuration = StdDuration::from_secs(20);
const INIT_TIMEOUT: StdDuration = StdDuration::from_secs(10);

/// The profile-specific half of a live audio session.
pub trait LiveAudioDevice {
    /// The facade's application event.
    type Event: Clone + fmt::Debug;

    /// The profile name used in harness diagnostics.
    const NAME: &'static str;

    /// Maps one normalized core event to the facade's input.
    fn handle_record(&mut self, now: Instant, record: &CoreRecord) -> Result<(), String>;

    /// Applies every queued facade action.
    fn apply_actions(
        &mut self,
        link: &mut HciLink,
        now: Instant,
        pending_sco: &mut PendingSco,
    ) -> Result<(), String>;

    /// Expires profile timers.
    fn handle_timeout(&mut self, now: Instant);

    /// Returns the next queued application event.
    fn poll_event(&mut self) -> Option<Self::Event>;

    /// Returns the profile error carried by `event`, if any.
    fn error_message(event: &Self::Event) -> Option<String>;

    /// Renders the profile state for a failure message.
    fn state_text(&self) -> String;

    /// Returns the number of samples buffered for transmission.
    fn buffered_samples(&self) -> usize;

    /// Copies samples into the transmit ring and returns the accepted count.
    fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, String>;

    /// Copies received samples out of the receive ring.
    fn read_pcm(&mut self, out: &mut [i8]) -> usize;

    /// Copies 16-bit samples into the transmit ring and returns the accepted
    /// count. Profiles that only carry narrowband audio reject this.
    fn write_pcm_i16(&mut self, _samples: &[i16]) -> Result<usize, String> {
        Err(format!("{} does not support 16-bit PCM", Self::NAME))
    }

    /// Copies received 16-bit samples out of the receive ring. Profiles that
    /// only carry narrowband audio return zero.
    fn read_pcm_i16(&mut self, _out: &mut [i16]) -> usize {
        0
    }
}

/// A spawned peer, our HCI link, and one audio-profile facade.
pub struct LiveAudioSession<D: LiveAudioDevice> {
    pub peer: Peer,
    pub link: HciLink,
    pub clock: Clock,
    pub device: D,
    pub events: Vec<D::Event>,
    pub pending_sco: PendingSco,
    pub handle: Option<ConnHandle>,
}

impl<D: LiveAudioDevice> LiveAudioSession<D> {
    /// Spawns the peer, connects the HCI link, initializes the stack, and
    /// registers the RFCOMM PSM.
    pub fn spawn(
        peer_role: PeerRole,
        scenario: PeerScenario,
        packets: u32,
        wideband: bool,
        host_config: HostConfig,
        tuning: PeerTuning,
        device: D,
    ) -> Result<Self, String> {
        let clock = Clock::new();
        let mut peer = Peer::spawn(PeerOptions {
            role: peer_role,
            scenario,
            packets,
            duration: PEER_DURATION,
            wideband,
            acl_mtu: None,
            tuning,
        })
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(READY_TIMEOUT)?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultHost::new(host_config))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock, INIT_TIMEOUT)?;
        link.stack
            .register_psm(
                bt_classic_core::Psm::new(PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .map_err(|error| format!("register the RFCOMM PSM: {error:?}"))?;

        peer.signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        Ok(Self {
            peer,
            link,
            clock,
            device,
            events: Vec::new(),
            pending_sco: PendingSco::new(false),
            handle: None,
        })
    }

    /// The current time used by the profile.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Returns every application event observed so far.
    pub fn events(&self) -> &[D::Event] {
        &self.events
    }

    /// Returns the ACL connection handle, once known.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Services the link, the profile, and their deferred operations once.
    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link,
            device,
            events,
            pending_sco,
            handle,
            ..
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
            if let Some(record) = CoreRecord::from_core(event) {
                device.handle_record(now, &record)?;
            }
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }

        link.pending.retry(&mut link.stack, now)?;
        pending_sco.retry(&mut link.stack)?;
        device.apply_actions(link, now, pending_sco)?;
        device.handle_timeout(now);
        link.pending.retry(&mut link.stack, now)?;
        pending_sco.retry(&mut link.stack)?;
        device.apply_actions(link, now, pending_sco)?;

        while let Some(event) = device.poll_event() {
            if let Some(message) = D::error_message(&event) {
                events.push(event);
                return Err(message);
            }
            events.push(event);
        }
        Ok(())
    }

    /// Services the link for `duration` while the peer finishes its setup.
    pub fn settle(&mut self, duration: StdDuration) -> Result<(), String> {
        let deadline = StdInstant::now() + duration;
        while StdInstant::now() < deadline {
            self.pump()?;
            thread::sleep(StdDuration::from_millis(2));
        }
        Ok(())
    }

    /// Waits for an application event matching `predicate`.
    pub fn wait_for_event<F>(
        &mut self,
        timeout: StdDuration,
        mut predicate: F,
    ) -> Result<(), String>
    where
        F: FnMut(&D::Event) -> bool,
    {
        let deadline = StdInstant::now() + timeout;
        loop {
            self.pump()?;
            if self.events.iter().any(&mut predicate) {
                return Ok(());
            }
            if self.link.is_closed() {
                let details = self.peer_details();
                let log = self.peer.log_tail();
                return Err(format!(
                    "the peer closed the transport; {details}; peer log:\n{log}"
                ));
            }
            if StdInstant::now() >= deadline {
                let state = self.device.state_text();
                let events = self.events.clone();
                let details = self.peer_details();
                let log = self.peer.log_tail();
                return Err(format!(
                    "timed out waiting for an {} event after {timeout:?}; \
                     state {state}, events {events:?}; {details}; peer log:\n{log}",
                    D::NAME
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    /// Writes a complete PCM buffer to the profile.
    pub fn write_pcm(&mut self, samples: &[i8]) -> Result<(), String> {
        let mut offset = 0;
        let deadline = StdInstant::now() + EVENT_TIMEOUT;
        while offset < samples.len() {
            let written = self.device.write_pcm(&samples[offset..])?;
            offset += written;
            if offset == samples.len() {
                break;
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the PCM ring did not drain ({} of {} samples buffered)",
                    self.device.buffered_samples(),
                    samples.len()
                ));
            }
            self.pump()?;
        }
        Ok(())
    }

    /// Writes a complete 16-bit PCM buffer to the profile.
    pub fn write_pcm_i16(&mut self, samples: &[i16]) -> Result<(), String> {
        let mut offset = 0;
        let deadline = StdInstant::now() + EVENT_TIMEOUT;
        while offset < samples.len() {
            let written = self.device.write_pcm_i16(&samples[offset..])?;
            offset += written;
            if offset == samples.len() {
                break;
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the PCM ring did not drain ({} of {} samples buffered)",
                    self.device.buffered_samples(),
                    samples.len()
                ));
            }
            self.pump()?;
        }
        Ok(())
    }

    /// Waits until the profile has transmitted all buffered PCM.
    pub fn wait_for_tx_drained(&mut self) -> Result<(), String> {
        self.wait_until(EVENT_TIMEOUT, |session| {
            session.device.buffered_samples() == 0
        })
    }

    /// Reads at least `expected` received PCM samples.
    pub fn read_pcm(&mut self, expected: usize) -> Result<Vec<i8>, String> {
        let deadline = StdInstant::now() + EVENT_TIMEOUT;
        let mut received = Vec::new();
        let mut buffer = [0i8; 256];
        loop {
            self.pump()?;
            loop {
                let read = self.device.read_pcm(&mut buffer);
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
            if received.len() >= expected {
                received.truncate(expected);
                return Ok(received);
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport before PCM arrived; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "received {} of {expected} PCM samples; state {}; peer log:\n{}",
                    received.len(),
                    self.device.state_text(),
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    /// Reads at least `expected` received 16-bit PCM samples.
    pub fn read_pcm_i16(&mut self, expected: usize) -> Result<Vec<i16>, String> {
        let deadline = StdInstant::now() + EVENT_TIMEOUT;
        let mut received = Vec::new();
        let mut buffer = [0i16; 256];
        loop {
            self.pump()?;
            loop {
                let read = self.device.read_pcm_i16(&mut buffer);
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
            if received.len() >= expected {
                received.truncate(expected);
                return Ok(received);
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport before PCM arrived; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "received {} of {expected} 16-bit PCM samples; state {}; peer log:\n{}",
                    received.len(),
                    self.device.state_text(),
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    /// Waits for the peer to exit while still servicing the HCI link.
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
                return Err(format!(
                    "the peer did not exit; state {}; peer log:\n{}",
                    self.device.state_text(),
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(5));
        }
    }

    fn peer_details(&mut self) -> String {
        match self.peer.finish(StdDuration::from_secs(5)) {
            Ok(outcome) => format!("peer result: {:?}", outcome.fields),
            Err(_) => "peer result unavailable".to_string(),
        }
    }

    /// Waits until `predicate` holds, pumping the link in between.
    pub fn wait_until<F>(&mut self, timeout: StdDuration, mut predicate: F) -> Result<(), String>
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
                let details = self.peer_details();
                let log = self.peer.log_tail();
                return Err(format!(
                    "the peer closed the transport; {details}; peer log:\n{log}"
                ));
            }
            if StdInstant::now() >= deadline {
                let state = self.device.state_text();
                let details = self.peer_details();
                let log = self.peer.log_tail();
                return Err(format!(
                    "timed out after {timeout:?}; state {state}; {details}; \
                     peer log:\n{log}"
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }
}
