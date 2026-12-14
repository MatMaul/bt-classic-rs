//! Shared harness for the live HID interoperability tests.
//!
//! Each test spawns a HID peer, brings up a real HCI link, and drives one of
//! our [`HidHost`] or [`HidDevice`] facades. The host test discovers the peer's
//! SDP record, opens both channels, receives its input report, and issues
//! SET_REPORT and GET_REPORT; the device test accepts the peer host's channels,
//! sends an input report, and answers its SET_REPORT and GET_REPORT.
//!
//! BTstack and Zephyr both provide HID host and device implementations. Zephyr
//! requires an authenticated, encrypted link for its HID L2CAP servers, so the
//! Zephyr suite starts the peer with `--encrypt` and uses the encrypted entry
//! points below. BTstack runs the same session on an unencrypted link.
#![allow(dead_code)]

use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{
    DefaultHost, Event as CoreEvent, HostConfig, PendingSdp, ScanEnable, SdpConfig,
    SecurityRequirements, sdp_services,
};
use bt_classic_hid::{
    DefaultHidDevice, DefaultHidHost, HandshakeStatus, HidAction, HidDeviceConfig, HidEvent,
    HidHostConfig, HidReportRequest, Protocol, ReportType, sdp::KEYBOARD_SERVICE,
};
use bt_classic_tests::support::{hid as shared_hid, record::CoreRecord};
use bt_core::{ConnHandle, Instant, Status};

use super::interop::{
    Clock, HciLink, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario, PeerTuning,
    wait_initialized,
};

/// The keyboard report the device sends and answers GET_REPORT with.
pub const KEYBOARD_REPORT: &[u8] = &[0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const EVENT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(40);
const PEER_DURATION: StdDuration = StdDuration::from_secs(60);

/// Which side of the HID link our facade plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidInteropRole {
    /// Our side is the HID Host; the peer is a HID Device.
    Host,
    /// Our side is the HID Device; the peer is a HID Host.
    Device,
}

/// An owned application event, so the harness can assert on it after the
/// profile event's borrowed payload has been released.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HidApp {
    Connected,
    InputReport(ReportType, u8, Vec<u8>),
    OutputReport(u8, Vec<u8>),
    FeatureReport(u8, Vec<u8>),
    ReportRequest(HidReportRequest),
    Handshake(HandshakeStatus),
    ProtocolChanged(Protocol),
    IdleChanged(u8),
    VirtualCableUnplug,
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_hid::Error),
}

enum Facade {
    Host(Box<DefaultHidHost>),
    Device(Box<DefaultHidDevice>),
}

impl Facade {
    fn register_psms(
        &self,
        stack: &mut DefaultHost,
        owner: bt_classic_core::OwnerId,
    ) -> Result<(), String> {
        match self {
            Self::Host(host) => host.register_psms(stack, owner),
            Self::Device(device) => device.register_psms(stack, owner),
        }
        .map_err(|error| format!("cannot register the HID PSMs: {error:?}"))
    }

    fn handle_core_event(&mut self, now: Instant, event: &CoreEvent<'_>) -> Result<(), String> {
        match self {
            Self::Host(host) => host.handle_core_event(now, event),
            Self::Device(device) => device.handle_core_event(now, event),
        }
        .map_err(|error| format!("the HID profile rejected a core event: {error:?}"))
    }

    fn poll_action(&mut self) -> Option<HidAction<'_>> {
        match self {
            Self::Host(host) => host.poll_action(),
            Self::Device(device) => device.poll_action(),
        }
    }

    fn poll_event(&mut self) -> Option<HidEvent<'_>> {
        match self {
            Self::Host(host) => host.poll_event(),
            Self::Device(device) => device.poll_event(),
        }
    }

    fn handle_timeout(&mut self, now: Instant) {
        match self {
            Self::Host(host) => host.handle_timeout(now),
            Self::Device(device) => device.handle_timeout(now),
        }
    }

    fn is_connected(&self, handle: ConnHandle) -> bool {
        match self {
            Self::Host(host) => host.is_connected(handle),
            Self::Device(device) => device.is_connected(),
        }
    }

    fn debug_state(&self, handle: Option<ConnHandle>) -> String {
        match self {
            Self::Host(host) => {
                let state = handle.and_then(|handle| host.state(handle));
                let channels = handle.and_then(|handle| host.channels(handle));
                let record = handle.and_then(|handle| host.record(handle));
                format!("host state={state:?} channels={channels:?} record={record:?}")
            }
            Self::Device(device) => format!("device state={:?}", device.state()),
        }
    }

    fn connect_host(&mut self, now: Instant, handle: ConnHandle) -> Result<(), String> {
        match self {
            Self::Host(host) => host
                .connect(now, handle)
                .map_err(|error| format!("cannot start HID discovery: {error:?}")),
            Self::Device(_) => Ok(()),
        }
    }
}

/// A spawned HID peer together with our facade and HCI link.
pub struct HidHarness {
    peer: Peer,
    link: HciLink,
    clock: Clock,
    facade: Facade,
    role: HidInteropRole,
    events: Vec<HidApp>,
    handle: Option<ConnHandle>,
    connect_started: bool,
    pending_sdp: PendingSdp,
}

impl HidHarness {
    /// Spawns a peer, brings up the HCI link, and starts the HID session.
    pub fn start(role: HidInteropRole) -> Result<Self, String> {
        Self::start_with(role, false)
    }

    /// Starts the session on a link that the peer requires to be encrypted.
    pub fn start_encrypted(role: HidInteropRole) -> Result<Self, String> {
        Self::start_with(role, true)
    }

    fn start_with(role: HidInteropRole, encrypted: bool) -> Result<Self, String> {
        let peer_role = match role {
            HidInteropRole::Host => PeerRole::HidDevice,
            HidInteropRole::Device => PeerRole::HidHost,
        };

        let clock = Clock::new();
        let options = PeerOptions {
            role: peer_role,
            scenario: PeerScenario::HidSession,
            packets: 1,
            duration: PEER_DURATION,
            wideband: false,
            acl_mtu: None,
            tuning: PeerTuning::default(),
        };
        let mut peer = if encrypted {
            Peer::spawn_encrypted(options)
        } else {
            Peer::spawn(options)
        }
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultHost::new(host_config(role)))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        if encrypted {
            link.answer_security(true);
        }
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock, StdDuration::from_secs(10))?;

        let facade = match role {
            HidInteropRole::Host => Facade::Host(Box::new(
                DefaultHidHost::new(HidHostConfig {
                    security: Some(SecurityRequirements::NONE),
                    ..HidHostConfig::default()
                })
                .map_err(|error| format!("create the HID host: {error:?}"))?,
            )),
            HidInteropRole::Device => Facade::Device(Box::new(
                DefaultHidDevice::new(HidDeviceConfig {
                    security: Some(SecurityRequirements::NONE),
                    protocol: Protocol::Report,
                    report_ids: false,
                    ..HidDeviceConfig::default()
                })
                .map_err(|error| format!("create the HID device: {error:?}"))?,
            )),
        };
        facade.register_psms(&mut link.stack, bt_classic_core::OwnerId::UNOWNED)?;

        let harness = Self {
            peer,
            link,
            clock,
            facade,
            role,
            events: Vec::new(),
            handle: None,
            connect_started: false,
            pending_sdp: PendingSdp::new(),
        };

        harness
            .peer
            .signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        Ok(harness)
    }

    /// The current time used by the profile.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Returns every application event observed so far.
    pub fn events(&self) -> &[HidApp] {
        &self.events
    }

    /// Returns the ACL connection handle, once known.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns whether the facade has both HID channels open.
    pub fn is_connected(&self) -> bool {
        self.handle
            .is_some_and(|handle| self.facade.is_connected(handle))
    }

    /// Returns the host facade, when this is the host side.
    pub fn host(&mut self) -> Option<&mut DefaultHidHost> {
        match &mut self.facade {
            Facade::Host(host) => Some(host.as_mut()),
            Facade::Device(_) => None,
        }
    }

    /// Sends an input report from the device facade.
    pub fn send_input_report(&mut self, data: &[u8]) -> Result<(), String> {
        let now = self.clock.now();
        match &mut self.facade {
            Facade::Device(device) => device
                .send_input_report(now, 0, data)
                .map_err(|error| format!("cannot send the input report: {error:?}")),
            Facade::Host(_) => Err("the HID host cannot send input reports".into()),
        }
    }

    /// Waits until both HID channels are open.
    pub fn wait_for_connected(&mut self) -> Result<(), String> {
        self.wait_until(CONNECT_TIMEOUT, |harness| harness.is_connected())
    }

    /// Waits for an application event.
    pub fn wait_for_event(&mut self, event: &HidApp, timeout: StdDuration) -> Result<(), String> {
        self.wait_until(timeout, |harness| harness.events.contains(event))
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
                    "the peer did not exit; role {:?}; peer log:\n{}",
                    self.role,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(5));
        }
    }

    /// Services the link for one iteration.
    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link,
            facade,
            events,
            handle,
            role,
            connect_started,
            pending_sdp,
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
            if let Some(record) = CoreRecord::from_core(event)
                && let Some(input) = shared_hid::input(&record)
            {
                facade.handle_core_event(now, &input)?;
            }
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }
        if *role == HidInteropRole::Host
            && !*connect_started
            && let Some(handle) = *handle
        {
            facade.connect_host(now, handle)?;
            *connect_started = true;
        }

        pending_sdp
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry SDP: {error:?}"))?;
        link.pending.retry(&mut link.stack, now)?;
        apply_actions(link, facade, now, pending_sdp)?;
        facade.handle_timeout(now);
        pending_sdp
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry SDP: {error:?}"))?;
        link.pending.retry(&mut link.stack, now)?;
        apply_actions(link, facade, now, pending_sdp)?;

        let mut requests = Vec::new();
        let mut profile_error = None;
        while let Some(event) = facade.poll_event() {
            let record = match event {
                HidEvent::Connected { .. } => HidApp::Connected,
                HidEvent::InputReport {
                    report_type,
                    report_id,
                    data,
                    ..
                } => HidApp::InputReport(report_type, report_id, data.to_vec()),
                HidEvent::OutputReport {
                    report_id, data, ..
                } => HidApp::OutputReport(report_id, data.to_vec()),
                HidEvent::FeatureReport {
                    report_id, data, ..
                } => HidApp::FeatureReport(report_id, data.to_vec()),
                HidEvent::ReportRequest { request, .. } => {
                    requests.push(request);
                    HidApp::ReportRequest(request)
                }
                HidEvent::Handshake { status, .. } => HidApp::Handshake(status),
                HidEvent::ProtocolChanged { protocol, .. } => HidApp::ProtocolChanged(protocol),
                HidEvent::IdleChanged { idle, .. } => HidApp::IdleChanged(idle),
                HidEvent::VirtualCableUnplug { .. } => HidApp::VirtualCableUnplug,
                HidEvent::Disconnected { reason, .. } => HidApp::Disconnected(reason),
                HidEvent::SecurityRequired { .. } => HidApp::SecurityRequired,
                HidEvent::Error(error) => {
                    profile_error = Some(error);
                    HidApp::Error(error)
                }
            };
            events.push(record);
        }

        if let Facade::Device(device) = facade {
            for request in requests {
                device
                    .respond_report(now, request.report_type, request.report_id, KEYBOARD_REPORT)
                    .map_err(|error| format!("cannot answer GET_REPORT: {error:?}"))?;
            }
        }

        if let Some(error) = profile_error {
            return Err(format!(
                "the HID profile reported an error: {error:?}; {}",
                facade.debug_state(*handle)
            ));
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
                let log = self.peer.log_tail();
                return Err(format!("the peer closed the transport; peer log:\n{log}"));
            }
            if StdInstant::now() >= deadline {
                let log = self.peer.log_tail();
                return Err(format!(
                    "timed out after {timeout:?}; last events: {:?}; peer log:\n{log}",
                    self.events
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }
}

fn host_config(role: HidInteropRole) -> HostConfig {
    match role {
        HidInteropRole::Host => HostConfig {
            scan_enable: ScanEnable::Page,
            auto_accept_connections: true,
            ..HostConfig::default()
        },
        HidInteropRole::Device => HostConfig {
            scan_enable: ScanEnable::Page,
            auto_accept_connections: true,
            sdp: SdpConfig {
                services: sdp_services![KEYBOARD_SERVICE],
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        },
    }
}

fn apply_actions(
    link: &mut HciLink,
    facade: &mut Facade,
    now: Instant,
    pending_sdp: &mut PendingSdp,
) -> Result<(), String> {
    while let Some(action) = facade.poll_action() {
        match action {
            HidAction::SdpConnect { handle } => {
                pending_sdp
                    .connect(&mut link.stack, now, handle)
                    .map_err(|error| format!("cannot open the SDP channel: {error:?}"))?
            }
            HidAction::SdpSearch {
                handle,
                pattern,
                attributes,
                max_bytes,
            } => link
                .stack
                .sdp_search_attributes(handle, pattern, attributes, max_bytes)
                .map_err(|error| format!("cannot start the SDP search: {error:?}"))?,
            HidAction::SdpContinue { handle } => link
                .stack
                .sdp_continue(handle)
                .map_err(|error| format!("cannot continue the SDP search: {error:?}"))?,
            HidAction::SdpDisconnect { handle } => pending_sdp
                .disconnect(&mut link.stack, handle)
                .map_err(|error| format!("cannot close the SDP channel: {error:?}"))?,
            other => {
                shared_hid::apply_action(&mut link.stack, now, other, &mut link.pending)?;
            }
        }
    }
    Ok(())
}

fn assert_peer(outcome: &PeerOutcome, role: HidInteropRole) -> Result<(), String> {
    outcome.require_success()?;
    if !outcome.bool("hid_valid")? {
        return Err(format!(
            "the peer rejected the HID session ({:?}); result: {:?}; peer log:\n{}",
            outcome.text("error"),
            outcome.fields,
            outcome.log_tail
        ));
    }
    if !outcome.bool("hid_connected")? {
        return Err("the peer did not report a HID connection".into());
    }
    let fields: &[&str] = match role {
        HidInteropRole::Host => &[
            "hid_input_sent",
            "hid_output_received",
            "hid_get_report_received",
        ],
        HidInteropRole::Device => &[
            "hid_input_report_received",
            "hid_set_report_ok",
            "hid_get_report_ok",
        ],
    };
    for field in fields {
        if !outcome.bool(field)? {
            return Err(format!(
                "the peer did not observe {field}; result: {:?}; peer log:\n{}",
                outcome.fields, outcome.log_tail
            ));
        }
    }
    Ok(())
}

/// Runs our HID Host against a BTstack HID Device.
pub fn host_connects_to_a_peer_device() -> Result<(), String> {
    host_session(HidHarness::start(HidInteropRole::Host)?)
}

/// Runs our HID Host against a HID Device that requires an encrypted link.
pub fn host_connects_to_a_peer_device_encrypted() -> Result<(), String> {
    host_session(HidHarness::start_encrypted(HidInteropRole::Host)?)
}

fn host_session(mut harness: HidHarness) -> Result<(), String> {
    harness.wait_for_connected()?;
    let handle = harness.handle().ok_or("no ACL handle")?;

    {
        let host = harness.host().ok_or("not a HID host")?;
        if !host.uses_report_ids(handle) {
            return Err(format!(
                "the host did not detect the peer's report ID; record={:?} descriptor={:?}",
                host.record(handle),
                host.report_descriptor(handle)
            ));
        }
        if host.protocol(handle) != Some(Protocol::Report) {
            return Err(format!("unexpected protocol {:?}", host.protocol(handle)));
        }
    }

    {
        let now = harness.now();
        let host = harness.host().ok_or("not a HID host")?;
        host.set_report(now, handle, ReportType::Output, 1, &[0x02])
            .map_err(|error| format!("cannot send SET_REPORT: {error:?}"))?;
    }
    harness.wait_for_event(&HidApp::Handshake(HandshakeStatus::Success), EVENT_TIMEOUT)?;

    {
        let now = harness.now();
        let host = harness.host().ok_or("not a HID host")?;
        host.get_report(now, handle, ReportType::Input, 1)
            .map_err(|error| format!("cannot send GET_REPORT: {error:?}"))?;
    }
    harness.wait_for_event(
        &HidApp::InputReport(ReportType::Input, 1, KEYBOARD_REPORT.to_vec()),
        EVENT_TIMEOUT,
    )?;

    let outcome = harness.finish()?;
    assert_peer(&outcome, HidInteropRole::Host)
}

/// Runs our HID Device against a BTstack HID Host.
pub fn device_accepts_a_peer_host() -> Result<(), String> {
    device_session(HidHarness::start(HidInteropRole::Device)?)
}

/// Runs our HID Device against a HID Host that requires an encrypted link.
pub fn device_accepts_a_peer_host_encrypted() -> Result<(), String> {
    device_session(HidHarness::start_encrypted(HidInteropRole::Device)?)
}

fn device_session(mut harness: HidHarness) -> Result<(), String> {
    harness.wait_for_connected()?;

    harness.send_input_report(KEYBOARD_REPORT)?;
    harness.wait_for_event(&HidApp::OutputReport(0, vec![0x02]), EVENT_TIMEOUT)?;
    harness.wait_for_event(
        &HidApp::ReportRequest(HidReportRequest {
            report_type: ReportType::Input,
            report_id: 0,
        }),
        EVENT_TIMEOUT,
    )?;

    let outcome = harness.finish()?;
    assert_peer(&outcome, HidInteropRole::Device)
}
