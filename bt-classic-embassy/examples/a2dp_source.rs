//! Inquiry + A2DP source streaming over a Linux HCI device.
//!
//! Run against a kernel HCI device that is not owned by BlueZ:
//!
//! ```text
//! cargo run -p bt-classic-embassy --example a2dp_source -- 0 [AA:BB:CC:DD:EE:FF]
//! ```
//!
//! Without a peer address the example starts an inquiry and connects to the
//! first device it finds. After SDP and AVDTP setup it streams a 440 Hz tone.
//! The `bt-hci-linux` transport uses a user channel, so it runs without the
//! BlueZ host in the way.
//!
//! Before A2DP starts, the example authenticates and encrypts the ACL link. It
//! answers SSP with a NoInputNoOutput policy (Just Works) and uses `BT_A2DP_PIN`
//! (default `0000`) for legacy PIN pairing. Put the peer in pairing mode; it
//! cannot reuse a link key stored by BlueZ.
//!
//! It then opens the AVRCP control channel first and starts A2DP discovery once
//! AVRCP is connected. Some sinks (notably Bose devices) expect the AVCTP
//! control channel before they accept the audio stream.
//!
//! Set `BT_TRACE=1` to log every core event. `BT_A2DP_PIN` overrides the legacy
//! PIN (default `0000`). The user-channel socket needs root, and the HCI device
//! must be down and unclaimed by BlueZ.

mod common;

use bt_classic_core::{AUTH_REQUIREMENT_BONDING, DefaultStack, IoCapabilities, SecurityManager};
use bt_classic_embassy::Runner;

use bt_classic_a2dp::{A2dpAction, A2dpEvent, A2dpSource, SourceConfig, SourceState};
use bt_classic_avrcp::{AvrcpConfig, AvrcpController, AvrcpEvent, CONTROL_PSM, CapabilityId};
use bt_classic_core::{BdAddr, ConnHandle, Duration, Event, InquiryParams, Instant, PsmPolicy};
use bt_classic_embassy::Application;
use bt_classic_tests::support::{
    a2dp as a2dp_support, avrcp as avrcp_support, pending::PendingL2cap, record::CoreRecord,
};

use crate::common::{earlier_deadline, print_security_notice, security_manager};

/// A2DP source example application: inquiry, ACL connection, pairing,
/// SDP/AVDTP setup, and a generated 440 Hz test tone.
///
/// The link is authenticated and encrypted before the A2DP profile starts. SSP
/// prompts are answered with a NoInputNoOutput policy (Just Works); legacy
/// pairing uses `BT_A2DP_PIN` or `0000`.
pub struct A2dpSourceApp {
    source: A2dpSource,
    avrcp: AvrcpController,
    pending: PendingL2cap,
    target: Option<BdAddr>,
    ready: bool,
    psm_registered: bool,
    inquiry_started: bool,
    acl_requested: bool,
    profile_requested: bool,
    pending_sdp_connect: Option<ConnHandle>,
    avrcp_requested: bool,
    avrcp_done: bool,
    avrcp_fallback: bool,
    avrcp_direct_tried: bool,
    avrcp_probe_sent: bool,
    start_at: Option<Instant>,
    reconnect: bool,
    connected: Option<BdAddr>,
    security: SecurityManager,
    failed: bool,
    trace: bool,
    sdp_dump: bool,
    streaming: bool,
    channels: usize,
    sample_rate: u32,
    phase: f32,
    scratch: [i16; 2048],
}

impl A2dpSourceApp {
    /// Creates an application that connects to `target` or discovers a peer.
    pub fn new(target: Option<BdAddr>) -> Self {
        Self {
            source: A2dpSource::new(SourceConfig::default()).expect("A2DP source config"),
            avrcp: AvrcpController::new(AvrcpConfig {
                browsing: false,
                transaction_timeout: Duration::from_secs(5),
                ..AvrcpConfig::default()
            })
            .expect("AVRCP controller config"),
            pending: PendingL2cap::default(),
            target,
            ready: false,
            psm_registered: false,
            inquiry_started: false,
            acl_requested: false,
            profile_requested: false,
            pending_sdp_connect: None,
            avrcp_requested: false,
            avrcp_done: false,
            avrcp_fallback: false,
            avrcp_direct_tried: false,
            avrcp_probe_sent: false,
            start_at: None,
            reconnect: true,
            connected: None,
            security: security_manager("BT_A2DP_PIN"),
            failed: false,
            trace: std::env::var_os("BT_TRACE").is_some(),
            sdp_dump: false,
            streaming: false,
            channels: 2,
            sample_rate: 44_100,
            phase: 0.0,
            scratch: [0; 2048],
        }
    }

    fn connect(&mut self, now: Instant, stack: &mut DefaultStack, addr: BdAddr) {
        if self.acl_requested {
            return;
        }
        self.acl_requested = true;
        // A discovered peer may arrive while the inquiry is still running.
        let _ = stack.cancel_inquiry();
        match stack.connect(now, addr) {
            Ok(()) => println!("connecting to {addr}"),
            Err(bt_classic_core::Error::WouldBlock) => {}
            Err(error) => {
                self.acl_requested = false;
                println!("connect to {addr} failed: {error:?}");
            }
        }
    }

    fn reset(&mut self) {
        self.security.reset();
        self.profile_requested = false;
        self.pending_sdp_connect = None;
        self.avrcp_requested = false;
        self.avrcp_done = false;
        self.avrcp_fallback = false;
        self.avrcp_direct_tried = false;
        self.avrcp_probe_sent = false;
        self.start_at = None;
    }

    /// Returns whether link authentication failed and the example stopped.
    pub fn security_failed(&self) -> bool {
        self.security.failed()
    }

    /// Returns whether the stack failed to initialize and the example stopped.
    pub fn failed(&self) -> bool {
        self.failed
    }

    fn start_a2dp(&mut self, now: Instant, addr: BdAddr) {
        if self.profile_requested {
            return;
        }
        self.profile_requested = true;
        println!("starting A2DP discovery");
        if let Err(error) = self.source.connect(now, addr) {
            println!("A2DP connect failed: {error:?}");
        }
    }

    fn fill_pcm(&mut self) {
        let channels = self.channels.max(1);
        let frames = self.scratch.len() / channels;
        let step = core::f32::consts::TAU * 440.0 / self.sample_rate as f32;
        for frame in 0..frames {
            let sample = (self.phase.sin() * 6000.0) as i16;
            for channel in 0..channels {
                self.scratch[frame * channels + channel] = sample;
            }
            self.phase += step;
            if self.phase > core::f32::consts::TAU {
                self.phase -= core::f32::consts::TAU;
            }
        }
        let _ = self.source.write_pcm(&self.scratch);
    }
}

impl Application for A2dpSourceApp {
    type Stack = DefaultStack;

    fn handle_event(&mut self, now: Instant, event: Event<'_>) {
        if self.trace {
            println!("event: {event:?}");
        }
        match &event {
            Event::Ready { bd_addr, .. } => {
                println!("local address {bd_addr}");
                self.ready = true;
            }
            Event::InitFailed { stage, status } => {
                println!("initialization failed at {stage:?}: {status:?}");
                println!(
                    "hint: the controller stopped answering; check `dmesg` for hci0 errors, \
                     make sure no other process owns the adapter, and power-cycle it if a \
                     previous run was killed"
                );
                self.failed = true;
            }
            Event::DeviceDiscovered(device) => {
                if self.target.is_none() {
                    self.target = Some(device.addr);
                    println!("discovered {}", device.addr);
                }
            }
            Event::InquiryComplete { status } => {
                println!("inquiry complete: {status:?}");
            }
            Event::Connected { handle, addr, .. } => {
                println!("connected to {addr}");
                self.connected = Some(*addr);
                self.security.on_connected(*handle);
                self.profile_requested = false;
                self.pending_sdp_connect = None;
                self.avrcp_requested = false;
                self.avrcp_done = false;
                self.avrcp_fallback = false;
                self.avrcp_direct_tried = false;
                self.avrcp_probe_sent = false;
                self.start_at = None;
                self.reconnect = true;
            }
            Event::Disconnected {
                handle,
                addr,
                reason,
            } => {
                println!("disconnected from {addr} on {handle:?}: {reason:?}");
                if self.avrcp_requested || self.profile_requested {
                    self.reconnect = false;
                    println!("not reconnecting; rerun the example after checking the peer");
                }
                self.connected = None;
                self.streaming = false;
                self.acl_requested = false;
                self.reset();
            }
            Event::ConnectionFailed { addr, status } => {
                println!("connection to {addr} failed: {status:?}");
                self.acl_requested = false;
                self.reset();
            }
            _ => {}
        }

        if let Some(notice) = self.security.handle_event(&event) {
            print_security_notice(&notice);
        }

        if let Some(record) = CoreRecord::from_core(event) {
            if let CoreRecord::SdpError { error, .. } = &record {
                println!("sdp error: {error:?}");
                // The raw response is still retained; dump it from `service`.
                self.sdp_dump = true;
            }
            if self.trace {
                match &record {
                    CoreRecord::SdpRecord {
                        record_handle,
                        attributes,
                        ..
                    } => println!("sdp record {record_handle:#010x}: {attributes:02x?}"),
                    CoreRecord::SdpMore { .. } => println!("sdp more"),
                    CoreRecord::SdpComplete { total_records, .. } => {
                        println!("sdp complete: {total_records} record(s)");
                    }
                    _ => {}
                }
            }
            if let Some(input) = a2dp_support::input(&record) {
                if let Err(error) = self.source.handle_core_event(now, input) {
                    println!("A2DP input error: {error:?}");
                }
            }
            if let Some(input) = avrcp_support::input(&record) {
                if let Err(error) = self.avrcp.handle_core_event(now, input) {
                    println!("AVRCP input error: {error:?}");
                }
            }
        }
    }

    fn handle_core_error(&mut self, error: bt_classic_core::Error) {
        println!("controller packet rejected: {error:?}");
    }

    fn next_deadline(&self) -> Option<Instant> {
        let deadline = earlier_deadline(self.source.next_deadline(), self.avrcp.next_deadline());
        earlier_deadline(deadline, self.start_at)
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.source.handle_timeout(now);
        self.avrcp.handle_timeout(now);
    }

    fn finished(&self) -> bool {
        self.failed || self.security.failed() || !self.reconnect
    }

    fn service(
        &mut self,
        now: Instant,
        stack: &mut DefaultStack,
    ) -> Result<(), bt_classic_core::Error> {
        if self.ready && !self.psm_registered {
            self.psm_registered = true;
            if let Err(error) = stack.register_psm(a2dp_support::PSM, a2dp_support::policy()) {
                println!("A2DP PSM registration failed: {error:?}");
            }
            if let Err(error) = stack.register_psm(CONTROL_PSM, PsmPolicy::manual(672)) {
                println!("AVRCP PSM registration failed: {error:?}");
            }
        }
        // Dump a response that failed to parse while it is still retained.
        if self.sdp_dump {
            self.sdp_dump = false;
            if let Some(handle) = self.security.handle() {
                if let Some(response) = stack.sdp_last_response(handle) {
                    println!("sdp response ({} bytes): {response:02x?}", response.len());
                }
            }
        }
        if self.ready && self.reconnect && self.target.is_none() && !self.inquiry_started {
            self.inquiry_started = true;
            if let Err(error) = stack.start_inquiry(now, InquiryParams::default()) {
                println!("inquiry failed: {error:?}");
            }
        }
        if self.ready && self.reconnect {
            if let Some(target) = self.target {
                self.connect(now, stack, target);
            }
        }

        // Security prompts arrive as core events after `Connected`. Apply the
        // queued replies here, then drive authentication and encryption.
        self.security.service(now, stack);

        // Bring AVRCP up first: it uses the same single per-link SDP client as
        // A2DP, and some sinks (notably Bose devices) expect the AVCTP control
        // channel before the audio stream starts.
        let mut avrcp_done = false;
        let mut avrcp_connected = false;
        while let Some(event) = self.avrcp.poll_event() {
            match event {
                AvrcpEvent::Connected { handle, role } => {
                    println!("AVRCP connected on {handle:?} ({role:?})");
                    avrcp_done = true;
                    avrcp_connected = true;
                }
                AvrcpEvent::Capabilities {
                    capability,
                    data,
                    len,
                    ..
                } => {
                    println!(
                        "AVRCP capabilities ({capability:#04x}): {:02x?}",
                        &data[..usize::from(len)]
                    );
                }
                AvrcpEvent::Disconnected { handle, reason } => {
                    println!("AVRCP disconnected on {handle:?}: {reason:?}");
                    if !self.profile_requested {
                        avrcp_done = true;
                    }
                }
                AvrcpEvent::SecurityRequired { requirements, .. } => {
                    println!("AVRCP requires a secure link: {requirements:?}");
                }
                AvrcpEvent::Error(error) => {
                    println!("AVRCP error: {error:?}");
                    if !self.profile_requested {
                        if self.avrcp_direct_tried || avrcp_connected {
                            avrcp_done = true;
                        } else {
                            // SDP discovery failed. Consumer sinks always keep
                            // AVCTP on the well-known control PSM.
                            self.avrcp_fallback = true;
                        }
                    }
                }
                _ => {}
            }
        }
        if avrcp_done {
            self.avrcp_done = true;
        }
        if avrcp_connected && !self.avrcp_probe_sent {
            self.avrcp_probe_sent = true;
            println!("querying AVRCP capabilities");
            if let Err(error) = self.avrcp.get_capabilities(now, CapabilityId::Events) {
                println!("AVRCP capability query failed: {error:?}");
            }
        }

        if self.avrcp_fallback {
            self.avrcp_fallback = false;
            self.avrcp_direct_tried = true;
            match self.security.handle() {
                Some(handle) => {
                    println!("AVRCP discovery failed; trying the well-known control PSM");
                    if let Err(error) = self.avrcp.connect_direct(now, handle) {
                        println!("AVRCP direct connect failed: {error:?}; starting A2DP anyway");
                        self.avrcp_done = true;
                    }
                }
                None => self.avrcp_done = true,
            }
        }

        if self.security.is_ready() {
            if let Some(addr) = self.connected {
                // One-shot start delay. A stale deadline would keep the runner
                // in its timeout path and stop it from reading the transport.
                if !self.avrcp_requested {
                    let start_at = *self
                        .start_at
                        .get_or_insert_with(|| now.wrapping_add(Duration::from_millis(200)));
                    if Instant::reached(now, start_at) {
                        self.start_at = None;
                        self.avrcp_requested = true;
                        println!("link secured; starting AVRCP discovery");
                        if let Err(error) = self.avrcp.connect(now, addr) {
                            println!("AVRCP connect failed: {error:?}; starting A2DP anyway");
                            self.avrcp_done = true;
                        }
                    }
                }
                if self.avrcp_done {
                    self.start_a2dp(now, addr);
                }
            }
        }

        while let Some(action) = self.avrcp.poll_action() {
            avrcp_support::apply_action(stack, now, action, &mut self.pending)
                .unwrap_or_else(|error| println!("AVRCP action failed: {error}"));
        }
        while let Some(action) = self.source.poll_action() {
            match action {
                A2dpAction::SdpConnect { handle } => match stack.sdp_connect(now, handle) {
                    Ok(()) => println!("A2DP SDP channel opened"),
                    Err(bt_classic_core::Error::WouldBlock) => {
                        // AVRCP may still be closing its SDP channel. Retry
                        // after the core reports the channel closed.
                        self.pending_sdp_connect = Some(handle);
                    }
                    Err(error) => println!("A2DP SDP connect failed: {error:?}"),
                },
                other => a2dp_support::apply_action(stack, now, other, &mut self.pending)
                    .unwrap_or_else(|error| println!("A2DP action failed: {error}")),
            }
        }
        self.pending
            .retry(stack, now)
            .unwrap_or_else(|error| println!("deferred L2CAP retry failed: {error}"));
        if let Some(handle) = self.pending_sdp_connect {
            match stack.sdp_connect(now, handle) {
                Ok(()) => {
                    self.pending_sdp_connect = None;
                    println!("A2DP SDP channel opened");
                }
                Err(bt_classic_core::Error::WouldBlock) => {}
                Err(error) => {
                    self.pending_sdp_connect = None;
                    println!("A2DP SDP connect failed: {error:?}");
                }
            }
        }
        while let Some(event) = self.source.poll_event() {
            match event {
                A2dpEvent::Configured { codec, .. } => {
                    self.channels = codec.channels().max(1);
                    self.sample_rate = codec.sample_rate();
                    println!(
                        "configured: {} Hz, {} channel(s)",
                        self.sample_rate, self.channels
                    );
                }
                A2dpEvent::Streaming { handle } => {
                    self.streaming = true;
                    println!("streaming on {handle:?}");
                }
                A2dpEvent::Suspended { .. } => {
                    self.streaming = false;
                    println!("suspended");
                }
                A2dpEvent::PcmUnderrun { frames, .. } => {
                    println!("PCM underrun: {frames} frame(s)");
                }
                A2dpEvent::PcmOverrun { frames, .. } => {
                    println!("PCM overrun: {frames} frame(s)");
                }
                A2dpEvent::Disconnected { .. } => {
                    self.streaming = false;
                }
                A2dpEvent::SecurityRequired { .. } => {
                    println!("A2DP requires a secure link");
                }
                A2dpEvent::Error(error) => println!("A2DP error: {error:?}"),
                _ => {}
            }
        }

        while let Some(media) = self.source.poll_media() {
            if let Err(error) = stack.l2cap_send(media.cid, media.data) {
                // A busy channel means the packet is lost; this is acceptable
                // for a generated test tone.
                if error != bt_classic_core::Error::WouldBlock {
                    println!("media send failed: {error:?}");
                }
            }
        }

        if self.source.state() == SourceState::Streaming && self.source.buffered_frames() < 20 {
            self.fill_pcm();
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let Some(dev) = args.next() else {
        eprintln!("usage: a2dp_source <hci-device> [AA:BB:CC:DD:EE:FF]");
        std::process::exit(2);
    };
    let dev: u16 = dev.parse()?;
    let target = args.next().and_then(|text| common::parse_addr(&text));

    match target {
        Some(addr) => println!("bt-classic a2dp source: HCI device {dev}, target {addr}"),
        None => println!("bt-classic a2dp source: HCI device {dev}, inquiry"),
    }

    let transport = common::Traced::new(bt_hci_linux::Transport::new(dev)?);
    println!("opened HCI device {dev}");
    let mut config = common::stack_config("bt-classic a2dp source");
    config.security.io_capability = IoCapabilities::NoInputNoOutput;
    config.security.auto_reply_io_capability = true;
    config.security.authentication_requirements = AUTH_REQUIREMENT_BONDING;
    let stack = DefaultStack::new(config);

    let app = A2dpSourceApp::new(target);
    let mut runner = Runner::new(stack, transport, app);
    runner.run().await?;
    if runner.app().failed() {
        return Err("stack initialization failed; check the controller log".into());
    }
    if runner.app().security_failed() {
        return Err("link security failed; put the peer in pairing mode and rerun".into());
    }
    Ok(())
}
