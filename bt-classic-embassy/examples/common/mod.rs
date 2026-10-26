//! Application glue shared by the embassy adapter examples.
//!
//! The examples use the same action/event adapters as the simulated and live
//! harnesses in `bt-classic-tests`, so they demonstrate the intended profile
//! integration rather than a second implementation.

#![allow(dead_code)]

use std::collections::VecDeque;

use bt_classic_a2dp::{A2dpAction, A2dpEvent, A2dpSource, SourceConfig, SourceState};
use bt_classic_avrcp::{AvrcpConfig, AvrcpController, AvrcpEvent, CONTROL_PSM, CapabilityId};
use bt_classic_core::{
    BdAddr, ConnHandle, DefaultStack, Duration, Event, InquiryParams, Instant, IoCapabilities,
    LinkKey, PsmPolicy, StackConfig, Status,
};
use bt_classic_embassy::Application;
use bt_classic_hfp::{
    DefaultHfpHandsFree, DefaultHspHeadset, HfpConfig, HfpEvent, HfpFacade, HspConfig, HspEvent,
    HspFacade,
};
use bt_classic_tests::support::{
    a2dp as a2dp_support, avrcp as avrcp_support, hfp as hfp_support, hsp as hsp_support,
    pending::{PendingL2cap, PendingSco},
    record::CoreRecord,
};
use bt_hci::transport::{PacketToController, PacketToHost, Transport as HciTransport};

/// The RFCOMM PSM used by the HFP and HSP examples.
pub const RFCOMM_PSM: u16 = 0x0003;

/// Parses `AA:BB:CC:DD:EE:FF` (or twelve hex digits) into an HCI-order address.
pub fn parse_addr(text: &str) -> Option<BdAddr> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    if digits.len() != 12 {
        return None;
    }

    let mut conventional = [0u8; 6];
    for (index, chunk) in digits.chunks(2).enumerate() {
        let high = (chunk[0] as char).to_digit(16)? as u8;
        let low = (chunk[1] as char).to_digit(16)? as u8;
        conventional[index] = (high << 4) | low;
    }
    conventional.reverse();
    Some(BdAddr::new(conventional))
}

/// Base stack configuration shared by the examples.
pub fn stack_config(name: &str) -> StackConfig {
    StackConfig {
        local_name: name.try_into().unwrap_or_default(),
        ..StackConfig::default()
    }
}

/// An HCI transport wrapper that logs packets when `BT_TRACE` is set.
///
/// The raw bytes make controller problems visible: a command that is written
/// with no matching inbound packet means the adapter is not answering.
pub struct Traced<T> {
    inner: T,
    enabled: bool,
}

impl<T> Traced<T> {
    /// Wraps `inner` and logs traffic when `BT_TRACE` is set.
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            enabled: std::env::var_os("BT_TRACE").is_some(),
        }
    }
}

impl<T: embedded_io::ErrorType> embedded_io::ErrorType for Traced<T> {
    type Error = T::Error;
}

impl<T: HciTransport> HciTransport for Traced<T> {
    async fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, Self::Error> {
        let packet = self.inner.read::<P>(rx).await?;
        if self.enabled {
            println!("hci rx packet");
        }
        Ok(packet)
    }

    async fn write<P: PacketToController>(&self, tx: &P) -> Result<(), Self::Error> {
        if self.enabled {
            let mut bytes = Vec::new();
            let _ = tx.write_hci(&mut bytes);
            println!("hci tx {:?}: {bytes:02x?}", P::KIND);
        }
        self.inner.write(tx).await
    }
}

/// The link-security phase before A2DP SDP/AVDTP may start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecurityStage {
    /// No link is connected.
    Idle,
    /// Authentication/SSP is in progress.
    Authenticating,
    /// Authentication completed and encryption is being enabled.
    Encrypting,
    /// The link is authenticated (and normally encrypted); A2DP may start.
    Ready,
    /// Security failed; A2DP will not start on this link.
    Failed,
}

/// A reply queued from `handle_event` for application in `service`.
#[derive(Clone, Copy, Debug)]
enum SecurityReply {
    IoCapability(BdAddr),
    UserConfirmation(BdAddr),
    LinkKey(BdAddr),
    PinCode(BdAddr),
    UserPasskey(BdAddr),
}

/// Returns whether a security request can be retried on a later service pass.
fn retryable(error: bt_classic_core::Error) -> bool {
    matches!(
        error,
        bt_classic_core::Error::WouldBlock | bt_classic_core::Error::NoResources
    )
}

fn earlier_deadline(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if Instant::reached(b, a) { a } else { b }),
        (a, b) => a.or(b),
    }
}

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
    handle: Option<ConnHandle>,
    security_stage: SecurityStage,
    security_failed: bool,
    failed: bool,
    authentication_requested: bool,
    encryption_requested: bool,
    authenticated: bool,
    security_replies: VecDeque<SecurityReply>,
    link_key: Option<(BdAddr, LinkKey)>,
    trace: bool,
    sdp_dump: bool,
    pin: Vec<u8>,
    pending_disconnect: Option<(ConnHandle, Status)>,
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
            handle: None,
            security_stage: SecurityStage::Idle,
            security_failed: false,
            failed: false,
            authentication_requested: false,
            encryption_requested: false,
            authenticated: false,
            security_replies: VecDeque::new(),
            link_key: None,
            trace: std::env::var_os("BT_TRACE").is_some(),
            sdp_dump: false,
            pin: std::env::var("BT_A2DP_PIN")
                .map(|value| value.into_bytes())
                .unwrap_or_else(|_| b"0000".to_vec()),
            pending_disconnect: None,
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

    fn reset_security(&mut self) {
        self.handle = None;
        self.security_stage = SecurityStage::Idle;
        self.authentication_requested = false;
        self.encryption_requested = false;
        self.authenticated = false;
        self.profile_requested = false;
        self.pending_sdp_connect = None;
        self.avrcp_requested = false;
        self.avrcp_done = false;
        self.avrcp_fallback = false;
        self.avrcp_direct_tried = false;
        self.avrcp_probe_sent = false;
        self.start_at = None;
        self.security_replies.clear();
        self.pending_disconnect = None;
    }

    fn apply_security_replies(&mut self, stack: &mut DefaultStack) {
        while let Some(reply) = self.security_replies.pop_front() {
            let result = match reply {
                SecurityReply::IoCapability(addr) => {
                    stack.reply_io_capability(addr, IoCapabilities::NoInputNoOutput)
                }
                SecurityReply::UserConfirmation(addr) => stack.reply_user_confirmation(addr, true),
                SecurityReply::LinkKey(addr) => match self.link_key {
                    Some((known_addr, key)) if known_addr == addr => {
                        stack.reply_link_key(addr, &key)
                    }
                    // No stored key for this peer: reject so the controller
                    // falls back to Secure Simple Pairing.
                    _ => stack.reject_pairing(addr, Status::PIN_OR_KEY_MISSING),
                },
                SecurityReply::PinCode(addr) => stack.reply_pin(addr, &self.pin),
                SecurityReply::UserPasskey(addr) => {
                    stack.reject_pairing(addr, Status::PIN_OR_KEY_MISSING)
                }
            };
            if let Err(error) = result {
                if retryable(error) {
                    // The command queue is full. Keep this reply at the front
                    // and retry after the in-flight command completes.
                    self.security_replies.push_front(reply);
                    break;
                }
                println!("security reply failed: {error:?}");
            }
        }
    }

    fn drive_security(&mut self, now: Instant, stack: &mut DefaultStack) {
        if let Some((handle, reason)) = self.pending_disconnect.take() {
            let _ = stack.disconnect(handle, reason);
            return;
        }

        let Some(handle) = self.handle else {
            return;
        };

        match self.security_stage {
            SecurityStage::Authenticating if !self.authentication_requested => {
                match stack.authenticate(now, handle) {
                    Ok(()) => {
                        self.authentication_requested = true;
                        println!("authenticating the link");
                    }
                    Err(error) if retryable(error) => {}
                    Err(error) => {
                        println!("authentication request failed: {error:?}");
                        self.security_stage = SecurityStage::Failed;
                    }
                }
            }
            SecurityStage::Encrypting if !self.encryption_requested => {
                if stack.security(handle).is_some_and(|state| state.encrypted) {
                    println!("link is encrypted");
                    self.security_stage = SecurityStage::Ready;
                } else {
                    match stack.encrypt(now, handle, true) {
                        Ok(()) => {
                            self.encryption_requested = true;
                            println!("enabling link encryption");
                        }
                        Err(error) if retryable(error) => {}
                        Err(error) => {
                            println!("encryption request failed: {error:?}; starting A2DP anyway");
                            self.security_stage = SecurityStage::Ready;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// Returns whether link authentication failed and the example stopped.
    pub fn security_failed(&self) -> bool {
        self.security_failed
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
                self.handle = Some(*handle);
                self.security_stage = SecurityStage::Authenticating;
                self.security_failed = false;
                self.authentication_requested = false;
                self.encryption_requested = false;
                self.authenticated = false;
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
                self.reset_security();
            }
            Event::ConnectionFailed { addr, status } => {
                println!("connection to {addr} failed: {status:?}");
                self.acl_requested = false;
                self.reset_security();
            }
            Event::LinkKeyRequest { addr } => {
                println!("link key requested for {addr}");
                self.security_replies
                    .push_back(SecurityReply::LinkKey(*addr));
            }
            Event::LinkKeyNotification {
                addr,
                key,
                key_type,
            } => {
                println!("link key generated for {addr} ({key_type:?}), stored for this session");
                self.link_key = Some((*addr, *key));
            }
            Event::IoCapabilityRequest { addr } => {
                self.security_replies
                    .push_back(SecurityReply::IoCapability(*addr));
            }
            Event::UserConfirmationRequest {
                addr,
                numeric_value,
            } => {
                println!("confirm pairing with {addr} (value {:06})", *numeric_value);
                self.security_replies
                    .push_back(SecurityReply::UserConfirmation(*addr));
            }
            Event::UserPasskeyRequest { addr } => {
                println!("peer requested a passkey for {addr}; rejecting (NoInputNoOutput)");
                self.security_replies
                    .push_back(SecurityReply::UserPasskey(*addr));
            }
            Event::UserPasskeyNotification { addr, passkey } => {
                println!("enter passkey {:06} on {addr}", *passkey);
            }
            Event::PinCodeRequest { addr } => {
                println!("legacy PIN requested by {addr}; using the configured PIN");
                self.security_replies
                    .push_back(SecurityReply::PinCode(*addr));
            }
            Event::AuthenticationComplete {
                handle,
                addr,
                status,
            } => {
                println!("authentication complete for {addr}: {status:?}");
                if let Some(handle) = *handle {
                    self.handle = Some(handle);
                }
                if status.is_success() {
                    self.authenticated = true;
                    self.authentication_requested = false;
                    self.security_stage = SecurityStage::Encrypting;
                } else {
                    self.authenticated = false;
                    self.security_failed = true;
                    self.security_stage = SecurityStage::Failed;
                    if let Some(handle) = self.handle {
                        self.pending_disconnect = Some((handle, Status::AUTHENTICATION_FAILURE));
                    }
                }
            }
            Event::EncryptionChanged {
                enabled, key_size, ..
            } => {
                println!(
                    "encryption {} (key size {key_size})",
                    if *enabled { "enabled" } else { "disabled" }
                );
                if *enabled {
                    if self.authenticated {
                        self.encryption_requested = false;
                        self.security_stage = SecurityStage::Ready;
                    }
                } else if self.authenticated {
                    println!("warning: link is not encrypted; the peer may reject A2DP");
                    self.security_stage = SecurityStage::Ready;
                }
            }
            Event::SecurityRequired {
                handle,
                psm,
                requirements,
            } => {
                println!("security required on {handle:?} for PSM {psm:#06x}: {requirements:?}");
                self.handle = Some(*handle);
                if requirements.authentication && !self.authenticated {
                    self.security_stage = SecurityStage::Authenticating;
                    self.authentication_requested = false;
                } else if requirements.encryption {
                    self.security_stage = SecurityStage::Encrypting;
                    self.encryption_requested = false;
                }
            }
            _ => {}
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
        self.failed || self.security_failed || !self.reconnect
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
            if let Some(handle) = self.handle {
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
        self.apply_security_replies(stack);
        self.drive_security(now, stack);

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
            match self.handle {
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

        if self.security_stage == SecurityStage::Ready {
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

/// HFP Hands-Free example application: SLC setup, call control, and CVSD audio
/// with a generated tone.
pub struct HfpHandsFreeApp {
    hfp: DefaultHfpHandsFree,
    pending_l2cap: PendingL2cap,
    pending_sco: PendingSco,
    target: BdAddr,
    ready: bool,
    psm_registered: bool,
    acl_requested: bool,
    profile_requested: bool,
    connected: bool,
    audio: bool,
    phase: f32,
    pcm: [i8; 480],
    received: [i8; 480],
}

impl HfpHandsFreeApp {
    /// Creates a Hands-Free unit that connects to `target`.
    pub fn new(target: BdAddr) -> Self {
        Self {
            hfp: DefaultHfpHandsFree::new(HfpConfig::hands_free()).expect("HFP config"),
            pending_l2cap: PendingL2cap::default(),
            pending_sco: PendingSco::default(),
            target,
            ready: false,
            psm_registered: false,
            acl_requested: false,
            profile_requested: false,
            connected: false,
            audio: false,
            phase: 0.0,
            pcm: [0; 480],
            received: [0; 480],
        }
    }

    fn fill_pcm(&mut self) {
        let step = core::f32::consts::TAU * 440.0 / 8_000.0;
        for sample in &mut self.pcm {
            *sample = (self.phase.sin() * 40.0) as i8;
            self.phase += step;
            if self.phase > core::f32::consts::TAU {
                self.phase -= core::f32::consts::TAU;
            }
        }
        if let Err(error) = self.hfp.write_pcm(&self.pcm) {
            println!("HFP PCM write failed: {error:?}");
        }
    }

    fn retry_pending(&mut self, stack: &mut DefaultStack, now: Instant) {
        self.pending_l2cap
            .retry(stack, now)
            .unwrap_or_else(|error| println!("HFP L2CAP retry failed: {error}"));
        self.pending_sco
            .retry(stack)
            .unwrap_or_else(|error| println!("HFP SCO retry failed: {error}"));
    }
}

impl Application for HfpHandsFreeApp {
    type Stack = DefaultStack;

    fn handle_event(&mut self, now: Instant, event: Event<'_>) {
        match &event {
            Event::Ready { .. } => self.ready = true,
            Event::Connected { addr, .. } => {
                println!("connected to {addr}");
                self.connected = true;
            }
            Event::Disconnected { addr, .. } => {
                println!("disconnected from {addr}");
                self.connected = false;
                self.audio = false;
                self.acl_requested = false;
                self.profile_requested = false;
            }
            _ => {}
        }

        if let Some(record) = CoreRecord::from_core(event) {
            if let Some(input) = hfp_support::input(&record) {
                if let Err(error) = self.hfp.handle_core_event(now, input) {
                    println!("HFP input error: {error:?}");
                }
            }
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.hfp.next_deadline()
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.hfp.handle_timeout(now);
    }

    fn service(
        &mut self,
        now: Instant,
        stack: &mut DefaultStack,
    ) -> Result<(), bt_classic_core::Error> {
        if self.ready && !self.psm_registered {
            self.psm_registered = true;
            if let Err(error) = stack.register_psm(RFCOMM_PSM, PsmPolicy::manual(672)) {
                println!("HFP RFCOMM PSM registration failed: {error:?}");
            }
        }
        if self.ready && !self.acl_requested {
            self.acl_requested = true;
            if let Err(error) = stack.connect(now, self.target) {
                println!("connect to {} failed: {error:?}", self.target);
                self.acl_requested = false;
            }
        }
        if self.connected && !self.profile_requested {
            self.profile_requested = true;
            if let Err(error) = self.hfp.connect(now, self.target) {
                println!("HFP connect failed: {error:?}");
            }
        }

        while let Some(action) = self.hfp.poll_action() {
            hfp_support::apply_action(
                stack,
                now,
                action,
                &mut self.pending_l2cap,
                &mut self.pending_sco,
            )
            .unwrap_or_else(|error| println!("HFP action failed: {error}"));
        }
        self.retry_pending(stack, now);

        while let Some(event) = self.hfp.poll_event() {
            match event {
                HfpEvent::ServiceLevelConnection { handle } => {
                    println!("SLC established on {handle:?}");
                }
                HfpEvent::AudioConnected { codec, .. } => {
                    self.audio = true;
                    println!("audio connected ({codec:?})");
                }
                HfpEvent::AudioDisconnected { .. } => {
                    self.audio = false;
                    println!("audio disconnected");
                }
                HfpEvent::CallState { state, .. } => println!("call state {state:?}"),
                HfpEvent::Volume {
                    speaker,
                    microphone,
                    ..
                } => println!("volume speaker={speaker} microphone={microphone}"),
                HfpEvent::Ring { .. } => println!("ring"),
                HfpEvent::PcmUnderrun { frames, .. } => println!("PCM underrun: {frames}"),
                HfpEvent::PcmOverrun { frames, .. } => println!("PCM overrun: {frames}"),
                HfpEvent::Error(error) => println!("HFP error: {error:?}"),
                _ => {}
            }
        }

        if self.audio {
            if self.hfp.buffered_samples() < 240 {
                self.fill_pcm();
            }
            let read = self.hfp.read_pcm(&mut self.received);
            if read > 0 {
                // A real application would play these samples.
            }
        }
        Ok(())
    }
}

/// HSP headset example application.
pub struct HspHeadsetApp {
    hsp: DefaultHspHeadset,
    pending_l2cap: PendingL2cap,
    pending_sco: PendingSco,
    target: BdAddr,
    ready: bool,
    psm_registered: bool,
    acl_requested: bool,
    profile_requested: bool,
    connected: bool,
    audio: bool,
    phase: f32,
    pcm: [i8; 480],
    received: [i8; 480],
}

impl HspHeadsetApp {
    /// Creates a headset that connects to `target`.
    pub fn new(target: BdAddr) -> Self {
        Self {
            hsp: DefaultHspHeadset::new(HspConfig::headset()).expect("HSP config"),
            pending_l2cap: PendingL2cap::default(),
            pending_sco: PendingSco::default(),
            target,
            ready: false,
            psm_registered: false,
            acl_requested: false,
            profile_requested: false,
            connected: false,
            audio: false,
            phase: 0.0,
            pcm: [0; 480],
            received: [0; 480],
        }
    }

    fn fill_pcm(&mut self) {
        let step = core::f32::consts::TAU * 440.0 / 8_000.0;
        for sample in &mut self.pcm {
            *sample = (self.phase.sin() * 40.0) as i8;
            self.phase += step;
            if self.phase > core::f32::consts::TAU {
                self.phase -= core::f32::consts::TAU;
            }
        }
        let _ = self.hsp.write_pcm(&self.pcm);
    }

    fn retry_pending(&mut self, stack: &mut DefaultStack, now: Instant) {
        self.pending_l2cap
            .retry(stack, now)
            .unwrap_or_else(|error| println!("HSP L2CAP retry failed: {error}"));
        self.pending_sco
            .retry(stack)
            .unwrap_or_else(|error| println!("HSP SCO retry failed: {error}"));
    }
}

impl Application for HspHeadsetApp {
    type Stack = DefaultStack;

    fn handle_event(&mut self, now: Instant, event: Event<'_>) {
        match &event {
            Event::Ready { .. } => self.ready = true,
            Event::Connected { addr, .. } => {
                println!("connected to {addr}");
                self.connected = true;
            }
            Event::Disconnected { addr, .. } => {
                println!("disconnected from {addr}");
                self.connected = false;
                self.audio = false;
                self.acl_requested = false;
                self.profile_requested = false;
            }
            _ => {}
        }

        if let Some(record) = CoreRecord::from_core(event) {
            if let Some(input) = hsp_support::input(&record) {
                if let Err(error) = self.hsp.handle_core_event(now, input) {
                    println!("HSP input error: {error:?}");
                }
            }
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.hsp.next_deadline()
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.hsp.handle_timeout(now);
    }

    fn service(
        &mut self,
        now: Instant,
        stack: &mut DefaultStack,
    ) -> Result<(), bt_classic_core::Error> {
        if self.ready && !self.psm_registered {
            self.psm_registered = true;
            if let Err(error) = stack.register_psm(RFCOMM_PSM, PsmPolicy::manual(672)) {
                println!("HSP RFCOMM PSM registration failed: {error:?}");
            }
        }
        if self.ready && !self.acl_requested {
            self.acl_requested = true;
            if let Err(error) = stack.connect(now, self.target) {
                println!("connect to {} failed: {error:?}", self.target);
                self.acl_requested = false;
            }
        }
        if self.connected && !self.profile_requested {
            self.profile_requested = true;
            if let Err(error) = self.hsp.connect(now, self.target) {
                println!("HSP connect failed: {error:?}");
            }
        }

        while let Some(action) = self.hsp.poll_action() {
            hsp_support::apply_action(
                stack,
                now,
                action,
                &mut self.pending_l2cap,
                &mut self.pending_sco,
            )
            .unwrap_or_else(|error| println!("HSP action failed: {error}"));
        }
        self.retry_pending(stack, now);

        while let Some(event) = self.hsp.poll_event() {
            match event {
                HspEvent::ServiceLevelConnection { handle } => {
                    println!("SLC established on {handle:?}");
                }
                HspEvent::AudioConnected { .. } => {
                    self.audio = true;
                    println!("audio connected");
                }
                HspEvent::AudioDisconnected { .. } => {
                    self.audio = false;
                    println!("audio disconnected");
                }
                HspEvent::Volume {
                    speaker,
                    microphone,
                    ..
                } => println!("volume speaker={speaker} microphone={microphone}"),
                HspEvent::Ring { .. } => println!("ring"),
                HspEvent::PcmUnderrun { frames, .. } => println!("PCM underrun: {frames}"),
                HspEvent::PcmOverrun { frames, .. } => println!("PCM overrun: {frames}"),
                HspEvent::Error(error) => println!("HSP error: {error:?}"),
                _ => {}
            }
        }

        if self.audio {
            if self.hsp.buffered_samples() < 240 {
                self.fill_pcm();
            }
            let _ = self.hsp.read_pcm(&mut self.received);
        }
        Ok(())
    }
}
