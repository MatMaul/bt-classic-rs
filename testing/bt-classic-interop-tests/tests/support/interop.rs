//! Helpers for live interoperability tests against an independent peer.
//!
//! The peer runs in a separate process and exposes a raw H4 transport over a
//! Unix socket. These helpers spawn and supervise that process, connect the
//! socket, and shuttle HCI packets between the transport and the sans-IO
//! [`DefaultStack`]. They contain no Bumble-specific knowledge, so a different
//! peer can reuse them.
//!
//! The tests that use this module are `#[ignore]`d because they need Python and
//! a pinned Bumble installation. See
//! `testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh`.
#![allow(dead_code)]

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::{A2dpAction, A2dpInput, Error as A2dpError};
use bt_classic_core::{
    BdAddr, ChannelId, ConnHandle, DefaultStack, Event as CoreEvent, Instant, IoCapabilities,
    L2capChannelParams, PbFlag, Status,
};

use super::h4::{H4Packet, H4Reader, H4Writer};

/// The address the Rust host presents. The peer's HCI controller must use the
/// same address.
pub const RUST_ADDR: BdAddr = BdAddr::new([0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
/// The address of the independent peer, in HCI wire order.
pub const PEER_ADDR: BdAddr = BdAddr::new([0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0]);

const SOCKET_READ_TIMEOUT: StdDuration = StdDuration::from_millis(2);

/// The role the independent peer plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerRole {
    /// The peer is an A2DP sink and the Rust side is a source.
    Sink,
    /// The peer is an A2DP source and the Rust side is a sink.
    Source,
    /// The peer is a raw L2CAP Enhanced Retransmission Mode server.
    Ertm,
    /// The peer is an RFCOMM server (multiplexer acceptor); the Rust side
    /// connects as the RFCOMM client.
    RfcommServer,
    /// The peer is an RFCOMM client (multiplexer initiator); the Rust side
    /// listens as the RFCOMM server.
    RfcommClient,
    /// The peer is an HSP Audio Gateway; the Rust side is a Headset.
    HspAudioGateway,
    /// The peer is an HSP Headset; the Rust side is an Audio Gateway.
    HspHeadset,
    /// The peer is an HFP Audio Gateway; the Rust side is a Hands-Free unit.
    HfpAudioGateway,
    /// The peer is an HFP Hands-Free unit; the Rust side is an Audio Gateway.
    HfpHandsFree,
    /// The peer is an AVRCP Target; the Rust side is a Controller.
    AvrcpTarget,
    /// The peer is an AVRCP Controller; the Rust side is a Target.
    AvrcpController,
}

impl PeerRole {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Sink => "sink",
            Self::Source => "source",
            Self::Ertm => "ertm",
            Self::RfcommServer => "rfcomm-server",
            Self::RfcommClient => "rfcomm-client",
            Self::HspAudioGateway => "hsp-ag",
            Self::HspHeadset => "hsp-hs",
            Self::HfpAudioGateway => "hfp-ag",
            Self::HfpHandsFree => "hfp-hf",
            Self::AvrcpTarget => "avrcp-target",
            Self::AvrcpController => "avrcp-controller",
        }
    }
}

/// The scenario the peer runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerScenario {
    /// Stream until `packets` RTP packets have been observed.
    Stream,
    /// Record stream lifecycle events until the Rust side closes the stream.
    Lifecycle,
    /// Stream while advertising an oversized capability list, forcing AVDTP
    /// signaling fragmentation in both directions.
    Fragmented,
    /// Advertise a 16-block/4-subband sink so the source must use 64 samples
    /// per SBC frame instead of the common 128.
    NarrowSink,
    /// Advertise an incompatible AAC endpoint before the SBC endpoint.
    MultiEndpoint,
    /// The peer source drives suspend, resume, and close against our sink.
    SourceLifecycle,
    /// The peer source suspends, reconfigures the sampling frequency, and
    /// resumes against our sink.
    SourceReconfigure,
    /// The peer source aborts the stream against our sink.
    SourceAbort,
    /// The peer skips SDP and opens AVDTP directly on the ACL link.
    DirectConnect,
    /// The peer is a passive A2DP source that waits for our sink to initiate
    /// discovery, configuration, and streaming.
    Acceptor,
    /// The peer is an A2DP sink that accepts AVDTP signaling transactions but
    /// does not expect media. Our side drives GetConfiguration, Reconfigure, and
    /// Abort directly.
    Signaling,
    /// The peer is a passive A2DP source that streams a deterministic script of
    /// valid, reordered, lost, and malformed RTP/SBC packets.
    Inject,
    /// The peer opens an RFCOMM data channel, verifies the Rust payload, echoes
    /// it back, and reports the byte counts.
    RfcommExchange,
    /// The peer runs a complete HSP service-level and audio session in the role
    /// selected by [`PeerRole`].
    HspSession,
    /// The peer runs a complete HFP service-level, call, and audio session in
    /// the role selected by [`PeerRole`].
    HfpSession,
    /// The peer runs an AVRCP control session in the role selected by
    /// [`PeerRole`].
    AvrcpSession,
    /// The peer runs an AVRCP 1.6 cover-art session in the role selected by
    /// [`PeerRole`]: a target serves images, or a controller fetches them.
    AvrcpCoverArt,
}

impl PeerScenario {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Lifecycle => "lifecycle",
            Self::Fragmented => "fragmented",
            Self::NarrowSink => "narrow-sink",
            Self::MultiEndpoint => "multi-endpoint",
            Self::SourceLifecycle => "source-lifecycle",
            Self::SourceReconfigure => "source-reconfigure",
            Self::SourceAbort => "source-abort",
            Self::DirectConnect => "direct-connect",
            Self::Acceptor => "acceptor",
            Self::Signaling => "signaling",
            Self::Inject => "inject",
            Self::RfcommExchange => "rfcomm-exchange",
            Self::HspSession => "hsp-session",
            Self::HfpSession => "hfp-session",
            Self::AvrcpSession => "avrcp-session",
            Self::AvrcpCoverArt => "avrcp-cover-art",
        }
    }
}

/// Options for spawning the Bumble peer.
#[derive(Clone, Copy, Debug)]
pub struct PeerOptions {
    /// Peer role.
    pub role: PeerRole,
    /// Peer scenario.
    pub scenario: PeerScenario,
    /// Number of RTP packets the peer should observe or send.
    pub packets: u32,
    /// Maximum wall-clock time the peer runs.
    pub duration: StdDuration,
    /// Ask an HFP peer to offer mSBC in addition to CVSD.
    pub wideband: bool,
}

/// A supervised peer process.
pub struct Peer {
    child: Child,
    socket_path: PathBuf,
    ready_path: PathBuf,
    rust_ready_path: PathBuf,
    result_path: PathBuf,
    log_path: PathBuf,
}

/// The result reported by the peer's `key=value` result file.
pub struct PeerOutcome {
    /// Process exit status.
    pub status: ExitStatus,
    /// Parsed result fields.
    pub fields: HashMap<String, String>,
    /// Tail of the peer log, for diagnostics.
    pub log_tail: String,
}

impl PeerOutcome {
    /// Fails unless the peer exited successfully.
    pub fn require_success(&self) -> Result<(), String> {
        if self.status.success() {
            Ok(())
        } else {
            Err(format!(
                "peer exited with {}; log:\n{}",
                self.status, self.log_tail
            ))
        }
    }

    /// Reads an unsigned integer field.
    pub fn u32(&self, key: &str) -> Result<u32, String> {
        self.fields
            .get(key)
            .ok_or_else(|| format!("peer result is missing `{key}`; fields: {:?}", self.fields))?
            .parse()
            .map_err(|error| format!("peer field `{key}` is not an integer: {error}"))
    }

    /// Reads a boolean field.
    pub fn bool(&self, key: &str) -> Result<bool, String> {
        match self
            .fields
            .get(key)
            .ok_or_else(|| format!("peer result is missing `{key}`; fields: {:?}", self.fields))?
            .as_str()
        {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(format!("peer field `{key}` is not a boolean: {other}")),
        }
    }

    /// Reads a text field.
    pub fn text(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }
}

impl Peer {
    /// Spawns the peer process.
    pub fn spawn(options: PeerOptions) -> io::Result<Self> {
        Self::spawn_with(options, false)
    }

    /// Spawns the peer process and asks it to accept an encrypted link.
    ///
    /// The peer still drives the same A2DP scenario; `--encrypt` only relaxes
    /// its pairing policy so the Rust host can run SSP and enable encryption.
    pub fn spawn_encrypted(options: PeerOptions) -> io::Result<Self> {
        Self::spawn_with(options, true)
    }

    fn spawn_with(options: PeerOptions, encrypt: bool) -> io::Result<Self> {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = env::temp_dir().join(format!(
            "bt-classic-interop-{}-{unique}",
            std::process::id()
        ));
        let socket_path = base.with_extension("sock");
        let ready_path = base.with_extension("ready");
        let rust_ready_path = base.with_extension("rust-ready");
        let result_path = base.with_extension("result");
        let log_path = base.with_extension("log");

        for path in [
            &socket_path,
            &ready_path,
            &rust_ready_path,
            &result_path,
            &log_path,
        ] {
            let _ = fs::remove_file(path);
        }

        let python = env::var_os("BT_INTEROP_PYTHON").unwrap_or_else(|| "python3".into());
        let script = env::var_os("BT_INTEROP_PEER").unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("interop")
                .join("bumble_peer.py")
                .into_os_string()
        });

        let log = fs::File::create(&log_path)?;
        let log_err = log.try_clone()?;

        let mut command = Command::new(python);
        command
            .arg(script)
            .arg("--socket")
            .arg(&socket_path)
            .arg("--ready")
            .arg(&ready_path)
            .arg("--rust-ready")
            .arg(&rust_ready_path)
            .arg("--result")
            .arg(&result_path)
            .arg("--role")
            .arg(options.role.as_str())
            .arg("--scenario")
            .arg(options.scenario.as_str())
            .arg("--rust-address")
            .arg(RUST_ADDR.to_string())
            .arg("--peer-address")
            .arg(PEER_ADDR.to_string())
            .arg("--packets")
            .arg(options.packets.to_string())
            .arg("--duration")
            .arg(options.duration.as_secs_f64().to_string());
        if encrypt {
            command.arg("--encrypt");
        }
        if options.wideband {
            command.arg("--wideband");
        }
        let child = command
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()?;

        Ok(Self {
            child,
            socket_path,
            ready_path,
            rust_ready_path,
            result_path,
            log_path,
        })
    }

    /// Returns the Unix socket the peer is serving.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Waits until the peer has finished its own setup.
    pub fn wait_ready(&mut self, timeout: StdDuration) -> Result<(), String> {
        let deadline = StdInstant::now() + timeout;
        while StdInstant::now() < deadline {
            if self.ready_path.exists() {
                return Ok(());
            }
            if let Some(status) = self
                .child
                .try_wait()
                .map_err(|error| format!("cannot poll peer: {error}"))?
            {
                return Err(format!(
                    "peer exited before becoming ready ({status}); log:\n{}",
                    self.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(10));
        }
        Err(format!(
            "peer did not become ready within {timeout:?}; log:\n{}",
            self.log_tail()
        ))
    }

    /// Tells the peer that the Rust stack finished initialization.
    pub fn signal_rust_ready(&self) -> io::Result<()> {
        fs::write(&self.rust_ready_path, b"ready\n")
    }

    /// Waits for the peer to exit and returns its result.
    pub fn finish(&mut self, timeout: StdDuration) -> Result<PeerOutcome, String> {
        let deadline = StdInstant::now() + timeout;
        loop {
            if let Some(outcome) = self.try_finish()? {
                return Ok(outcome);
            }
            if StdInstant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return Err(format!(
                    "peer did not exit within {timeout:?}; log:\n{}",
                    self.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(10));
        }
    }

    /// Returns the peer result if the process has already exited.
    pub fn try_finish(&mut self) -> Result<Option<PeerOutcome>, String> {
        let Some(status) = self
            .child
            .try_wait()
            .map_err(|error| format!("cannot poll peer: {error}"))?
        else {
            return Ok(None);
        };

        let mut fields = HashMap::new();
        if let Ok(contents) = fs::read_to_string(&self.result_path) {
            for line in contents.lines() {
                if let Some((key, value)) = line.split_once('=') {
                    fields.insert(key.trim().to_string(), value.trim().to_string());
                }
            }
        }

        Ok(Some(PeerOutcome {
            status,
            fields,
            log_tail: self.log_tail(),
        }))
    }

    /// Returns the tail of the peer log, for diagnostics.
    pub fn log_tail(&self) -> String {
        let contents = fs::read_to_string(&self.log_path).unwrap_or_default();
        let start = contents.len().saturating_sub(4_000);
        contents[start..].to_string()
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for path in [
            &self.socket_path,
            &self.ready_path,
            &self.rust_ready_path,
            &self.result_path,
        ] {
            let _ = fs::remove_file(path);
        }
    }
}

/// A monotonic clock mapped onto the core's microsecond [`Instant`].
pub struct Clock {
    start: StdInstant,
}

impl Clock {
    /// Starts the clock at `Instant::ZERO`.
    pub fn new() -> Self {
        Self {
            start: StdInstant::now(),
        }
    }

    /// Returns the current time.
    pub fn now(&self) -> Instant {
        Instant::from_micros(self.start.elapsed().as_micros() as u64)
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

type PendingSends = Vec<(ChannelId, Vec<u8>)>;
type PendingConnects = Vec<(ConnHandle, u16, L2capChannelParams)>;

/// An HCI link to a peer controller and the stack it drives.
pub struct HciLink {
    /// The sans-IO stack.
    pub stack: DefaultStack,
    reader: H4Reader<UnixStream>,
    writer: H4Writer<UnixStream>,
    control: UnixStream,
    /// Sends deferred because the L2CAP channel was busy.
    pub pending_sends: PendingSends,
    /// Connections deferred because the L2CAP layer was busy.
    pub pending_connects: PendingConnects,
    /// Disconnections deferred because the L2CAP layer was busy.
    pub pending_disconnects: Vec<ChannelId>,
    answer_security: bool,
    closed: bool,
    drop_outgoing_acl: Option<(u16, usize)>,
    drop_incoming_acl: Option<(u16, usize)>,
}

impl HciLink {
    /// Wraps an established Unix socket and the stack it will drive.
    pub fn new(stream: UnixStream, stack: DefaultStack) -> io::Result<Self> {
        let reader_stream = stream.try_clone()?;
        let control = stream.try_clone()?;
        reader_stream.set_read_timeout(Some(SOCKET_READ_TIMEOUT))?;
        Ok(Self {
            stack,
            reader: H4Reader::new(reader_stream),
            writer: H4Writer::new(stream),
            control,
            pending_sends: Vec::new(),
            pending_connects: Vec::new(),
            pending_disconnects: Vec::new(),
            answer_security: false,
            closed: false,
            drop_outgoing_acl: None,
            drop_incoming_acl: None,
        })
    }

    /// Answers authentication and encryption prompts automatically.
    ///
    /// When enabled, `IO Capability Request`, `User Confirmation Request`, and
    /// `Link Key Request` events are answered without application involvement.
    /// A missing link key is rejected so the controller falls back to Secure
    /// Simple Pairing, which is what the interop peers support.
    pub fn answer_security(&mut self, enabled: bool) {
        self.answer_security = enabled;
    }

    /// Drops the next `fragments` outbound ACL fragments that carry ERTM
    /// I-frame bytes for the channel whose L2CAP destination CID is `cid`.
    ///
    /// The destination CID of an outbound PDU is the peer's local CID, which is
    /// [`ChannelInfo::remote_cid`](bt_classic_core::ChannelInfo::remote_cid).
    /// Dropping the first fragment of an I-frame forces the stack to exercise
    /// its retransmission path against a live peer.
    pub fn drop_next_outgoing_acl(&mut self, cid: u16, fragments: usize) {
        self.drop_outgoing_acl = (fragments != 0).then_some((cid, fragments));
    }

    /// Drops the next `fragments` inbound ACL fragments that carry ERTM
    /// I-frame bytes for the local channel `cid`.
    ///
    /// This discards data before the stack sees it and forces the live peer to
    /// retransmit.
    pub fn drop_next_incoming_acl(&mut self, cid: u16, fragments: usize) {
        self.drop_incoming_acl = (fragments != 0).then_some((cid, fragments));
    }

    /// Returns whether the peer closed the transport.
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Closes the transport.
    pub fn shutdown(&mut self) {
        self.closed = true;
        let _ = self.writer.flush();
        let _ = self.control.shutdown(Shutdown::Both);
    }

    /// Services deferred sends and connections, sends queued HCI traffic, and
    /// consumes controller input.
    ///
    /// `on_event` receives every application event the core produces. The
    /// closure must not call back into the stack.
    pub fn service<F>(&mut self, now: Instant, mut on_event: F) -> Result<(), String>
    where
        F: FnMut(Instant, CoreEvent<'_>) -> Result<(), String>,
    {
        if self.closed {
            return Ok(());
        }

        self.retry_pending(now)?;
        self.send_pending()?;

        for _ in 0..128 {
            match self.reader.next_packet() {
                Ok(H4Packet::Event { code, params }) => {
                    self.stack
                        .handle_hci_event(now, code, &params)
                        .map_err(|error| format!("HCI event 0x{code:02x} rejected: {error:?}"))?;
                }
                Ok(H4Packet::Acl { handle, pb, data }) => {
                    if consume_drop(&mut self.drop_incoming_acl, pb, &data) {
                        continue;
                    }
                    self.stack
                        .handle_acl_data(now, handle, pb, &data)
                        .map_err(|error| format!("ACL fragment rejected: {error:?}"))?;
                }
                Ok(H4Packet::Command { opcode, .. }) => {
                    return Err(format!("peer sent an HCI command 0x{opcode:04x}"));
                }
                Ok(H4Packet::Sco {
                    handle,
                    packet_status,
                    data,
                }) => {
                    self.stack
                        .handle_sco_data(now, handle, packet_status.unwrap_or(0), &data)
                        .map_err(|error| format!("synchronous packet rejected: {error:?}"))?;
                }
                Err(error) if is_timeout(&error) => break,
                Err(error) if is_disconnect(&error) => {
                    self.closed = true;
                    break;
                }
                Err(error) => return Err(format!("HCI read failed: {error}")),
            }

            let mut security_replies = Vec::new();
            while let Some(event) = self.stack.poll_event() {
                if self.answer_security {
                    match &event {
                        CoreEvent::IoCapabilityRequest { addr } => {
                            security_replies.push(SecurityReply::IoCapability(*addr));
                        }
                        CoreEvent::UserConfirmationRequest { addr, .. } => {
                            security_replies.push(SecurityReply::UserConfirmation(*addr));
                        }
                        CoreEvent::LinkKeyRequest { addr } => {
                            security_replies.push(SecurityReply::RejectLinkKey(*addr));
                        }
                        _ => {}
                    }
                }
                on_event(now, event)?;
            }
            if !security_replies.is_empty() {
                for reply in security_replies {
                    match reply {
                        SecurityReply::IoCapability(addr) => {
                            let _ = self
                                .stack
                                .reply_io_capability(addr, IoCapabilities::NoInputNoOutput);
                        }
                        SecurityReply::UserConfirmation(addr) => {
                            let _ = self.stack.reply_user_confirmation(addr, true);
                        }
                        SecurityReply::RejectLinkKey(addr) => {
                            let _ = self.stack.reject_pairing(addr, Status::PIN_OR_KEY_MISSING);
                        }
                    }
                }
                self.send_pending()?;
            }
        }

        self.stack.handle_timeout(now);
        Ok(())
    }

    /// Applies one profile action to the stack.
    pub fn apply(&mut self, now: Instant, action: A2dpAction<'_>) -> Result<(), String> {
        match action {
            A2dpAction::SdpConnect { handle } => {
                let _ = self.stack.sdp_connect(now, handle);
            }
            A2dpAction::SdpSearch {
                handle,
                pattern,
                attributes,
                max_bytes,
            } => {
                let _ = self
                    .stack
                    .sdp_search_attributes(handle, pattern, attributes, max_bytes);
            }
            A2dpAction::SdpContinue { handle } => {
                let _ = self.stack.sdp_continue(handle);
            }
            A2dpAction::SdpDisconnect { handle } => {
                let _ = self.stack.sdp_disconnect(handle);
            }
            A2dpAction::L2capConnect {
                handle,
                psm,
                params,
            } => match self
                .stack
                .l2cap_connect_with_params(now, handle, psm, params)
            {
                Ok(_) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => {
                    self.pending_connects.push((handle, psm, params));
                }
                Err(error) => return Err(format!("outbound L2CAP connect failed: {error:?}")),
            },
            A2dpAction::L2capAccept { cid, params } => {
                self.stack
                    .l2cap_accept_with_params(cid, params)
                    .map_err(|error| format!("inbound L2CAP accept failed: {error:?}"))?;
            }
            A2dpAction::L2capReject { cid, result } => {
                let _ = self.stack.l2cap_reject(cid, result);
            }
            A2dpAction::L2capSend { cid, data } => match self.stack.l2cap_send(cid, data) {
                Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => {
                    self.pending_sends.push((cid, data.to_vec()));
                }
                Err(error) => return Err(format!("L2CAP send failed: {error:?}")),
            },
            A2dpAction::L2capDisconnect { cid } => {
                let _ = self.stack.l2cap_disconnect(cid);
            }
        }
        Ok(())
    }

    /// Sends media bytes produced by the profile, deferring backpressure.
    pub fn send_media(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), String> {
        match self.stack.l2cap_send(cid, data) {
            Ok(()) | Err(bt_classic_core::Error::NotFound) => Ok(()),
            Err(bt_classic_core::Error::WouldBlock) => {
                self.pending_sends.push((cid, data.to_vec()));
                Ok(())
            }
            Err(error) => Err(format!("media send failed: {error:?}")),
        }
    }

    /// Returns whether any L2CAP send is still waiting for room.
    pub fn has_pending_sends(&self) -> bool {
        !self.pending_sends.is_empty()
    }

    fn retry_pending(&mut self, now: Instant) -> Result<(), String> {
        let mut connects = std::mem::take(&mut self.pending_connects);
        let mut remaining_connects = Vec::with_capacity(connects.len());
        for (handle, psm, params) in connects.drain(..) {
            match self
                .stack
                .l2cap_connect_with_params(now, handle, psm, params)
            {
                Ok(_) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => {
                    remaining_connects.push((handle, psm, params));
                }
                Err(error) => return Err(format!("outbound L2CAP connect failed: {error:?}")),
            }
        }
        self.pending_connects = remaining_connects;

        let mut disconnects = std::mem::take(&mut self.pending_disconnects);
        let mut remaining_disconnects = Vec::with_capacity(disconnects.len());
        for cid in disconnects.drain(..) {
            match self.stack.l2cap_disconnect(cid) {
                Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => {
                    remaining_disconnects.push(cid);
                }
                Err(error) => return Err(format!("L2CAP disconnect failed: {error:?}")),
            }
        }
        self.pending_disconnects = remaining_disconnects;

        let mut sends = std::mem::take(&mut self.pending_sends);
        let mut remaining_sends = Vec::with_capacity(sends.len());
        for (cid, data) in sends.drain(..) {
            match self.stack.l2cap_send(cid, &data) {
                Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => {
                    remaining_sends.push((cid, data));
                }
                Err(error) => return Err(format!("L2CAP send failed: {error:?}")),
            }
        }
        self.pending_sends = remaining_sends;
        Ok(())
    }

    fn send_pending(&mut self) -> Result<(), String> {
        while let Some(command) = self.stack.poll_command() {
            self.writer
                .write_command(&command)
                .map_err(|error| format!("HCI command write failed: {error}"))?;
        }

        let mut buffer = [0u8; 1024];
        while let Some(tx) = self.stack.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let dropped = consume_drop(&mut self.drop_outgoing_acl, pb, tx.data);
            if dropped {
                continue;
            }
            self.writer
                .write_acl(handle, pb, tx.data)
                .map_err(|error| format!("ACL write failed: {error}"))?;
        }

        let mut sco = [0u8; 64];
        while let Some(tx) = self.stack.poll_sco(&mut sco) {
            let handle = tx.handle;
            self.writer
                .write_sco(handle, tx.data)
                .map_err(|error| format!("synchronous write failed: {error}"))?;
        }

        self.writer
            .flush()
            .map_err(|error| format!("HCI flush failed: {error}"))
    }
}

enum SecurityReply {
    IoCapability(BdAddr),
    UserConfirmation(BdAddr),
    RejectLinkKey(BdAddr),
}

/// Pages `addr`, authenticates, and enables encryption on the link.
///
/// SSP prompts are answered automatically. Returns the connection handle once
/// the link reports both authentication and encryption.
pub fn connect_encrypted(
    link: &mut HciLink,
    clock: &Clock,
    addr: BdAddr,
    timeout: StdDuration,
) -> Result<ConnHandle, String> {
    link.answer_security(true);
    link.stack
        .connect(clock.now(), addr)
        .map_err(|error| format!("cannot page the peer: {error:?}"))?;

    let handle = wait_for_link(link, clock, timeout)?;
    secure_link(link, clock, handle, timeout)?;
    Ok(handle)
}

/// Authenticates and encrypts an already-established link.
///
/// SSP prompts are answered automatically. This is the application step the
/// A2DP facades expect after they report `SecurityRequired`.
pub fn secure_link(
    link: &mut HciLink,
    clock: &Clock,
    handle: ConnHandle,
    timeout: StdDuration,
) -> Result<(), String> {
    link.answer_security(true);
    link.stack
        .authenticate(clock.now(), handle)
        .map_err(|error| format!("cannot authenticate the link: {error:?}"))?;
    wait_for_security(
        link,
        clock,
        timeout,
        handle,
        SecurityProperty::Authenticated,
    )?;

    link.stack
        .encrypt(clock.now(), handle, true)
        .map_err(|error| format!("cannot enable encryption: {error:?}"))?;
    wait_for_security(link, clock, timeout, handle, SecurityProperty::Encrypted)
}

fn wait_for_link(
    link: &mut HciLink,
    clock: &Clock,
    timeout: StdDuration,
) -> Result<ConnHandle, String> {
    let start = StdInstant::now();
    loop {
        let now = clock.now();
        service_without_profile(link, now)?;
        if let Some(connection) = link.stack.connections().next() {
            return Ok(connection.handle);
        }
        if link.is_closed() {
            return Err("peer closed the transport before the link was established".into());
        }
        if start.elapsed() >= timeout {
            return Err("the link was not established in time".into());
        }
    }
}

#[derive(Clone, Copy)]
enum SecurityProperty {
    Authenticated,
    Encrypted,
}

fn wait_for_security(
    link: &mut HciLink,
    clock: &Clock,
    timeout: StdDuration,
    handle: ConnHandle,
    property: SecurityProperty,
) -> Result<(), String> {
    let start = StdInstant::now();
    loop {
        let now = clock.now();
        service_without_profile(link, now)?;
        let state = link.stack.security(handle);
        let satisfied = match property {
            SecurityProperty::Authenticated => state.is_some_and(|state| state.authenticated),
            SecurityProperty::Encrypted => state.is_some_and(|state| state.encrypted),
        };
        if satisfied {
            return Ok(());
        }
        if link.is_closed() {
            return Err("peer closed the transport during authentication".into());
        }
        if start.elapsed() >= timeout {
            return Err(match property {
                SecurityProperty::Authenticated => "the link did not authenticate in time".into(),
                SecurityProperty::Encrypted => "the link did not encrypt in time".into(),
            });
        }
    }
}

/// Services the link while no A2DP profile exists yet.
///
/// Application events are intentionally discarded except for failures, which
/// are surfaced instead of waiting for the timeout.
fn service_without_profile(link: &mut HciLink, now: Instant) -> Result<(), String> {
    let mut failure = None;
    link.service(now, |_, event| {
        match event {
            CoreEvent::InitFailed { stage, status } => {
                failure = Some(format!(
                    "HCI initialization failed at {stage:?}: {status:?}"
                ));
            }
            CoreEvent::ConnectionFailed { addr, status } => {
                failure = Some(format!("connection to {addr} failed: {status:?}"));
            }
            _ => {}
        }
        Ok(())
    })?;
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Returns whether an ACL fragment starts an ERTM I-frame for `cid`.
fn carries_ertm_iframe(pb: PbFlag, data: &[u8], cid: u16) -> bool {
    pb.is_first()
        && data.len() >= 6
        && u16::from_le_bytes([data[2], data[3]]) == cid
        && u16::from_le_bytes([data[4], data[5]]) & 0x0001 == 0
}

/// Consumes one matching fragment from a drop filter.
fn consume_drop(slot: &mut Option<(u16, usize)>, pb: PbFlag, data: &[u8]) -> bool {
    let mut cleared = false;
    let dropped = match slot.as_mut() {
        Some((cid, remaining)) if carries_ertm_iframe(pb, data, *cid) => {
            *remaining -= 1;
            cleared = *remaining == 0;
            true
        }
        _ => false,
    };
    if cleared {
        *slot = None;
    }
    dropped
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// Returns whether a transport error means the peer tore the link down.
///
/// A peer process that exits while data is still queued leaves the socket to
/// report `ECONNRESET` instead of a clean EOF, and the lifecycle tests
/// deliberately drive that shutdown path.
fn is_disconnect(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    )
}

/// Forwards one core event to an A2DP source.
pub fn forward_source(
    source: &mut bt_classic_a2dp::A2dpSource,
    now: Instant,
    event: CoreEvent<'_>,
) -> Result<(), String> {
    if let CoreEvent::InitFailed { stage, status } = &event {
        return Err(format!(
            "HCI initialization failed at {stage:?}: {status:?}"
        ));
    }
    if let CoreEvent::ConnectionFailed { addr, status } = &event {
        return Err(format!("connection to {addr} failed: {status:?}"));
    }
    let kind = event_kind(&event);
    if let Some(input) = input_for_event(event) {
        source.handle_core_event(now, input).map_err(|error| {
            format!(
                "source rejected {kind}: {error:?} state={}",
                source.state_name()
            )
        })?;
    }
    Ok(())
}

fn event_kind(event: &CoreEvent<'_>) -> &'static str {
    match event {
        CoreEvent::Ready { .. } => "Ready",
        CoreEvent::InitFailed { .. } => "InitFailed",
        CoreEvent::DeviceDiscovered { .. } => "DeviceDiscovered",
        CoreEvent::InquiryComplete { .. } => "InquiryComplete",
        CoreEvent::RemoteName { .. } => "RemoteName",
        CoreEvent::ConnectionRequest { .. } => "ConnectionRequest",
        CoreEvent::Connected { .. } => "Connected",
        CoreEvent::ConnectionFailed { .. } => "ConnectionFailed",
        CoreEvent::Disconnected { .. } => "Disconnected",
        CoreEvent::HardwareError { .. } => "HardwareError",
        CoreEvent::DataBufferOverflow { .. } => "DataBufferOverflow",
        CoreEvent::FlushOccurred { .. } => "FlushOccurred",
        CoreEvent::L2capChannelRequest { .. } => "L2capChannelRequest",
        CoreEvent::L2capChannelOpened { .. } => "L2capChannelOpened",
        CoreEvent::L2capData { .. } => "L2capData",
        CoreEvent::L2capChannelClosed { .. } => "L2capChannelClosed",
        CoreEvent::L2capTxReady { .. } => "L2capTxReady",
        CoreEvent::RxOverrun { .. } => "RxOverrun",
        CoreEvent::L2capFlush { .. } => "L2capFlush",
        CoreEvent::LinkKeyRequest { .. } => "LinkKeyRequest",
        CoreEvent::LinkKeyNotification { .. } => "LinkKeyNotification",
        CoreEvent::IoCapabilityRequest { .. } => "IoCapabilityRequest",
        CoreEvent::UserConfirmationRequest { .. } => "UserConfirmationRequest",
        CoreEvent::UserPasskeyRequest { .. } => "UserPasskeyRequest",
        CoreEvent::UserPasskeyNotification { .. } => "UserPasskeyNotification",
        CoreEvent::PinCodeRequest { .. } => "PinCodeRequest",
        CoreEvent::AuthenticationComplete { .. } => "AuthenticationComplete",
        CoreEvent::EncryptionChanged { .. } => "EncryptionChanged",
        CoreEvent::SecurityRequired { .. } => "SecurityRequired",
        CoreEvent::SdpServiceRecord { .. } => "SdpServiceRecord",
        CoreEvent::SdpComplete { .. } => "SdpComplete",
        CoreEvent::SdpMore { .. } => "SdpMore",
        CoreEvent::SdpError { .. } => "SdpError",
        CoreEvent::SdpRawResponse { .. } => "SdpRawResponse",
        CoreEvent::SdpServerConfigError { .. } => "SdpServerConfigError",
        _ => "Unknown",
    }
}

/// Forwards one core event to an A2DP sink.
pub fn forward_sink(
    sink: &mut bt_classic_a2dp::A2dpSink,
    now: Instant,
    event: CoreEvent<'_>,
) -> Result<(), String> {
    if let CoreEvent::InitFailed { stage, status } = &event {
        return Err(format!(
            "HCI initialization failed at {stage:?}: {status:?}"
        ));
    }
    if let Some(input) = input_for_event(event) {
        sink.handle_core_event(now, input)
            .map_err(|error| format!("sink rejected a core event: {error:?}"))?;
    }
    Ok(())
}

fn input_for_event<'a>(event: CoreEvent<'a>) -> Option<A2dpInput<'a>> {
    match event {
        CoreEvent::Ready { .. }
        | CoreEvent::ConnectionRequest { .. }
        | CoreEvent::ConnectionFailed { .. }
        | CoreEvent::DeviceDiscovered { .. }
        | CoreEvent::InquiryComplete { .. }
        | CoreEvent::RemoteName { .. }
        | CoreEvent::LinkKeyRequest { .. }
        | CoreEvent::LinkKeyNotification { .. }
        | CoreEvent::IoCapabilityRequest { .. }
        | CoreEvent::UserConfirmationRequest { .. }
        | CoreEvent::UserPasskeyRequest { .. }
        | CoreEvent::UserPasskeyNotification { .. }
        | CoreEvent::PinCodeRequest { .. }
        | CoreEvent::AuthenticationComplete { .. }
        | CoreEvent::EncryptionChanged { .. }
        | CoreEvent::HardwareError { .. }
        | CoreEvent::DataBufferOverflow { .. }
        | CoreEvent::FlushOccurred { .. }
        | CoreEvent::RxOverrun { .. }
        | CoreEvent::L2capFlush { .. }
        | CoreEvent::SdpRawResponse { .. }
        | CoreEvent::SdpServerConfigError { .. } => None,
        CoreEvent::Connected { handle, addr, .. } => Some(A2dpInput::Connected { handle, addr }),
        CoreEvent::Disconnected {
            handle,
            addr: _,
            reason,
        } => Some(A2dpInput::Disconnected { handle, reason }),
        CoreEvent::L2capChannelRequest { handle, cid, psm } => {
            Some(A2dpInput::L2capChannelRequest { handle, cid, psm })
        }
        CoreEvent::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        } => Some(A2dpInput::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        }),
        CoreEvent::L2capData { handle, cid, data } => {
            Some(A2dpInput::L2capData { handle, cid, data })
        }
        CoreEvent::L2capChannelClosed {
            handle,
            cid,
            reason,
        } => Some(A2dpInput::L2capChannelClosed {
            handle,
            cid,
            reason,
        }),
        CoreEvent::L2capTxReady { cid } => Some(A2dpInput::L2capTxReady { cid }),
        CoreEvent::SecurityRequired {
            handle,
            psm: _,
            requirements,
        } => Some(A2dpInput::SecurityRequired {
            handle,
            requirements,
        }),
        CoreEvent::SdpServiceRecord {
            handle,
            record_handle,
            attributes,
        } => Some(A2dpInput::SdpServiceRecord {
            handle,
            record_handle,
            attributes,
        }),
        CoreEvent::SdpComplete {
            handle,
            total_records,
        } => Some(A2dpInput::SdpComplete {
            handle,
            total_records,
        }),
        CoreEvent::SdpMore { handle } => Some(A2dpInput::SdpMore { handle }),
        CoreEvent::SdpError { handle, error } => Some(A2dpInput::SdpError { handle, error }),
        _ => None,
    }
}

/// A profile-neutral view of the two A2DP facades.
pub trait InteropProfile {
    /// Polls one action.
    fn poll_action(&mut self) -> Option<A2dpAction<'_>>;
    /// Reports a deadline.
    fn next_deadline(&self) -> Option<Instant>;
    /// Expires timers.
    fn handle_timeout(&mut self, now: Instant);
    /// Returns whether the profile is streaming.
    fn is_streaming(&self) -> bool;
    /// Returns a diagnostic state name.
    fn state_name(&self) -> &'static str;
}

impl InteropProfile for bt_classic_a2dp::A2dpSource {
    fn poll_action(&mut self) -> Option<A2dpAction<'_>> {
        bt_classic_a2dp::A2dpSource::poll_action(self)
    }

    fn next_deadline(&self) -> Option<Instant> {
        bt_classic_a2dp::A2dpSource::next_deadline(self)
    }

    fn handle_timeout(&mut self, now: Instant) {
        bt_classic_a2dp::A2dpSource::handle_timeout(self, now);
    }

    fn is_streaming(&self) -> bool {
        self.state() == bt_classic_a2dp::SourceState::Streaming
    }

    fn state_name(&self) -> &'static str {
        match self.state() {
            bt_classic_a2dp::SourceState::Idle => "Idle",
            bt_classic_a2dp::SourceState::WaitingForLink => "WaitingForLink",
            bt_classic_a2dp::SourceState::Discovering => "Discovering",
            bt_classic_a2dp::SourceState::Connecting => "Connecting",
            bt_classic_a2dp::SourceState::WaitingForSecurity => "WaitingForSecurity",
            bt_classic_a2dp::SourceState::FindingEndpoint => "FindingEndpoint",
            bt_classic_a2dp::SourceState::Negotiating => "Negotiating",
            bt_classic_a2dp::SourceState::Opening => "Opening",
            bt_classic_a2dp::SourceState::Streaming => "Streaming",
            bt_classic_a2dp::SourceState::Suspended => "Suspended",
        }
    }
}

impl InteropProfile for bt_classic_a2dp::A2dpSink {
    fn poll_action(&mut self) -> Option<A2dpAction<'_>> {
        bt_classic_a2dp::A2dpSink::poll_action(self)
    }

    fn next_deadline(&self) -> Option<Instant> {
        bt_classic_a2dp::A2dpSink::next_deadline(self)
    }

    fn handle_timeout(&mut self, now: Instant) {
        bt_classic_a2dp::A2dpSink::handle_timeout(self, now);
    }

    fn is_streaming(&self) -> bool {
        self.state() == bt_classic_a2dp::SinkState::Streaming
    }

    fn state_name(&self) -> &'static str {
        match self.state() {
            bt_classic_a2dp::SinkState::Idle => "Idle",
            bt_classic_a2dp::SinkState::WaitingForLink => "WaitingForLink",
            bt_classic_a2dp::SinkState::Listening => "Listening",
            bt_classic_a2dp::SinkState::Discovering => "Discovering",
            bt_classic_a2dp::SinkState::Connecting => "Connecting",
            bt_classic_a2dp::SinkState::WaitingForSecurity => "WaitingForSecurity",
            bt_classic_a2dp::SinkState::FindingEndpoint => "FindingEndpoint",
            bt_classic_a2dp::SinkState::Negotiating => "Negotiating",
            bt_classic_a2dp::SinkState::Opening => "Opening",
            bt_classic_a2dp::SinkState::Streaming => "Streaming",
            bt_classic_a2dp::SinkState::Suspended => "Suspended",
        }
    }
}

/// Formats a profile error for a failed test.
pub fn format_error(error: A2dpError) -> String {
    format!("{error:?}")
}
