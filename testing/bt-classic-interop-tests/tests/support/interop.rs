//! Helpers for live interoperability tests against an independent peer.
//!
//! The peer runs in a separate process and exposes a raw H4 transport over a
//! Unix socket. These helpers spawn and supervise that process, connect the
//! socket, and shuttle HCI packets between the transport and the sans-IO
//! [`DefaultHost`]. They contain no Bumble-specific knowledge, so a different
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

use bt_classic_a2dp::Error as A2dpError;
use bt_classic_core::{
    ChannelId, DefaultHost, Event as CoreEvent, L2capAction, RoutedEvent, SecurityManager,
};
use bt_classic_tests::support::{a2dp as shared_a2dp, pending::PendingL2cap, record::CoreRecord};
use bt_core::{BdAddr, ConnHandle, Instant, PbFlag};

use super::h4::{H4Packet, H4Reader, H4Writer};

/// The address the Rust host presents. The peer's HCI controller must use the
/// same address.
pub const RUST_ADDR: BdAddr = BdAddr::new([0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
/// The address of the independent peer, in HCI wire order.
pub const PEER_ADDR: BdAddr = BdAddr::new([0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0]);

const SOCKET_READ_TIMEOUT: StdDuration = StdDuration::from_millis(2);

/// Selects the ACL fragments a fault applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclSelector {
    /// Every ACL fragment.
    Any,
    /// The first fragment of every L2CAP PDU sent to `cid`.
    ///
    /// For outbound traffic `cid` is the peer's local CID
    /// ([`ChannelInfo::remote_cid`](bt_classic_core::ChannelInfo::remote_cid));
    /// for inbound traffic it is the local CID.
    L2capFirst { cid: u16 },
    /// The first fragment of every ERTM I-frame for `cid`.
    ErtmIFrame { cid: u16 },
}

impl AclSelector {
    fn matches(self, pb: PbFlag, data: &[u8]) -> bool {
        match self {
            Self::Any => true,
            Self::L2capFirst { cid } => {
                pb.is_first() && data.len() >= 4 && u16::from_le_bytes([data[2], data[3]]) == cid
            }
            Self::ErtmIFrame { cid } => carries_ertm_iframe(pb, data, cid),
        }
    }
}

/// What a scheduled ACL fault does to a matching fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclFault {
    /// Do not deliver the fragment.
    Drop,
    /// Deliver the fragment twice.
    ///
    /// Duplicating an outbound fragment makes the emulated controller count
    /// two completed packets for one host submission. That is acceptable for
    /// the duplicate tests, which target our receiver, but prefer inbound
    /// duplication when the controller's credit accounting matters.
    Duplicate,
    /// Flip the bits selected by `xor` in the byte at `offset` (modulo the
    /// fragment length).
    Corrupt { offset: usize, xor: u8 },
    /// Tear the transport down before delivering the fragment.
    Disconnect,
}

/// A deterministic ACL fault schedule.
///
/// A plan skips `skip` matching fragments, then acts on the next `count`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AclFaultPlan {
    /// Which fragments match.
    pub selector: AclSelector,
    /// Matching fragments to pass through unchanged first.
    pub skip: usize,
    /// Matching fragments to act on afterwards.
    pub count: usize,
    /// The action applied to those fragments.
    pub action: AclFault,
}

impl AclFaultPlan {
    /// Creates a plan with the given action, `Any` selector, no skip, and a
    /// single affected fragment.
    pub const fn new(action: AclFault) -> Self {
        Self {
            selector: AclSelector::Any,
            skip: 0,
            count: 1,
            action,
        }
    }

    /// Selects which fragments the plan matches.
    pub const fn selector(mut self, selector: AclSelector) -> Self {
        self.selector = selector;
        self
    }

    /// Passes this many matching fragments through before acting.
    pub const fn skip(mut self, skip: usize) -> Self {
        self.skip = skip;
        self
    }

    /// Acts on this many matching fragments.
    pub const fn count(mut self, count: usize) -> Self {
        self.count = count;
        self
    }
}

#[derive(Clone, Copy, Debug)]
struct ScheduledFault {
    plan: AclFaultPlan,
    skip: usize,
    remaining: usize,
}

impl ScheduledFault {
    fn new(plan: AclFaultPlan) -> Self {
        Self {
            plan,
            skip: plan.skip,
            remaining: plan.count,
        }
    }
}

/// Transport-level ACL statistics collected by [`HciLink`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    /// ACL fragments observed in host-to-controller traffic.
    pub outgoing_acl: u64,
    /// ACL fragments observed in controller-to-host traffic.
    pub incoming_acl: u64,
    /// Largest outbound ACL fragment payload.
    pub max_outgoing_acl: usize,
    /// Largest inbound ACL fragment payload.
    pub max_incoming_acl: usize,
    /// Outbound fragments discarded by a fault plan.
    pub dropped_outgoing_acl: u64,
    /// Inbound fragments discarded by a fault plan.
    pub dropped_incoming_acl: u64,
    /// Inbound fragments delivered twice by a fault plan.
    pub duplicated_incoming_acl: u64,
    /// Inbound fragments altered by a fault plan.
    pub corrupted_incoming_acl: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct FaultOutcome {
    drop: bool,
    duplicate: bool,
    corrupt: bool,
    disconnect: bool,
}

fn apply_faults(faults: &mut Vec<ScheduledFault>, pb: PbFlag, data: &mut [u8]) -> FaultOutcome {
    if faults.is_empty() {
        return FaultOutcome::default();
    }

    let original = data.to_vec();
    let mut outcome = FaultOutcome::default();
    let mut actions = Vec::new();

    for fault in faults.iter_mut() {
        if !fault.plan.selector.matches(pb, &original) {
            continue;
        }
        if fault.skip > 0 {
            fault.skip -= 1;
            continue;
        }
        if fault.remaining == 0 {
            continue;
        }

        fault.remaining -= 1;
        actions.push(fault.plan.action);
    }

    faults.retain(|fault| fault.remaining > 0);

    for action in actions {
        match action {
            AclFault::Drop => outcome.drop = true,
            AclFault::Duplicate => outcome.duplicate = true,
            AclFault::Disconnect => outcome.disconnect = true,
            AclFault::Corrupt { offset, xor } => {
                if !data.is_empty() {
                    let index = offset % data.len();
                    data[index] ^= xor;
                    outcome.corrupt = true;
                }
            }
        }
    }

    outcome
}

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
    /// The peer is an SPP server; the Rust side is an SPP client.
    SppServer,
    /// The peer is an SPP client; the Rust side is an SPP server.
    SppClient,
    /// The peer is an HSP Audio Gateway; the Rust side is a Headset.
    HspAudioGateway,
    /// The peer is an HSP Headset; the Rust side is an Audio Gateway.
    HspHeadset,
    /// The peer is an HFP Audio Gateway; the Rust side is a Hands-Free unit.
    HfpAudioGateway,
    /// The peer is an HFP Hands-Free unit; the Rust side is an Audio Gateway.
    HfpHandsFree,
    /// The peer is an A2DP sink and an HFP Hands-Free unit on one link; the
    /// Rust side is an A2DP source that switches to an HFP Audio Gateway.
    A2dpHandsFree,
    /// The peer is an A2DP sink and an HFP Audio Gateway on one link; the Rust
    /// side is an A2DP source that switches to a Hands-Free unit.
    A2dpAudioGateway,
    /// The peer is an A2DP source and an HFP Audio Gateway on one link; the
    /// Rust side is an A2DP sink that switches to a Hands-Free unit.
    A2dpSourceAudioGateway,
    /// The peer is an AVRCP Target; the Rust side is a Controller.
    AvrcpTarget,
    /// The peer is an AVRCP Controller; the Rust side is a Target.
    AvrcpController,
    /// The peer is a HID Device; the Rust side is a Host.
    HidDevice,
    /// The peer is a HID Host; the Rust side is a Device.
    HidHost,
    /// The peer is a PBAP Phonebook Access Client; the Rust side is a PSE.
    PbapClient,
    /// The peer is a PBAP Phonebook Access Server; the Rust side is a PCE.
    PbapServer,
    /// The peer is a MAP Message Server Equipment MAS; the Rust side is an MCE.
    MapMessageServer,
    /// The peer is a MAP Message Client Equipment MAS client; the Rust side is an MSE.
    MapMessageClient,
    /// The peer is a PAN User; the Rust side is a NAP or GN.
    Panu,
    /// The peer is a Network Access Point; the Rust side is a PAN User.
    Nap,
    /// The peer is a Group Network; the Rust side is a PAN User.
    Gn,
}

impl PeerRole {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Sink => "sink",
            Self::Source => "source",
            Self::Ertm => "ertm",
            Self::RfcommServer => "rfcomm-server",
            Self::RfcommClient => "rfcomm-client",
            Self::SppServer => "spp-server",
            Self::SppClient => "spp-client",
            Self::HspAudioGateway => "hsp-ag",
            Self::HspHeadset => "hsp-hs",
            Self::HfpAudioGateway => "hfp-ag",
            Self::HfpHandsFree => "hfp-hf",
            Self::A2dpHandsFree => "a2dp-hf",
            Self::A2dpAudioGateway => "a2dp-ag",
            Self::A2dpSourceAudioGateway => "a2dp-source-ag",
            Self::AvrcpTarget => "avrcp-target",
            Self::AvrcpController => "avrcp-controller",
            Self::HidDevice => "hid-device",
            Self::HidHost => "hid-host",
            Self::PbapClient => "pbap-client",
            Self::PbapServer => "pbap-server",
            Self::MapMessageServer => "map-mse",
            Self::MapMessageClient => "map-mce",
            Self::Panu => "panu",
            Self::Nap => "nap",
            Self::Gn => "gn",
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
    /// The peer opens an RFCOMM data channel, verifies the Rust payload, echoes
    /// it back, and reports the byte counts.
    RfcommExchange,
    /// The peer runs an SPP session in the role selected by [`PeerRole`]. It
    /// either advertises the SPP service or discovers the Rust record with SDP.
    SppSession,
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
    /// The peer runs a HID session in the role selected by [`PeerRole`].
    HidSession,
    /// The peer runs a PBAP Phonebook Access Client session against our PSE:
    /// size query, phonebook pull, folder navigation, listing, and vCard pull.
    PbapSession,
    /// The peer runs a MAP MAS session in the role selected by [`PeerRole`]:
    /// folder navigation, listings, message download/upload, status, and
    /// notification registration.
    MapSession,
    /// The peer runs a PAN/BNEP session. A NAP or GN peer accepts the Rust
    /// PANU; a PANU peer pages the Rust NAP or GN.
    PanSession,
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
            Self::RfcommExchange => "rfcomm-exchange",
            Self::SppSession => "spp-session",
            Self::HspSession => "hsp-session",
            Self::HfpSession => "hfp-session",
            Self::AvrcpSession => "avrcp-session",
            Self::AvrcpCoverArt => "avrcp-cover-art",
            Self::HidSession => "hid-session",
            Self::PbapSession => "pbap-session",
            Self::MapSession => "map-session",
            Self::PanSession => "pan-session",
        }
    }
}

/// Optional peer-side implementation knobs.
///
/// These are *not* transport faults: they change what the independent stack
/// advertises or accepts, so the tests exercise our handling of a peer whose
/// configuration differs from the usual one. Each field is only understood by
/// the peer that owns it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerTuning {
    /// Bumble RFCOMM L2CAP receive MTU.
    pub rfcomm_l2cap_mtu: Option<u16>,
    /// BTstack raw ERTM local MTU.
    pub ertm_mtu: Option<u16>,
    /// BTstack raw ERTM FCS option.
    pub ertm_fcs: Option<bool>,
    /// Ask a BTstack HFP peer to exchange SCO audio payloads.
    pub hfp_audio: bool,
    /// Ask a Zephyr PBAP/MAP peer to use the RFCOMM OBEX bearer.
    pub rfcomm_transport: bool,
    /// Delay a Bumble controller's LMP name response, in milliseconds.
    pub name_delay_ms: Option<u16>,
    /// Destination role a BTstack PANU peer requests in its BNEP setup frame.
    pub pan_destination: Option<PeerRole>,
}

impl PeerTuning {
    /// Sets the Bumble RFCOMM L2CAP receive MTU.
    pub const fn rfcomm_l2cap_mtu(mut self, mtu: u16) -> Self {
        self.rfcomm_l2cap_mtu = Some(mtu);
        self
    }

    /// Sets the BTstack raw ERTM local MTU.
    pub const fn ertm_mtu(mut self, mtu: u16) -> Self {
        self.ertm_mtu = Some(mtu);
        self
    }

    /// Selects the BTstack raw ERTM FCS option.
    pub const fn ertm_fcs(mut self, enabled: bool) -> Self {
        self.ertm_fcs = Some(enabled);
        self
    }

    /// Asks a BTstack HFP peer to exchange SCO audio payloads.
    pub const fn hfp_audio(mut self) -> Self {
        self.hfp_audio = true;
        self
    }

    /// Asks a Zephyr PBAP/MAP peer to use the RFCOMM OBEX bearer.
    pub const fn rfcomm_transport(mut self) -> Self {
        self.rfcomm_transport = true;
        self
    }

    /// Delays a Bumble controller's LMP name response.
    pub const fn name_delay_ms(mut self, delay_ms: u16) -> Self {
        self.name_delay_ms = Some(delay_ms);
        self
    }

    /// Sets the destination role a BTstack PANU peer requests.
    pub const fn pan_destination(mut self, role: PeerRole) -> Self {
        self.pan_destination = Some(role);
        self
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
    /// Limit the ACL payload the controllers advertise to their hosts.
    ///
    /// This is the HCI controller layer: both our stack and the peer host
    /// fragment their L2CAP PDUs to at most this many bytes.
    pub acl_mtu: Option<u16>,
    /// Peer-side implementation configuration.
    pub tuning: PeerTuning,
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
        if let Some(acl_mtu) = options.acl_mtu {
            command.arg("--acl-mtu").arg(acl_mtu.to_string());
        }
        if let Some(mtu) = options.tuning.rfcomm_l2cap_mtu {
            command.arg("--rfcomm-l2cap-mtu").arg(mtu.to_string());
        }
        if let Some(mtu) = options.tuning.ertm_mtu {
            command.arg("--ertm-mtu").arg(mtu.to_string());
        }
        if let Some(fcs) = options.tuning.ertm_fcs {
            command.arg("--ertm-fcs").arg(if fcs { "1" } else { "0" });
        }
        if options.tuning.hfp_audio {
            command.arg("--hfp-audio");
        }
        if options.tuning.rfcomm_transport {
            command.arg("--transport").arg("rfcomm");
        }
        if let Some(delay_ms) = options.tuning.name_delay_ms {
            command.arg("--name-delay-ms").arg(delay_ms.to_string());
        }
        if let Some(role) = options.tuning.pan_destination {
            let destination = match role {
                PeerRole::Nap => "nap",
                PeerRole::Gn => "gn",
                PeerRole::Panu => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "a PAN user cannot be the destination of another PAN user",
                    ));
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "a PAN destination must be NAP or GN",
                    ));
                }
            };
            command.arg("--pan-destination").arg(destination);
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

/// An HCI link to a peer controller and the stack it drives.
pub struct HciLink {
    /// The sans-IO stack.
    pub stack: DefaultHost,
    reader: H4Reader<UnixStream>,
    writer: H4Writer<UnixStream>,
    control: UnixStream,
    /// L2CAP operations deferred because the layer was busy.
    pub pending: PendingL2cap,
    /// The managed link-security state machine.
    pub security: SecurityManager,
    answer_security: bool,
    closed: bool,
    outgoing_faults: Vec<ScheduledFault>,
    incoming_faults: Vec<ScheduledFault>,
    stats: LinkStats,
}

impl HciLink {
    /// Wraps an established Unix socket and the stack it will drive.
    pub fn new(stream: UnixStream, stack: DefaultHost) -> io::Result<Self> {
        bt_classic_tests::log::init();
        let reader_stream = stream.try_clone()?;
        let control = stream.try_clone()?;
        reader_stream.set_read_timeout(Some(SOCKET_READ_TIMEOUT))?;
        Ok(Self {
            stack,
            reader: H4Reader::new(reader_stream),
            writer: H4Writer::new(stream),
            control,
            pending: PendingL2cap::default(),
            security: SecurityManager::default(),
            answer_security: false,
            closed: false,
            outgoing_faults: Vec::new(),
            incoming_faults: Vec::new(),
            stats: LinkStats::default(),
        })
    }

    /// Answers authentication and encryption prompts automatically.
    ///
    /// When enabled, [`SecurityManager`] answers `IO Capability Request`,
    /// `User Confirmation Request`, `Link Key Request`, `PIN Code Request`, and
    /// `User Passkey Request` events without application involvement. A missing
    /// link key is rejected so the controller falls back to Secure Simple
    /// Pairing, which is what the interop peers support.
    pub fn answer_security(&mut self, enabled: bool) {
        self.answer_security = enabled;
    }

    /// Starts managed authentication and encryption for `handle`.
    ///
    /// The HCI service loop drives the procedure and answers any pairing
    /// prompts it provokes until the link is authenticated (and normally
    /// encrypted).
    pub fn start_security(&mut self, handle: ConnHandle) -> Result<(), String> {
        if self.stack.security(handle).is_none() {
            return Err("the ACL link disappeared before security setup".into());
        }
        self.answer_security = true;
        self.security.on_connected(handle);
        Ok(())
    }

    /// Drops the next `fragments` outbound ACL fragments that carry ERTM
    /// I-frame bytes for the channel whose L2CAP destination CID is `cid`.
    ///
    /// The destination CID of an outbound PDU is the peer's local CID, which is
    /// [`ChannelInfo::remote_cid`](bt_classic_core::ChannelInfo::remote_cid).
    /// Dropping the first fragment of an I-frame forces the stack to exercise
    /// its retransmission path against a live peer.
    pub fn drop_next_outgoing_acl(&mut self, cid: u16, fragments: usize) {
        if fragments != 0 {
            self.schedule_outgoing_fault(
                AclFaultPlan::new(AclFault::Drop)
                    .selector(AclSelector::ErtmIFrame { cid })
                    .count(fragments),
            );
        }
    }

    /// Drops the next `fragments` inbound ACL fragments that carry ERTM
    /// I-frame bytes for the local channel `cid`.
    ///
    /// This discards data before the stack sees it and forces the live peer to
    /// retransmit.
    pub fn drop_next_incoming_acl(&mut self, cid: u16, fragments: usize) {
        if fragments != 0 {
            self.schedule_incoming_fault(
                AclFaultPlan::new(AclFault::Drop)
                    .selector(AclSelector::ErtmIFrame { cid })
                    .count(fragments),
            );
        }
    }

    /// Schedules a fault on outbound ACL fragments.
    pub fn schedule_outgoing_fault(&mut self, plan: AclFaultPlan) {
        self.outgoing_faults.push(ScheduledFault::new(plan));
    }

    /// Schedules a fault on inbound ACL fragments.
    pub fn schedule_incoming_fault(&mut self, plan: AclFaultPlan) {
        self.incoming_faults.push(ScheduledFault::new(plan));
    }

    /// Returns the transport statistics collected so far.
    pub const fn stats(&self) -> LinkStats {
        self.stats
    }

    /// Feeds one ACL fragment to the stack as if the controller sent it.
    ///
    /// This bypasses the transport and the scheduled faults, so a test can
    /// inject a malformed PDU and assert the stack rejects it. `PbFlag::Complete`
    /// marks a self-contained L2CAP PDU.
    pub fn inject_incoming_acl(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        pb: PbFlag,
        data: &[u8],
    ) -> Result<(), bt_core::Error> {
        self.stack.handle_acl_data(now, handle, pb, data)
    }

    /// Feeds one HCI event to the stack as if the controller sent it.
    pub fn inject_hci_event(
        &mut self,
        now: Instant,
        code: u8,
        params: &[u8],
    ) -> Result<(), bt_core::Error> {
        self.stack.handle_hci_event(now, code, params)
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
        self.service_routed(now, |now, routed| on_event(now, routed.event))
    }

    /// Services the link like [`Self::service`], preserving event ownership.
    pub fn service_routed<F>(&mut self, now: Instant, mut on_event: F) -> Result<(), String>
    where
        F: FnMut(Instant, RoutedEvent<'_>) -> Result<(), String>,
    {
        if self.closed {
            return Ok(());
        }

        self.retry_pending(now)?;
        self.send_pending()?;

        // Drive managed security even when the controller has nothing to send.
        // The read loop below only runs the security state machine after a
        // successful read, so a quiet link would otherwise never issue the
        // Authentication Requested/Set Connection Encryption commands.
        if self.answer_security {
            self.security.service(now, &mut self.stack);
            self.send_pending()?;
        }

        for _ in 0..128 {
            match self.reader.next_packet() {
                Ok(H4Packet::Event { code, params }) => {
                    self.stack
                        .handle_hci_event(now, code, &params)
                        .map_err(|error| format!("HCI event 0x{code:02x} rejected: {error:?}"))?;
                }
                Ok(H4Packet::Acl {
                    handle,
                    pb,
                    mut data,
                }) => {
                    self.stats.incoming_acl = self.stats.incoming_acl.saturating_add(1);
                    self.stats.max_incoming_acl = self.stats.max_incoming_acl.max(data.len());
                    let outcome = apply_faults(&mut self.incoming_faults, pb, &mut data);
                    if outcome.drop {
                        self.stats.dropped_incoming_acl =
                            self.stats.dropped_incoming_acl.saturating_add(1);
                        continue;
                    }
                    if outcome.disconnect {
                        self.shutdown();
                        break;
                    }
                    if outcome.duplicate {
                        self.stats.duplicated_incoming_acl =
                            self.stats.duplicated_incoming_acl.saturating_add(1);
                    }
                    if outcome.corrupt {
                        self.stats.corrupted_incoming_acl =
                            self.stats.corrupted_incoming_acl.saturating_add(1);
                    }
                    self.stack
                        .handle_acl_data(now, handle, pb, &data)
                        .map_err(|error| format!("ACL fragment rejected: {error:?}"))?;
                    if outcome.duplicate {
                        self.stack
                            .handle_acl_data(now, handle, pb, &data)
                            .map_err(|error| {
                                format!("duplicated ACL fragment rejected: {error:?}")
                            })?;
                    }
                }
                Ok(H4Packet::Command { opcode, .. }) => {
                    return Err(format!("peer sent an HCI command 0x{opcode:04x}"));
                }
                Ok(H4Packet::Sco { header, data }) => {
                    self.stack
                        .handle_sco_data(now, header, &data)
                        .map_err(|error| format!("synchronous packet rejected: {error:?}"))?;
                }
                Err(error) if is_timeout(&error) => break,
                Err(error) if is_disconnect(&error) => {
                    self.closed = true;
                    break;
                }
                Err(error) => return Err(format!("HCI read failed: {error}")),
            }

            while let Some(routed) = self.stack.poll_routed_event() {
                if self.answer_security {
                    self.security.handle_event(&routed.event);
                }
                on_event(now, routed)?;
            }
            if self.answer_security {
                self.security.service(now, &mut self.stack);
                self.send_pending()?;
            }
        }

        self.stack.handle_timeout(now);
        Ok(())
    }

    /// Applies one profile action to the stack.
    pub fn apply(&mut self, now: Instant, action: L2capAction<'_>) -> Result<(), String> {
        shared_a2dp::apply_action(&mut self.stack, now, action, &mut self.pending)
    }

    /// Sends media bytes produced by the profile, deferring backpressure.
    pub fn send_media(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), String> {
        self.pending.send(&mut self.stack, cid, data)
    }

    /// Returns whether any L2CAP send is still waiting for room.
    pub fn has_pending_sends(&self) -> bool {
        !self.pending.sends.is_empty()
    }

    fn retry_pending(&mut self, now: Instant) -> Result<(), String> {
        self.pending.retry(&mut self.stack, now)
    }

    fn send_pending(&mut self) -> Result<(), String> {
        while let Some(command) = self.stack.poll_command() {
            self.writer
                .write_command(&command)
                .map_err(|error| format!("HCI command write failed: {error}"))?;
        }

        let mut buffer = [0u8; 1024];
        let mut disconnect = false;
        while let Some(tx) = self.stack.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let mut data = tx.data.to_vec();

            self.stats.outgoing_acl = self.stats.outgoing_acl.saturating_add(1);
            self.stats.max_outgoing_acl = self.stats.max_outgoing_acl.max(data.len());
            let outcome = apply_faults(&mut self.outgoing_faults, pb, &mut data);
            if outcome.drop {
                self.stats.dropped_outgoing_acl = self.stats.dropped_outgoing_acl.saturating_add(1);
                continue;
            }
            if outcome.disconnect {
                disconnect = true;
                break;
            }
            self.writer
                .write_acl(handle, pb, &data)
                .map_err(|error| format!("ACL write failed: {error}"))?;
            if outcome.duplicate {
                self.writer
                    .write_acl(handle, pb, &data)
                    .map_err(|error| format!("ACL write failed: {error}"))?;
            }
        }
        if disconnect {
            self.shutdown();
        }

        let mut sco = [0u8; 64];
        while let Some(tx) = self.stack.poll_sco(&mut sco) {
            let handle = tx.header.handle;
            self.writer
                .write_sco(handle, tx.data)
                .map_err(|error| format!("synchronous write failed: {error}"))?;
        }

        self.writer
            .flush()
            .map_err(|error| format!("HCI flush failed: {error}"))
    }
}

/// Services the link until the controller finishes initialization.
///
/// The caller registers its profile PSMs after this returns and before the
/// peer starts signalling.
pub fn wait_initialized(
    link: &mut HciLink,
    clock: &Clock,
    timeout: StdDuration,
) -> Result<(), String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        service_without_profile(link, clock.now())?;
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
/// A2DP facades expect after they report `SecurityRequired`. The managed
/// security flow retries a peer-initiated encryption procedure.
pub fn secure_link(
    link: &mut HciLink,
    clock: &Clock,
    handle: ConnHandle,
    timeout: StdDuration,
) -> Result<(), String> {
    link.start_security(handle)?;
    wait_for_security(
        link,
        clock,
        timeout,
        handle,
        SecurityProperty::Authenticated,
    )?;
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
            SecurityProperty::Encrypted => state.is_some_and(|state| state.encrypted()),
        };
        if satisfied {
            return Ok(());
        }
        if link.security.failed() {
            return Err("link authentication failed".into());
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
    source: &mut bt_classic_a2dp::A2dpSource<'_>,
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
    if let Some(record) = CoreRecord::from_core(event)
        && let Some(input) = shared_a2dp::input(&record)
    {
        source.handle_core_event(now, &input).map_err(|error| {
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
    sink: &mut bt_classic_a2dp::A2dpSink<'_>,
    now: Instant,
    event: CoreEvent<'_>,
) -> Result<(), String> {
    if let CoreEvent::InitFailed { stage, status } = &event {
        return Err(format!(
            "HCI initialization failed at {stage:?}: {status:?}"
        ));
    }
    if let Some(record) = CoreRecord::from_core(event)
        && let Some(input) = shared_a2dp::input(&record)
    {
        sink.handle_core_event(now, &input)
            .map_err(|error| format!("sink rejected a core event: {error:?}"))?;
    }
    Ok(())
}

/// A profile-neutral view of the two A2DP facades.
pub trait InteropProfile {
    /// Polls one action.
    fn poll_action(&mut self) -> Option<L2capAction<'_>>;
    /// Reports a deadline.
    fn next_deadline(&self) -> Option<Instant>;
    /// Expires timers.
    fn handle_timeout(&mut self, now: Instant);
    /// Returns whether the profile is streaming.
    fn is_streaming(&self) -> bool;
    /// Returns a diagnostic state name.
    fn state_name(&self) -> &'static str;
}

impl<'a> InteropProfile for bt_classic_a2dp::A2dpSource<'a> {
    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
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
            bt_classic_a2dp::SourceState::Configured => "Configured",
            bt_classic_a2dp::SourceState::Opening => "Opening",
            bt_classic_a2dp::SourceState::Open => "Open",
            bt_classic_a2dp::SourceState::Streaming => "Streaming",
            bt_classic_a2dp::SourceState::Suspended => "Suspended",
            bt_classic_a2dp::SourceState::Closing => "Closing",
            bt_classic_a2dp::SourceState::Aborting => "Aborting",
        }
    }
}

impl<'a> InteropProfile for bt_classic_a2dp::A2dpSink<'a> {
    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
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
            bt_classic_a2dp::SinkState::Configured => "Configured",
            bt_classic_a2dp::SinkState::Opening => "Opening",
            bt_classic_a2dp::SinkState::Open => "Open",
            bt_classic_a2dp::SinkState::Streaming => "Streaming",
            bt_classic_a2dp::SinkState::Suspended => "Suspended",
            bt_classic_a2dp::SinkState::Closing => "Closing",
            bt_classic_a2dp::SinkState::Aborting => "Aborting",
        }
    }
}

/// Formats a profile error for a failed test.
pub fn format_error(error: A2dpError) -> String {
    format!("{error:?}")
}
