//! Audio source over a Linux HCI device: A2DP/AVRCP plus an HFP/HSP Audio
//! Gateway.
//!
//! ```text
//! cargo run -p examples-embassy-linux --example audio_source -- 0 [AA:BB:CC:DD:EE:FF]
//! cargo run -p examples-embassy-linux --example audio_source -- 0 --profile hfp
//! ```
//!
//! The example advertises all four services in SDP (A2DP Audio Source, AVRCP
//! Target, HFP Audio Gateway on RFCOMM channel 3, and HSP Audio Gateway on
//! RFCOMM channel 4) and serves whichever one the peer uses:
//!
//! - an A2DP sink gets a 440 Hz tone for a short preview after AVDTP setup;
//! - a headset or speaker acting as the AVRCP controller drives the local
//!   player through the target (served in every profile selection, because the
//!   record is always advertised and phones are the target side of AVCTP);
//! - an HFP Hands-Free unit gets the Service Level Connection, a simulated
//!   incoming call, and call audio;
//! - an HSP headset gets the AT channel, a `RING`, and SCO audio.
//!
//! The call tone is 660 Hz against A2DP's 440 Hz, so the two audio paths are
//! distinguishable by ear when a call takes over from the stream. The example
//! plays A2DP for a short preview before ringing the headset (repeating `RING`
//! until it is answered); answering the call on the headset switches the Audio
//! Gateway to the call tone, which keeps playing for as long as the call is
//! active. HFP advertises HFP 1.6 wideband speech
//! and negotiates mSBC when the headset supports it (16 kHz, 16-bit PCM over
//! eSCO), falling back to CVSD otherwise. In-band ring tone is not advertised,
//! so the headset generates its own ring tone. `--cvsd` keeps the call path
//! narrowband (no `AT+BAC`/`+BCS` exchange), which isolates the wideband path
//! when a headset plays noise instead of the call tone.
//!
//! `--profile a2dp|hfp|hsp` selects the profile the example actively drives:
//! A2DP/auto page a sink, while HFP/HSP wait for the headset to page us. The
//! A2DP source and the AVRCP target are served in every selection because their
//! records are always advertised: a headset probes A2DP and hangs up when no
//! stream follows, before it opens the HFP SLC. When the A2DP stream starts, the
//! example asks the Audio Gateway to open the HFP SLC (it discovers the
//! headset's Hands-Free record and opens RFCOMM), because some headsets never
//! initiate it. The incoming call is scheduled after the A2DP preview starts
//! (or after the SLC if no stream ever starts), and it rings as soon as the SLC
//! is up. `--hsp` opens the Headset record instead. Ringing
//! suspends A2DP before the SCO/eSCO link is set up, the headset's answer starts
//! the call audio, and a failed audio setup is retried a few times. HFP and HSP
//! listen on different RFCOMM server channels so both fit on one multiplexer.
//!
//! In `--a2dp`/`auto` runs it pages the peer, or starts an inquiry when no
//! address is given (an A2DP source is the client). `--hfp`/`--hsp` runs are
//! passive: they stay page-scannable and accept inbound ACL links, and the
//! headset pages us and opens the SLC itself. Paging the headset from the
//! Audio Gateway leaves it idle on a link it never opens the SLC over.
//!
//! Before a profile starts, the example authenticates and encrypts the ACL link
//! (NoInputNoOutput SSP, or `BT_AUDIO_PIN`, default `0000`, for legacy pairing).
//! A generated link key is printed so the next run can pass it back with
//! `--link-key <hex>` and skip pairing. It sets a 5.12 s link supervision
//! timeout (`--supervision-timeout <seconds>` overrides it, `0` disables it) so
//! the controller tears down a link whose peer vanished instead of leaving a
//! phantom connection.
//!
//! Set `BT_LOG` to print every core event as well as the library log records
//! (see `common::init_log` for the level and per-module syntax). The
//! user-channel socket needs root, and the HCI device must be down and unclaimed
//! by BlueZ.
//!
//! A2DP, AVRCP, SDP, and RFCOMM work over the kernel's HCI user channel, but
//! **SCO/eSCO audio does not**: `btusb` sends synchronous data over the USB
//! isochronous endpoint and refuses it outright when the kernel does not know
//! the SCO connection (`btusb_send_frame()` returns `-ENODEV` while
//! `hci_conn_num(hdev, SCO_LINK) == 0`), which is always the case while the user
//! channel owns the device and the kernel stops processing HCI events. Every
//! `poll_sco` packet is then dropped by the driver, and inbound SCO data never
//! arrives because the isochronous interface is never activated. The HFP/HSP
//! audio path therefore stays silent on a USB controller (watch for
//! `hci0: sending frame failed (-19)` in `dmesg`); use a UART/serial HCI
//! transport or a userspace USB transport to carry SCO.

mod common;

use bt_classic::stack::{
    A2DP_OWNER, AvrcpRoleConfig, ComposedStack, Config, HfpRoleConfig, HspRoleConfig, Media,
};
use bt_classic_a2dp::{A2dpEvent, SourceState};
use bt_classic_avrcp::{AvrcpConfig, AvrcpEvent};
use bt_classic_core::{
    AttributeList, DefaultHost, Event, InquiryParams, RecordView, RoutedEvent, ScanEnable,
    SdpConfig, SecurityManager, Service, ServiceRecord, ServiceSet, StoredLinkKey, pcm::PcmRing,
    sdp_services,
};
use bt_classic_embassy::{Application, Runner};
use bt_classic_hfp::{
    AudioCodec, CallState, DEFAULT_PCM_SAMPLES, HfpConfig, HfpCore, HfpEvent, PcmBuffers,
};
use bt_classic_hsp::{HspConfig, HspCore, HspEvent};
use bt_core::{
    AuthenticationRequirements, BdAddr, ClassOfDevice, ConnHandle, Duration, Error, Instant,
    IoCapabilities, LinkKey, Role, Status,
};
use static_cell::StaticCell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AudioProfile {
    Hfp,
    Hsp,
}

#[derive(Debug)]
enum AudioError {
    Hfp(bt_classic_hfp::Error),
    Hsp(bt_classic_hsp::Error),
}

impl AudioError {
    fn status(&self) -> Option<Status> {
        match self {
            Self::Hfp(bt_classic_hfp::Error::Status(status)) => Some(*status),
            Self::Hsp(bt_classic_hsp::Error::Status(status)) => Some(*status),
            _ => None,
        }
    }
}

#[derive(Debug)]
enum GatewayEvent {
    Hfp(HfpEvent),
    Hsp(HspEvent),
}

struct Gateway<'s>(&'s mut ComposedStack<'static>);

impl Gateway<'_> {
    fn hfp(&mut self) -> &mut HfpCore<'static> {
        self.0.hfp().expect("HFP is configured for this run")
    }

    fn hsp(&mut self) -> &mut HspCore<'static> {
        self.0.hsp().expect("HSP is configured for this run")
    }

    fn active_profile(&mut self) -> Option<AudioProfile> {
        if self.0.hfp().is_some_and(|hfp| hfp.dlci().is_some()) {
            Some(AudioProfile::Hfp)
        } else if self.0.hsp().is_some_and(|hsp| hsp.dlci().is_some()) {
            Some(AudioProfile::Hsp)
        } else {
            None
        }
    }

    fn poll_event(&mut self) -> Option<GatewayEvent> {
        if let Some(event) = self.0.hfp().and_then(|hfp| hfp.poll_event()) {
            return Some(GatewayEvent::Hfp(event));
        }
        self.0
            .hsp()
            .and_then(|hsp| hsp.poll_event())
            .map(GatewayEvent::Hsp)
    }

    fn connect_hfp(&mut self, now: Instant, addr: BdAddr) -> Result<(), bt_classic_hfp::Error> {
        self.0
            .hfp()
            .ok_or(bt_classic_hfp::Error::UnexpectedState)?
            .connect(now, addr)
    }

    fn connect_hsp(&mut self, now: Instant, addr: BdAddr) -> Result<(), bt_classic_hsp::Error> {
        self.0
            .hsp()
            .ok_or(bt_classic_hsp::Error::UnexpectedState)?
            .connect(now, addr)
    }
}

use crate::common::{earlier_deadline, print_security_notice, security_manager};

/// The HFP Audio Gateway's RFCOMM server channel.
const HFP_CHANNEL: u8 = 3;
/// The HSP Audio Gateway's RFCOMM server channel.
const HSP_CHANNEL: u8 = 4;

/// The HFP Audio Gateway feature mask and profile version advertised in SDP.
///
/// HFP 1.6 adds codec negotiation and eSCO S4, so a capable headset can select
/// wideband mSBC. In-band ring tone is deliberately clear: the example never
/// streams ring audio over SCO, and headsets that honor in-band ringing stay
/// silent until the call is answered.
const AG_FEATURES: u16 = 0x0be3;
const AG_VERSION: u16 = 0x0106;

/// The local Class of Device: a smartphone, the device an Audio Gateway
/// emulates. Headsets use it to classify their peers and to decide whether to
/// reconnect for phone audio.
const AG_CLASS_OF_DEVICE: ClassOfDevice = ClassOfDevice::new(0x5a020c);

/// How long to stay passive after a link drop. Paired headsets reconnect on
/// their own; paging them immediately can leave them idle on our link instead.
const RECONNECT_DELAY: Duration = Duration::from_secs(10);

/// The default link supervision timeout, in 0.625 ms units (5.12 s).
const DEFAULT_SUPERVISION_TIMEOUT: u16 = 0x2000;

/// How long to wait before retrying an SCO/eSCO link the controller failed to
/// establish. Such failures are often transient, for example while the peer is
/// still tearing down the A2DP stream.
const AUDIO_RETRY_DELAY: Duration = Duration::from_millis(500);

/// How many times to retry the SCO/eSCO link before giving up on the call.
const AUDIO_RETRIES: u8 = 3;

/// Frequency of the generated A2DP test tone.
const A2DP_TONE_HZ: f32 = 440.0;

/// Frequency of the generated call tone.
///
/// It differs from [`A2DP_TONE_HZ`] so the call and the A2DP stream are
/// distinguishable by ear when one replaces the other.
const CALL_TONE_HZ: f32 = 660.0;

/// Sample rate of the narrowband call path. CVSD host PCM is 8 kHz; wideband
/// mSBC uses 16 kHz and 16-bit samples instead.
const CALL_SAMPLE_RATE: u32 = 8_000;

/// Amplitude of the 16-bit call tone used for wideband mSBC.
const CALL_TONE_I16: f32 = 8_000.0;

/// How long the A2DP tone plays before the example simulates an incoming call.
///
/// The call is anchored to A2DP streaming: the sink hears a short media preview,
/// then A2DP is suspended and the headset rings. When no A2DP stream is ever
/// started (an HFP-only headset), the same delay is measured from the
/// service-level connection instead.
const A2DP_PLAY_TIME: Duration = Duration::from_secs(2);

/// How often to repeat `RING` while an incoming call is unanswered.
///
/// Headsets that generate their own ring tone generally keep ringing only
/// while the Audio Gateway keeps signalling the call; a single `RING` is easy
/// to miss.
const RING_INTERVAL: Duration = Duration::from_secs(1);

/// A scheduled retry for an SCO/eSCO link the controller failed to establish.
#[derive(Clone, Copy)]
struct AudioRetry {
    at: Instant,
    profile: AudioProfile,
}

/// The profile name used in this example's log lines.
const fn profile_name(profile: AudioProfile) -> &'static str {
    match profile {
        AudioProfile::Hfp => "HFP",
        AudioProfile::Hsp => "HSP",
    }
}

/// Advances a tone phase by `step` radians, wrapping once per period.
fn advance_phase(mut phase: f32, step: f32) -> f32 {
    phase += step;
    if phase > core::f32::consts::TAU {
        phase -= core::f32::consts::TAU;
    }
    phase
}

/// Decodes a discovered SDP record for the `BT_LOG` event trace.
///
/// The profiles match on service classes, transport, profile version, and
/// service name, so print those fields through [`RecordView`] instead of only
/// the raw attribute bytes.
fn print_sdp_record(record_handle: u32, attributes: AttributeList<'_>) {
    const PROFILES: [(&str, bt_core::Uuid); 4] = [
        ("A2DP", bt_classic_a2dp::sdp::A2DP_PROFILE),
        ("AVRCP", bt_classic_avrcp::sdp::AVRCP_PROFILE),
        ("HFP", bt_classic_hfp::sdp::HFP_PROFILE),
        ("HSP", bt_classic_hsp::sdp::HSP_PROFILE),
    ];

    let view = RecordView::new(attributes);
    let classes: Vec<_> = view.classes().collect();
    let versions: Vec<_> = PROFILES
        .into_iter()
        .filter_map(|(name, profile)| {
            view.profile_version(profile)
                .map(|version| format!("{name} {}.{}", version >> 8, version & 0xff))
        })
        .collect();
    println!(
        "sdp record {record_handle:#010x}: classes={classes:?} profile_versions={versions:?} \
         l2cap_psm={:?} rfcomm_channel={:?} name={:?}",
        view.l2cap_psm(),
        view.rfcomm_channel(),
        view.service_name()
            .map(|name| String::from_utf8_lossy(name)),
    );
}

/// The audio source owns the media player, so it is the AVRCP target; a sink,
/// headset, or speaker is the controller that sends commands to it.
static AVRCP_TARGET_RECORD: ServiceRecord = bt_classic_avrcp::avrcp_target_record!(
    bt_classic_avrcp::sdp::target_features::DEFAULT,
    bt_classic_avrcp::sdp::AVRCP_PROFILE_VERSION
);
static HFP_RECORD: ServiceRecord =
    bt_classic_hfp::hfp_audio_gateway_record!(HFP_CHANNEL, AG_FEATURES, AG_VERSION);
static HSP_RECORD: ServiceRecord = bt_classic_hsp::hsp_audio_gateway_record!(HSP_CHANNEL);

static AVRCP_TARGET_SERVICE: Service = Service::new(&AVRCP_TARGET_RECORD);
static HFP_SERVICE: Service = Service::new(&HFP_RECORD);
static HSP_SERVICE: Service = Service::new(&HSP_RECORD);

static SDP_SERVICES: ServiceSet = sdp_services![
    bt_classic_a2dp::AUDIO_SOURCE_SERVICE,
    AVRCP_TARGET_SERVICE,
    HFP_SERVICE,
    HSP_SERVICE,
];

// The HFP/HSP PCM rings are statically allocated and borrowed by the gateway.
// On a real target, place these cells in the linker section that a DMA engine
// can reach; the profile never allocates or moves them. `StaticCell` hands out
// one `&'static mut` per buffer, which is exactly the lifetime the facade needs.
static A2DP_PCM: StaticCell<[i16; bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES]> =
    StaticCell::new();
static HFP_TX: StaticCell<[i16; DEFAULT_PCM_SAMPLES]> = StaticCell::new();
static HFP_RX: StaticCell<[i16; DEFAULT_PCM_SAMPLES]> = StaticCell::new();
static HSP_TX: StaticCell<[u8; DEFAULT_PCM_SAMPLES]> = StaticCell::new();
static HSP_RX: StaticCell<[u8; DEFAULT_PCM_SAMPLES]> = StaticCell::new();

/// The audio profile the example actively drives: HFP/HSP ring the headset when
/// the SLC opens, while A2DP/auto also page a sink.
///
/// The A2DP source and the AVRCP target are served in every selection because
/// their records are always advertised, and a headset that probes A2DP and
/// finds no source hangs up before it opens the HFP SLC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Selection {
    /// Serve whatever profile the peer engages.
    Auto,
    /// Page a sink and stream A2DP.
    A2dp,
    /// Passive Audio Gateway: ring the headset when its HFP SLC opens.
    Hfp,
    /// Passive Audio Gateway: ring the headset when its HSP SLC opens.
    Hsp,
}

impl Selection {
    /// Whether this selection pages the peer as an A2DP source.
    const fn pages(self) -> bool {
        matches!(self, Self::Auto | Self::A2dp)
    }

    const fn hfp(self) -> bool {
        matches!(self, Self::Auto | Self::Hfp)
    }

    const fn hsp(self) -> bool {
        matches!(self, Self::Auto | Self::Hsp)
    }
}

struct Options {
    dev: u16,
    target: Option<BdAddr>,
    selection: Selection,
    supervision_timeout: Option<u16>,
    /// A previously generated link key to offer for `target`, so a rerun does
    /// not have to pair again.
    link_key: Option<LinkKey>,
    /// Keep the HFP/HSP call path narrowband instead of negotiating mSBC.
    cvsd: bool,
}

/// Audio source application: inquiry, link security, A2DP/AVRCP streaming, and
/// an HFP/HSP Audio Gateway over the same ACL link.
struct AudioSourceApp {
    stack: ComposedStack<'static>,
    selection: Selection,
    target: Option<BdAddr>,
    ready: bool,
    psms_registered: bool,
    listening: bool,
    inquiry_started: bool,
    acl_requested: bool,
    profile_requested: bool,
    hfp_requested: bool,
    hsp_requested: bool,
    reconnect_at: Option<Instant>,
    reconnect: bool,
    connected: Option<BdAddr>,
    security: SecurityManager,
    failed: bool,
    log_events: bool,
    sdp_dump: bool,
    streaming: bool,
    media_paused: bool,
    channels: usize,
    sample_rate: u32,
    phase: f32,
    ag_phase: f32,
    pcm: [i16; 2048],
    ag_audio: Option<AudioProfile>,
    /// Codec selected for the active HFP call (`None` while no audio link is
    /// up, and always CVSD for HSP).
    ag_codec: Option<AudioCodec>,
    hfp_call_state: CallState,
    hsp_call_active: bool,
    /// The profile whose Service Level Connection is established, if any.
    slc_profile: Option<AudioProfile>,
    /// When the simulated incoming call is due, anchored to A2DP streaming.
    call_at: Option<Instant>,
    /// The call came due before the Service Level Connection was up.
    call_pending: bool,
    /// `RING` was sent; the headset has not been rung twice.
    call_sent: bool,
    /// When to repeat `RING` while the incoming call is unanswered.
    ring_at: Option<Instant>,
    audio_retry: Option<AudioRetry>,
    audio_retries: u8,
    ag_pcm: [i8; 480],
    ag_received: [i8; 480],
    ag_pcm_i16: [i16; 480],
    ag_received_i16: [i16; 480],
}

impl AudioSourceApp {
    /// Creates an application that connects to `target` or discovers a peer.
    fn new(
        target: Option<BdAddr>,
        selection: Selection,
        link_key: Option<LinkKey>,
        wideband: bool,
    ) -> Self {
        let mut security = security_manager("BT_AUDIO_PIN");
        if let (Some(addr), Some(key)) = (target, link_key) {
            // A key from a previous run lets the controller answer the
            // `LinkKey Request` without going through pairing again.
            let _ = security.store_link_key(StoredLinkKey::new(addr, key));
        }
        let mut hfp_config =
            HfpConfig::audio_gateway(bt_classic_hfp::ServerChannel::new(HFP_CHANNEL).unwrap())
                .with_wideband(wideband);
        // The example never streams ring audio over SCO, so let the headset
        // generate its own ring tone instead of waiting for an in-band one.
        hfp_config.features.in_band_ring = false;

        let mut config = Config::default();
        // Only configure the profiles this run serves. An A2DP-only run still
        // advertises the AVRCP target but has no reason to register RFCOMM.
        config.hfp = selection
            .hfp()
            .then_some(HfpRoleConfig::AudioGateway(hfp_config));
        config.hsp = selection.hsp().then(|| {
            HspRoleConfig::AudioGateway(HspConfig::audio_gateway(
                bt_classic_hsp::ServerChannel::new(HSP_CHANNEL).unwrap(),
            ))
        });
        // This example does not advertise or serve SPP.
        config.spp = None;
        config.avrcp = Some(AvrcpRoleConfig::Target(AvrcpConfig {
            browsing: false,
            transaction_timeout: Duration::from_secs(5),
            ..AvrcpConfig::default()
        }));
        let media = Media::new()
            .with_a2dp(PcmRing::new(
                A2DP_PCM.init([0; bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES]),
            ))
            .with_hfp(PcmBuffers::new(
                HFP_TX.init([0; DEFAULT_PCM_SAMPLES]),
                HFP_RX.init([0; DEFAULT_PCM_SAMPLES]),
            ))
            .with_hsp(PcmBuffers::new(
                HSP_TX.init([0; DEFAULT_PCM_SAMPLES]),
                HSP_RX.init([0; DEFAULT_PCM_SAMPLES]),
            ));

        Self {
            stack: ComposedStack::new(config, media).expect("composed stack configuration"),
            selection,
            target,
            ready: false,
            psms_registered: false,
            listening: false,
            inquiry_started: false,
            acl_requested: false,
            profile_requested: false,
            hfp_requested: false,
            hsp_requested: false,
            reconnect_at: None,
            reconnect: true,
            connected: None,
            security,
            failed: false,
            log_events: std::env::var_os("BT_LOG").is_some(),
            sdp_dump: false,
            streaming: false,
            media_paused: false,
            channels: 2,
            sample_rate: 44_100,
            phase: 0.0,
            ag_phase: 0.0,
            pcm: [0; 2048],
            ag_audio: None,
            ag_codec: None,
            hfp_call_state: CallState::Idle,
            hsp_call_active: false,
            slc_profile: None,
            call_at: None,
            call_pending: false,
            call_sent: false,
            ring_at: None,
            audio_retry: None,
            audio_retries: 0,
            ag_pcm: [0; 480],
            ag_received: [0; 480],
            ag_pcm_i16: [0; 480],
            ag_received_i16: [0; 480],
        }
    }

    /// Whether the example is the client that has to page the peer.
    ///
    /// An A2DP source starts the stream, so it pages the sink. An HFP/HSP Audio
    /// Gateway is the server: the headset pages us, then opens the RFCOMM SLC.
    /// Paging the headset instead leaves it idle on a link it never opens the
    /// SLC over.
    fn pages_peer(&self) -> bool {
        self.selection.pages()
    }

    /// Returns whether link authentication failed and the example stopped.
    fn security_failed(&self) -> bool {
        self.security.failed()
    }

    /// Returns whether the stack failed to initialize and the example stopped.
    fn failed(&self) -> bool {
        self.failed
    }

    fn connect(&mut self, now: Instant, stack: &mut DefaultHost, addr: BdAddr) {
        if self.acl_requested {
            return;
        }
        self.acl_requested = true;
        // A discovered peer may arrive while the inquiry is still running.
        let _ = stack.cancel_inquiry();
        match stack.connect(now, addr) {
            Ok(()) => println!("connecting to {addr}"),
            Err(Error::WouldBlock) => {}
            Err(error) => {
                self.acl_requested = false;
                println!("connect to {addr} failed: {error:?}");
            }
        }
    }

    fn reset(&mut self) {
        self.security.reset();
        self.profile_requested = false;
        self.hfp_requested = false;
        self.hsp_requested = false;
        self.ag_audio = None;
        self.ag_codec = None;
        self.hfp_call_state = CallState::Idle;
        self.hsp_call_active = false;
        self.slc_profile = None;
        self.call_at = None;
        self.call_pending = false;
        self.call_sent = false;
        self.ring_at = None;
        self.audio_retry = None;
        self.audio_retries = 0;
        self.ag_phase = 0.0;
        self.media_paused = false;
    }

    fn start_a2dp(&mut self, now: Instant, addr: BdAddr) {
        if self.profile_requested {
            return;
        }
        self.profile_requested = true;
        println!("starting A2DP discovery");
        if let Some(source) = self.stack.a2dp_source()
            && let Err(error) = source.connect(now, addr)
        {
            println!("A2DP connect failed: {error:?}");
        }
    }

    fn gateway(&mut self) -> Option<Gateway<'_>> {
        Some(Gateway(&mut self.stack))
    }

    fn fill_pcm(&mut self) {
        let channels = self.channels.max(1);
        let frames = self.pcm.len() / channels;
        let step = core::f32::consts::TAU * A2DP_TONE_HZ / self.sample_rate as f32;
        for frame in 0..frames {
            let sample = (self.phase.sin() * 6000.0) as i16;
            for channel in 0..channels {
                self.pcm[frame * channels + channel] = sample;
            }
            self.phase += step;
            if self.phase > core::f32::consts::TAU {
                self.phase -= core::f32::consts::TAU;
            }
        }
        if let Some(source) = self.stack.a2dp_source() {
            let _ = source.write_pcm(&self.pcm);
        }
    }

    fn fill_ag_pcm(&mut self) {
        let Some(profile) = self.ag_audio else {
            return;
        };
        let mut gateway = Gateway(&mut self.stack);
        let buffered = match profile {
            AudioProfile::Hfp => gateway.hfp().buffered_samples(),
            AudioProfile::Hsp => gateway.hsp().buffered_samples(),
        };
        if buffered >= 240 {
            return;
        }
        // mSBC is wideband and uses signed 16-bit samples at 16 kHz; CVSD (and
        // HSP) uses the 8-bit 8 kHz ring.
        let wideband =
            profile == AudioProfile::Hfp && matches!(self.ag_codec, Some(AudioCodec::Msbc));
        let sample_rate = if wideband {
            AudioCodec::Msbc.sample_rate()
        } else {
            CALL_SAMPLE_RATE
        };
        let step = core::f32::consts::TAU * CALL_TONE_HZ / sample_rate as f32;
        let mut phase = self.ag_phase;
        if wideband {
            for sample in &mut self.ag_pcm_i16 {
                *sample = (phase.sin() * CALL_TONE_I16) as i16;
                phase = advance_phase(phase, step);
            }
            self.ag_phase = phase;
            let _ = gateway.hfp().write_pcm_i16(&self.ag_pcm_i16);
        } else {
            for sample in &mut self.ag_pcm {
                *sample = (phase.sin() * 40.0) as i8;
                phase = advance_phase(phase, step);
            }
            self.ag_phase = phase;
            match profile {
                AudioProfile::Hfp => {
                    let _ = gateway.hfp().write_pcm(&self.ag_pcm);
                }
                AudioProfile::Hsp => {
                    let _ = gateway.hsp().write_pcm(&self.ag_pcm);
                }
            }
        }
    }

    /// Asks the Audio Gateway to open the service-level connection once A2DP
    /// is up.
    ///
    /// Some headsets only probe A2DP and never start the SLC themselves, so the
    /// phone side has to discover their Hands-Free (or Headset) record and open
    /// RFCOMM.
    fn request_slc(&mut self, now: Instant) {
        if self.selection.hfp() {
            self.request_hfp(now);
        } else {
            self.request_hsp(now);
        }
    }

    fn request_hfp(&mut self, now: Instant) {
        if self.hfp_requested || !self.selection.hfp() {
            return;
        }
        let Some(addr) = self.connected else {
            return;
        };
        self.hfp_requested = true;
        println!("asking the headset to open the HFP SLC");
        let result = self
            .gateway()
            .ok_or(bt_classic_hfp::Error::UnexpectedState)
            .and_then(|mut gateway| gateway.connect_hfp(now, addr));
        if let Err(error) = result {
            println!("HFP connect failed: {error:?}");
        }
    }

    fn request_hsp(&mut self, now: Instant) {
        if self.hsp_requested || !self.selection.hsp() {
            return;
        }
        let Some(addr) = self.connected else {
            return;
        };
        self.hsp_requested = true;
        println!("asking the headset to open the HSP SLC");
        let result = self
            .gateway()
            .ok_or(bt_classic_hsp::Error::UnexpectedState)
            .and_then(|mut gateway| gateway.connect_hsp(now, addr));
        if let Err(error) = result {
            println!("HSP connect failed: {error:?}");
        }
    }

    /// Pauses the A2DP stream when call audio takes over, the way a phone
    /// suspends media for a call.
    fn suspend_a2dp(&mut self, now: Instant) {
        if self.media_paused {
            return;
        }
        let Some(source) = self.stack.a2dp_source() else {
            return;
        };
        if source.state() != SourceState::Streaming {
            return;
        }
        match source.suspend(now) {
            Ok(()) => {
                self.media_paused = true;
                println!("suspending A2DP for the HFP/HSP call");
            }
            // Another AVDTP transaction is in flight; a later call retries.
            Err(bt_classic_a2dp::Error::WouldBlock) => {}
            Err(error) => println!("A2DP suspend failed: {error:?}"),
        }
    }

    /// Returns whether `profile` has a call that needs an audio link.
    fn call_active(&self, profile: AudioProfile) -> bool {
        match profile {
            AudioProfile::Hfp => matches!(
                self.hfp_call_state,
                CallState::Active | CallState::ActiveAndHeld
            ),
            AudioProfile::Hsp => self.hsp_call_active,
        }
    }

    /// Returns whether either profile has a call in progress.
    fn any_call_active(&self) -> bool {
        self.call_active(AudioProfile::Hfp) || self.call_active(AudioProfile::Hsp)
    }

    /// Pauses media and forgets any audio retry when a call starts.
    ///
    /// A2DP and SCO/eSCO share the ACL link, and some peers refuse or time out
    /// the synchronous link while a stream is still active. Suspend as soon as
    /// the call starts ringing or is answered rather than waiting for
    /// `AudioConnected`, which may never arrive if the stream starves the SCO
    /// setup.
    fn start_call(&mut self, now: Instant, profile: AudioProfile) {
        if profile == AudioProfile::Hsp {
            self.hsp_call_active = true;
        }
        self.suspend_a2dp(now);
        // Start the call tone from a clean phase so the pitch change from the
        // A2DP stream is audible immediately.
        self.ag_phase = 0.0;
        self.audio_retry = None;
        self.audio_retries = 0;
    }

    /// Clears the call bookkeeping for `profile`.
    fn end_call(&mut self, profile: AudioProfile) {
        if profile == AudioProfile::Hsp {
            self.hsp_call_active = false;
        }
        self.ring_at = None;
        self.audio_retry = None;
    }

    /// Retries an SCO/eSCO link that the controller failed to establish.
    ///
    /// A failed setup is often transient, so retry a bounded number of times
    /// while the call is active before giving up.
    fn schedule_audio_retry(&mut self, now: Instant, profile: AudioProfile) {
        if !self.call_active(profile) {
            return;
        }
        if self.audio_retries >= AUDIO_RETRIES {
            println!("{} audio link retries exhausted", profile_name(profile));
            return;
        }
        self.audio_retries += 1;
        self.audio_retry = Some(AudioRetry {
            at: now.wrapping_add(AUDIO_RETRY_DELAY),
            profile,
        });
        println!(
            "retrying the {} audio link in {} ms ({}/{})",
            profile_name(profile),
            AUDIO_RETRY_DELAY.as_millis(),
            self.audio_retries,
            AUDIO_RETRIES
        );
    }

    /// Starts (or restarts) the audio link for `profile`.
    fn start_audio(&mut self, now: Instant, profile: AudioProfile) -> Result<(), AudioError> {
        let Some(mut gateway) = self.gateway() else {
            return Err(AudioError::Hfp(bt_classic_hfp::Error::UnexpectedState));
        };
        match profile {
            AudioProfile::Hfp => gateway.hfp().start_audio(now).map_err(AudioError::Hfp),
            // The HSP Audio Gateway has no separate "start audio" entry point:
            // answering the call is what opens the SCO link.
            AudioProfile::Hsp => gateway.hsp().answer(now).map_err(AudioError::Hsp),
        }
    }

    /// Schedules the simulated incoming call.
    ///
    /// `restart` re-anchors the deadline, which the A2DP `Streaming` event
    /// does so the sink always gets the full media preview even when the
    /// service-level connection came up first. Without a restart the deadline
    /// is only set when none is pending, which is the HFP-only fallback.
    fn schedule_call(&mut self, now: Instant, restart: bool) {
        if self.call_sent || self.call_pending {
            return;
        }
        if restart || self.call_at.is_none() {
            self.call_at = Some(now.wrapping_add(A2DP_PLAY_TIME));
        }
    }

    /// Rings the headset once the simulated call is due and the SLC is up.
    ///
    /// A call that comes due before the SLC waits for it instead of ringing
    /// into a connection that cannot carry AT commands.
    fn service_call(&mut self, now: Instant) {
        let Some(at) = self.call_at else {
            return;
        };
        if !Instant::reached(now, at) {
            return;
        }
        self.call_at = None;
        let Some(profile) = self.slc_profile else {
            self.call_pending = true;
            return;
        };
        self.ring_incoming(now, profile);
    }

    /// Rings the headset for the simulated incoming call.
    ///
    /// Media is suspended before `RING`, not when the audio link comes up: a
    /// live A2DP stream can make the later SCO/eSCO setup fail.
    fn ring_incoming(&mut self, now: Instant, profile: AudioProfile) {
        if self.call_sent {
            return;
        }
        self.call_sent = true;
        self.call_pending = false;
        println!(
            "incoming call: suspending A2DP and ringing the headset ({})",
            profile_name(profile)
        );
        self.start_call(now, profile);
        let Some(mut gateway) = self.gateway() else {
            return;
        };
        let result = match profile {
            AudioProfile::Hfp => gateway
                .hfp()
                .incoming_call(now, None)
                .map_err(AudioError::Hfp),
            AudioProfile::Hsp => gateway.hsp().ring(now).map_err(AudioError::Hsp),
        };
        if let Err(error) = result {
            println!("{} ring failed: {error:?}", profile_name(profile));
        }
        self.ring_at = Some(now.wrapping_add(RING_INTERVAL));
    }

    /// Repeats `RING` while the call is still incoming.
    ///
    /// Phones keep ringing until the call is answered or rejected; a single
    /// `RING` is not enough for headsets that generate their own tone.
    fn service_ring(&mut self, now: Instant) {
        let Some(at) = self.ring_at else {
            return;
        };
        if !Instant::reached(now, at) {
            return;
        }
        let Some(profile) = self.slc_profile else {
            self.ring_at = None;
            return;
        };
        let still_ringing = match profile {
            AudioProfile::Hfp => self.hfp_call_state == CallState::Incoming,
            AudioProfile::Hsp => {
                self.hsp_call_active && !self.stack.hsp().is_some_and(|hsp| hsp.is_audio_active())
            }
        };
        if !self.call_sent || !still_ringing {
            self.ring_at = None;
            return;
        }
        let Some(mut gateway) = self.gateway() else {
            self.ring_at = None;
            return;
        };
        let result = match profile {
            AudioProfile::Hfp => gateway.hfp().ring(now).map_err(AudioError::Hfp),
            AudioProfile::Hsp => gateway.hsp().ring(now).map_err(AudioError::Hsp),
        };
        if let Err(error) = result {
            println!("{} ring failed: {error:?}", profile_name(profile));
        }
        self.ring_at = Some(now.wrapping_add(RING_INTERVAL));
    }

    /// Handles a service-level connection shared by HFP and HSP.
    fn on_service_level(&mut self, now: Instant, profile: AudioProfile, handle: ConnHandle) {
        println!("{} SLC established on {handle:?}", profile_name(profile));
        self.slc_profile = Some(profile);
        if self.call_pending {
            // The call came due before the SLC was up; ring now.
            self.ring_incoming(now, profile);
        } else {
            // If A2DP has not started streaming yet, measure the media preview
            // from the SLC so an HFP-only headset still receives a call.
            self.schedule_call(now, false);
        }
    }

    /// Handles an established audio link shared by HFP and HSP.
    fn on_audio_connected(
        &mut self,
        now: Instant,
        profile: AudioProfile,
        codec: Option<AudioCodec>,
    ) {
        self.ag_audio = Some(profile);
        self.ag_codec = codec;
        self.ring_at = None;
        self.audio_retry = None;
        self.audio_retries = 0;
        if profile == AudioProfile::Hsp {
            self.hsp_call_active = true;
        }
        match codec {
            Some(codec) => println!("{} audio connected ({codec:?})", profile_name(profile)),
            None => println!("{} audio connected", profile_name(profile)),
        }
        self.suspend_a2dp(now);
    }

    /// Handles a dropped audio link shared by HFP and HSP.
    fn on_audio_disconnected(&mut self, profile: AudioProfile) {
        if self.ag_audio == Some(profile) {
            self.ag_audio = None;
            self.ag_codec = None;
        }
        self.audio_retry = None;
        println!("{} audio disconnected", profile_name(profile));
    }

    /// Handles a profile error shared by HFP and HSP.
    fn on_audio_error(&mut self, now: Instant, profile: AudioProfile, error: AudioError) {
        println!("{} error: {error:?}", profile_name(profile));
        // A failed SCO/eSCO setup is often transient, so retry while a call is
        // active instead of leaving the call without audio.
        if error.status() == Some(Status::CONNECTION_FAILED_TO_BE_ESTABLISHED) {
            self.schedule_audio_retry(now, profile);
        }
    }

    fn on_volume(&self, profile: AudioProfile, speaker: u8, microphone: u8) {
        println!(
            "{} volume speaker={speaker} microphone={microphone}",
            profile_name(profile)
        );
    }

    fn on_pcm_underrun(&self, profile: AudioProfile, frames: usize) {
        println!("{} PCM underrun: {frames}", profile_name(profile));
    }

    fn on_pcm_overrun(&self, profile: AudioProfile, frames: usize) {
        println!("{} PCM overrun: {frames}", profile_name(profile));
    }

    fn handle_gateway_event(&mut self, now: Instant, event: GatewayEvent) {
        match event {
            GatewayEvent::Hfp(event) => self.handle_hfp_event(now, event),
            GatewayEvent::Hsp(event) => self.handle_hsp_event(now, event),
        }
    }

    fn handle_hfp_event(&mut self, now: Instant, event: HfpEvent) {
        match event {
            HfpEvent::ServiceLevelConnection { handle } => {
                self.on_service_level(now, AudioProfile::Hfp, handle);
            }
            HfpEvent::AudioConnected { codec, .. } => {
                self.on_audio_connected(now, AudioProfile::Hfp, Some(codec));
            }
            HfpEvent::AudioDisconnected { .. } => {
                self.on_audio_disconnected(AudioProfile::Hfp);
            }
            HfpEvent::CallState { state, .. } => {
                println!("HFP call state {state:?}");
                self.hfp_call_state = state;
                if state == CallState::Idle {
                    self.ring_at = None;
                    self.audio_retry = None;
                    self.audio_retries = 0;
                } else {
                    if state != CallState::Incoming {
                        // Answered (or otherwise moved on): stop the ring cadence.
                        self.ring_at = None;
                    }
                    self.suspend_a2dp(now);
                }
            }
            HfpEvent::Volume {
                speaker,
                microphone,
                ..
            } => self.on_volume(AudioProfile::Hfp, speaker, microphone),
            HfpEvent::Clip { number, .. } => println!("HFP clip {number:?}"),
            HfpEvent::Dial { number, .. } => {
                println!("headset dialled {number:?}");
                // The example has no network, so answer immediately.
                self.start_call(now, AudioProfile::Hfp);
                if let Some(mut gateway) = self.gateway()
                    && let Err(error) = gateway.hfp().set_call_state(now, CallState::Active)
                {
                    println!("HFP call state failed: {error:?}");
                }
            }
            HfpEvent::Redial { .. } => {
                println!("headset redialled");
                self.start_call(now, AudioProfile::Hfp);
                if let Some(mut gateway) = self.gateway()
                    && let Err(error) = gateway.hfp().set_call_state(now, CallState::Active)
                {
                    println!("HFP call state failed: {error:?}");
                }
            }
            HfpEvent::PcmUnderrun { frames, .. } => {
                self.on_pcm_underrun(AudioProfile::Hfp, frames);
            }
            HfpEvent::PcmOverrun { frames, .. } => {
                self.on_pcm_overrun(AudioProfile::Hfp, frames);
            }
            HfpEvent::Error(error) => {
                self.on_audio_error(now, AudioProfile::Hfp, AudioError::Hfp(error));
                // A headset with no Hands-Free record may still offer HSP.
                if self
                    .gateway()
                    .is_none_or(|mut gateway| gateway.active_profile().is_none())
                {
                    self.request_hsp(now);
                }
            }
            _ => {}
        }
    }

    fn handle_hsp_event(&mut self, now: Instant, event: HspEvent) {
        match event {
            HspEvent::ServiceLevelConnection { handle } => {
                self.on_service_level(now, AudioProfile::Hsp, handle);
            }
            HspEvent::ButtonPressed { duration, .. } => {
                println!("headset button pressed ({duration} ms)");
                let active = self
                    .gateway()
                    .is_some_and(|mut gateway| gateway.hsp().is_audio_active());
                let result = if active {
                    self.end_call(AudioProfile::Hsp);
                    self.gateway()
                        .map(|mut gateway| gateway.hsp().hang_up(now))
                        .unwrap_or(Ok(()))
                } else {
                    self.start_call(now, AudioProfile::Hsp);
                    self.gateway()
                        .map(|mut gateway| gateway.hsp().answer(now))
                        .unwrap_or(Ok(()))
                };
                if let Err(error) = result {
                    println!("HSP call control failed: {error:?}");
                }
            }
            HspEvent::AudioConnected { .. } => {
                self.on_audio_connected(now, AudioProfile::Hsp, None);
            }
            HspEvent::AudioDisconnected { .. } => {
                self.on_audio_disconnected(AudioProfile::Hsp);
            }
            HspEvent::Volume {
                speaker,
                microphone,
                ..
            } => self.on_volume(AudioProfile::Hsp, speaker, microphone),
            HspEvent::PcmUnderrun { frames, .. } => {
                self.on_pcm_underrun(AudioProfile::Hsp, frames);
            }
            HspEvent::PcmOverrun { frames, .. } => {
                self.on_pcm_overrun(AudioProfile::Hsp, frames);
            }
            HspEvent::Error(error) => {
                self.on_audio_error(now, AudioProfile::Hsp, AudioError::Hsp(error))
            }
            _ => {}
        }
    }

    fn service_a2dp(&mut self, now: Instant, stack: &mut DefaultHost) {
        // A2DP starts as soon as the link is secure, in every selection: the
        // headset probes the advertised A2DP source and hangs up when it finds
        // no usable stream. The AVRCP target does not gate the stream.
        if self.security.is_ready()
            && let Some(addr) = self.connected
        {
            self.start_a2dp(now, addr);
        }

        while let Some(event) = self
            .stack
            .a2dp_source()
            .and_then(|source| source.poll_event())
        {
            match event {
                A2dpEvent::Configured { codec, .. } => {
                    self.channels = codec.channels().max(1);
                    self.sample_rate = codec.sample_rate();
                    println!(
                        "A2DP configured: {} Hz, {} channel(s)",
                        self.sample_rate, self.channels
                    );
                }
                A2dpEvent::Streaming { handle } => {
                    self.streaming = true;
                    self.media_paused = false;
                    println!("A2DP streaming on {handle:?}");
                    // Play the tone for the full preview window before the
                    // simulated call rings. Re-anchor here so the sink always
                    // hears the whole preview even when the SLC came up first.
                    self.schedule_call(now, true);
                    // A call may already be ringing when the stream starts: keep
                    // media off the link so the later SCO/eSCO setup is not
                    // starved by it.
                    if self.call_sent || self.any_call_active() {
                        self.suspend_a2dp(now);
                    }
                    self.request_slc(now);
                }
                A2dpEvent::Suspended { .. } => {
                    self.streaming = false;
                    self.media_paused = true;
                    println!("A2DP suspended");
                }
                A2dpEvent::PcmUnderrun { frames, .. } => println!("A2DP PCM underrun: {frames}"),
                A2dpEvent::PcmOverrun { frames, .. } => println!("A2DP PCM overrun: {frames}"),
                A2dpEvent::Disconnected { .. } => self.streaming = false,
                A2dpEvent::SecurityRequired { .. } => println!("A2DP requires a secure link"),
                A2dpEvent::Error(error) => println!("A2DP error: {error:?}"),
                _ => {}
            }
        }

        while let Some(media) = self
            .stack
            .a2dp_source()
            .and_then(|source| source.poll_media())
        {
            if let Err(error) = media.apply_for(A2DP_OWNER, stack) {
                // A busy channel means the packet is lost; this is acceptable
                // for a generated test tone.
                if error != Error::WouldBlock {
                    println!("A2DP media send failed: {error:?}");
                }
            }
        }

        let streaming = self
            .stack
            .a2dp_source()
            .is_some_and(|source| source.state() == SourceState::Streaming);
        let buffered = self
            .stack
            .a2dp_source()
            .is_some_and(|source| source.buffered_frames() < 20);
        if streaming && buffered {
            self.fill_pcm();
        }
    }

    /// Drains the AVRCP target: a headset or speaker acts as the controller and
    /// sends its media commands to us.
    fn service_avrcp(&mut self, now: Instant, stack: &mut DefaultHost) {
        let _ = (now, stack);
        while let Some(event) = self
            .stack
            .avrcp_target()
            .and_then(|target| target.poll_event())
        {
            match event {
                AvrcpEvent::Connected { handle, role } => {
                    println!("AVRCP connected on {handle:?} ({role:?})");
                }
                AvrcpEvent::Passthrough {
                    operation, pressed, ..
                } => println!("AVRCP passthrough {operation:?} (pressed={pressed})"),
                AvrcpEvent::Notification { event, .. } => {
                    println!("AVRCP notification {event:?}");
                }
                AvrcpEvent::Volume { absolute, .. } => println!("AVRCP volume {absolute}"),
                AvrcpEvent::Disconnected { handle, reason } => {
                    println!("AVRCP disconnected on {handle:?}: {reason:?}");
                }
                AvrcpEvent::SecurityRequired { requirements, .. } => {
                    println!("AVRCP requires a secure link: {requirements:?}");
                }
                AvrcpEvent::Error(error) => println!("AVRCP error: {error:?}"),
                _ => {}
            }
        }
    }

    fn service_gateway(&mut self, now: Instant) {
        while let Some(event) = self.gateway().and_then(|mut gateway| gateway.poll_event()) {
            self.handle_gateway_event(now, event);
        }

        if let Some(profile) = self.ag_audio {
            self.fill_ag_pcm();
            let mut gateway = Gateway(&mut self.stack);
            if profile == AudioProfile::Hfp && matches!(self.ag_codec, Some(AudioCodec::Msbc)) {
                let _ = gateway.hfp().read_pcm_i16(&mut self.ag_received_i16);
            } else {
                match profile {
                    AudioProfile::Hfp => {
                        let _ = gateway.hfp().read_pcm(&mut self.ag_received);
                    }
                    AudioProfile::Hsp => {
                        let _ = gateway.hsp().read_pcm(&mut self.ag_received);
                    }
                }
            }
        }
    }
}

impl Application for AudioSourceApp {
    type Host = DefaultHost;

    fn handle_event(&mut self, now: Instant, routed: RoutedEvent<'_>) {
        let RoutedEvent { event, owner } = routed;
        if self.log_events {
            println!("event: {event:?}");
        }
        match &event {
            Event::Ready { bd_addr, .. } => {
                println!("local address {bd_addr}");
                self.ready = true;
                if !self.pages_peer() {
                    println!(
                        "Audio Gateway ready; waiting for the headset to connect \
                         (power-cycle it or press its call button if it does not)"
                    );
                }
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
                self.hfp_requested = false;
                self.hsp_requested = false;
                self.reconnect_at = None;
                self.ag_audio = None;
                self.ag_codec = None;
                self.hfp_call_state = CallState::Idle;
                self.hsp_call_active = false;
                self.slc_profile = None;
                self.call_at = None;
                self.call_pending = false;
                self.call_sent = false;
                self.ring_at = None;
                self.audio_retry = None;
                self.audio_retries = 0;
                self.media_paused = false;
                self.reconnect = true;
            }
            Event::Disconnected {
                handle,
                addr,
                reason,
            } => {
                println!("disconnected from {addr} on {handle:?}: {reason:?}");
                self.connected = None;
                self.streaming = false;
                self.acl_requested = false;
                self.reset();
                // Let a paired device reconnect to us instead of immediately
                // paging it into a link it may not use.
                self.reconnect_at = Some(now.wrapping_add(RECONNECT_DELAY));
            }
            Event::ConnectionFailed { addr, status } => {
                println!("connection to {addr} failed: {status:?}");
                self.acl_requested = false;
                self.reset();
                self.reconnect_at = Some(now.wrapping_add(RECONNECT_DELAY));
            }
            _ => {}
        }

        self.security.handle_event(&event);
        // The link key is secret material and stays redacted in `Debug`/defmt.
        // Print it explicitly here so a rerun can pass it back with
        // `--link-key` instead of pairing again.
        if let Event::LinkKeyNotification { addr, key, .. } = &event {
            let hex = common::format_link_key(key);
            println!("link key for {addr}: {hex}");
            println!("rerun with `--link-key {hex}` to skip pairing with this device");
        }

        if let Event::SdpError { error, .. } = &event {
            println!("sdp error: {error:?}");
            // The raw response is still retained; dump it from `service`.
            self.sdp_dump = true;
        }
        if self.log_events {
            match &event {
                Event::SdpServiceRecord {
                    record_handle,
                    attributes,
                    ..
                } => print_sdp_record(*record_handle, *attributes),
                Event::SdpMore { .. } => println!("sdp more"),
                Event::SdpComplete { total_records, .. } => {
                    println!("sdp complete: {total_records} record(s)");
                }
                _ => {}
            }
        }

        // The composed stack delivers the core event to the owning facade and
        // drains the shared RFCOMM session.
        if let Err(error) = self.stack.handle_event(now, RoutedEvent::new(event, owner)) {
            println!("stack event error: {error:?}");
        }
    }

    fn handle_core_error(&mut self, error: Error) {
        println!("controller packet rejected: {error:?}");
    }

    fn next_deadline(&self) -> Option<Instant> {
        let deadline = self.stack.next_deadline();
        let deadline = earlier_deadline(deadline, self.reconnect_at);
        let deadline = earlier_deadline(deadline, self.call_at);
        let deadline = earlier_deadline(deadline, self.ring_at);
        let retry = self.audio_retry.map(|retry| retry.at);
        earlier_deadline(deadline, retry)
    }

    fn handle_timeout(&mut self, now: Instant) {
        if let Err(error) = self.stack.handle_timeout(now) {
            println!("stack timeout error: {error:?}");
        }
        self.service_call(now);
        self.service_ring(now);
        if self
            .reconnect_at
            .is_some_and(|deadline| Instant::reached(now, deadline))
        {
            self.reconnect_at = None;
        }
        if let Some(retry) = self.audio_retry
            && Instant::reached(now, retry.at)
        {
            self.audio_retry = None;
            if self.call_active(retry.profile) {
                println!("retrying {} audio setup", profile_name(retry.profile));
                if let Err(error) = self.start_audio(now, retry.profile) {
                    println!(
                        "{} audio retry failed: {error:?}",
                        profile_name(retry.profile)
                    );
                }
            }
        }
    }

    fn finished(&self) -> bool {
        self.failed || self.security.failed() || !self.reconnect
    }

    fn service(&mut self, now: Instant, stack: &mut DefaultHost) -> Result<(), Error> {
        if self.ready && !self.psms_registered {
            self.psms_registered = true;
            // One call registers the A2DP and AVCTP PSMs plus the RFCOMM PSM
            // when an Audio Gateway is configured, and assigns every owner.
            if let Err(error) = self.stack.register(stack) {
                println!("profile PSM registration failed: {error:?}");
            }
        }
        // Listen from the first service pass: a headset opens the RFCOMM
        // channel as soon as it sees the ACL link, which can be before the link
        // security procedure finishes.
        if self.ready && !self.listening {
            self.listening = true;
            let result = self.stack.listen(now);
            if let Err(error) = result {
                println!("profile listen failed: {error:?}");
            }
        }

        // Dump a response that failed to parse while it is still retained.
        if self.sdp_dump {
            self.sdp_dump = false;
            if let Some(handle) = self.security.handle()
                && let Some(response) = stack.sdp_last_response(handle)
            {
                println!("sdp response ({} bytes): {response:02x?}", response.len());
            }
        }

        let reconnect_due = self
            .reconnect_at
            .is_none_or(|deadline| Instant::reached(now, deadline));
        if self.ready && self.reconnect && reconnect_due && self.pages_peer() {
            if self.target.is_none() && !self.inquiry_started {
                self.inquiry_started = true;
                if let Err(error) = stack.start_inquiry(now, InquiryParams::default()) {
                    println!("inquiry failed: {error:?}");
                }
            }
            if let Some(target) = self.target {
                self.connect(now, stack, target);
            }
        }

        // Security prompts arrive as core events after `Connected`. Apply the
        // queued replies here, then drive authentication and encryption.
        self.security.service(now, stack);
        while let Some(notice) = self.security.poll_notice() {
            print_security_notice(&notice);
        }

        // Ring once the A2DP preview window has elapsed and the SLC is up.
        self.service_call(now);
        self.service_ring(now);
        self.service_a2dp(now, stack);
        self.service_avrcp(now, stack);
        self.service_gateway(now);
        self.stack.service(now, stack).map_err(|error| {
            println!("service error: {error:?}");
            Error::NoResources
        })?;
        Ok(())
    }
}

fn parse_supervision_timeout(text: &str) -> Option<Option<u16>> {
    let seconds: u32 = text.parse().ok()?;
    if seconds == 0 {
        return Some(None);
    }
    let units = seconds.saturating_mul(1_600);
    if units > u32::from(u16::MAX) {
        return None;
    }
    Some(Some(units as u16))
}

fn usage() -> ! {
    eprintln!(concat!(
        "usage: audio_source <hci-device> [AA:BB:CC:DD:EE:FF] [options]\n",
        "\n",
        "options:\n",
        "  --profile auto|a2dp|hfp|hsp  serve one profile (default: auto)\n",
        "  --a2dp | --hfp | --hsp       shorthand for --profile\n",
        "  --supervision-timeout <secs> link supervision timeout, 0 disables\n",
        "                               (default: 5.12 s)\n",
        "  --link-key <hex>             128-bit link key from a previous run\n",
        "                               (32 hex digits), skips pairing\n",
        "  --cvsd                        keep HFP/HSP narrowband instead of\n",
        "                               negotiating mSBC wideband speech"
    ));
    std::process::exit(2);
}

fn parse_options() -> Options {
    let mut args = std::env::args().skip(1);
    let Some(dev) = args.next() else { usage() };
    let dev: u16 = dev.parse().unwrap_or_else(|_| usage());

    let mut target = None;
    let mut selection = Selection::Auto;
    let mut supervision_timeout = Some(DEFAULT_SUPERVISION_TIMEOUT);
    let mut link_key = None;
    let mut cvsd = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--profile" => {
                let Some(value) = args.next() else { usage() };
                selection = match value.as_str() {
                    "auto" => Selection::Auto,
                    "a2dp" => Selection::A2dp,
                    "hfp" => Selection::Hfp,
                    "hsp" => Selection::Hsp,
                    _ => usage(),
                };
            }
            "--a2dp" => selection = Selection::A2dp,
            "--hfp" => selection = Selection::Hfp,
            "--hsp" => selection = Selection::Hsp,
            "--supervision-timeout" => {
                let Some(value) = args.next() else { usage() };
                supervision_timeout = parse_supervision_timeout(&value).unwrap_or_else(|| usage());
            }
            "--link-key" => {
                let Some(value) = args.next() else { usage() };
                link_key = Some(common::parse_link_key(&value).unwrap_or_else(|| usage()));
            }
            "--cvsd" => cvsd = true,
            "--help" | "-h" => usage(),
            text => {
                // Reject anything that is neither a known option nor a peer
                // address: a silently ignored typo (for example `--ad2p`) used
                // to leave the run in `auto` and engage HFP unexpectedly.
                if text.starts_with('-') {
                    eprintln!("error: unknown option `{text}`");
                    usage();
                }
                let Some(addr) = common::parse_addr(text) else {
                    eprintln!("error: `{text}` is not a Bluetooth address");
                    usage();
                };
                if target.is_some() {
                    eprintln!("error: unexpected argument `{text}`");
                    usage();
                }
                target = Some(addr);
            }
        }
    }

    if link_key.is_some() && target.is_none() {
        eprintln!("error: --link-key requires a peer address");
        std::process::exit(2);
    }

    Options {
        dev,
        target,
        selection,
        supervision_timeout,
        link_key,
        cvsd,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let options = parse_options();
    common::init_log();

    println!(
        "bt-classic audio source: HCI device {}, {}, {:?}{}",
        options.dev,
        match options.target {
            Some(addr) => format!("target {addr}"),
            None => "inquiry".to_string(),
        },
        options.selection,
        match options.supervision_timeout {
            Some(units) => format!(", supervision {} ms", u32::from(units) * 5 / 8),
            None => ", supervision off".to_string(),
        }
    );
    if options.link_key.is_some() {
        println!("using the stored link key (pairing is skipped)");
    }

    let transport = bt_hci_linux::Transport::new(options.dev)?;
    println!("opened HCI device {}", options.dev);
    let mut config = common::host_config("bt-classic audio source");
    // Route SCO over HCI and enable host-to-controller synchronous flow
    // control, so the controller reports SCO packet completions. Without the
    // completions the host stalls after the controller's initial SCO buffer
    // count. The HFP/HSP path carries SCO, so it needs both here.
    config.sco_over_hci = true;
    config.controller_to_host_flow_control = true;
    config.sdp = SdpConfig {
        services: SDP_SERVICES,
        ..SdpConfig::default()
    };
    config.security.io_capability = IoCapabilities::NoInputNoOutput;
    config.security.auto_reply_io_capability = true;
    config.security.authentication_requirements = AuthenticationRequirements::GENERAL_BONDING;
    // An Audio Gateway is the server side of HFP/HSP: a paired headset opens
    // the ACL link and the RFCOMM SLC itself. Stay connectable and auto-accept,
    // or the headset's connection attempt is dropped and nothing ever happens.
    config.scan_enable = ScanEnable::Page;
    config.auto_accept_connections = true;
    // Accept the inbound link as Central, the role BlueZ asks for. The headset
    // may still switch roles later; the request only decides who owns the
    // piconet when the ACL link comes up.
    config.accept_role = Role::Central;
    config.accept_incoming_sco = true;
    config.class_of_device = AG_CLASS_OF_DEVICE;
    config.link_supervision_timeout = options.supervision_timeout;
    let stack = DefaultHost::new(config);
    if let Some(error) = stack.sdp_config_error() {
        eprintln!("SDP record database is invalid: {error:?}");
    }

    let app = AudioSourceApp::new(
        options.target,
        options.selection,
        options.link_key,
        !options.cvsd,
    );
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
