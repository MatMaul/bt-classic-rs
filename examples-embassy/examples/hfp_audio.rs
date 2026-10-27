//! HFP Audio Gateway session with CVSD audio over a Linux HCI device.
//!
//! ```text
//! cargo run -p examples-embassy --example hfp_audio -- 0 AA:BB:CC:DD:EE:FF
//! ```
//!
//! The example pages the headset once to pair, advertises the Handsfree Audio
//! Gateway record, and waits for the headset to open the RFCOMM service-level
//! connection. The controller stays page-scannable and accepts inbound ACL
//! links, so a paired headset that reconnects on its own is served too: after a
//! link drop the example waits before paging again. If the headset does not
//! connect, power-cycle it or press its call button while the example runs.
//! Once the SLC is up the example rings once: answering the call on the headset
//! (or dialling from it) sets up SCO and exchanges an 8 kHz test tone.

mod common;

use bt_classic_core::{
    AUTH_REQUIREMENT_BONDING, BdAddr, ClassOfDevice, DefaultStack, Duration, Error, Event, Instant,
    IoCapabilities, PendingActions, PsmPolicy, ScanEnable, SecurityManager, ServiceRecord,
};
use bt_classic_embassy::{Application, Runner};
use bt_classic_hfp::{
    CallState, DefaultHfpAudioGateway, HfpConfig, HfpEvent, HfpFacade, HfpInput,
    hfp::sdp::HFP_VERSION_CVSD,
};

use crate::common::{RFCOMM_PSM, print_security_notice, security_manager};

/// The RFCOMM server channel advertised by the Audio Gateway.
const SERVER_CHANNEL: u8 = 3;

/// The local Class of Device: a smartphone, the device an Audio Gateway
/// emulates. Headsets use it to classify their peers and to decide whether to
/// reconnect for phone audio.
const AG_CLASS_OF_DEVICE: ClassOfDevice = ClassOfDevice::new(0x5a020c);

/// How long to stay passive after a link drop. Paired headsets reconnect on
/// their own; paging them immediately can leave them idle on our link instead.
const RECONNECT_DELAY: Duration = Duration::from_secs(10);

/// The Audio Gateway feature mask advertised in SDP.
///
/// Mirrors [`HfpConfig::audio_gateway`] with the default feature set and
/// CVSD-only codecs; `main` checks that the two agree.
const AG_FEATURES: u16 = 0x01eb;

static AG_RECORDS: [ServiceRecord; 1] =
    *bt_classic_hfp::hfp_audio_gateway_record!(SERVER_CHANNEL, AG_FEATURES, HFP_VERSION_CVSD);
static AG_DATABASE: &[ServiceRecord] = &AG_RECORDS;

/// HFP Audio Gateway example application: SLC setup, call control, and CVSD
/// audio with a generated tone.
///
/// The link is authenticated and encrypted after the ACL connection comes up.
/// SSP prompts are answered with a NoInputNoOutput policy (Just Works); legacy
/// pairing uses `BT_HFP_PIN` or `0000`. The headset is paired with this host, so
/// it may also open the ACL link itself instead of being paged.
pub struct HfpAudioGatewayApp {
    hfp: DefaultHfpAudioGateway,
    pending: PendingActions,
    target: BdAddr,
    ready: bool,
    psm_registered: bool,
    listening: bool,
    acl_requested: bool,
    /// Earliest instant at which to page the headset again after a link drop
    /// or a failed page, so the headset gets a chance to connect first.
    reconnect_at: Option<Instant>,
    security: SecurityManager,
    audio: bool,
    phase: f32,
    pcm: [i8; 480],
    received: [i8; 480],
}

impl HfpAudioGatewayApp {
    /// Creates an Audio Gateway that listens for `target`.
    pub fn new(target: BdAddr) -> Self {
        Self {
            hfp: DefaultHfpAudioGateway::new(HfpConfig::audio_gateway(SERVER_CHANNEL))
                .expect("HFP config"),
            pending: PendingActions::default(),
            target,
            ready: false,
            psm_registered: false,
            listening: false,
            acl_requested: false,
            reconnect_at: None,
            security: security_manager("BT_HFP_PIN"),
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
        self.pending
            .retry(stack, now)
            .unwrap_or_else(|error| println!("HFP action retry failed: {error}"));
    }

    /// Returns whether link authentication failed and the example stopped.
    pub fn security_failed(&self) -> bool {
        self.security.failed()
    }
}

impl Application for HfpAudioGatewayApp {
    type Stack = DefaultStack;

    fn handle_event(&mut self, now: Instant, event: Event<'_>) {
        match &event {
            Event::Ready { .. } => self.ready = true,
            Event::Connected { handle, addr, .. } => {
                println!(
                    "connected to {addr}; waiting for the headset to open the \
                     RFCOMM SLC (power-cycle it or press its call button if it \
                     does not)"
                );
                // The headset may be the one that paged us; either way there is
                // no reason to page it again until the link drops.
                self.acl_requested = true;
                self.reconnect_at = None;
                self.security.on_connected(*handle);
            }
            Event::ConnectionFailed { addr, status } => {
                println!("connect to {addr} failed: {status}");
                self.acl_requested = false;
                self.reconnect_at = Some(now.wrapping_add(RECONNECT_DELAY));
            }
            Event::Disconnected { addr, .. } => {
                println!("disconnected from {addr}");
                self.audio = false;
                self.acl_requested = false;
                // Let a paired headset reconnect to us instead of immediately
                // paging it into a link it may not use.
                self.reconnect_at = Some(now.wrapping_add(RECONNECT_DELAY));
                self.security.reset();
            }
            _ => {}
        }

        if let Some(notice) = self.security.handle_event(&event) {
            print_security_notice(&notice);
        }

        if let Some(input) = HfpInput::from_event(&event) {
            if let Err(error) = self.hfp.handle_core_event(now, input) {
                println!("HFP input error: {error:?}");
            }
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        common::earlier_deadline(self.hfp.next_deadline(), self.reconnect_at)
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.hfp.handle_timeout(now);
    }

    fn finished(&self) -> bool {
        self.security.failed()
    }

    fn service(&mut self, now: Instant, stack: &mut DefaultStack) -> Result<(), Error> {
        if self.ready && !self.psm_registered {
            self.psm_registered = true;
            if let Err(error) = stack.register_psm(RFCOMM_PSM, PsmPolicy::manual(672)) {
                println!("HFP RFCOMM PSM registration failed: {error:?}");
            }
        }
        // Listen from the first service pass: the headset opens the RFCOMM
        // channel as soon as it sees the ACL link, which can be before the link
        // security procedure finishes.
        if self.ready && !self.listening {
            self.listening = true;
            if let Err(error) = self.hfp.listen(now) {
                println!("HFP listen failed: {error:?}");
            }
        }
        let reconnect_due = self
            .reconnect_at
            .is_none_or(|deadline| Instant::reached(now, deadline));
        if self.ready && !self.acl_requested && reconnect_due {
            self.acl_requested = true;
            self.reconnect_at = None;
            match stack.connect(now, self.target) {
                // An inbound link or a page already in flight is not a failure.
                Ok(()) | Err(Error::WouldBlock) => {}
                Err(error) => {
                    println!("connect to {} failed: {error:?}", self.target);
                    self.acl_requested = false;
                    self.reconnect_at = Some(now.wrapping_add(RECONNECT_DELAY));
                }
            }
        }
        self.security.service(now, stack);

        while let Some(action) = self.hfp.poll_action() {
            action
                .apply(stack, now, &mut self.pending)
                .unwrap_or_else(|error| println!("HFP action failed: {error}"));
        }
        self.retry_pending(stack, now);

        while let Some(event) = self.hfp.poll_event() {
            match event {
                HfpEvent::ServiceLevelConnection { handle } => {
                    println!("SLC established on {handle:?}; ringing the headset");
                    if let Err(error) = self.hfp.incoming_call(now, None) {
                        println!("HFP ring failed: {error:?}");
                    }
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
                HfpEvent::Clip { number, .. } => println!("clip {number:?}"),
                HfpEvent::Dial { number, .. } => {
                    println!("headset dialled {number:?}");
                    // The example has no network, so answer immediately.
                    if let Err(error) = self.hfp.set_call_state(now, CallState::Active) {
                        println!("HFP call state failed: {error:?}");
                    }
                }
                HfpEvent::Redial { .. } => {
                    println!("headset redialled");
                    if let Err(error) = self.hfp.set_call_state(now, CallState::Active) {
                        println!("HFP call state failed: {error:?}");
                    }
                }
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let Some(dev) = args.next() else {
        eprintln!("usage: hfp_audio <hci-device> AA:BB:CC:DD:EE:FF");
        std::process::exit(2);
    };
    let Some(target) = args.next().and_then(|text| common::parse_addr(&text)) else {
        eprintln!("usage: hfp_audio <hci-device> AA:BB:CC:DD:EE:FF");
        std::process::exit(2);
    };
    let dev: u16 = dev.parse()?;
    common::init_trace();

    // The SDP record must advertise the same feature mask and version the AT
    // engine uses, or the headset sees a gateway that does not match `AT+BRSF`.
    let config_for_records = HfpConfig::audio_gateway(SERVER_CHANNEL);
    debug_assert_eq!(config_for_records.ag_features(), AG_FEATURES);
    debug_assert_eq!(config_for_records.profile_version(), HFP_VERSION_CVSD);

    let transport = bt_hci_linux::Transport::new(dev)?;
    let mut config = common::stack_config("bt-classic hfp ag");
    config.security.io_capability = IoCapabilities::NoInputNoOutput;
    config.security.auto_reply_io_capability = true;
    config.security.authentication_requirements = AUTH_REQUIREMENT_BONDING;
    config.sdp.server = Some(AG_DATABASE);
    // An Audio Gateway is the server side of HFP: a paired headset opens the
    // ACL link and the RFCOMM SLC itself. Stay connectable and auto-accept, or
    // the headset's connection attempt is dropped and nothing ever happens.
    config.scan_enable = ScanEnable::Page;
    config.auto_accept_connections = true;
    config.accept_incoming_sco = true;
    config.class_of_device = AG_CLASS_OF_DEVICE;
    let stack = DefaultStack::new(config);

    let app = HfpAudioGatewayApp::new(target);
    let mut runner = Runner::new(stack, transport, app);
    runner.run().await?;
    if runner.app().security_failed() {
        return Err("link security failed; put the peer in pairing mode and rerun".into());
    }
    Ok(())
}
