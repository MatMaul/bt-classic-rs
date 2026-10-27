//! HSP Audio Gateway session with CVSD audio over a Linux HCI device.
//!
//! ```text
//! cargo run -p examples-embassy --example hsp_audio -- 0 AA:BB:CC:DD:EE:FF
//! ```
//!
//! The example pages the headset, advertises the Headset Audio Gateway record,
//! and waits for the headset to open the RFCOMM AT channel. If the headset does
//! not connect by itself, press its call button or power-cycle it while the
//! example runs. Once the channel is up the example rings once; pressing the
//! headset button (`AT+CKPD`) answers the call, sets up SCO, and exchanges an
//! 8 kHz test tone. Pressing it again hangs up.

mod common;

use bt_classic_core::{
    AUTH_REQUIREMENT_BONDING, BdAddr, DefaultStack, Error, Event, Instant, IoCapabilities,
    PendingActions, PsmPolicy, SecurityManager, ServiceRecord,
};
use bt_classic_embassy::{Application, Runner};
use bt_classic_hfp::{DefaultHspAudioGateway, HspConfig, HspEvent, HspFacade, HspInput};

use crate::common::{RFCOMM_PSM, print_security_notice, security_manager};

/// The RFCOMM server channel advertised by the Audio Gateway.
const SERVER_CHANNEL: u8 = 3;

static AG_RECORDS: [ServiceRecord; 1] = *bt_classic_hfp::hsp_audio_gateway_record!(SERVER_CHANNEL);
static AG_DATABASE: &[ServiceRecord] = &AG_RECORDS;

/// HSP Audio Gateway example application.
///
/// The link is authenticated and encrypted after the ACL connection comes up.
/// SSP prompts are answered with a NoInputNoOutput policy (Just Works); legacy
/// pairing uses `BT_HSP_PIN` or `0000`. The headset is paired with this host, so
/// it may also open the ACL link itself instead of being paged.
pub struct HspAudioGatewayApp {
    hsp: DefaultHspAudioGateway,
    pending: PendingActions,
    target: BdAddr,
    ready: bool,
    psm_registered: bool,
    listening: bool,
    acl_requested: bool,
    security: SecurityManager,
    audio: bool,
    phase: f32,
    pcm: [i8; 480],
    received: [i8; 480],
}

impl HspAudioGatewayApp {
    /// Creates an Audio Gateway that listens for `target`.
    pub fn new(target: BdAddr) -> Self {
        Self {
            hsp: DefaultHspAudioGateway::new(HspConfig::audio_gateway(SERVER_CHANNEL))
                .expect("HSP config"),
            pending: PendingActions::default(),
            target,
            ready: false,
            psm_registered: false,
            listening: false,
            acl_requested: false,
            security: security_manager("BT_HSP_PIN"),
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
        self.pending
            .retry(stack, now)
            .unwrap_or_else(|error| println!("HSP action retry failed: {error}"));
    }

    /// Returns whether link authentication failed and the example stopped.
    pub fn security_failed(&self) -> bool {
        self.security.failed()
    }
}

impl Application for HspAudioGatewayApp {
    type Stack = DefaultStack;

    fn handle_event(&mut self, now: Instant, event: Event<'_>) {
        match &event {
            Event::Ready { .. } => self.ready = true,
            Event::Connected { handle, addr, .. } => {
                println!("connected to {addr}");
                // The headset may be the one that paged us; either way there is
                // no reason to page it again until the link drops.
                self.acl_requested = true;
                self.security.on_connected(*handle);
            }
            Event::Disconnected { addr, .. } => {
                println!("disconnected from {addr}");
                self.audio = false;
                self.acl_requested = false;
                self.security.reset();
            }
            _ => {}
        }

        if let Some(notice) = self.security.handle_event(&event) {
            print_security_notice(&notice);
        }

        if let Some(input) = HspInput::from_event(&event) {
            if let Err(error) = self.hsp.handle_core_event(now, input) {
                println!("HSP input error: {error:?}");
            }
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.hsp.next_deadline()
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.hsp.handle_timeout(now);
    }

    fn finished(&self) -> bool {
        self.security.failed()
    }

    fn service(&mut self, now: Instant, stack: &mut DefaultStack) -> Result<(), Error> {
        if self.ready && !self.psm_registered {
            self.psm_registered = true;
            if let Err(error) = stack.register_psm(RFCOMM_PSM, PsmPolicy::manual(672)) {
                println!("HSP RFCOMM PSM registration failed: {error:?}");
            }
        }
        // Listen from the first service pass: the headset opens the RFCOMM
        // channel as soon as it sees the ACL link, which can be before the link
        // security procedure finishes.
        if self.ready && !self.listening {
            self.listening = true;
            if let Err(error) = self.hsp.listen(now) {
                println!("HSP listen failed: {error:?}");
            }
        }
        if self.ready && !self.acl_requested {
            self.acl_requested = true;
            match stack.connect(now, self.target) {
                // An inbound link or a page already in flight is not a failure.
                Ok(()) | Err(Error::WouldBlock) => {}
                Err(error) => {
                    println!("connect to {} failed: {error:?}", self.target);
                    self.acl_requested = false;
                }
            }
        }
        self.security.service(now, stack);

        while let Some(action) = self.hsp.poll_action() {
            action
                .apply(stack, now, &mut self.pending)
                .unwrap_or_else(|error| println!("HSP action failed: {error}"));
        }
        self.retry_pending(stack, now);

        while let Some(event) = self.hsp.poll_event() {
            match event {
                HspEvent::ServiceLevelConnection { handle } => {
                    println!("SLC established on {handle:?}; ringing the headset");
                    if let Err(error) = self.hsp.ring(now) {
                        println!("HSP ring failed: {error:?}");
                    }
                }
                HspEvent::ButtonPressed { duration, .. } => {
                    println!("headset button pressed ({duration} ms)");
                    let result = if self.audio {
                        self.hsp.hang_up(now)
                    } else {
                        self.hsp.answer(now)
                    };
                    if let Err(error) = result {
                        println!("HSP call control failed: {error:?}");
                    }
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let Some(dev) = args.next() else {
        eprintln!("usage: hsp_audio <hci-device> AA:BB:CC:DD:EE:FF");
        std::process::exit(2);
    };
    let Some(target) = args.next().and_then(|text| common::parse_addr(&text)) else {
        eprintln!("usage: hsp_audio <hci-device> AA:BB:CC:DD:EE:FF");
        std::process::exit(2);
    };
    let dev: u16 = dev.parse()?;
    common::init_trace();

    let transport = bt_hci_linux::Transport::new(dev)?;
    let mut config = common::stack_config("bt-classic hsp ag");
    config.security.io_capability = IoCapabilities::NoInputNoOutput;
    config.security.auto_reply_io_capability = true;
    config.security.authentication_requirements = AUTH_REQUIREMENT_BONDING;
    config.sdp.server = Some(AG_DATABASE);
    let stack = DefaultStack::new(config);

    let app = HspAudioGatewayApp::new(target);
    let mut runner = Runner::new(stack, transport, app);
    runner.run().await?;
    if runner.app().security_failed() {
        return Err("link security failed; put the peer in pairing mode and rerun".into());
    }
    Ok(())
}
