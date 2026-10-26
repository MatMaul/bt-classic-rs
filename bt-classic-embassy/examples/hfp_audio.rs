//! HFP Hands-Free session with CVSD audio over a Linux HCI device.
//!
//! ```text
//! cargo run -p bt-classic-embassy --example hfp_audio -- 0 AA:BB:CC:DD:EE:FF
//! ```
//!
//! The example discovers the Audio Gateway through SDP, establishes the SLC,
//! and exchanges an 8 kHz test tone over SCO. The SCO packet pacing comes from
//! the HFP facade's own deadline.

mod common;

use bt_classic_core::{
    AUTH_REQUIREMENT_BONDING, BdAddr, DefaultStack, Event, Instant, IoCapabilities, PsmPolicy,
    SecurityManager,
};
use bt_classic_embassy::{Application, Runner};
use bt_classic_hfp::{DefaultHfpHandsFree, HfpConfig, HfpEvent, HfpFacade};
use bt_classic_tests::support::{
    hfp as hfp_support,
    pending::{PendingL2cap, PendingSco},
    record::CoreRecord,
};

use crate::common::{RFCOMM_PSM, print_security_notice, security_manager};

/// HFP Hands-Free example application: SLC setup, call control, and CVSD audio
/// with a generated tone.
///
/// The link is authenticated and encrypted before the HFP profile starts. SSP
/// prompts are answered with a NoInputNoOutput policy (Just Works); legacy
/// pairing uses `BT_HFP_PIN` or `0000`.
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
    security: SecurityManager,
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
        self.pending_l2cap
            .retry(stack, now)
            .unwrap_or_else(|error| println!("HFP L2CAP retry failed: {error}"));
        self.pending_sco
            .retry(stack)
            .unwrap_or_else(|error| println!("HFP SCO retry failed: {error}"));
    }

    /// Returns whether link authentication failed and the example stopped.
    pub fn security_failed(&self) -> bool {
        self.security.failed()
    }
}

impl Application for HfpHandsFreeApp {
    type Stack = DefaultStack;

    fn handle_event(&mut self, now: Instant, event: Event<'_>) {
        match &event {
            Event::Ready { .. } => self.ready = true,
            Event::Connected { handle, addr, .. } => {
                println!("connected to {addr}");
                self.connected = true;
                self.security.on_connected(*handle);
            }
            Event::Disconnected { addr, .. } => {
                println!("disconnected from {addr}");
                self.connected = false;
                self.audio = false;
                self.acl_requested = false;
                self.profile_requested = false;
                self.security.reset();
            }
            _ => {}
        }

        if let Some(notice) = self.security.handle_event(&event) {
            print_security_notice(&notice);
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

    fn finished(&self) -> bool {
        self.security.failed()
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
        self.security.service(now, stack);

        if self.connected && self.security.is_ready() && !self.profile_requested {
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

    let transport = bt_hci_linux::Transport::new(dev)?;
    let mut config = common::stack_config("bt-classic hfp hf");
    config.security.io_capability = IoCapabilities::NoInputNoOutput;
    config.security.auto_reply_io_capability = true;
    config.security.authentication_requirements = AUTH_REQUIREMENT_BONDING;
    let stack = DefaultStack::new(config);

    let app = HfpHandsFreeApp::new(target);
    let mut runner = Runner::new(stack, transport, app);
    runner.run().await?;
    if runner.app().security_failed() {
        return Err("link security failed; put the peer in pairing mode and rerun".into());
    }
    Ok(())
}
