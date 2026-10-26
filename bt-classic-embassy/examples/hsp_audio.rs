//! HSP headset session with CVSD audio over a Linux HCI device.
//!
//! ```text
//! cargo run -p bt-classic-embassy --example hsp_audio -- 0 AA:BB:CC:DD:EE:FF
//! ```
//!
//! The example discovers the Audio Gateway's RFCOMM channel through SDP,
//! opens the HSP AT channel, and exchanges an 8 kHz test tone over SCO while
//! answering or rejecting ring events with `AT+CKPD`.

mod common;

use bt_classic_core::{
    AUTH_REQUIREMENT_BONDING, BdAddr, DefaultStack, Event, Instant, IoCapabilities, PsmPolicy,
    SecurityManager,
};
use bt_classic_embassy::{Application, Runner};
use bt_classic_hfp::{DefaultHspHeadset, HspConfig, HspEvent, HspFacade};
use bt_classic_tests::support::{
    hsp as hsp_support,
    pending::{PendingL2cap, PendingSco},
    record::CoreRecord,
};

use crate::common::{RFCOMM_PSM, print_security_notice, security_manager};

/// HSP headset example application.
///
/// The link is authenticated and encrypted before the HSP profile starts. SSP
/// prompts are answered with a NoInputNoOutput policy (Just Works); legacy
/// pairing uses `BT_HSP_PIN` or `0000`.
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
    security: SecurityManager,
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
        self.pending_l2cap
            .retry(stack, now)
            .unwrap_or_else(|error| println!("HSP L2CAP retry failed: {error}"));
        self.pending_sco
            .retry(stack)
            .unwrap_or_else(|error| println!("HSP SCO retry failed: {error}"));
    }

    /// Returns whether link authentication failed and the example stopped.
    pub fn security_failed(&self) -> bool {
        self.security.failed()
    }
}

impl Application for HspHeadsetApp {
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
        self.security.service(now, stack);

        if self.connected && self.security.is_ready() && !self.profile_requested {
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

    let transport = bt_hci_linux::Transport::new(dev)?;
    let mut config = common::stack_config("bt-classic hsp headset");
    config.security.io_capability = IoCapabilities::NoInputNoOutput;
    config.security.auto_reply_io_capability = true;
    config.security.authentication_requirements = AUTH_REQUIREMENT_BONDING;
    let stack = DefaultStack::new(config);

    let app = HspHeadsetApp::new(target);
    let mut runner = Runner::new(stack, transport, app);
    runner.run().await?;
    if runner.app().security_failed() {
        return Err("link security failed; put the peer in pairing mode and rerun".into());
    }
    Ok(())
}
