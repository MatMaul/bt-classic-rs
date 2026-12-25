//! A composed A2DP source, AVRCP target, HFP/HSP Audio Gateway, and SPP serial
//! port driven through `bt_classic::stack::ComposedStack`.
//!
//! ```text
//! cargo run -p examples-embassy-linux --example composed_source -- 0 AA:BB:CC:DD:EE:FF
//! ```
//!
//! This is the `ComposedStack` counterpart of `audio_source`: it advertises the
//! same services, but the composed stack owns one RFCOMM multiplexer, registers
//! every profile's PSMs, assigns owners, routes core events, applies queued
//! actions,
//! and aggregates deadlines. The application only drives the profile-specific
//! controls through the typed accessors.
//!
//! The tone generator and the call flow are deliberately smaller than
//! `audio_source`; the point is the integration surface, not audio fidelity.

mod common;

use bt_classic::stack::{ComposedStack, Config, HfpRoleConfig, HspRoleConfig, Media};
use bt_classic_core::{
    Event, RoutedEvent, ScanEnable, SdpConfig, SecurityManager, Service, ServiceRecord, ServiceSet,
    StoredLinkKey, pcm::PcmBuffers, pcm::PcmRing, sdp_services,
};
use bt_classic_embassy::{Application, Runner};
use bt_classic_hfp::{DEFAULT_PCM_SAMPLES, HfpConfig};
use bt_classic_hsp::HspConfig;
use bt_core::{
    AuthenticationRequirements, BdAddr, ClassOfDevice, Error, Instant, IoCapabilities, LinkKey,
    Role,
};
use static_cell::StaticCell;

use crate::common::{earlier_deadline, print_security_notice, security_manager};

const HFP_CHANNEL: u8 = 3;
const HSP_CHANNEL: u8 = 4;
const SPP_CHANNEL: u8 = 5;

const AG_FEATURES: u16 = 0x0be3;
const AG_VERSION: u16 = 0x0106;
const AG_CLASS_OF_DEVICE: ClassOfDevice = ClassOfDevice::new(0x5a020c);
const RECONNECT_DELAY: bt_core::Duration = bt_core::Duration::from_secs(10);
const TONE_HZ: f32 = 440.0;

static AVRCP_TARGET_RECORD: ServiceRecord = bt_classic_avrcp::avrcp_target_record!(
    bt_classic_avrcp::sdp::target_features::DEFAULT,
    bt_classic_avrcp::sdp::AVRCP_PROFILE_VERSION
);
static HFP_RECORD: ServiceRecord =
    bt_classic_hfp::hfp_audio_gateway_record!(HFP_CHANNEL, AG_FEATURES, AG_VERSION);
static HSP_RECORD: ServiceRecord = bt_classic_hsp::hsp_audio_gateway_record!(HSP_CHANNEL);
static SPP_RECORD: ServiceRecord = bt_classic_spp::spp_record!(SPP_CHANNEL);

static AVRCP_TARGET_SERVICE: Service = Service::new(&AVRCP_TARGET_RECORD);
static HFP_SERVICE: Service = Service::new(&HFP_RECORD);
static HSP_SERVICE: Service = Service::new(&HSP_RECORD);
static SPP_SERVICE: Service = Service::new(&SPP_RECORD);

static SDP_SERVICES: ServiceSet = sdp_services![
    bt_classic_a2dp::AUDIO_SOURCE_SERVICE,
    AVRCP_TARGET_SERVICE,
    HFP_SERVICE,
    HSP_SERVICE,
    SPP_SERVICE,
];

static A2DP_PCM: StaticCell<[i16; bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES]> =
    StaticCell::new();
static HFP_TX: StaticCell<[i16; DEFAULT_PCM_SAMPLES]> = StaticCell::new();
static HFP_RX: StaticCell<[i16; DEFAULT_PCM_SAMPLES]> = StaticCell::new();
static HSP_TX: StaticCell<[u8; DEFAULT_PCM_SAMPLES]> = StaticCell::new();
static HSP_RX: StaticCell<[u8; DEFAULT_PCM_SAMPLES]> = StaticCell::new();

struct ComposedApp {
    stack: ComposedStack<'static>,
    security: SecurityManager,
    target: Option<BdAddr>,
    ready: bool,
    started: bool,
    acl_requested: bool,
    a2dp_requested: bool,
    connected: Option<BdAddr>,
    reconnect_at: Option<Instant>,
    streaming: bool,
    phase: f32,
    pcm: [i16; 1024],
}

impl ComposedApp {
    fn new(target: Option<BdAddr>, link_key: Option<LinkKey>) -> Self {
        let mut security = security_manager("BT_AUDIO_PIN");
        if let (Some(addr), Some(key)) = (target, link_key) {
            let _ = security.store_link_key(StoredLinkKey::new(addr, key));
        }

        let mut config = Config::default();
        config.services = SDP_SERVICES;
        config.hfp = Some(HfpRoleConfig::AudioGateway(HfpConfig::audio_gateway(
            bt_classic_hfp::ServerChannel::new(HFP_CHANNEL).unwrap(),
        )));
        config.hsp = Some(HspRoleConfig::AudioGateway(HspConfig::audio_gateway(
            bt_classic_hsp::ServerChannel::new(HSP_CHANNEL).unwrap(),
        )));
        config.spp = Some(bt_classic_spp::SppConfig::server(
            bt_classic_spp::ServerChannel::new(SPP_CHANNEL).unwrap(),
        ));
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
            security,
            target,
            ready: false,
            started: false,
            acl_requested: false,
            a2dp_requested: false,
            connected: None,
            reconnect_at: None,
            streaming: false,
            phase: 0.0,
            pcm: [0; 1024],
        }
    }

    fn fill_pcm(&mut self) {
        let rate = 44_100.0f32;
        for sample in self.pcm.iter_mut() {
            self.phase = (self.phase + TONE_HZ / rate) % 1.0;
            let value = (self.phase * core::f32::consts::TAU).sin();
            *sample = (value * 8000.0) as i16;
        }
        if let Some(source) = self.stack.a2dp_source() {
            let _ = source.write_pcm(&self.pcm);
        }
    }
}

impl Application for ComposedApp {
    type Host = bt_classic_core::DefaultHost;

    fn handle_event(&mut self, now: Instant, routed: RoutedEvent<'_>) {
        let RoutedEvent { event, owner } = routed;
        if let Event::Ready { bd_addr, .. } = &event {
            println!("local address {bd_addr}");
            self.ready = true;
        }
        if let Event::Connected { handle, addr, .. } = &event {
            println!("connected to {addr}");
            self.connected = Some(*addr);
            self.security.on_connected(*handle);
            self.reconnect_at = None;
            self.acl_requested = false;
            if self.target == Some(*addr) && !self.a2dp_requested {
                self.a2dp_requested = true;
                if let Some(source) = self.stack.a2dp_source()
                    && let Err(error) = source.connect(now, *addr)
                {
                    println!("A2DP connect failed: {error:?}");
                    self.a2dp_requested = false;
                }
            }
        }
        if let Event::Disconnected { addr, reason, .. } = &event {
            println!("disconnected from {addr}: {reason:?}");
            self.connected = None;
            self.streaming = false;
            self.acl_requested = false;
            self.a2dp_requested = false;
            self.reconnect_at = Some(now.wrapping_add(RECONNECT_DELAY));
        }
        self.security.handle_event(&event);

        // The composed stack routes this event to the owning facade and drains
        // the shared RFCOMM session.
        if let Err(error) = self.stack.handle_event(now, RoutedEvent::new(event, owner)) {
            println!("stack event error: {error:?}");
        }

        while let Some(event) = self
            .stack
            .a2dp_source()
            .and_then(|source| source.poll_event())
        {
            println!("a2dp: {event:?}");
            match event {
                bt_classic_a2dp::A2dpEvent::Streaming { .. } => self.streaming = true,
                bt_classic_a2dp::A2dpEvent::Suspended { .. }
                | bt_classic_a2dp::A2dpEvent::Disconnected { .. } => self.streaming = false,
                _ => {}
            }
        }
        while let Some(event) = self
            .stack
            .avrcp_target()
            .and_then(|target| target.poll_event())
        {
            println!("avrcp: {event:?}");
        }
        while let Some(event) = self.stack.hfp().and_then(|hfp| hfp.poll_event()) {
            println!("hfp: {event:?}");
        }
        while let Some(event) = self.stack.hsp().and_then(|hsp| hsp.poll_event()) {
            println!("hsp: {event:?}");
        }
        if let Some(mut spp) = self.stack.spp() {
            while let Some(event) = spp.poll_event() {
                println!("spp: {event:?}");
            }
        }
    }

    fn service(
        &mut self,
        now: Instant,
        stack: &mut bt_classic_core::DefaultHost,
    ) -> Result<(), Error> {
        if self.ready && !self.started {
            self.started = true;
            if let Err(error) = self.stack.register(stack) {
                println!("PSM registration failed: {error:?}");
            }
            if let Err(error) = self.stack.listen(now) {
                println!("profile listen failed: {error:?}");
            }
        }

        // Page the peer once the stack is ready and the reconnect delay has
        // elapsed. The A2DP connect happens on `Connected`.
        if self.started
            && !self.acl_requested
            && self.connected.is_none()
            && let Some(target) = self.target
            && self
                .reconnect_at
                .is_none_or(|deadline| Instant::reached(now, deadline))
        {
            self.acl_requested = true;
            match stack.connect(now, target) {
                Ok(()) => println!("connecting to {target}"),
                Err(Error::WouldBlock) => {}
                Err(error) => {
                    self.acl_requested = false;
                    println!("connect to {target} failed: {error:?}");
                }
            }
        }

        self.security.service(now, stack);
        while let Some(notice) = self.security.poll_notice() {
            print_security_notice(&notice);
        }

        if self.streaming {
            self.fill_pcm();
            if let Some(source) = self.stack.a2dp_source()
                && let Some(media) = source.poll_media()
            {
                let _ = stack.l2cap_send(media.cid, media.data);
            }
        }

        self.stack.service(now, stack).map_err(|error| {
            println!("service error: {error:?}");
            Error::NoResources
        })?;
        Ok(())
    }

    fn handle_timeout(&mut self, now: Instant) {
        if let Err(error) = self.stack.handle_timeout(now) {
            println!("stack timeout error: {error:?}");
        }
        if let Some(deadline) = self.reconnect_at
            && Instant::reached(now, deadline)
        {
            self.reconnect_at = None;
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        earlier_deadline(self.stack.next_deadline(), self.reconnect_at)
    }

    fn finished(&self) -> bool {
        self.security.failed()
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    common::init_log();

    let mut args = std::env::args().skip(1);
    let dev: u16 = args.next().unwrap_or_else(|| "0".into()).parse()?;
    let target = args.next().and_then(|text| common::parse_addr(&text));

    let transport = bt_hci_linux::Transport::new(dev)?;
    println!("opened HCI device {dev}");

    let mut config = common::host_config("bt-classic composed source");
    // The HFP/HSP gateways carry SCO over HCI, so enable the synchronous
    // flow-control reporting that replenishes the host-to-controller credit.
    config.sco_over_hci = true;
    config.controller_to_host_flow_control = true;
    config.sdp = SdpConfig {
        services: SDP_SERVICES,
        ..SdpConfig::default()
    };
    config.security.io_capability = IoCapabilities::NoInputNoOutput;
    config.security.auto_reply_io_capability = true;
    config.security.authentication_requirements = AuthenticationRequirements::GENERAL_BONDING;
    config.scan_enable = ScanEnable::Page;
    config.auto_accept_connections = true;
    config.accept_role = Role::Central;
    config.accept_incoming_sco = true;
    config.class_of_device = AG_CLASS_OF_DEVICE;

    let stack = bt_classic_core::DefaultHost::new(config);
    let app = ComposedApp::new(target, None);
    let mut runner = Runner::new(stack, transport, app);
    runner.run().await?;

    if runner.app().security.failed() {
        return Err("link security failed".into());
    }
    Ok(())
}
