//! A standalone HID host driven by `bt-classic-core` and `bt-classic-hid`.
//!
//! ```text
//! cargo run -p examples-embassy-linux --example hid_host -- 0 AA:BB:CC:DD:EE:FF
//! ```
//!
//! This example deliberately does not use `bt-classic-stack` (or the
//! `bt_classic::stack` module). HID is an L2CAP/SDP profile: the application
//! drives one core `DefaultHost` and forwards the relevant events to
//! `HidHost`, then applies the actions the facade queues. That is the same
//! pattern any single-profile application uses.
//!
//! The example pages the target, pairs, discovers its HID service, opens the
//! control and interrupt channels, and prints input reports.

mod common;

use bt_classic_core::{
    AuthenticationRequirements, BdAddr, ClassOfDevice, ConnHandle, DefaultHost, Duration, Error,
    Event, Instant, IoCapabilities, LinkKey, PendingActions, RoutedEvent, ScanEnable,
    SecurityManager, StoredLinkKey,
};
use bt_classic_embassy::{Application, Runner};
use bt_classic_hid::{DefaultHidHost, HidEvent, HidHostConfig};

use crate::common::{earlier_deadline, host_config, print_security_notice, security_manager};

const RECONNECT_DELAY: Duration = Duration::from_secs(10);
const HOST_CLASS_OF_DEVICE: ClassOfDevice = ClassOfDevice::new(0x000104);

struct HidHostApp {
    hid: DefaultHidHost,
    pending: PendingActions,
    security: SecurityManager,
    target: Option<BdAddr>,
    ready: bool,
    started: bool,
    acl_requested: bool,
    hid_requested: bool,
    connected: Option<ConnHandle>,
    reconnect_at: Option<Instant>,
}

impl HidHostApp {
    fn new(target: Option<BdAddr>, link_key: Option<LinkKey>) -> Result<Self, Error> {
        let mut security = security_manager("BT_HID_PIN");
        if let (Some(addr), Some(key)) = (target, link_key) {
            security.store_link_key(StoredLinkKey::new(addr, key));
        }

        Ok(Self {
            hid: DefaultHidHost::new(HidHostConfig::default())
                .map_err(|_| Error::InvalidParameter)?,
            pending: PendingActions::new(),
            security,
            target,
            ready: false,
            started: false,
            acl_requested: false,
            hid_requested: false,
            connected: None,
            reconnect_at: None,
        })
    }

    fn handle_hid_event(event: HidEvent<'_>) {
        match event {
            HidEvent::Connected { handle, channels } => {
                println!(
                    "HID connected on {handle:?}: control {:#06x}, interrupt {:#06x}",
                    channels.control.raw(),
                    channels.interrupt.raw(),
                );
            }
            HidEvent::InputReport {
                handle,
                report_type,
                report_id,
                data,
            } => {
                println!(
                    "input report on {handle:?}: type {report_type:?}, id {report_id}, {} bytes: {data:02x?}",
                    data.len(),
                );
            }
            HidEvent::Handshake { handle, status } => {
                println!("HID handshake on {handle:?}: {status:?}");
            }
            HidEvent::ProtocolChanged { handle, protocol } => {
                println!("HID protocol on {handle:?}: {protocol:?}");
            }
            HidEvent::Disconnected { handle, reason } => {
                println!("HID disconnected on {handle:?}: {reason:?}");
            }
            HidEvent::Error(error) => println!("HID error: {error:?}"),
            other => println!("HID event: {other:?}"),
        }
    }
}

impl Application for HidHostApp {
    type Host = DefaultHost;

    fn handle_event(&mut self, now: Instant, routed: RoutedEvent<'_>) {
        let RoutedEvent { event, .. } = routed;

        if let Event::Ready { bd_addr, .. } = &event {
            println!("local address {bd_addr}");
            self.ready = true;
        }
        if let Event::Connected { handle, addr, .. } = &event {
            println!("connected to {addr}");
            self.connected = Some(*handle);
            self.security.on_connected(*handle);
            self.reconnect_at = None;
            self.acl_requested = false;
            if self.target == Some(*addr) && !self.hid_requested {
                self.hid_requested = true;
                if let Err(error) = self.hid.connect(now, *handle) {
                    println!("HID connect failed: {error:?}");
                    self.hid_requested = false;
                }
            }
        }
        if let Event::Disconnected { addr, reason, .. } = &event {
            println!("disconnected from {addr}: {reason:?}");
            self.connected = None;
            self.acl_requested = false;
            self.hid_requested = false;
            self.reconnect_at = Some(now.wrapping_add(RECONNECT_DELAY));
        }
        if let Some(notice) = self.security.handle_event(&event) {
            print_security_notice(&notice);
        }

        if let Err(error) = self.hid.handle_core_event(now, &event) {
            println!("HID event error: {error:?}");
        }
        while let Some(event) = self.hid.poll_event() {
            Self::handle_hid_event(event);
        }
    }

    fn service(&mut self, now: Instant, stack: &mut DefaultHost) -> Result<(), Error> {
        if self.ready && !self.started {
            self.started = true;
            if let Err(error) = self
                .hid
                .register_psms(stack, bt_classic_core::OwnerId::UNOWNED)
            {
                println!("HID PSM registration failed: {error:?}");
            }
        }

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

        // HID has no SCO operations, so the shared drive loop applies its SDP
        // and L2CAP actions and retries deferred operations.
        bt_classic_core::drive(&mut self.hid, stack, now, &mut self.pending)?;
        Ok(())
    }

    fn handle_timeout(&mut self, now: Instant) {
        self.hid.handle_timeout(now);
        if let Some(deadline) = self.reconnect_at
            && Instant::reached(now, deadline)
        {
            self.reconnect_at = None;
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        earlier_deadline(self.hid.next_deadline(), self.reconnect_at)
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

    let mut config = host_config("bt-classic HID host");
    config.security.io_capability = IoCapabilities::NoInputNoOutput;
    config.security.auto_reply_io_capability = true;
    config.security.authentication_requirements = AuthenticationRequirements::GENERAL_BONDING;
    config.scan_enable = ScanEnable::None;
    config.class_of_device = HOST_CLASS_OF_DEVICE;

    let stack = DefaultHost::new(config);
    let app = HidHostApp::new(target, None)?;
    let mut runner = Runner::new(stack, transport, app);
    runner.run().await?;

    if runner.app().security.failed() {
        return Err("link security failed".into());
    }
    Ok(())
}
