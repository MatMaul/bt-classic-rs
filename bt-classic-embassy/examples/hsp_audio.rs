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

use bt_classic_core::{AUTH_REQUIREMENT_BONDING, DefaultStack, IoCapabilities};
use bt_classic_embassy::Runner;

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

    let app = common::HspHeadsetApp::new(target);
    let mut runner = Runner::new(stack, transport, app);
    runner.run().await?;
    Ok(())
}
