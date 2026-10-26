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

use bt_classic_core::{AUTH_REQUIREMENT_BONDING, DefaultStack, IoCapabilities};
use bt_classic_embassy::Runner;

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

    let app = common::HfpHandsFreeApp::new(target);
    let mut runner = Runner::new(stack, transport, app);
    runner.run().await?;
    Ok(())
}
