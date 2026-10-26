//! Inquiry + A2DP source streaming over a Linux HCI device.
//!
//! Run against a kernel HCI device that is not owned by BlueZ:
//!
//! ```text
//! cargo run -p bt-classic-embassy --example a2dp_source -- 0 [AA:BB:CC:DD:EE:FF]
//! ```
//!
//! Without a peer address the example starts an inquiry and connects to the
//! first device it finds. After SDP and AVDTP setup it streams a 440 Hz tone.
//! The `bt-hci-linux` transport uses a user channel, so it runs without the
//! BlueZ host in the way.
//!
//! Before A2DP starts, the example authenticates and encrypts the ACL link. It
//! answers SSP with a NoInputNoOutput policy (Just Works) and uses `BT_A2DP_PIN`
//! (default `0000`) for legacy PIN pairing. Put the peer in pairing mode; it
//! cannot reuse a link key stored by BlueZ.
//!
//! It then opens the AVRCP control channel first and starts A2DP discovery once
//! AVRCP is connected. Some sinks (notably Bose devices) expect the AVCTP
//! control channel before they accept the audio stream.
//!
//! Set `BT_TRACE=1` to log every core event. `BT_A2DP_PIN` overrides the legacy
//! PIN (default `0000`). The user-channel socket needs root, and the HCI device
//! must be down and unclaimed by BlueZ.

mod common;

use bt_classic_core::{AUTH_REQUIREMENT_BONDING, DefaultStack, IoCapabilities};
use bt_classic_embassy::Runner;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let Some(dev) = args.next() else {
        eprintln!("usage: a2dp_source <hci-device> [AA:BB:CC:DD:EE:FF]");
        std::process::exit(2);
    };
    let dev: u16 = dev.parse()?;
    let target = args.next().and_then(|text| common::parse_addr(&text));

    match target {
        Some(addr) => println!("bt-classic a2dp source: HCI device {dev}, target {addr}"),
        None => println!("bt-classic a2dp source: HCI device {dev}, inquiry"),
    }

    let transport = common::Traced::new(bt_hci_linux::Transport::new(dev)?);
    println!("opened HCI device {dev}");
    let mut config = common::stack_config("bt-classic a2dp source");
    config.security.io_capability = IoCapabilities::NoInputNoOutput;
    config.security.auto_reply_io_capability = true;
    config.security.authentication_requirements = AUTH_REQUIREMENT_BONDING;
    let stack = DefaultStack::new(config);

    let app = common::A2dpSourceApp::new(target);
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
