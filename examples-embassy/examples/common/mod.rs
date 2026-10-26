//! Application glue shared by the embassy adapter examples.
//!
//! The examples forward borrowed core events straight into the profile
//! facades and apply the resulting actions with a small backpressure queue.
//! The adapters live here, in the example crate, so the examples stay
//! independent of the test harness.

#![allow(dead_code)]

pub mod a2dp;
pub mod avrcp;
pub mod hfp;
pub mod hsp;
pub mod pending;
pub mod rfcomm;

use bt_classic_core::{BdAddr, Instant, PinCode, SecurityManager, SecurityNotice, StackConfig};

use bt_hci::transport::{PacketToController, PacketToHost, Transport as HciTransport};

/// The RFCOMM PSM used by the HFP and HSP examples.
pub const RFCOMM_PSM: u16 = 0x0003;

/// Parses `AA:BB:CC:DD:EE:FF` (or twelve hex digits) into an HCI-order address.
pub fn parse_addr(text: &str) -> Option<BdAddr> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    if digits.len() != 12 {
        return None;
    }

    let mut conventional = [0u8; 6];
    for (index, chunk) in digits.chunks(2).enumerate() {
        let high = (chunk[0] as char).to_digit(16)? as u8;
        let low = (chunk[1] as char).to_digit(16)? as u8;
        conventional[index] = (high << 4) | low;
    }
    conventional.reverse();
    Some(BdAddr::new(conventional))
}

/// Base stack configuration shared by the examples.
pub fn stack_config(name: &str) -> StackConfig {
    StackConfig {
        local_name: name.try_into().unwrap_or_default(),
        ..StackConfig::default()
    }
}

/// An HCI transport wrapper that logs packets when `BT_TRACE` is set.
///
/// The raw bytes make controller problems visible: a command that is written
/// with no matching inbound packet means the adapter is not answering.
pub struct Traced<T> {
    inner: T,
    enabled: bool,
}

impl<T> Traced<T> {
    /// Wraps `inner` and logs traffic when `BT_TRACE` is set.
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            enabled: std::env::var_os("BT_TRACE").is_some(),
        }
    }
}

impl<T: embedded_io::ErrorType> embedded_io::ErrorType for Traced<T> {
    type Error = T::Error;
}

impl<T: HciTransport> HciTransport for Traced<T> {
    async fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, Self::Error> {
        let packet = self.inner.read::<P>(rx).await?;
        if self.enabled {
            println!("hci rx packet");
        }
        Ok(packet)
    }

    async fn write<P: PacketToController>(&self, tx: &P) -> Result<(), Self::Error> {
        if self.enabled {
            let mut bytes = Vec::new();
            let _ = tx.write_hci(&mut bytes);
            println!("hci tx {:?}: {bytes:02x?}", P::KIND);
        }
        self.inner.write(tx).await
    }
}

pub fn earlier_deadline(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if Instant::reached(b, a) { a } else { b }),
        (a, b) => a.or(b),
    }
}

/// Returns the legacy PIN from `pin_var`, falling back to `0000`.
fn pin_from_env(pin_var: &str) -> PinCode {
    std::env::var(pin_var)
        .ok()
        .and_then(|value| PinCode::new(value.as_bytes()).ok())
        .unwrap_or(PinCode::DEFAULT)
}

/// Creates the link-security manager shared by the example applications.
///
/// The manager answers SSP with a NoInputNoOutput policy (Just Works) and uses
/// the PIN configured in `pin_var` (default `0000`) for legacy pairing.
pub fn security_manager(pin_var: &str) -> SecurityManager {
    SecurityManager::new(pin_from_env(pin_var))
}

/// Prints a security notice produced by [`SecurityManager::handle_event`].
pub fn print_security_notice(notice: &SecurityNotice) {
    match notice {
        SecurityNotice::LinkKeyRequest { addr } => {
            println!("link key requested for {addr}");
        }
        SecurityNotice::LinkKeyGenerated { addr, key_type } => {
            println!("link key generated for {addr} ({key_type:?}), stored for this session");
        }
        SecurityNotice::IoCapabilityRequest { .. } => {}
        SecurityNotice::UserConfirmation {
            addr,
            numeric_value,
        } => {
            println!("confirm pairing with {addr} (value {numeric_value:06})");
        }
        SecurityNotice::UserPasskeyRequest { addr } => {
            println!("peer requested a passkey for {addr}; rejecting (NoInputNoOutput)");
        }
        SecurityNotice::UserPasskeyNotification { addr, passkey } => {
            println!("enter passkey {passkey:06} on {addr}");
        }
        SecurityNotice::PinCodeRequest { addr } => {
            println!("legacy PIN requested by {addr}; using the configured PIN");
        }
        SecurityNotice::AuthenticationComplete { addr, status, .. } => {
            println!("authentication complete for {addr}: {status:?}");
        }
        SecurityNotice::EncryptionChanged {
            enabled, key_size, ..
        } => {
            println!(
                "encryption {} (key size {key_size})",
                if *enabled { "enabled" } else { "disabled" }
            );
        }
        SecurityNotice::SecurityRequired {
            handle,
            psm,
            requirements,
        } => {
            println!("security required on {handle:?} for PSM {psm:#06x}: {requirements:?}");
        }
    }
}
