//! Opt-in logging for the stack.
//!
//! Logging is opt-in at compile time. No-op definitions of the level macros are
//! exported unless a backend is enabled, so call sites are unconditional;
//! without a backend they expand to nothing and a release build contains no
//! logging code at all: no buffers, no branches, and no calls. The backend
//! selects where the records go:
//!
//! - `log` renders through the `log` crate, for hosts, tests, and the embassy
//!   examples.
//! - `defmt` renders through `defmt`, for firmware that already has a defmt
//!   logger. It requires a global defmt logger at link time.
//!
//! When both backends are enabled (as with `--all-features`), `log` wins.
//!
//! # What gets logged
//!
//! Byte-level packet records are emitted at the **HCI boundary only**: every
//! command, event, ACL fragment, and synchronous packet is rendered once, in
//! [`Host::handle_hci_event`](crate::Host::handle_hci_event) and its
//! neighbours. Higher layers log *decisions* instead of re-rendering the same
//! bytes: state transitions, negotiated parameters, timers, drops, and errors.
//!
//! Every record carries a [`Level`] so a host can filter by severity:
//!
//! - `Error` — the stack gave up on an operation or protocol invariant.
//! - `Warn` — malformed input, a dropped packet, a retry, or a timeout.
//! - `Info` — a link, channel, profile session, or stream came up or went down.
//! - `Debug` — a state-machine decision, a negotiation outcome, or a queued
//!   operation.
//! - `Trace` — byte-level detail, including the HCI packets.
//!
//! Each record is rendered into a fixed [`Line`] buffer and handed to the
//! backend as one string. That keeps the firmware and host formats identical and
//! bounds the work per record, at the cost of byte-for-byte ASCII hex instead of
//! defmt's compact binary encoding. Records are truncated when they do not fit;
//! the hex dump is cut at a byte boundary and marked with `..`.
//!
//! Packet contents are not automatically secret-free. [`Line`] renders exactly
//! the bytes it is given, so the HCI helpers redact secrets: an HCI event that
//! carries a link key or a passkey, and an HCI command that replies with a link
//! key, PIN, passkey, or OOB data, log `<redacted>` instead of their parameters.
//!
//! # Macros
//!
//! The level macros mirror `log`: `error!`, `warn!`, `info!`, `debug!`, and
//! `trace!`. Each takes a layer, a message, and either a compact list of `Line`
//! field calls or a closure for conditional bodies:
//!
//! ```
//! use bt_classic_core::{debug, info, warn};
//! # let cid = 0x0041u16;
//! # let auto_accept = false;
//! debug!("l2cap", "channel opened", u16("cid", cid), bool("auto_accept", auto_accept));
//! warn!("rfcomm", "frame rejected", text("bad frame check sequence"));
//! info!("runner", "initializing stack");
//! debug!("hfp", "slc step", |line| {
//!     line.bool("three_way", true);
//!     line.text("after AT+CMER");
//! });
//! ```

use core::fmt;

use crate::event::Event;

/// Default capacity of a rendered log record, including the layer prefix.
pub const LINE_LEN: usize = 320;

/// Severity of a log record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// The stack gave up on an operation or a protocol invariant.
    Error,
    /// Unexpected input or a recoverable failure.
    Warn,
    /// A notable state change, such as a link or stream coming up.
    Info,
    /// A state-machine decision or a negotiation outcome.
    Debug,
    /// Byte-level detail, including HCI packets.
    Trace,
}

/// A bounded single-line log record.
///
/// Bytes that do not fit are dropped; [`Line::hex`] marks a truncated dump with
/// a trailing `..`.
pub struct Line {
    buf: [u8; LINE_LEN],
    len: usize,
}

impl Line {
    /// Starts a record with a layer prefix, for example `"l2cap"`.
    #[must_use]
    pub fn new(layer: &str) -> Self {
        let mut line = Self {
            buf: [0; LINE_LEN],
            len: 0,
        };
        line.push(layer);
        line
    }

    /// Appends `": what"`.
    pub fn label(&mut self, what: &str) {
        self.push(": ");
        self.push(what);
    }

    /// Appends `" text"`.
    pub fn text(&mut self, text: &str) {
        self.push(" ");
        self.push(text);
    }

    /// Appends `" key=false"` or `" key=true"`.
    pub fn bool(&mut self, key: &str, value: bool) {
        self.text(key);
        self.push(if value { "=true" } else { "=false" });
    }

    /// Appends `" key=NN"`.
    pub fn dec(&mut self, key: &str, value: u32) {
        self.push(" ");
        self.push(key);
        self.push("=");
        // Render decimal without an allocator. Values above `u32::MAX / 10` can
        // still be rendered, but the buffer is bounded anyway.
        let mut digits = [0u8; 10];
        let mut index = digits.len();
        let mut value = value;
        loop {
            index -= 1;
            digits[index] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        for &digit in &digits[index..] {
            self.push_byte(digit);
        }
    }

    /// Appends `" key=0xNN"`.
    pub fn u8(&mut self, key: &str, value: u8) {
        self.hex_value(key, u64::from(value), 2);
    }

    /// Appends `" key=0xNNNN"`.
    pub fn u16(&mut self, key: &str, value: u16) {
        self.hex_value(key, u64::from(value), 4);
    }

    /// Appends `" key=0xNNNNNNNN"`.
    pub fn u32(&mut self, key: &str, value: u32) {
        self.hex_value(key, u64::from(value), 8);
    }

    /// Appends the bytes as lowercase hex.
    pub fn hex(&mut self, bytes: &[u8]) {
        self.push(" ");
        for (index, &byte) in bytes.iter().enumerate() {
            // Keep room for the `..` marker when more bytes follow.
            let reserve = if index + 1 < bytes.len() { 2 } else { 0 };
            if self.len + 2 + reserve > LINE_LEN {
                self.truncated();
                return;
            }
            self.push_byte(HEX[usize::from(byte >> 4)]);
            self.push_byte(HEX[usize::from(byte & 0x0f)]);
        }
    }

    /// Returns the rendered record.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("<log>")
    }

    fn hex_value(&mut self, key: &str, value: u64, digits: usize) {
        self.push(" ");
        self.push(key);
        self.push("=0x");
        // `digits` is at most eight, so each shift stays below 32 bits.
        for index in (0..digits).rev() {
            self.push_byte(HEX[((value >> (index * 4)) & 0x0f) as usize]);
        }
    }

    fn truncated(&mut self) {
        if self.len + 2 <= LINE_LEN {
            self.push_byte(b'.');
            self.push_byte(b'.');
        }
    }

    fn push(&mut self, text: &str) {
        for &byte in text.as_bytes() {
            self.push_byte(byte);
        }
    }

    fn push_byte(&mut self, byte: u8) {
        if self.len < LINE_LEN {
            self.buf[self.len] = byte;
            self.len += 1;
        }
    }
}

impl fmt::Write for Line {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.push(text);
        Ok(())
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Emits a record at `level` from `layer`.
///
/// `line` already starts with the layer prefix. The `log` backend also passes
/// the layer as the record target, so host loggers can filter by module. It
/// wins when both backends are enabled, so `--all-features` behaves like the
/// host test configuration.
pub fn emit(level: Level, _layer: &'static str, line: &str) {
    #[cfg(feature = "log")]
    match level {
        Level::Error => ::log::error!(target: _layer, "{}", line),
        Level::Warn => ::log::warn!(target: _layer, "{}", line),
        Level::Info => ::log::info!(target: _layer, "{}", line),
        Level::Debug => ::log::debug!(target: _layer, "{}", line),
        Level::Trace => ::log::trace!(target: _layer, "{}", line),
    }
    #[cfg(all(not(feature = "log"), feature = "defmt"))]
    match level {
        Level::Error => defmt::error!("{=str}", line),
        Level::Warn => defmt::warn!("{=str}", line),
        Level::Info => defmt::info!("{=str}", line),
        Level::Debug => defmt::debug!("{=str}", line),
        Level::Trace => defmt::trace!("{=str}", line),
    }
    #[cfg(not(any(feature = "log", feature = "defmt")))]
    {
        // No backend: the level macros expand to nothing, so this is only
        // reachable when an application calls `record`/`emit` directly.
        let _ = (level, _layer, line);
    }
}

/// Renders and emits one structured record.
pub fn record(level: Level, layer: &'static str, what: &str, body: impl FnOnce(&mut Line)) {
    let mut line = Line::new(layer);
    line.label(what);
    body(&mut line);
    emit(level, layer, line.as_str());
}

/// Returns a short name for an application event.
#[must_use]
pub fn event_name(event: &Event<'_>) -> &'static str {
    match event {
        Event::Ready { .. } => "Ready",
        Event::InitFailed { .. } => "InitFailed",
        Event::ConfigChanged { .. } => "ConfigChanged",
        Event::DeviceDiscovered(_) => "DeviceDiscovered",
        Event::InquiryComplete { .. } => "InquiryComplete",
        Event::RemoteName { .. } => "RemoteName",
        Event::ConnectionRequest { .. } => "ConnectionRequest",
        Event::Connected { .. } => "Connected",
        Event::ConnectionFailed { .. } => "ConnectionFailed",
        Event::Disconnected { .. } => "Disconnected",
        Event::ScoConnectionRequest { .. } => "ScoConnectionRequest",
        Event::ScoConnected { .. } => "ScoConnected",
        Event::ScoConnectionFailed { .. } => "ScoConnectionFailed",
        Event::ScoDisconnected { .. } => "ScoDisconnected",
        Event::ScoData { .. } => "ScoData",
        Event::ScoTxReady { .. } => "ScoTxReady",
        Event::ScoRxOverrun { .. } => "ScoRxOverrun",
        Event::ScoConnectionChanged { .. } => "ScoConnectionChanged",
        Event::HardwareError { .. } => "HardwareError",
        Event::DataBufferOverflow { .. } => "DataBufferOverflow",
        Event::FlushOccurred { .. } => "FlushOccurred",
        Event::L2capChannelRequest { .. } => "L2capChannelRequest",
        Event::L2capChannelOpened { .. } => "L2capChannelOpened",
        Event::L2capChannelReconfiguring { .. } => "L2capChannelReconfiguring",
        Event::L2capChannelReconfigured { .. } => "L2capChannelReconfigured",
        Event::L2capData { .. } => "L2capData",
        Event::L2capChannelClosed { .. } => "L2capChannelClosed",
        Event::L2capTxReady { .. } => "L2capTxReady",
        Event::RxOverrun { .. } => "RxOverrun",
        Event::L2capFlush { .. } => "L2capFlush",
        Event::LinkKeyRequest { .. } => "LinkKeyRequest",
        Event::LinkKeyNotification { .. } => "LinkKeyNotification",
        Event::LinkKeyRejected { .. } => "LinkKeyRejected",
        Event::IoCapabilityRequest { .. } => "IoCapabilityRequest",
        Event::PairingRequest { .. } => "PairingRequest",
        Event::UserConfirmationRequest { .. } => "UserConfirmationRequest",
        Event::UserPasskeyRequest { .. } => "UserPasskeyRequest",
        Event::UserPasskeyNotification { .. } => "UserPasskeyNotification",
        Event::RemoteOobDataRequest { .. } => "RemoteOobDataRequest",
        Event::PinCodeRequest { .. } => "PinCodeRequest",
        Event::AuthenticationComplete { .. } => "AuthenticationComplete",
        Event::EncryptionChanged { .. } => "EncryptionChanged",
        Event::SecurityRequired { .. } => "SecurityRequired",
        Event::SecurityMismatch { .. } => "SecurityMismatch",
        Event::SecurityReplyFailed { .. } => "SecurityReplyFailed",
        Event::SdpServiceRecord { .. } => "SdpServiceRecord",
        Event::SdpComplete { .. } => "SdpComplete",
        Event::SdpMore { .. } => "SdpMore",
        Event::SdpError { .. } => "SdpError",
        Event::SdpRawResponse { .. } => "SdpRawResponse",
        Event::SdpServerConfigError { .. } => "SdpServerConfigError",
    }
}

/// Shared expansion for the level macros.
///
/// Prefer [`error!`], [`warn!`], [`info!`], [`debug!`], or [`trace!`]. This macro
/// is public only so those macros can reach it from other crates.
#[cfg(any(feature = "log", feature = "defmt"))]
#[doc(hidden)]
#[macro_export]
macro_rules! log_at {
    // Conditional or looped body.
    ($level:expr, $layer:expr, $what:expr, |$line:ident| $body:block) => {{
        $crate::log::record($level, $layer, $what, |$line| $body);
    }};
    // Compact field list: each entry is one `Line` method call.
    ($level:expr, $layer:expr, $what:expr $(, $method:ident($($arg:expr),* $(,)?))* $(,)?) => {{
        $crate::log::record($level, $layer, $what, |_line| {
            $( _line.$method($($arg),*); )*
        });
    }};
}

/// Logs at the error level.
///
/// ```
/// # use bt_classic_core as core;
/// core::error!("hci", "initialization failed");
/// ```
#[cfg(any(feature = "log", feature = "defmt"))]
#[macro_export]
macro_rules! error {
    ($($args:tt)*) => {{
        $crate::log_at!($crate::log::Level::Error, $($args)*)
    }};
}

/// Logs at the warning level.
#[cfg(any(feature = "log", feature = "defmt"))]
#[macro_export]
macro_rules! warn {
    ($($args:tt)*) => {{
        $crate::log_at!($crate::log::Level::Warn, $($args)*)
    }};
}

/// Logs at the informational level.
#[cfg(any(feature = "log", feature = "defmt"))]
#[macro_export]
macro_rules! info {
    ($($args:tt)*) => {{
        $crate::log_at!($crate::log::Level::Info, $($args)*)
    }};
}

/// Logs at the debug level.
#[cfg(any(feature = "log", feature = "defmt"))]
#[macro_export]
macro_rules! debug {
    ($($args:tt)*) => {{
        $crate::log_at!($crate::log::Level::Debug, $($args)*)
    }};
}

/// Logs at the trace level (byte-level detail).
#[cfg(any(feature = "log", feature = "defmt"))]
#[macro_export]
macro_rules! trace {
    ($($args:tt)*) => {{
        $crate::log_at!($crate::log::Level::Trace, $($args)*)
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hci::Command;

    #[test]
    fn renders_fields_and_hex() {
        let mut line = Line::new("l2cap");
        line.label("data");
        line.u16("cid", 0x0041);
        line.bool("first", true);
        line.dec("len", 1234);
        line.hex(&[0x01, 0xab, 0xff]);
        assert_eq!(
            line.as_str(),
            "l2cap: data cid=0x0041 first=true len=1234 01abff"
        );
    }

    #[test]
    fn truncates_hex_at_a_byte_boundary() {
        let mut line = Line::new("x");
        line.hex(&[0xab; LINE_LEN]);
        assert!(line.as_str().ends_with(".."));
        assert_eq!(line.as_str().len(), LINE_LEN);
    }

    #[test]
    fn redacts_secret_hci_events() {
        assert!(crate::hci::event::carries_secret(
            crate::hci::codes::event_code::LINK_KEY_NOTIFICATION
        ));
        assert!(crate::hci::event::carries_secret(
            crate::hci::codes::event_code::USER_PASSKEY_NOTIFICATION
        ));
        assert!(!crate::hci::event::carries_secret(
            crate::hci::codes::event_code::LINK_KEY_REQUEST
        ));
    }

    #[test]
    fn redacts_secret_commands() {
        let key = crate::LinkKey::new([0x11; 16]);
        let command = Command::LinkKeyRequestReply {
            addr: crate::BdAddr::new([0, 1, 2, 3, 4, 5]),
            key,
        };
        assert!(command.carries_secret());
        let pin = crate::PinCode::new(b"1234").expect("pin fits");
        let command = Command::PinCodeRequestReply {
            addr: crate::BdAddr::new([0, 1, 2, 3, 4, 5]),
            pin,
        };
        assert!(command.carries_secret());
        let command = Command::RemoteOobExtendedDataRequestReply {
            addr: crate::BdAddr::new([0, 1, 2, 3, 4, 5]),
            c_192: [0; 16],
            r_192: [0; 16],
            c_256: [0; 16],
            r_256: [0; 16],
        };
        assert!(command.carries_secret());
        assert!(!Command::Reset.carries_secret());
    }
}
