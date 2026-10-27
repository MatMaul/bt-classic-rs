//! Optional packet-level diagnostics.
//!
//! Tracing is opt-in at compile time. A no-op definition of each trace macro is
//! exported when the `trace` feature is off, so call sites are unconditional;
//! without the feature they expand to nothing and a release build contains no
//! trace code at all: no buffers, no branches, and no log calls. A backend then
//! selects where the records go:
//!
//! - `defmt` renders through [`defmt`], for firmware that already has a defmt
//!   logger. Enabling `trace` with `defmt` requires a global defmt logger at
//!   link time.
//! - `trace-log` renders through the [`log`] crate, for hosts, tests, and the
//!   embassy examples.
//!
//! When both backends are enabled (as with `--all-features`), `log` wins.
//!
//! With `trace` enabled but no backend, records are built and dropped; that is
//! useful for compile-checking a tracing build but costs stack space, so pick a
//! backend.
//!
//! Each record is rendered into a fixed [`Line`] buffer and handed to the
//! backend as one string. That keeps the firmware and host formats identical and
//! bounds the work per record, at the cost of byte-for-byte ASCII hex instead of
//! defmt's compact binary encoding. Records are truncated when they do not fit;
//! the hex dump is cut at a byte boundary and marked with `..`.
//!
//! Packet contents are not automatically secret-free. [`Line`] renders exactly
//! the bytes it is given, so the call sites redact secrets: an HCI event that
//! carries a link key or a passkey, and an HCI command that replies with a link
//! key, PIN, passkey, or OOB data, log `<redacted>` instead of their parameters.

use core::fmt;

use crate::addr::ConnHandle;
use crate::event::Event;
use crate::hci::{Command, PbFlag};

/// Default capacity of a rendered trace record, including the layer prefix.
pub const LINE_LEN: usize = 320;

/// A bounded single-line trace record.
///
/// Bytes that do not fit are dropped; [`Line::hex`] marks a truncated dump with
/// a trailing `..`.
pub struct Line {
    buf: [u8; LINE_LEN],
    len: usize,
}

impl Line {
    /// Starts a record with a layer prefix, for example `"l2cap rx data"`.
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
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("<trace>")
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

/// Emits a trace-level record.
///
/// The `log` backend wins when both are enabled, so `--all-features` behaves
/// like the host test configuration.
pub fn emit(line: &str) {
    #[cfg(feature = "trace-log")]
    log::trace!("{}", line);
    #[cfg(all(not(feature = "trace-log"), feature = "defmt"))]
    defmt::trace!("{=str}", line);
    #[cfg(not(any(feature = "defmt", feature = "trace-log")))]
    {
        let _ = line;
    }
}

/// Emits a warning-level record for a protocol error or dropped packet.
pub fn emit_warn(line: &str) {
    #[cfg(feature = "trace-log")]
    log::warn!("{}", line);
    #[cfg(all(not(feature = "trace-log"), feature = "defmt"))]
    defmt::warn!("{=str}", line);
    #[cfg(not(any(feature = "defmt", feature = "trace-log")))]
    {
        let _ = line;
    }
}

/// Records an inbound HCI event. Secret parameters are never rendered.
pub fn hci_event(code: u8, params: &[u8]) {
    let mut line = Line::new("hci rx event");
    line.u8("code", code);
    if crate::hci::event::carries_secret(code) {
        line.text("<redacted>");
    } else {
        line.hex(params);
    }
    emit(line.as_str());
}

/// Records an outbound HCI command. Secret parameters are never rendered.
pub fn hci_command(command: &Command) {
    let mut line = Line::new("hci tx command");
    line.u16("opcode", command.opcode());
    if command.carries_secret() {
        line.text("<redacted>");
    }
    emit(line.as_str());
}

/// Records an HCI ACL fragment.
pub fn acl(layer: &str, handle: ConnHandle, pb: PbFlag, data: &[u8]) {
    let mut line = Line::new(layer);
    line.u16("handle", handle.raw());
    line.text(if pb.is_first() { "first" } else { "continuing" });
    line.hex(data);
    emit(line.as_str());
}

/// Records an HCI synchronous packet. The payload is PCM, so only the length is
/// recorded.
pub fn sco(layer: &str, handle: ConnHandle, packet_status: Option<u8>, len: usize) {
    let mut line = Line::new(layer);
    line.u16("handle", handle.raw());
    if let Some(status) = packet_status {
        line.u8("status", status);
    }
    line.u16("len", len.min(usize::from(u16::MAX)) as u16);
    emit(line.as_str());
}

/// Records an L2CAP PDU or SDU.
pub fn l2cap(layer: &str, cid: u16, data: &[u8]) {
    let mut line = Line::new(layer);
    line.u16("cid", cid);
    line.hex(data);
    emit(line.as_str());
}

/// Records an application event by name.
pub fn event(event: &Event<'_>) {
    let mut line = Line::new("event");
    line.text(event_name(event));
    emit(line.as_str());
}

/// Records a protocol error together with the bytes that caused it.
pub fn malformed(layer: &str, message: &str, data: &[u8]) {
    let mut line = Line::new(layer);
    line.label("malformed");
    line.text(message);
    line.hex(data);
    emit_warn(line.as_str());
}

/// Returns a short name for an application event.
pub fn event_name(event: &Event<'_>) -> &'static str {
    match event {
        Event::Ready { .. } => "Ready",
        Event::InitFailed { .. } => "InitFailed",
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
        Event::L2capData { .. } => "L2capData",
        Event::L2capChannelClosed { .. } => "L2capChannelClosed",
        Event::L2capTxReady { .. } => "L2capTxReady",
        Event::RxOverrun { .. } => "RxOverrun",
        Event::L2capFlush { .. } => "L2capFlush",
        Event::LinkKeyRequest { .. } => "LinkKeyRequest",
        Event::LinkKeyNotification { .. } => "LinkKeyNotification",
        Event::IoCapabilityRequest { .. } => "IoCapabilityRequest",
        Event::UserConfirmationRequest { .. } => "UserConfirmationRequest",
        Event::UserPasskeyRequest { .. } => "UserPasskeyRequest",
        Event::UserPasskeyNotification { .. } => "UserPasskeyNotification",
        Event::PinCodeRequest { .. } => "PinCodeRequest",
        Event::AuthenticationComplete { .. } => "AuthenticationComplete",
        Event::EncryptionChanged { .. } => "EncryptionChanged",
        Event::SecurityRequired { .. } => "SecurityRequired",
        Event::SdpServiceRecord { .. } => "SdpServiceRecord",
        Event::SdpComplete { .. } => "SdpComplete",
        Event::SdpMore { .. } => "SdpMore",
        Event::SdpError { .. } => "SdpError",
        Event::SdpRawResponse { .. } => "SdpRawResponse",
        Event::SdpServerConfigError { .. } => "SdpServerConfigError",
        // `Event` is `#[non_exhaustive]`; the hidden variant has no payload.
        _ => "Unknown",
    }
}

/// Records a packet, for example `trace_packet!("rfcomm rx", frame)`.
#[macro_export]
macro_rules! trace_packet {
    ($layer:expr, $bytes:expr) => {{
        let mut record = $crate::trace::Line::new($layer);
        record.hex($bytes);
        $crate::trace::emit(record.as_str());
    }};
}

/// Records a structured event at trace level:
/// `trace_record!("avdtp rx", "signal", |line| { line.u8("seid", seid); })`.
#[macro_export]
macro_rules! trace_record {
    ($layer:expr, $what:expr, |$line:ident| $body:block) => {{
        let mut $line = $crate::trace::Line::new($layer);
        $line.label($what);
        $body
        $crate::trace::emit($line.as_str());
    }};
}

/// Records a structured event at warning level.
#[macro_export]
macro_rules! trace_warn {
    ($layer:expr, $what:expr, |$line:ident| $body:block) => {{
        let mut $line = $crate::trace::Line::new($layer);
        $line.label($what);
        $body
        $crate::trace::emit_warn($line.as_str());
    }};
}

/// Records a protocol error with the bytes that caused it:
/// `trace_err!("sdp", "parse failed", body)`.
#[macro_export]
macro_rules! trace_err {
    ($layer:expr, $what:expr, $bytes:expr) => {{
        let mut record = $crate::trace::Line::new($layer);
        record.label($what);
        record.hex($bytes);
        $crate::trace::emit_warn(record.as_str());
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_fields_and_hex() {
        let mut line = Line::new("l2cap rx");
        line.label("data");
        line.u16("cid", 0x0041);
        line.hex(&[0x01, 0xab, 0xff]);
        assert_eq!(line.as_str(), "l2cap rx: data cid=0x0041 01abff");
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
        assert!(!Command::Reset.carries_secret());
    }
}
