//! Opt-in logging for the stack.
//!
//! Logging is opt-in at compile time. The level macros are always exported, so
//! call sites are unconditional. Without a backend they still type-check and
//! borrow-check their arguments, but the expansion is behind a statically false
//! branch, so a release build eliminates it: no buffers, no branches, and no
//! calls. Log argument expressions must be side-effect-free, because a build
//! with a backend evaluates them while a no-backend build does not. The backend
//! selects where the records go:
//!
//! - `log` renders through the `log` crate, for hosts, tests, and the embassy
//!   examples.
//! - `defmt` renders through `defmt`, for firmware that already has a defmt
//!   logger. It requires a global defmt logger at link time.
//!
//! When both backends are enabled (as with `--all-features`), `log` wins.
//! `record` and `emit` exist only with a backend; the level macros, [`Level`],
//! and [`Line`] are always available.
//!
//! # What gets logged
//!
//! Byte-level packet records are emitted at the **HCI boundary only**: every
//! command, event, ACL fragment, and synchronous packet is rendered once, at
//! the BR/EDR host's HCI ingress and its neighbours. Higher layers log
//! *decisions* instead of re-rendering the same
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
//! text is cut on a UTF-8 character boundary, and the hex dump is cut at a byte
//! boundary and marked with `..`.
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
//! use bt_core::{debug, info, warn};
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
/// Text that does not fit is truncated on a UTF-8 character boundary, so the
/// rendered record is always valid UTF-8. [`Line::hex`] marks a truncated dump
/// with a trailing `..`.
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
    ///
    /// Truncation preserves UTF-8 character boundaries, so the buffer is valid
    /// UTF-8; the fallback is defensive only.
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
        let remaining = LINE_LEN - self.len;
        if text.len() <= remaining {
            for &byte in text.as_bytes() {
                self.push_byte(byte);
            }
            return;
        }
        let mut end = remaining;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        for &byte in &text.as_bytes()[..end] {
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
///
/// Only compiled with the `log` or `defmt` feature.
#[cfg(any(feature = "log", feature = "defmt"))]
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
}

/// Renders and emits one structured record.
///
/// Only compiled with the `log` or `defmt` feature. Without a backend the level
/// macros use a type-checked no-op expansion instead.
#[cfg(any(feature = "log", feature = "defmt"))]
pub fn record(level: Level, layer: &'static str, what: &str, body: impl FnOnce(&mut Line)) {
    let mut line = Line::new(layer);
    line.label(what);
    body(&mut line);
    emit(level, layer, line.as_str());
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
/// # use bt_core as core;
/// core::error!("hci", "initialization failed");
/// ```
#[macro_export]
macro_rules! error {
    ($($args:tt)*) => {{
        $crate::log_at!($crate::log::Level::Error, $($args)*)
    }};
}

/// Logs at the warning level.
#[macro_export]
macro_rules! warn {
    ($($args:tt)*) => {{
        $crate::log_at!($crate::log::Level::Warn, $($args)*)
    }};
}

/// Logs at the informational level.
#[macro_export]
macro_rules! info {
    ($($args:tt)*) => {{
        $crate::log_at!($crate::log::Level::Info, $($args)*)
    }};
}

/// Logs at the debug level.
#[macro_export]
macro_rules! debug {
    ($($args:tt)*) => {{
        $crate::log_at!($crate::log::Level::Debug, $($args)*)
    }};
}

/// Logs at the trace level (byte-level detail).
#[macro_export]
macro_rules! trace {
    ($($args:tt)*) => {{
        $crate::log_at!($crate::log::Level::Trace, $($args)*)
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn truncates_text_at_a_character_boundary() {
        let mut line = Line::new("x");
        line.label("msg");
        line.u16("id", 0x1234);
        line.text(&"\u{e9}".repeat(LINE_LEN));
        let rendered = line.as_str();
        assert!(rendered.starts_with("x: msg id=0x1234 \u{e9}"));
        assert_ne!(rendered, "<log>");
        assert!(rendered.len() <= LINE_LEN);
        assert!(rendered.chars().all(|ch| ch.is_ascii() || ch == '\u{e9}'));
    }

    #[test]
    #[deny(unused_variables)]
    fn macros_mark_arguments_as_used() {
        let cid = 0x0041u16;
        crate::info!("test", "used", u16("cid", cid));
    }

    #[cfg(not(any(feature = "log", feature = "defmt")))]
    #[test]
    fn noop_macros_do_not_evaluate_arguments() {
        use core::cell::Cell;

        let calls = Cell::new(0u32);
        let bump = || {
            calls.set(calls.get() + 1);
            1u16
        };
        crate::debug!("test", "noop", u16("cid", bump()), text("done"));
        crate::warn!("test", "noop", |line| {
            line.u16("cid", bump());
        });
        assert_eq!(calls.get(), 0);
    }
}
