//! No-op trace macros for builds without the `trace` feature.
//!
//! [`crate::trace`] is only compiled with the feature, and its macros are
//! exported from there. To let call sites stay unconditional, this module
//! exports the same macro names when the feature is off. The expansions are
//! empty, so the arguments are never evaluated and no record buffer is built.
//!
//! The two sets of definitions are selected by `#[cfg]` on the modules in
//! `lib.rs`. The `#[cfg]` has to sit on the definitions rather than inside a
//! single macro body: inside a `macro_rules!` expansion it is resolved against
//! the crate that *invokes* the macro, which is usually a profile crate with
//! its own `trace` feature.

/// Records a packet, for example `trace_packet!("rfcomm rx", frame)`.
///
/// Expands to nothing without the `trace` feature.
#[macro_export]
macro_rules! trace_packet {
    ($layer:expr, $bytes:expr) => {{}};
}

/// Records a structured event at trace level, for example
/// `trace_record!("avdtp rx", "signal", |line| { line.u8("seid", seid); })`.
///
/// Expands to nothing without the `trace` feature.
#[macro_export]
macro_rules! trace_record {
    ($layer:expr, $what:expr, |$line:ident| $body:block) => {{}};
}

/// Records a structured event at warning level.
///
/// Expands to nothing without the `trace` feature.
#[macro_export]
macro_rules! trace_warn {
    ($layer:expr, $what:expr, |$line:ident| $body:block) => {{}};
}

/// Records a protocol error with the bytes that caused it.
///
/// Expands to nothing without the `trace` feature.
#[macro_export]
macro_rules! trace_err {
    ($layer:expr, $what:expr, $bytes:expr) => {{}};
}
