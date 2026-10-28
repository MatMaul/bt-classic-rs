//! No-op level macros for builds without a logging backend.
//!
//! [`crate::log`] is only compiled when the `log` feature is enabled together
//! with a backend (`std` or `defmt`). To let call sites stay unconditional,
//! this module exports the same macro names otherwise. The expansions are
//! empty, so the arguments are never evaluated and no record buffer is built.
//!
//! The two sets of definitions are selected by `#[cfg]` on the modules in
//! `lib.rs`. The `#[cfg]` has to sit on the definitions rather than inside a
//! single macro body: inside a `macro_rules!` expansion it is resolved against
//! the crate that *invokes* the macro, which is usually a profile crate with
//! its own feature set.

/// No-op expansion for the level macros. See `crate::log::log_at`.
#[doc(hidden)]
#[macro_export]
macro_rules! log_at {
    ($($args:tt)*) => {{}};
}

/// Logs at the error level. Expands to nothing without a logging backend.
#[macro_export]
macro_rules! error {
    ($($args:tt)*) => {{}};
}

/// Logs at the warning level. Expands to nothing without a logging backend.
#[macro_export]
macro_rules! warn {
    ($($args:tt)*) => {{}};
}

/// Logs at the informational level. Expands to nothing without a logging
/// backend.
#[macro_export]
macro_rules! info {
    ($($args:tt)*) => {{}};
}

/// Logs at the debug level. Expands to nothing without a logging backend.
#[macro_export]
macro_rules! debug {
    ($($args:tt)*) => {{}};
}

/// Logs at the trace level. Expands to nothing without a logging backend.
#[macro_export]
macro_rules! trace {
    ($($args:tt)*) => {{}};
}
