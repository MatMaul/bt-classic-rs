//! No-op level macro expansion for builds without a logging backend.
//!
//! The backend `log_at!` in [`crate::log`] renders and emits records. Without a
//! backend, this module exports a `log_at!` with the same grammar whose
//! expansion type-checks and borrow-checks the arguments behind a statically
//! false branch. Call sites stay unconditional, variables used only in log
//! arguments are still considered used, and a release build eliminates the dead
//! branch.
//!
//! The level macros themselves are always defined in [`crate::log`]; only the
//! shared `log_at!` expansion is selected by `#[cfg]` here. The `#[cfg]` has to
//! sit on the definitions rather than inside a single macro body: inside a
//! `macro_rules!` expansion it is resolved against the crate that *invokes* the
//! macro, which is usually a profile crate with its own feature set.

/// No-op expansion for the level macros. See `crate::log::log_at`.
///
/// Mirrors the backend grammar and places the body behind `if false`, so the
/// arguments are type-checked and considered used without emitting code.
#[doc(hidden)]
#[macro_export]
macro_rules! log_at {
    // Conditional or looped body.
    ($level:expr, $layer:expr, $what:expr, |$line:ident| $body:block) => {{
        if false {
            let _: $crate::log::Level = $level;
            let _: &'static str = $layer;
            let mut line = $crate::log::Line::new($layer);
            line.label($what);
            (|$line: &mut $crate::log::Line| -> () { $body })(&mut line);
        }
    }};
    // Compact field list: each entry is one `Line` method call.
    ($level:expr, $layer:expr, $what:expr $(, $method:ident($($arg:expr),* $(,)?))* $(,)?) => {{
        if false {
            let _: $crate::log::Level = $level;
            let _: &'static str = $layer;
            let mut line = $crate::log::Line::new($layer);
            line.label($what);
            (|_line: &mut $crate::log::Line| -> () {
                $( _line.$method($($arg),*); )*
            })(&mut line);
        }
    }};
}
