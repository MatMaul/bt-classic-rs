//! Host-side logger for the library crates' log records.
//!
//! The library crates compile their log records only with logging enabled.
//! This crate's `log` feature enables the `log` backend on every library crate
//! it depends on and installs a `log` logger that writes the rendered records to
//! standard error.
//!
//! Run a suite with the feature and `BT_LOG` set:
//!
//! ```sh
//! BT_LOG=l2cap cargo test -p bt-classic-tests --features log -- --nocapture
//! ```
//!
//! `BT_LOG` accepts a global level plus per-module overrides:
//! `BT_LOG=info,l2cap=debug` prints info records everywhere and debug records
//! for L2CAP. A module name matches the record's layer as a prefix, and a bare
//! module name (`BT_LOG=l2cap`) enables every level for it. Levels are `error`,
//! `warn`, `info`, `debug`, `trace`, and `off`; `all` and `1` mean `trace`.
//! Packet byte dumps appear only at the HCI boundary; other layers emit
//! decision records.

/// Installs the log logger when `BT_LOG` is set.
///
/// Callers may invoke this unconditionally; without the `log` feature it
/// does nothing. It is idempotent.
pub fn init() {
    #[cfg(feature = "log")]
    install();
}

#[cfg(feature = "log")]
fn install() {
    use std::sync::Once;

    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let Ok(value) = std::env::var("BT_LOG") else {
            return;
        };
        let filter = Filter::parse(&value);
        let max_level = filter.max_level();
        let _ = FILTER.set(filter);
        if ::log::set_logger(&LOGGER).is_ok() {
            ::log::set_max_level(max_level);
        }
    });
}

#[cfg(feature = "log")]
static LOGGER: HostLogger = HostLogger;

#[cfg(feature = "log")]
static FILTER: std::sync::OnceLock<Filter> = std::sync::OnceLock::new();

#[cfg(feature = "log")]
struct HostLogger;

#[cfg(feature = "log")]
impl ::log::Log for HostLogger {
    fn enabled(&self, metadata: &::log::Metadata<'_>) -> bool {
        FILTER.get().is_some_and(|filter| {
            filter.enabled(metadata.target(), metadata.level().to_level_filter())
        })
    }

    fn log(&self, record: &::log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        eprintln!("{}", record.args());
    }

    fn flush(&self) {}
}

/// Host-side `BT_LOG` filter.
///
/// The record target is the layer passed to the level macros, so a directive
/// such as `l2cap=debug` selects the L2CAP records while the global level
/// applies to everything else.
#[cfg(feature = "log")]
struct Filter {
    global: ::log::LevelFilter,
    modules: Vec<(String, ::log::LevelFilter)>,
}

#[cfg(feature = "log")]
impl Filter {
    fn parse(value: &str) -> Self {
        let mut filter = Filter {
            global: ::log::LevelFilter::Off,
            modules: Vec::new(),
        };
        // A bare `BT_LOG=` keeps the old "everything" behaviour.
        if value.trim().is_empty() {
            filter.global = ::log::LevelFilter::Trace;
            return filter;
        }
        for directive in value
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
        {
            if let Some((module, level)) = directive.split_once('=') {
                if let Some(level) = parse_level(level.trim()) {
                    filter.modules.push((module.trim().to_owned(), level));
                }
            } else if let Some(level) = parse_level(directive) {
                filter.global = level;
            } else {
                // A bare module name enables every level for that module.
                filter
                    .modules
                    .push((directive.to_owned(), ::log::LevelFilter::Trace));
            }
        }
        filter
    }

    fn enabled(&self, target: &str, level: ::log::LevelFilter) -> bool {
        let allowed = self
            .modules
            .iter()
            .filter(|(module, _)| target.starts_with(module.as_str()))
            .max_by_key(|(module, _)| module.len())
            .map_or(self.global, |(_, level)| *level);
        allowed != ::log::LevelFilter::Off && level <= allowed
    }

    fn max_level(&self) -> ::log::LevelFilter {
        self.modules
            .iter()
            .map(|(_, level)| *level)
            .chain(std::iter::once(self.global))
            .max()
            .unwrap_or(::log::LevelFilter::Off)
    }
}

#[cfg(feature = "log")]
fn parse_level(value: &str) -> Option<::log::LevelFilter> {
    match value.to_ascii_lowercase().as_str() {
        "all" | "1" => Some(::log::LevelFilter::Trace),
        "error" => Some(::log::LevelFilter::Error),
        "warn" => Some(::log::LevelFilter::Warn),
        "info" => Some(::log::LevelFilter::Info),
        "debug" => Some(::log::LevelFilter::Debug),
        "trace" => Some(::log::LevelFilter::Trace),
        "off" | "none" => Some(::log::LevelFilter::Off),
        _ => None,
    }
}

#[cfg(all(test, feature = "log"))]
mod tests {
    use super::*;
    use ::log::LevelFilter;

    #[test]
    fn global_level_applies_until_overridden() {
        let filter = Filter::parse("info,l2cap=debug");
        assert!(filter.enabled("rfcomm", LevelFilter::Info));
        assert!(!filter.enabled("rfcomm", LevelFilter::Debug));
        assert!(filter.enabled("l2cap", LevelFilter::Debug));
        assert!(!filter.enabled("l2cap", LevelFilter::Trace));
    }

    #[test]
    fn bare_module_enables_every_level() {
        let filter = Filter::parse("l2cap");
        assert!(filter.enabled("l2cap", LevelFilter::Trace));
        assert!(!filter.enabled("hci", LevelFilter::Error));
    }

    #[test]
    fn off_disables_everything_but_named_modules() {
        let filter = Filter::parse("off,hci=trace");
        assert!(filter.enabled("hci", LevelFilter::Trace));
        assert!(!filter.enabled("l2cap", LevelFilter::Error));
    }

    #[test]
    fn longest_module_prefix_wins() {
        let filter = Filter::parse("l2c=trace,l2cap=debug");
        assert!(filter.enabled("l2cap", LevelFilter::Debug));
        assert!(!filter.enabled("l2cap", LevelFilter::Trace));
    }

    #[test]
    fn max_level_covers_every_module() {
        assert_eq!(
            Filter::parse("off,hci=trace,l2cap=warn").max_level(),
            LevelFilter::Trace
        );
    }

    #[test]
    fn empty_value_enables_every_record() {
        assert_eq!(Filter::parse("").max_level(), LevelFilter::Trace);
    }
}
