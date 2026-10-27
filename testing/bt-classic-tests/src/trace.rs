//! Host-side logger for the library crates' packet traces.
//!
//! The library crates compile their trace records only with a `trace` feature.
//! This crate's `trace-log` feature enables that feature on every library crate
//! it depends on and installs a `log` logger that writes the rendered records to
//! standard error.
//!
//! Run a suite with the feature and `BT_TRACE` set:
//!
//! ```sh
//! BT_TRACE=l2cap cargo test -p bt-classic-tests --features trace-log -- --nocapture
//! ```
//!
//! `BT_TRACE=all` (or `BT_TRACE=1`) enables every layer. Any other value is a
//! prefix filter on the rendered record, whose first field is the layer name
//! (`hci rx acl`, `l2cap tx signaling`, `rfcomm rx`, `hfp at tx`, and so on).

/// Installs the trace logger when `BT_TRACE` is set.
///
/// Callers may invoke this unconditionally; without the `trace-log` feature it
/// does nothing. It is idempotent.
pub fn init() {
    #[cfg(feature = "trace-log")]
    install();
}

#[cfg(feature = "trace-log")]
fn install() {
    use std::sync::Once;

    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let Ok(value) = std::env::var("BT_TRACE") else {
            return;
        };
        let filter = if value.is_empty() || value == "1" || value == "all" {
            None
        } else {
            Some(value)
        };
        let _ = FILTER.set(filter);
        if log::set_logger(&LOGGER).is_ok() {
            log::set_max_level(log::LevelFilter::Trace);
        }
    });
}

#[cfg(feature = "trace-log")]
static LOGGER: TraceLogger = TraceLogger;

#[cfg(feature = "trace-log")]
static FILTER: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

#[cfg(feature = "trace-log")]
struct TraceLogger;

#[cfg(feature = "trace-log")]
impl log::Log for TraceLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Trace
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let message = record.args().to_string();
        if let Some(filter) = FILTER.get().and_then(|filter| filter.as_deref()) {
            if !message.starts_with(filter) {
                return;
            }
        }
        eprintln!("{message}");
    }

    fn flush(&self) {}
}
