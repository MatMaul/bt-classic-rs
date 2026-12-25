//! Application setup shared by the embassy adapter examples.
//!
//! Profile event handling and action application live in the profile crates
//! (`handle_core_event` and `Action::apply`); this module only holds the
//! transport, address, and link-security helpers the examples use to open a
//! Linux HCI device.

#![allow(dead_code)]

use bt_classic_core::{HostConfig, SecurityManager, SecurityNotice};
use bt_core::{BdAddr, Instant, LinkKey, PinCode};

/// The RFCOMM PSM used by the Audio Gateway in the example.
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

/// Parses a 128-bit link key as 32 hex digits.
///
/// `:` and `-` separators are ignored, so both a raw dump and a
/// colon-separated spelling are accepted.
pub fn parse_link_key(text: &str) -> Option<LinkKey> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    if digits.len() != 32 {
        return None;
    }

    let mut bytes = [0u8; 16];
    for (index, chunk) in digits.chunks(2).enumerate() {
        let high = (chunk[0] as char).to_digit(16)? as u8;
        let low = (chunk[1] as char).to_digit(16)? as u8;
        bytes[index] = (high << 4) | low;
    }
    Some(LinkKey::new(bytes))
}

/// Renders a link key as 32 lowercase hex digits, the form [`parse_link_key`]
/// accepts.
pub fn format_link_key(key: &LinkKey) -> String {
    use std::fmt::Write as _;

    let mut text = String::with_capacity(32);
    for byte in key.as_bytes() {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Base stack configuration shared by the examples.
pub fn host_config(name: &str) -> HostConfig {
    HostConfig {
        local_name: name.try_into().unwrap_or_default(),
        ..HostConfig::default()
    }
}

/// Installs the `log` logger used by the library crates' log records.
///
/// `BT_LOG` selects the records to print. It accepts a global level plus
/// per-module overrides:
///
/// ```text
/// BT_LOG=trace                       # every record
/// BT_LOG=info,l2cap=debug            # info globally, debug for l2cap
/// BT_LOG=off,hci=trace,rfcomm=warn   # only those two modules
/// BT_LOG=l2cap                       # one module, every level
/// ```
///
/// Levels are `error`, `warn`, `info`, `debug`, `trace`, and `off`; `all` and
/// `1` mean `trace`. A module name matches the record's layer as a prefix. With
/// `BT_LOG` unset, nothing is installed.
///
/// The examples enable the libraries' `log` backend through this crate's
/// `log` feature: `cargo run --example audio_source --features log`. Without
/// it the library crates contain no log code and this logger stays silent.
pub fn init_log() {
    if std::env::var_os("BT_LOG").is_some() && !cfg!(feature = "log") {
        eprintln!(
            "BT_LOG is set, but this build has no library log records; \
             rebuild with `--features log`"
        );
    }

    use std::sync::Once;

    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let Ok(value) = std::env::var("BT_LOG") else {
            return;
        };
        let filter = Filter::parse(&value);
        let max_level = filter.max_level();
        let _ = FILTER.set(filter);
        if log::set_logger(&LOGGER).is_ok() {
            log::set_max_level(max_level);
        }
    });
}

static LOGGER: HostLogger = HostLogger;
static FILTER: std::sync::OnceLock<Filter> = std::sync::OnceLock::new();

struct HostLogger;

impl log::Log for HostLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        FILTER.get().is_some_and(|filter| {
            filter.enabled(metadata.target(), metadata.level().to_level_filter())
        })
    }

    fn log(&self, record: &log::Record<'_>) {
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
struct Filter {
    global: log::LevelFilter,
    modules: Vec<(String, log::LevelFilter)>,
}

impl Filter {
    fn parse(value: &str) -> Self {
        let mut filter = Filter {
            global: log::LevelFilter::Off,
            modules: Vec::new(),
        };
        // A bare `BT_LOG=` keeps the old "everything" behaviour.
        if value.trim().is_empty() {
            filter.global = log::LevelFilter::Trace;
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
                    .push((directive.to_owned(), log::LevelFilter::Trace));
            }
        }
        filter
    }

    fn enabled(&self, target: &str, level: log::LevelFilter) -> bool {
        let allowed = self
            .modules
            .iter()
            .filter(|(module, _)| target.starts_with(module.as_str()))
            .max_by_key(|(module, _)| module.len())
            .map_or(self.global, |(_, level)| *level);
        allowed != log::LevelFilter::Off && level <= allowed
    }

    fn max_level(&self) -> log::LevelFilter {
        self.modules
            .iter()
            .map(|(_, level)| *level)
            .chain(std::iter::once(self.global))
            .max()
            .unwrap_or(log::LevelFilter::Off)
    }
}

fn parse_level(value: &str) -> Option<log::LevelFilter> {
    match value.to_ascii_lowercase().as_str() {
        "all" | "1" => Some(log::LevelFilter::Trace),
        "error" => Some(log::LevelFilter::Error),
        "warn" => Some(log::LevelFilter::Warn),
        "info" => Some(log::LevelFilter::Info),
        "debug" => Some(log::LevelFilter::Debug),
        "trace" => Some(log::LevelFilter::Trace),
        "off" | "none" => Some(log::LevelFilter::Off),
        _ => None,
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
        .unwrap_or_else(|| PinCode::new(b"0000").expect("0000 is a valid PIN"))
}

/// Creates the link-security manager shared by the example applications.
///
/// The manager answers SSP with a NoInputNoOutput policy (Just Works) and uses
/// the PIN configured in `pin_var` (default `0000`) for legacy pairing.
pub fn security_manager(pin_var: &str) -> SecurityManager {
    SecurityManager::new(pin_from_env(pin_var))
}

/// Prints a security notice produced by [`SecurityManager::poll_notice`].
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
        SecurityNotice::SimplePairingComplete { addr, status, .. } => {
            println!("secure simple pairing complete for {addr}: {status:?}");
        }
        SecurityNotice::AuthenticationComplete { addr, status, .. } => {
            println!("authentication complete for {addr}: {status:?}");
        }
        SecurityNotice::EncryptionChanged {
            status,
            encryption,
            key_size,
            ..
        } => {
            let key_size = key_size.map_or_else(|| "unknown".to_string(), |size| size.to_string());
            println!("encryption {encryption:?} (key size {key_size}, status {status:?})");
        }
        SecurityNotice::SecurityRequired {
            handle,
            psm,
            requirements,
        } => {
            println!("security required on {handle:?} for PSM {psm:#06x}: {requirements:?}");
        }
        SecurityNotice::ReplyFailed {
            addr,
            kind,
            status,
            prompt_available,
        } => {
            if *prompt_available {
                println!(
                    "security reply failed for {addr} ({kind:?}): {status:?}; the prompt is still \
                     outstanding and can be answered again"
                );
            } else {
                println!(
                    "security prompt for {addr} ({kind:?}) is no longer available: {status:?}"
                );
            }
        }
        SecurityNotice::ActionFailed {
            addr,
            action,
            error,
        } => {
            println!("security action {action:?} for {addr:?} failed: {error:?}");
        }
        SecurityNotice::AuthenticatedUnencrypted { handle, ready } => {
            println!(
                "link {handle:?} is authenticated without encryption (ready: {ready}); \
                 enable encryption before starting a profile that needs it"
            );
        }
        SecurityNotice::LinkAbandoned { handle } => {
            println!("security manager abandoned the procedure on link {handle:?}");
        }
    }
}
