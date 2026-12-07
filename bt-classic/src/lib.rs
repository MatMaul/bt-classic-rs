//! `bt-classic` — the documented entry point for Bluetooth Classic.
//!
//! This crate is a thin facade. It contains no protocol or composition logic of
//! its own; it re-exports the workspace crates so an application can pick one
//! import root and enable only the features it needs:
//!
//! - [`core`] is always available: the sans-IO BR/EDR host core.
//! - The profile modules (`a2dp`, `avrcp`, `hfp`, `spp`, `pbap`, `map`, `hid`,
//!   and `pan`) are feature-gated re-exports of the standalone profile crates.
//! - [`stack`] is the composed stack behind the `stack` feature: one shared
//!   RFCOMM multiplexer over several profiles.
//! - [`prelude`] re-exports the common core vocabulary only.
//!
//! # Choosing an entry point
//!
//! - A single HID, PAN, or other L2CAP/SDP profile: enable that profile feature
//!   and drive the profile facade alongside [`core::DefaultStack`].
//! - Several profiles that share one RFCOMM multiplexer: enable `stack` and the
//!   profile features, then use [`stack::BluetoothStack`].
//! - Only the low-level host: use [`core`].
//!
//! See `doc/ENTRY_POINTS.md` in the repository for the full decision table and
//! minimal examples.
//!
//! # Features
//!
//! `default = []`. Every module is opt-in except [`core`].
//!
//! - `stack` — the composed [`stack`] module (`bt-classic-stack`).
//! - `a2dp`, `avrcp`, `hfp`, `hsp`, `spp`, `pbap`, `map`, `hid`, `pan` — the
//!   matching profile module. `hfp` and `hsp` are separate crates and separate
//!   features. When `stack` is also enabled, the profile is composed into the
//!   stack as well.
//! - `audio-gateway` — `a2dp`, `avrcp`, `hfp`, and `hsp`.
//! - `obex-server` — `pbap` and `map`.
//! - `alloc`, `log`, `defmt` — forwarded to the enabled crates.
//!
//! The crate is `no_std`, allocation-free by default, and denies
//! `unsafe_code`.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

/// The sans-IO Bluetooth Classic host core.
///
/// This re-export is always available.
pub use bt_classic_core as core;

#[cfg(feature = "a2dp")]
/// The A2DP Audio Source profile.
pub use bt_classic_a2dp as a2dp;
#[cfg(feature = "avrcp")]
/// The AVRCP Target profile.
pub use bt_classic_avrcp as avrcp;
#[cfg(feature = "hfp")]
/// The Hands-Free Profile.
pub use bt_classic_hfp as hfp;
#[cfg(feature = "hid")]
/// The HID Profile (HIDP) host and device.
pub use bt_classic_hid as hid;
#[cfg(feature = "hsp")]
/// The Headset Profile.
pub use bt_classic_hsp as hsp;
#[cfg(feature = "map")]
/// The Message Access Profile.
pub use bt_classic_map as map;
#[cfg(feature = "pan")]
/// The Personal Area Networking (PAN/BNEP) profile.
pub use bt_classic_pan as pan;
#[cfg(feature = "pbap")]
/// The Phonebook Access Profile.
pub use bt_classic_pbap as pbap;
#[cfg(feature = "spp")]
/// The Serial Port Profile.
pub use bt_classic_spp as spp;

#[cfg(feature = "stack")]
/// The composed stack: one shared RFCOMM multiplexer over several profiles.
pub use bt_classic_stack as stack;

/// The common core vocabulary.
///
/// This prelude contains only types from [`core`]; it deliberately re-exports
/// no profile or composed-stack items.
pub mod prelude {
    pub use crate::core::{
        BdAddr, ClassOfDevice, ConnHandle, Duration, Error, Event, Instant, IoCapabilities,
        L2capAction, L2capEvent, LinkEvent, LinkKey, OwnerId, PendingActions, PinCode, RoutedEvent,
        SdpConfig, SdpEvent, SecurityManager, SecurityRequirements, ServiceRecord, Stack,
        StackConfig, StackOps, Status, Uuid, well_known,
    };
    pub use crate::core::{DefaultStack, sdp_records};
}
