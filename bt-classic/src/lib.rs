//! `bt-classic` — the documented entry point for Bluetooth Classic.
//!
//! This crate is a thin facade. It contains no protocol or composition logic of
//! its own; it re-exports the workspace crates so an application can pick one
//! import root and enable only the features it needs:
//!
//! - [`core`] is always available: the sans-IO BR/EDR host core.
//! - The profile modules (`a2dp`, `avrcp`, `hfp`, `hsp`, `spp`, `pbap`, `map`,
//!   `hid`, and `pan`) are feature-gated re-exports of the standalone profile
//!   crates.
//! - `stack` is the composed stack behind the `stack` feature: one shared
//!   RFCOMM multiplexer over several profiles.
//! - [`prelude`] re-exports the common core vocabulary only.
//!
//! # Choosing an entry point
//!
//! - A single HID, PAN, or other L2CAP/SDP profile: enable that profile feature
//!   and drive the profile facade alongside [`core::DefaultHost`].
//! - Several profiles that share one RFCOMM multiplexer: enable `stack` and the
//!   profile features here, enable the role features on `bt-classic-stack`, then
//!   use `stack::ComposedStack`.
//! - Only the low-level host: use [`core`].
//!
//! See `doc/ENTRY_POINTS.md` in the repository for the full decision table and
//! minimal examples.
//!
//! # Features
//!
//! `default = []`. Every module is opt-in except [`core`].
//!
//! - `stack` — the composed `stack` module (`bt-classic-stack`). The role each
//!   profile builds is selected with `bt-classic-stack`'s role features, so a
//!   composed application also depends on that crate.
//! - `a2dp`, `avrcp`, `hfp`, `hsp`, `spp`, `pbap`, `map`, `hid`, `pan` — the
//!   matching profile module. A profile module exposes both directions of its
//!   profile; this facade does not select a side.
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
/// The A2DP profile (Audio Source and Sink facades).
pub use bt_classic_a2dp as a2dp;
#[cfg(feature = "avrcp")]
/// The AVRCP profile (Controller and Target facades).
pub use bt_classic_avrcp as avrcp;
#[cfg(feature = "hfp")]
/// The Hands-Free Profile (Hands-Free and Audio Gateway facades).
pub use bt_classic_hfp as hfp;
#[cfg(feature = "hid")]
/// The HID Profile (HIDP) host and device.
pub use bt_classic_hid as hid;
#[cfg(feature = "hsp")]
/// The Headset Profile (Headset and Audio Gateway facades).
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
/// This prelude re-exports the shared substrate from `bt_core` and the host
/// types from [`core`]; it deliberately re-exports no profile or composed-stack
/// items.
pub mod prelude {
    pub use crate::core::{DefaultHost, sdp_services, sdp_services_from_records};
    pub use crate::core::{
        Event, Host, HostConfig, HostOps, L2capAction, L2capEvent, LinkEvent, OwnerId,
        PendingActions, RoutedEvent, SdpConfig, SdpEvent, SecurityLevel, SecurityManager,
        SecurityRequirements, Service, ServiceRecord, ServiceSet, StoredLinkKey,
    };
    pub use bt_core::{
        AuthenticationRequirements, BdAddr, ClassOfDevice, ConnHandle, Duration, Error, Instant,
        IoCapabilities, LinkKey, LinkKeyType, MajorDeviceClass, PinCode, ServiceClass, Status,
        Uuid, well_known,
    };
}
