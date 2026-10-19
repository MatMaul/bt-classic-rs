//! `bt-classic-a2dp` — a sans-IO A2DP profile built on `bt-classic-core`.
//!
//! M8 provides the AVDTP signaling layer and stream-endpoint model. The crate
//! is codec-agnostic: service capabilities are carried as bounded opaque blobs
//! so the profile layer (M9–M10) can supply and validate the media-codec
//! category.
//!
//! # Contract
//!
//! The application drives the core L2CAP layer as usual and forwards the
//! relevant core events to an [`avdtp::Session`] through
//! [`avdtp::Session::handle_core_event`]. The session emits
//! [`avdtp::Action`] values that are applied to the core (`l2cap_connect`,
//! `l2cap_accept`, `l2cap_reject`, `l2cap_send`, `l2cap_disconnect`).
//!
//! The session owns no clock and performs no I/O.
//!
//! # Layers
//!
//! - [`avdtp::signal`] — AVDTP signaling, capability, and SEP-info codecs.
//! - [`avdtp::sep`] — stream endpoints and bounded capability stores.
//! - [`avdtp::Session`] — signaling and stream state machines.
//!
//! The crate is `no_std`, allocation-free, and denies `unsafe_code`.

#![no_std]
#![deny(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod avdtp;
pub mod error;

pub use error::Error;

/// The L2CAP PSM used by AVDTP signaling and media transport.
pub const AVDTP_PSM: u16 = avdtp::signal::AVDTP_PSM;
