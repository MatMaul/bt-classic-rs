//! `bt-classic-hfp` — sans-IO HSP and HFP profiles built on `bt-classic-core`.
//!
//! The crate is layered:
//!
//! - [`hsp`] — Headset Profile 1.2: the Headset and Audio Gateway facades, the
//!   bounded AT command engine, HSP SDP records, and SCO audio routing.
//!
//! # Contract
//!
//! The application drives the core `Stack` as usual and forwards the relevant
//! core events through [`hsp::HspInput`] to one facade per ACL connection. The
//! facade returns [`hsp::HspAction`] values that are applied to the core:
//! SDP, L2CAP/RFCOMM, and SCO operations. Actions must be delivered before
//! polling again.
//!
//! PCM is application-owned. Both roles expose a bounded ring of 8 kHz, 8-bit
//! mono samples; the controller applies CVSD for an HSP SCO link. The profile
//! reports underrun, overrun, and audio-link state changes.
//!
//! The profile owns no clock and performs no I/O.
//!
//! The crate is `no_std`, allocation-free, and denies `unsafe_code`.

#![no_std]
#![deny(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod error;
pub mod hsp;

pub use error::Error;
/// Alias for [`Error`] using the name from the implementation plan.
pub type HfpError = Error;
pub use hsp::{
    DEFAULT_MAX_EVENTS, DEFAULT_PCM_SAMPLES, DEFAULT_SCO_PACKET, DefaultHspAudioGateway,
    DefaultHspHeadset, HspAction, HspAudioGateway, HspConfig, HspEvent, HspFacade, HspHeadset,
    HspInput, HspRole, HspState,
};
