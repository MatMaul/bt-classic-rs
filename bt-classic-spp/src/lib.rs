//! `bt-classic-spp` — a sans-IO Serial Port Profile (SPP) facade built on
//! `bt-classic-core` and `bt-classic-rfcomm`.
//!
//! SPP emulates a serial cable over RFCOMM. The crate provides:
//!
//! - [`Spp`] — one serial-port facade per ACL connection, with client and
//!   server roles. It owns an RFCOMM multiplexer for standalone use.
//! - [`SppCore`] — the same state machine without an owned session, for
//!   applications that share one multiplexer with HFP, HSP, and the OBEX
//!   profiles.
//! - [`sdp`] — the Serial Port service record (`0x1101`), server-channel
//!   parsing, and client-side discovery.
//! - [`SppConfig`], [`SppState`], and [`SppEvent`] — the application-facing
//!   configuration, state, and event surface.
//!
//! # Contract
//!
//! The application drives the core `Host` as usual and forwards the relevant
//! core [`Event`](bt_classic_core::Event) values to one [`Spp`] per ACL
//! connection. The facade returns [`bt_classic_core::L2capAction`] values that
//! are applied to the core: SDP discovery, RFCOMM multiplexer startup, and
//! L2CAP data. Actions must be delivered before polling again.
//!
//! Register the RFCOMM PSM with [`Spp::register_psms`]. A server calls
//! [`Spp::listen`] on its configured RFCOMM server channel; a client calls
//! [`Spp::connect`] and the peer's channel is discovered through SDP. The
//! application exchanges a byte stream with [`Spp::send`] and
//! [`SppEvent::Data`].
//!
//! The crate is `no_std`, allocation-free, and denies `unsafe_code`.
//!
//! # See also
//!
//! `doc/profiles/SPP.md` for SDP records, roles, flow control, and
//! interoperability notes.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

mod error;
pub mod sdp;

mod profile;
mod session;
mod shared;
mod view;

/// Composes a static SDP service record. See [`bt_classic_core::sdp_record`].
pub use bt_classic_core::sdp_record;
pub use bt_classic_core::sdp_record_value;

pub use bt_classic_rfcomm::ServerChannel;

pub use error::Error;
pub use profile::{SppConfig, SppEvent, SppState};
pub use session::{DefaultSpp, Spp};
pub use shared::{DefaultSppCore, SppCore};
pub use view::SppView;

/// Re-exported for applications that build an SPP service record.
pub use sdp::{SERIAL_PORT_HANDLE, SPP_PROFILE, SPP_VERSION};
