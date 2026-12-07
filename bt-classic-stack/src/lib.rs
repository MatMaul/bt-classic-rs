//! `bt-classic-stack` — the composed Bluetooth Classic stack.
//!
//! This crate owns [`BluetoothStack`], the configuration and media bundles, and
//! the composition code that ties several profile crates around one shared
//! RFCOMM multiplexer. Applications that want the composed stack normally enter
//! through the `bt-classic` facade's `stack` module instead of depending on this
//! crate directly; the facade also re-exports the core and each profile crate.
//!
//! The profile crates in this workspace are independent sans-IO facades. An
//! application that enables several of them must register each profile's PSMs,
//! assign owners, route core events, poll and apply actions, share one RFCOMM
//! multiplexer, and aggregate timers. [`BluetoothStack`] does that work once:
//!
//! - one shared [`bt_classic_rfcomm::RfcommMux`] per ACL link, with inbound
//!   DLCs routed to HFP, HSP, SPP, PBAP, or MAP by server channel and subsequent
//!   traffic routed by DLCI,
//! - owner-tagged delivery of core events to the matching facade,
//! - action polling and application with the correct [`OwnerId`](bt_classic_core::OwnerId),
//! - deferred-action retries through one
//!   [`PendingActions`](bt_classic_core::PendingActions) bundle,
//! - aggregated deadlines for the session and every facade.
//!
//! # Features
//!
//! - `a2dp` — A2DP Audio Source.
//! - `avrcp` — AVRCP Target.
//! - `hfp` — HFP and HSP Audio Gateway engines (both are always constructed;
//!   [`AgConfig`] role flags or [`BluetoothStack::listen_for`] select which are
//!   enabled at listen time).
//! - `hsp` — also allow HSP to be enabled. Implies `hfp`.
//! - `spp` — SPP serial port over the shared session.
//! - `pbap` — PBAP Phonebook Server (PSE) over OBEX. Opt-in.
//! - `map` — MAP MAS and MNS servers over OBEX. Opt-in.
//! - `alloc`, `defmt`, `log` — forwarded to the profile crates.
//!
//! The default set enables the audio and serial profiles. `pbap` and `map` are
//! opt-in. PBAP PSE and MAP MAS share the OBEX L2CAP PSM, so `Config` exposes a
//! single `ObexServerConfig` choice; MAP MNS uses its own PSM and can coexist
//! with PBAP.
//!
//! # Entry points
//!
//! Depend on `bt-classic-stack` for the composed stack directly, or depend on
//! the `bt-classic` facade and enable its `stack` feature. See
//! `doc/ENTRY_POINTS.md` in the repository for the decision table.
//!
//! # Const generics
//!
//! [`BluetoothStack`] is generic over the shared RFCOMM capacities and the
//! profile event queues. All parameters default to the profile crates' defaults,
//! so `BluetoothStack<'a>` and [`DefaultBluetoothStack`] name the common case.
//! A constrained target can spell out smaller values directly, for example
//! `BluetoothStack<'a, 4, 512, 512, 8, 60, 8, 8>`.
//!
//! # Usage
//!
//! ```rust,ignore
//! let mut stack = BluetoothStack::new(Config::default(), Media::new()
//!     .with_a2dp(PcmRing::new(&mut A2DP_PCM))
//!     .with_audio_gateway(
//!         PcmBuffers::new(&mut HFP_TX, &mut HFP_RX),
//!         PcmBuffers::new(&mut HSP_TX, &mut HSP_RX),
//!     ))?;
//! // After Event::Ready:
//! stack.register(&mut core)?;
//! stack.listen(now)?;
//! // For each routed core event:
//! stack.handle_event(now, routed);
//! // Each service pass:
//! stack.service(now, &mut core)?;
//! ```
//!
//! # Scope
//!
//! One `BluetoothStack` represents one controller and one active ACL link,
//! matching the single-session model of the RFCOMM and profile facades. HID and
//! PAN are not composed; their L2CAP/SDP facades can be driven alongside this
//! stack with the core's owner routing. Other shared-session profiles can use
//! [`bt_classic_rfcomm::RfcommMux`] and [`bt_classic_rfcomm::RfcommRouter`]
//! directly, or pair `bt_classic_obex::drive_obex_for` with an OBEX facade.
//!
//! The crate is `no_std`, allocation-free by default, and denies
//! `unsafe_code`.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

mod config;
mod error;
mod stack;

#[cfg(feature = "hfp")]
pub use config::AgConfig;
#[cfg(any(feature = "pbap", feature = "map"))]
pub use config::ObexServerConfig;
pub use config::{
    Config, DEFAULT_AUDIO_EVENTS, DEFAULT_AUDIO_SCO_PACKET, DEFAULT_RFCOMM_DLCS,
    DEFAULT_RFCOMM_EVENTS, DEFAULT_RFCOMM_FRAME_SIZE, DEFAULT_RFCOMM_RX_BACKLOG,
    DEFAULT_RFCOMM_TX_CAPACITY, DEFAULT_SPP_EVENTS, Media,
};
pub use error::Error;
pub use stack::{BluetoothStack, DefaultBluetoothStack, RFCOMM_OWNER};

#[cfg(feature = "spp")]
pub use bt_classic_spp::SppView;
#[cfg(feature = "a2dp")]
pub use stack::A2DP_OWNER;
#[cfg(feature = "hfp")]
pub use stack::AUDIO_GATEWAY_OWNER;
#[cfg(feature = "avrcp")]
pub use stack::AVRCP_OWNER;
#[cfg(feature = "map")]
pub use stack::MAP_NOTIFICATION_OWNER;
#[cfg(any(feature = "pbap", feature = "map"))]
pub use stack::OBEX_OWNER;
#[cfg(feature = "spp")]
pub use stack::SPP_OWNER;
