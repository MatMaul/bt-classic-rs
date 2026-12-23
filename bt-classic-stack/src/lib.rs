//! `bt-classic-stack` — the composed Bluetooth Classic stack.
//!
//! This crate owns [`ComposedStack`], the configuration and media bundles, and
//! the composition code that ties several profile crates around one shared
//! RFCOMM multiplexer. The role features live here: a composed application that
//! uses the `bt-classic` facade for its module and `stack` re-exports also
//! depends on this crate to select the role each profile builds.
//!
//! The profile crates in this workspace are independent sans-IO facades. An
//! application that enables several of them must register each profile's PSMs,
//! assign owners, route core events, poll and apply actions, share one RFCOMM
//! multiplexer, and aggregate timers. [`ComposedStack`] does that work once:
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
//! Features name the role they compose. A2DP, AVRCP, HFP, and HSP each have two
//! role features; enable the direction the device implements. Both directions
//! of one profile may be compiled together (as `--all-features` does), but a
//! running stack selects exactly one role per profile through [`Config`].
//!
//! - `a2dp-source`, `a2dp-sink` — A2DP Source or Sink.
//! - `avrcp-target`, `avrcp-controller` — AVRCP Target or Controller.
//! - `hfp-ag`, `hfp-hf` — HFP Audio Gateway or Hands-Free unit.
//! - `hsp-ag`, `hsp-hs` — HSP Audio Gateway or Headset.
//! - `spp` — SPP serial port over the shared session.
//! - `pbap-server` — PBAP Phonebook Server Equipment (PSE) over OBEX. Opt-in.
//! - `map-server` — MAP MAS and MNS servers over OBEX. Opt-in.
//! - `alloc`, `defmt`, `log` — forwarded to the profile crates.
//!
//! The default set enables the source-side audio and serial profiles.
//! `pbap-server` and `map-server` are opt-in. PBAP PSE and MAP MAS share the
//! OBEX L2CAP PSM, so `Config` exposes a single `ObexServerConfig` choice; MAP
//! MNS uses its own PSM and can coexist with PBAP.
//!
//! # Entry points
//!
//! Depend on `bt-classic-stack` for the composed stack directly. A composed
//! application can also enable the `bt-classic` facade's `stack` feature for the
//! re-export and its profile features for the standalone modules; the role
//! features still come from this crate. See `doc/ENTRY_POINTS.md` in the
//! repository for the decision table.
//!
//! # Const generics
//!
//! [`ComposedStack`] is generic over the shared RFCOMM capacities and the
//! profile event queues. All parameters default to the profile crates' defaults,
//! so `ComposedStack<'a>` and [`DefaultComposedStack`] name the common case.
//! A constrained target can spell out smaller values directly, for example
//! `ComposedStack<'a, 4, 512, 512, 8, 60, 8, 8>`.
//!
//! # Usage
//!
//! ```rust,ignore
//! let mut config = Config::default();
//! // The same registry drives SDP and the stack's bearer registration.
//! config.services = SERVICES;
//! let sdp = config.sdp();
//! let mut stack = ComposedStack::new(config, Media::new()
//!     .with_a2dp(PcmRing::new(&mut A2DP_PCM))
//!     .with_hfp(PcmBuffers::new(&mut HFP_TX, &mut HFP_RX))
//!     .with_hsp(PcmBuffers::new(&mut HSP_TX, &mut HSP_RX)))?;
//! // Build the Host with `HostConfig { sdp, ..Default::default() }`.
//! // After Event::Ready:
//! stack.register(&mut core)?;
//! stack.listen(now)?;
//! // For each routed core event:
//! stack.handle_event(now, routed)?;
//! // Each service pass:
//! stack.service(now, &mut core)?;
//! ```
//!
//! # Scope
//!
//! One `ComposedStack` represents one controller and one active ACL link,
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
mod plan;
mod stack;

#[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
pub use config::A2dpRoleConfig;
#[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
pub use config::AvrcpRoleConfig;
#[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
pub use config::HfpRoleConfig;
#[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
pub use config::HspRoleConfig;
#[cfg(any(feature = "pbap-server", feature = "map-server"))]
pub use config::ObexServerConfig;
pub use config::{
    Config, DEFAULT_AUDIO_EVENTS, DEFAULT_AUDIO_SCO_PACKET, DEFAULT_RFCOMM_DLCS,
    DEFAULT_RFCOMM_EVENTS, DEFAULT_RFCOMM_FRAME_SIZE, DEFAULT_RFCOMM_RX_BACKLOG,
    DEFAULT_RFCOMM_TX_CAPACITY, DEFAULT_SPP_EVENTS, Media,
};
pub use error::Error;
pub use plan::{PlanError, ServicePlan, Slot};
pub use stack::{ComposedStack, DefaultComposedStack, RFCOMM_OWNER};

#[cfg(feature = "spp")]
pub use bt_classic_spp::SppView;
#[cfg(any(feature = "a2dp-source", feature = "a2dp-sink"))]
pub use stack::A2DP_OWNER;
#[cfg(any(
    feature = "hfp-ag",
    feature = "hfp-hf",
    feature = "hsp-ag",
    feature = "hsp-hs"
))]
pub use stack::AUDIO_OWNER;
#[cfg(any(feature = "avrcp-target", feature = "avrcp-controller"))]
pub use stack::AVRCP_OWNER;
#[cfg(any(feature = "hfp-ag", feature = "hfp-hf"))]
pub use stack::HFP_OWNER;
#[cfg(any(feature = "hsp-ag", feature = "hsp-hs"))]
pub use stack::HSP_OWNER;
#[cfg(feature = "map-server")]
pub use stack::MAP_NOTIFICATION_OWNER;
#[cfg(any(feature = "pbap-server", feature = "map-server"))]
pub use stack::OBEX_OWNER;
#[cfg(feature = "spp")]
pub use stack::SPP_OWNER;
