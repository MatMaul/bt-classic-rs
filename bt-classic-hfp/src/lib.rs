//! `bt-classic-hfp` — sans-IO HSP and HFP profiles built on `bt-classic-core`.
//!
//! The crate is layered:
//!
//! - [`hsp`] — Headset Profile 1.2: the Headset and Audio Gateway facades, the
//!   bounded AT command engine, HSP SDP records, and SCO audio routing.
//! - [`hfp`] — Hands-Free Profile: the Hands-Free unit and Audio Gateway
//!   facades, the SLC state machine, indicator and call control, CVSD and mSBC
//!   codec negotiation, HFP SDP records, and SCO/eSCO audio routing.
//! - [`gateway`] — a combined HFP and HSP Audio Gateway core. It does not own
//!   an RFCOMM session; a composed application supplies one multiplexer and the
//!   core routes each inbound DLCI to the engine that advertised the server
//!   channel.
//!
//! Profile crates expose single-profile facades and session-less cores;
//! combinations of profiles that share one multiplexer live in
//! `bt-classic-stack`.
//!
//! # Contract
//!
//! The application drives the core `Stack` as usual and forwards the relevant
//! core events through [`hsp::HspFacade::handle_core_event`] or
//! [`hfp::HfpFacade::handle_core_event`] to one facade per ACL connection. The
//! facade returns [`hsp::HspAction`] or [`hfp::HfpAction`] values that are
//! applied to the core: SDP, L2CAP/RFCOMM, and SCO operations. Actions must be
//! delivered before polling again.
//!
//! [`gateway::GatewayCore`] serves both Audio Gateway profiles over one
//! caller-owned RFCOMM multiplexer: it consumes the core event stream through
//! [`gateway::GatewayCore::handle_core_event`], and routes each inbound DLCI to
//! the HFP or HSP engine that advertised the server channel. A combined
//! application normally reaches this type through `bt-classic-stack`, which
//! owns the session and composes it with the other RFCOMM profiles.
//!
//! PCM is application-owned and caller-provided. Every facade borrows a
//! [`PcmBuffers`] pair, so the application chooses where the rings live:
//! inline in a `static`, in a `StaticCell`, or in DMA-capable memory. HSP
//! exposes a bounded ring of 8 kHz, 8-bit mono samples; the controller applies
//! CVSD. HFP exposes 8-bit and 16-bit accessors over the same 16-bit rings so
//! narrowband CVSD and wideband mSBC can share one pacing loop.
//!
//! The profiles own no clock and perform no I/O.
//!
//! The crate is `no_std`, allocation-free, and denies `unsafe_code`.
//!
//! # See also
//!
//! `doc/profiles/HFP.md` for HSP/HFP design, SDP records, PCM formats, and
//! interoperability notes.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

mod error;
pub mod gateway;
pub mod hfp;
pub mod hsp;

/// Composes a static SDP service record. See [`bt_classic_core::sdp_record`].
pub use bt_classic_core::sdp_record;
pub use bt_classic_core::sdp_record_value;

#[doc(hidden)]
pub use bt_classic_core::sdp::ServiceRecord;

pub use bt_classic_core::pcm::PcmBuffers;
pub use error::Error;
pub use gateway::{
    AudioGatewayAction, AudioGatewayEvent, AudioProfile, DefaultHfpView, DefaultHspView,
    GatewayCore, HfpView, HspView,
};
/// The shared RFCOMM session type used by the HFP/HSP engines and [`GatewayCore`].
pub use hfp::session::Rfcomm as GatewayRfcommSession;
pub use hfp::{
    AudioCodec, CallState, CodecSet, DefaultHfpAudioGateway, DefaultHfpHandsFree, HfpAction,
    HfpAudioGateway, HfpConfig, HfpEvent, HfpFacade, HfpFeatureConfig, HfpHandsFree, HfpRole,
    HfpState, Indicators, PhoneNumber,
};
pub use hsp::{
    DEFAULT_MAX_EVENTS, DEFAULT_PCM_SAMPLES, DEFAULT_SCO_PACKET, DefaultHspAudioGateway,
    DefaultHspHeadset, HspAction, HspAudioGateway, HspConfig, HspEvent, HspFacade, HspHeadset,
    HspRole, HspState,
};
