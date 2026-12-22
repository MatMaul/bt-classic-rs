//! `bt-classic-a2dp` — a sans-IO A2DP profile built on `bt-classic-core`.
//!
//! The crate is layered:
//!
//! - [`avdtp`] — AVDTP signaling, stream endpoints, and the stream state
//!   machine. It is codec-agnostic.
//! - [`rtp`] — RTP header and A2DP media-payload framing.
//! - [`sdp`] — Audio Source and Audio Sink service records for the core SDP
//!   server, plus record validation.
//! - [`source`] / [`sink`] — the [`A2dpSource`] and [`A2dpSink`] facades with
//!   SBC encoding/decoding, caller-provided PCM rings, and RTP packetization.
//! - [`bt_classic_sbc`] is re-exported as [`codec`] for applications that
//!   configure the codec directly.
//!
//! # Contract
//!
//! The application drives the core `Host` as usual and forwards the relevant
//! core [`Event`](bt_classic_core::Event) values to the profile. The profile returns
//! [`bt_classic_core::L2capAction`] values that are applied to the core
//! (`sdp_connect`, `sdp_search_attributes`, `sdp_continue`, `sdp_disconnect`,
//! `l2cap_connect`, `l2cap_accept`, `l2cap_reject`, `l2cap_send`,
//! `l2cap_disconnect`).
//!
//! Media is separate from the action queue: a source returns complete RTP
//! packets from [`A2dpSource::poll_media`](source::A2dpSource::poll_media), and
//! the application sends each [`MediaTx`] with `MediaTx::apply_for` when the
//! channel has an owner (a busy channel drops the packet) or converts it with
//! `L2capAction::from` to use the retry queue. `MediaTx::apply` is the ownerless
//! shorthand. A sink receives media as `L2capData` events and exposes decoded PCM
//! through [`A2dpSink::read_pcm`](sink::A2dpSink::read_pcm).
//!
//! The PCM ring is caller-provided: [`A2dpSource::new`](source::A2dpSource::new)
//! and [`A2dpSink::new`](sink::A2dpSink::new) take a
//! [`bt_classic_core::pcm::PcmRing`] wrapping an application slice, so decoded
//! audio can live in DMA-capable memory.
//!
//! The profile owns no clock and performs no I/O.
//!
//! The crate is `no_std`, allocation-free, and denies `unsafe_code`.
//!
//! # See also
//!
//! `doc/profiles/A2DP.md` for AVDTP, RTP, SBC, service records, pitfalls, and
//! interoperability notes.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

pub mod avdtp;
mod error;
mod profile;
pub mod rtp;
pub mod sdp;
pub mod sink;
pub mod source;

/// Composes a static SDP service record. See [`bt_classic_core::sdp_record`].
pub use bt_classic_core::sdp_record;
/// Composes a single SDP attribute value. See [`bt_classic_core::sdp_record_value`].
pub use bt_classic_core::sdp_record_value;

/// The SBC codec, re-exported for profile users.
pub use bt_classic_sbc as codec;

pub use bt_classic_core::pcm::PcmRing;
pub use error::Error;
pub use profile::{
    A2dpEvent, Codec, CodecConfig, MAX_EVENTS, MAX_SBC_CAPABILITIES_LEN, MediaTx,
    encode_sbc_capabilities,
};
pub use sdp::{
    A2DP_RECORDS, A2DP_SERVICES, AUDIO_SINK_RECORD, AUDIO_SINK_SERVICE, AUDIO_SOURCE_RECORD,
    AUDIO_SOURCE_SERVICE, RecordInfo,
};
pub use sink::{A2dpSink, DEFAULT_PCM_SAMPLES, SinkConfig, SinkState, SinkStats};
pub use source::{A2dpSource, DEFAULT_MEDIA_LEN, DefaultSource, SourceConfig, SourceState};

/// The L2CAP PSM used by AVDTP signaling and media transport.
pub const AVDTP_PSM: u16 = avdtp::signal::AVDTP_PSM;

/// The minimum L2CAP MTU an A2DP implementation shall support.
///
/// A2DP §5.2.1 requires the signaling and media transport channels to
/// support at least 335 bytes.
pub const MIN_L2CAP_MTU: u16 = avdtp::MIN_L2CAP_MTU;

/// How long to wait before retrying a start the L2CAP channel could not take.
///
/// The media channel is opened by the stack, so a start attempted before it is up
/// cannot be queued. Retrying after a bounded delay keeps the runner asleep in
/// between: reporting an instant it has already passed would be due on every
/// pass and spin the whole loop.
pub(crate) const START_RETRY: bt_core::Duration = bt_core::Duration::from_millis(5);
