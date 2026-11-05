//! `bt-classic-avrcp` — sans-IO AVCTP and AVRCP Controller/Target profiles.
//!
//! The crate is layered:
//!
//! - [`avctp`] — AVCTP framing, fragmentation, reassembly, and transaction
//!   labels over L2CAP PSMs `0x0017` (control) and `0x001B` (browsing).
//! - [`avc`] — AV/C command framing: ctype, subunit address, opcode, and
//!   vendor-dependent AVRCP frames.
//! - [`pdu`] — AVRCP control and browsing PDU codecs.
//! - [`sdp`] — Controller and target service records through AVRCP 1.6.
//! - [`controller`] / [`target`] — the [`AvrcpController`] and [`AvrcpTarget`]
//!   facades, including the AVRCP 1.6 cover-art OBEX/BIP transport.
//!
//! # Contract
//!
//! The application drives the core `Stack` as usual and forwards the relevant
//! core [`Event`](bt_classic_core::Event) values to one facade per ACL connection. The
//! facade returns [`bt_classic_core::L2capAction`] values that are applied to
//! the core: SDP and L2CAP operations. Actions must be delivered before polling
//! again.
//!
//! A controller discovers the target's SDP record, opens the control channel,
//! and optionally opens the browsing channel. A target accepts inbound control
//! and browsing channels and answers common requests with the state in
//! [`TargetConfig`]. The application can call the target's `notify_*` methods
//! to push playback status, track, position, and volume changes.
//!
//! AVRCP 1.6 cover art runs as BIP Image Pull over a separate OBEX L2CAP
//! channel. Enable [`CoverArtConfig`], compose the target's AVRCP record with a
//! BIP Imaging Responder record from `bt-classic-obex`, and exchange
//! [`AvrcpEvent::CoverArtRequest`], [`AvrcpEvent::CoverArtData`], and
//! [`AvrcpEvent::CoverArtComplete`]. Image bytes never enter AVCTP messages and
//! are streamed in bounded chunks.
//!
//! The profile owns no clock and performs no I/O. It is `no_std`,
//! allocation-free, and denies `unsafe_code`.
//!
//! # See also
//!
//! `doc/profiles/AVRCP.md` for AVCTP, AV/C, and AVRCP design, and
//! `doc/profiles/OBEX.md` for the cover-art transport.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

pub mod avc;
pub mod avctp;
pub mod controller;
pub mod error;
pub mod pdu;
pub mod profile;
pub mod sdp;
mod session;
pub mod target;

/// Composes a static SDP service record. See [`bt_classic_core::sdp_record`].
pub use bt_classic_core::sdp_record;
/// Composes a single SDP attribute value. See [`bt_classic_core::sdp_record_value`].
pub use bt_classic_core::sdp_record_value;

pub use controller::{AvrcpController, MAX_ATTRIBUTE_IDS};
pub use error::Error;
pub use profile::{
    AvrcpConfig, AvrcpEvent, AvrcpRole, AvrcpState, CoverArtConfig, CoverArtKind,
    DEFAULT_SDP_MAX_BYTES, DEFAULT_TRANSACTION_TIMEOUT, MAX_EVENTS, MAX_METADATA,
    MAX_METADATA_BLOCKS, MetadataConfig, PassthroughOperation, TargetConfig,
};
pub use target::AvrcpTarget;

pub use bt_classic_obex::{ImageHandle, ResponseCode as CoverArtResponseCode};

pub use pdu::{
    AvrcpStatus, BatteryStatus, BrowsingCommand, CapabilityId, Command, ElementAttribute,
    ElementAttributes, NotificationEvent, NotificationValue, PlayStatus, PlayStatusInfo,
    SystemStatus,
};

/// The L2CAP PSM used by the AVCTP control channel.
pub const CONTROL_PSM: u16 = avctp::CONTROL_PSM;

/// The L2CAP PSM used by the AVCTP browsing channel.
pub const BROWSING_PSM: u16 = avctp::BROWSING_PSM;

/// The AVRCP profile identifier carried in AVCTP frames.
pub const PROFILE_ID: u16 = avctp::PROFILE_ID;
