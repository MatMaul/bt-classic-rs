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
//!   facades.
//! - [`cover_art`] — the optional AVRCP 1.6 cover-art OBEX/BIP transport,
//!   sized independently from the AVCTP facades.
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
//! channel. Create an [`AvrcpCoverArt`], compose the target's AVRCP record with
//! a BIP Imaging Responder record from `bt-classic-obex`, and exchange
//! [`AvrcpCoverArtEvent::Request`], [`AvrcpCoverArtEvent::Data`], and
//! [`AvrcpCoverArtEvent::Complete`]. The core AVRCP facades carry no cover-art
//! state or buffers, so an application that does not instantiate
//! [`AvrcpCoverArt`] pays nothing for it. Image bytes never enter AVCTP
//! messages and are streamed in bounded chunks.
//!
//! Both the AVCTP facades and [`AvrcpCoverArt`] are generic over their buffer
//! capacities. [`DefaultBufferProfile`], [`SmallBufferProfile`],
//! [`DefaultCoverArtProfile`], and [`SmallCoverArtProfile`] name common sets;
//! [`DefaultAvrcpTarget`]/[`SmallAvrcpTarget`] and
//! [`DefaultAvrcpCoverArt`]/[`SmallAvrcpCoverArt`] select them.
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
pub mod cover_art;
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
pub use cover_art::{
    AvrcpCoverArt, AvrcpCoverArtConfig, AvrcpCoverArtEvent, CoverArtKind, DefaultAvrcpCoverArt,
    DefaultCoverArtProfile, SmallAvrcpCoverArt, SmallCoverArtProfile,
};
pub use error::Error;
pub use profile::{
    AvrcpConfig, AvrcpEvent, AvrcpRole, AvrcpState, DEFAULT_SDP_MAX_BYTES,
    DEFAULT_TRANSACTION_TIMEOUT, DefaultBufferProfile, MAX_DEFAULT_COVER_ART, MetadataConfig,
    PassthroughOperation, SmallBufferProfile, TargetConfig,
};
pub use target::AvrcpTarget;

pub use bt_classic_obex::{ImageHandle, ResponseCode as CoverArtResponseCode};

/// An AVRCP target with the default AVCTP/AVRCP buffer capacities.
pub type DefaultAvrcpTarget = AvrcpTarget<
    { DefaultBufferProfile::CONTROL_MESSAGE },
    { DefaultBufferProfile::BROWSING_MESSAGE },
    { DefaultBufferProfile::PACKET },
    { DefaultBufferProfile::METADATA },
    { DefaultBufferProfile::EVENTS },
>;

/// An AVRCP controller with the default AVCTP/AVRCP buffer capacities.
pub type DefaultAvrcpController = AvrcpController<
    { DefaultBufferProfile::CONTROL_MESSAGE },
    { DefaultBufferProfile::BROWSING_MESSAGE },
    { DefaultBufferProfile::PACKET },
    { DefaultBufferProfile::METADATA },
    { DefaultBufferProfile::EVENTS },
>;

/// An AVRCP target with reduced AVCTP/AVRCP buffer capacities.
pub type SmallAvrcpTarget = AvrcpTarget<
    { SmallBufferProfile::CONTROL_MESSAGE },
    { SmallBufferProfile::BROWSING_MESSAGE },
    { SmallBufferProfile::PACKET },
    { SmallBufferProfile::METADATA },
    { SmallBufferProfile::EVENTS },
>;

/// An AVRCP target with the reduced control buffers and no browsing buffers.
///
/// Use this with `AvrcpConfig { browsing: false, .. }`: the browsing channel
/// storage costs nothing, and the engine forces browsing off.
pub type ControlOnlyAvrcpTarget = AvrcpTarget<
    { SmallBufferProfile::CONTROL_MESSAGE },
    0,
    { SmallBufferProfile::PACKET },
    { SmallBufferProfile::METADATA },
    { SmallBufferProfile::EVENTS },
    0,
>;

/// An AVRCP controller with reduced AVCTP/AVRCP buffer capacities.
pub type SmallAvrcpController = AvrcpController<
    { SmallBufferProfile::CONTROL_MESSAGE },
    { SmallBufferProfile::BROWSING_MESSAGE },
    { SmallBufferProfile::PACKET },
    { SmallBufferProfile::METADATA },
    { SmallBufferProfile::EVENTS },
>;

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

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::Instant;
    use core::mem::size_of;

    #[test]
    fn reduced_profiles_shrink_the_facades() {
        assert!(size_of::<SmallAvrcpTarget>() < size_of::<AvrcpTarget<512, 512, 672, 512, 16>>());
        assert!(
            size_of::<SmallAvrcpController>()
                < size_of::<AvrcpController<512, 512, 672, 512, 16>>()
        );
        assert!(size_of::<SmallAvrcpCoverArt>() < size_of::<AvrcpCoverArt<512, 512, 8, 8, 4>>());
    }

    #[test]
    fn reduced_target_is_usable() {
        let mut target = SmallAvrcpTarget::new(AvrcpConfig::default()).unwrap();
        target.listen(Instant::ZERO).unwrap();
        assert!(target.is_listening());
        assert_eq!(target.next_deadline(), None);
    }

    #[test]
    fn invalid_buffer_profiles_are_rejected() {
        assert!(matches!(
            AvrcpTarget::<0, 512, 672, 512, 16>::new(AvrcpConfig::default()),
            Err(Error::InvalidParameter)
        ));
        assert!(matches!(
            AvrcpTarget::<512, 512, 512, 512, 16>::new(AvrcpConfig::default()),
            Err(Error::InvalidParameter)
        ));
        assert!(matches!(
            AvrcpCoverArt::<256, 128, 8, 8, 4>::new(
                AvrcpRole::Target,
                AvrcpCoverArtConfig::DEFAULT
            ),
            Err(Error::InvalidParameter)
        ));
    }

    #[test]
    fn reduced_cover_art_is_usable() {
        let mut cover_art =
            SmallAvrcpCoverArt::new(AvrcpRole::Target, AvrcpCoverArtConfig::DEFAULT).unwrap();
        cover_art.listen(Instant::ZERO).unwrap();
        assert!(cover_art.is_listening());
        assert_eq!(cover_art.poll_event(), None);
    }
}
