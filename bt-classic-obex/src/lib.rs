//! `bt-classic-obex` — sans-IO OBEX/GOEP and BIP Image Pull.
//!
//! The crate is layered:
//!
//! - [`header`] — OBEX header identifiers, parsing, writing, and bounded values.
//! - [`packet`] — operations, response codes, and packet framing.
//! - [`protocol::ObexSession`] — the pure, transport-neutral OBEX state machine.
//! - [`ObexL2capTransport`] — the L2CAP transport with PSM/MTU, security, and
//!   the L2CAP lifecycle, operating on a caller-owned [`protocol::ObexSession`].
//! - [`ObexRfcommTransport`] — the RFCOMM transport with stream reassembly and
//!   actions for a shared [`bt_classic_rfcomm::RfcommSession`], operating on a
//!   caller-owned [`protocol::ObexSession`].
//! - [`action`] — the composed action surface and apply helpers.
//! - [`bip`] — Basic Imaging Profile Image Pull client/server helpers and
//!   image-properties parsing.
//! - [`sdp`] — bearer-aware OBEX records and discovery.
//!
//! # Contract
//!
//! The pure core accepts exactly one complete OBEX packet per
//! [`protocol::ObexSession::received`] call. The L2CAP transport maps one SDU to
//! one packet; the RFCOMM transport reassembles the byte stream by the 3-byte
//! OBEX length. Actions must be delivered before polling again. An RFCOMM `Send`
//! that returns `WouldBlock` is retained and must be completed with
//! [`ObexRfcommTransport::send_complete`].
//!
//! Large objects are streamed as bounded `Body`/`EndOfBody` chunks. The session
//! never allocates and never buffers a whole image. Single-response mode is
//! requested by clients and confirmed by servers; when it is unavailable the
//! client continues a `GET` with a bare request after each `Continue`.
//!
//! The crate is `no_std`, allocation-free, and denies `unsafe_code`.
//!
//! # See also
//!
//! `doc/profiles/OBEX.md` for the protocol core, bearer adapters, framing,
//! flow control, SDP bearer selection, and BIP cover-art integration.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

pub mod action;
pub mod bearer;
pub mod bip;
pub mod drive;
mod error;
pub mod header;
mod l2cap;
pub mod packet;
mod profile;
pub mod protocol;
mod rfcomm;
pub mod sdp;

pub use bt_classic_rfcomm::ServerChannel;

/// Composes a static SDP service record. See [`bt_classic_core::sdp_record`].
pub use bt_classic_core::sdp_obex_record;
pub use bt_classic_core::sdp_record;
pub use bt_classic_core::sdp_record_value;

pub use action::{
    ListeningObexProfile, ObexAction, ObexActionSource, ObexProfile, RfcommObexAction,
};
pub use bearer::{DefaultDualBearer, DualBearer, ObexBearer};
pub use bip::{
    BipClient, BipClientConfig, BipClientEvent, BipObjectType, BipRequest, BipServer,
    BipServerEvent, COVER_ART_TARGET, COVER_ART_UUID, IMAGE_PROPERTIES_TYPE, IMAGE_TYPE,
    ImageHandle, ImageProperties, LINKED_THUMBNAIL_TYPE,
};
pub use drive::{drive_obex, drive_obex_for};
pub use error::Error;
pub use header::{Bytes, Header, HeaderIter, PacketWriter};
pub use l2cap::{DefaultObexL2capTransport, ObexL2capConfig, ObexL2capTransport};
pub use packet::{ConnectParams, Message, RequestOpcode, ResponseCode, VERSION as OBEX_VERSION};
pub use profile::{
    GetRequest, MAX_APPLICATION_PARAMETERS, MAX_IMAGE_DESCRIPTOR, MAX_IMAGE_HANDLE, MAX_NAME,
    MAX_OBJECT_TYPE, MAX_TARGET, ObexConfig, ObexEvent, ObexHeaders, ObexOperation, ObexRequest,
    ObexResponse, ObexRole, ObexState, PutRequest, ResponseSpec,
};
pub use protocol::{DisconnectReason, ObexSession};
pub use rfcomm::{DefaultObexRfcommTransport, ObexRfcommConfig, ObexRfcommTransport};

/// The L2CAP PSM used by OBEX, BIP, and AVRCP cover art.
pub const PSM: u16 = sdp::PSM;

/// The AVRCP 1.6 cover-art OBEX target UUID.
pub const COVER_ART_TARGET_UUID: [u8; 16] = bip::COVER_ART_TARGET;

/// A default [`ObexSession`] sized for 512-octet packets and body chunks.
pub type DefaultObexSession = ObexSession<512, 512, 8, 4>;

/// A default BIP Image Pull client.
pub type DefaultBipClient = BipClient<512, 512, 8, 8, 4>;

/// A default BIP Imaging Responder.
pub type DefaultBipServer = BipServer<512, 512, 8, 8, 4>;
