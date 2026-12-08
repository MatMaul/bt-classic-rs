//! `bt-classic-pbap` — sans-IO Phonebook Access Profile (PBAP).
//!
//! The crate is layered:
//!
//! - [`params`] — the PBAP `ApplicationParameters` codec: order, search,
//!   listing limits, property selection, vCard format, size, counters, and
//!   supported features.
//! - [`vcard`] — a bounded PullvCardListing XML parser.
//! - [`sdp`] — Phonebook Access PSE/PCE service records and client-side
//!   discovery.
//! - [`PbapClient`] — discovers the peer's PSE, selects L2CAP or RFCOMM from the
//!   record, connects over OBEX, and pulls phonebooks, vCard listings, and
//!   individual vCards.
//! - [`PbapServer`] — accepts inbound PBAP sessions on either bearer and
//!   exposes normalized requests to the application. Every alias owns exactly
//!   one OBEX session; [`PbapL2capServer`] and [`PbapRfcommServer`] omit the
//!   unused transport and the dual server shares one session across both.
//!
//! # Contract
//!
//! The application drives the core `Host` as usual and forwards the relevant
//! core events through [`PbapClient::handle_core_event`] or
//! [`PbapServer::handle_core_event`]. Both facades return
//! [`bt_classic_obex::ObexAction`] values. L2CAP/SDP actions apply to the core;
//! RFCOMM actions apply to the `RfcommSession` the application shares with
//! SPP/HFP. Forward `RfcommEvent` values to `handle_rfcomm_event`, and call
//! `send_complete` after an RFCOMM `Send` so `WouldBlock` retains the packet.
//!
//! The application owns the phonebook store, the vCard bodies, folder
//! authorization, and the shared `RfcommSession`; the server facade only parses
//! requests and builds responses. One facade has one active PBAP connection.
//! The dual [`PbapServer`] accepts either bearer and rejects the unsupported
//! coexistence case; the single-bearer aliases only listen on their bearer.
//!
//! The crate is `no_std`, allocation-free, and denies `unsafe_code`.
//!
//! # See also
//!
//! `doc/profiles/PBAP.md` for the profile design, folder layout, application
//! parameters, SDP records, and interoperability notes.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

mod client;
mod error;
pub mod params;
mod profile;
pub mod sdp;
mod server;
pub mod vcard;

pub use bt_classic_rfcomm::ServerChannel;

/// Composes a static SDP service record. See [`bt_classic_core::sdp_record`].
pub use bt_classic_core::sdp_obex_record;
pub use bt_classic_core::sdp_record;
pub use bt_classic_core::sdp_record_value;

pub use bt_classic_obex::{ObexAction as PbapAction, RfcommObexAction};
pub use client::PbapClient;
pub use error::Error;
pub use params::{ApplicationParameters, tag as parameter};
pub use profile::{
    ClientEvent, ClientState, GOEP_L2CAP_PSM_ATTRIBUTE, MAX_CARD_NAME, MAX_HANDLE, MAX_PATH,
    MAX_PATH_ELEMENT, OBEX_VERSION, ObjectType, Order, PBAP, PCE, PHONEBOOK_TYPE, PROFILE_VERSION,
    PSE, PSM, PbapConfig, PbapRequest, Phonebook, PropertyMask, Repository, SETPATH_DIR_UP,
    SETPATH_DONT_CREATE, SUPPORTED_FEATURES_ATTRIBUTE, SearchProperty, ServerEvent,
    SupportedFeatures, TARGET, VCARD_LISTING_TYPE, VCARD_TYPE, VCardFormat, VCardSelectorOperator,
    channel_params,
};
pub use server::{PbapBearerServer, PbapL2capServer, PbapRfcommServer, PbapServer};
pub use vcard::{Card, Cards, Listing};

/// Maximum bytes retained from a PBAP `SearchValue` parameter.
pub const MAX_SEARCH_VALUE: usize = 255;

/// A client sized for 512-octet packets and body chunks.
pub type DefaultPbapClient = PbapClient<512, 512, 8, 8, 4>;

/// A server sized for 512-octet packets and body chunks.
///
/// This server accepts both L2CAP and RFCOMM connections. Use
/// [`DefaultPbapL2capServer`] or [`DefaultPbapRfcommServer`] to hold only one
/// bearer's session buffers.
pub type DefaultPbapServer = PbapServer<512, 512, 8, 8, 4>;

/// An L2CAP-only server sized for 512-octet packets and body chunks.
pub type DefaultPbapL2capServer = PbapL2capServer<512, 512, 8, 8, 4>;

/// An RFCOMM-only server sized for 512-octet packets and body chunks.
pub type DefaultPbapRfcommServer = PbapRfcommServer<512, 512, 8, 8, 4>;
