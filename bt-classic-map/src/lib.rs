//! `bt-classic-map` — sans-IO Message Access Profile (MAP).
//!
//! The crate is layered:
//!
//! - [`params`] — the MAP `ApplicationParameters` codec: listing limits,
//!   filters, status, notification, conversation, and owner-status parameters.
//! - [`listing`] — bounded message and folder listing XML parsers.
//! - [`event_report`] — the MNS event-report XML parser.
//! - [`bmessage`] — borrowed access to the bMessage envelope and body.
//! - [`sdp`] — MAS/MNS service records and client-side discovery.
//! - [`MapClient`] — discovers the peer's MAS, selects L2CAP or RFCOMM from the
//!   record, connects over OBEX, and drives MAS operations.
//! - [`MapServer`] — accepts inbound MAS sessions on either bearer and exposes
//!   normalized requests to the application. Every alias owns exactly one OBEX
//!   session; [`MapL2capServer`] and [`MapRfcommServer`] omit the unused
//!   transport and the dual server shares one session across both.
//! - [`MapNotificationServer`] — the MCE-side MNS OBEX server that receives
//!   event reports. [`MapNotificationL2capServer`] and
//!   [`MapNotificationRfcommServer`] are the single-bearer variants.
//! - [`MapNotificationClient`] — the MSE-side MNS OBEX client that sends event
//!   reports.
//!
//! # Contract
//!
//! The application drives the core `Host` as usual and forwards the relevant
//! core events through the facades. Both MAS facades return
//! [`bt_classic_obex::ObexAction`] values. L2CAP/SDP actions apply to the core;
//! RFCOMM actions apply to the `RfcommSession` the application shares with
//! SPP/HFP/PBAP. Forward `RfcommEvent` values to `handle_rfcomm_event`, and call
//! `send_complete` after an RFCOMM `Send` so `WouldBlock` retains the packet.
//!
//! The application owns the mailbox store, message bodies, folder
//! authorization, notification policy, and the shared `RfcommSession`; the
//! facades only parse requests and build responses. One MAS facade has one
//! active MAP connection and accepts either bearer, rejecting the unsupported
//! coexistence case.
//!
//! The crate is `no_std`, allocation-free, and denies `unsafe_code`.
//!
//! # See also
//!
//! `doc/profiles/MAP.md` for the profile design, folder layout, application
//! parameters, SDP records, notification flow, and interoperability notes.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

pub mod bmessage;
mod client;
mod error;
pub mod event_report;
pub mod listing;
mod notification;
pub mod params;
mod profile;
pub mod sdp;
mod server;

mod xml;

pub use bt_classic_rfcomm::ServerChannel;

/// Composes a static SDP service record. See [`bt_classic_core::sdp_record`].
pub use bt_classic_core::sdp_obex_record;
pub use bt_classic_core::sdp_record;
pub use bt_classic_core::sdp_record_value;

pub use bmessage::BMessage;
pub use bt_classic_obex::{ObexAction as MapAction, RfcommObexAction};
pub use client::MapClient;
pub use error::Error;
pub use event_report::{Event as MapEvent, EventReport, EventType};
pub use listing::{FolderEntry, FolderListing, Folders, Message, MessageListing, Messages};
pub use notification::{
    MapNotificationBearerServer, MapNotificationClient, MapNotificationL2capServer,
    MapNotificationRfcommServer, MapNotificationServer, NotificationClientEvent,
    NotificationServerEvent,
};
pub use params::{ApplicationParameters, MAX_IDENTIFIER, MAX_STRING, tag as parameter};
pub use profile::{
    Charset, ChatState, ClientEvent, ClientState, ConversationParameterMask, FilterMessageType,
    Folder, FractionDeliver, FractionRequest, GOEP_L2CAP_PSM_ATTRIBUTE, MAP, MAS,
    MAS_INSTANCE_ID_ATTRIBUTE, MAS_TARGET, MAX_HANDLE, MAX_PATH, MAX_PATH_ELEMENT, MNS, MNS_PSM,
    MNS_TARGET, MapConfig, MapRequest, ModifyText, NotificationFilterMask, NotificationStatus,
    OBEX_VERSION, ObjectType, PROFILE_VERSION, PSM, ParameterMask, PresenceAvailability, Priority,
    ReadStatus, SETPATH_DIR_UP, SETPATH_DONT_CREATE, SUPPORTED_FEATURES_ATTRIBUTE,
    SUPPORTED_MESSAGE_TYPES_ATTRIBUTE, ServerEvent, StatusIndicator, SupportedFeatures,
    SupportedMessageType, channel_params,
};
pub use server::{MapBearerServer, MapL2capServer, MapRfcommServer, MapServer};

/// A client sized for 512-octet packets and body chunks.
pub type DefaultMapClient = MapClient<512, 512, 8, 8, 4>;

/// A server sized for 512-octet packets and body chunks.
///
/// This server accepts both L2CAP and RFCOMM connections. Use
/// [`DefaultMapL2capServer`] or [`DefaultMapRfcommServer`] to hold only one
/// bearer's session buffers.
pub type DefaultMapServer = MapServer<512, 512, 8, 8, 4>;

/// An L2CAP-only server sized for 512-octet packets and body chunks.
pub type DefaultMapL2capServer = MapL2capServer<512, 512, 8, 8, 4>;

/// An RFCOMM-only server sized for 512-octet packets and body chunks.
pub type DefaultMapRfcommServer = MapRfcommServer<512, 512, 8, 8, 4>;

/// A default MSE-side MNS client.
pub type DefaultMapNotificationClient = MapNotificationClient<512, 512, 8, 8, 4>;

/// A default MCE-side MNS server.
///
/// This server accepts both L2CAP and RFCOMM connections. Use
/// [`DefaultMapNotificationL2capServer`] or
/// [`DefaultMapNotificationRfcommServer`] to hold only one bearer's session
/// buffers.
pub type DefaultMapNotificationServer = MapNotificationServer<512, 512, 8, 8, 4>;

/// An L2CAP-only MNS server sized for 512-octet packets and body chunks.
pub type DefaultMapNotificationL2capServer = MapNotificationL2capServer<512, 512, 8, 8, 4>;

/// An RFCOMM-only MNS server sized for 512-octet packets and body chunks.
pub type DefaultMapNotificationRfcommServer = MapNotificationRfcommServer<512, 512, 8, 8, 4>;
