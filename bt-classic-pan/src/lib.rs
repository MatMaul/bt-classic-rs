//! `bt-classic-pan` — sans-IO Personal Area Networking (PAN/BNEP).
//!
//! The crate is layered:
//!
//! - [`bnep`] — the Bluetooth Network Encapsulation Protocol codec: Ethernet
//!   and compressed-Ethernet frames, control messages, filter requests, and
//!   setup connection handshakes.
//! - [`sdp`] — NAP, GN, and PANU service records, record parsing, and
//!   client-side discovery.
//! - [`Pan`] — one facade that opens or accepts a BNEP channel on L2CAP PSM
//!   `0x000F`, completes the setup handshake, and exchanges Ethernet frames.
//!
//! # Contract
//!
//! The application drives the core `Host` as usual and forwards the relevant
//! core events through [`Pan::handle_core_event`], including `Event::Ready` so
//! the facade learns the local BD_ADDR used to resolve compressed BNEP
//! headers. The facade returns [`bt_classic_core::L2capAction`] values that the
//! application applies to the core; PAN has no operations beyond SDP and
//! L2CAP. Actions must be delivered before polling again, and operations that
//! return [`bt_classic_core::Error::WouldBlock`] should be retried with
//! [`bt_classic_core::PendingActions`].
//!
//! A PAN user calls [`Pan::connect`] and the peer's NAP or GN service is
//! discovered through SDP. A NAP or GN acceptor calls [`Pan::listen`] and
//! accepts inbound BNEP channels. After [`PanEvent::Connected`], the
//! application exchanges [`EthernetFrame`] values with [`Pan::send`] and
//! [`PanEvent::Frame`].
//!
//! The application owns IP configuration, routing, bridging, and the Ethernet
//! interface. The profile transports Ethernet frames; it does not implement
//! DHCP, ARP, IPv4, IPv6, or a network stack.
//!
//! The crate is `no_std`, allocation-free, and denies `unsafe_code`.
//!
//! # See also
//!
//! `doc/profiles/PAN.md` for BNEP design, PAN roles, SDP records, filters, and
//! interoperability notes.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

pub mod bnep;
mod error;
mod profile;
pub mod sdp;

mod common;
mod session;

/// Composes a static SDP service record. See [`bt_classic_core::sdp_record`].
pub use bt_classic_core::sdp_record;
pub use bt_classic_core::sdp_record_value;

pub use bnep::{
    ControlMessage, EthernetFrame, FilterResponse, GENERAL_HEADER_LEN, MTU, MULTICAST_RANGE_LEN,
    MacAddr, MulticastRange, NET_PROTOCOL_ARP, NET_PROTOCOL_IPV4, NET_TYPE_RANGE_LEN, NetTypeRange,
    PSM, Packet, PanRole, ParseError, SetupResponse,
};
pub use error::Error;
pub use profile::{PanConfig, PanEvent, PanState};
pub use sdp::{
    BNEP_UUID, GN_HANDLE, GN_RECORD, GN_UUID, IPV4_SUBNET, IPV6_SUBNET, MAX_NET_ACCESS_RATE,
    NAP_HANDLE, NAP_RECORD, NAP_UUID, NET_ACCESS_TYPE, NET_ACCESS_TYPE_OTHER, PANU_HANDLE,
    PANU_RECORD, PANU_UUID, PROFILE_VERSION, RecordInfo, SECURITY_DESCRIPTION,
};
pub use session::{DefaultPan, Pan};

/// The BNEP L2CAP PSM, re-exported for policy registration.
pub const BNEP_PSM: u16 = bnep::PSM;
