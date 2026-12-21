//! HCI value types and constants.
//!
//! This module holds the parts of HCI that every host core shares: the opcode,
//! event-code, status, and reason constants in [`codes`], and the ACL packet
//! header helpers in [`acl`].

pub mod acl;
pub mod codes;

pub use acl::{AclHeader, AclPacket, BroadcastFlag, PbFlag};
pub use codes::{DisconnectReason, HostRejectReason, IoCapabilityNegativeReplyReason, Status};
