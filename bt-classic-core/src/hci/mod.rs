//! HCI codec and packet helpers.
//!
//! Ingress is byte-oriented: event code plus parameter bytes, and ACL handle,
//! packet-boundary flag, and payload. Egress commands are typed [`Command`]
//! values that can be encoded to raw HCI packet bytes. ACL egress is represented
//! by the stack's [`crate::stack::AclTx`].

pub mod acl;
pub mod cmd;
pub mod codes;
pub mod event;

pub use acl::{AclHeader, AclPacket, BroadcastFlag, PbFlag};
pub use cmd::{Command, InquiryMode, ScanEnable, ScoPcmIntParams};
pub use codes::Status;
pub use event::{CompletedPackets, HciEvent, InquiryResult, InquiryResults};
