//! `bt-classic-rfcomm` — a sans-IO RFCOMM (TS 07.10) multiplexer built on
//! `bt-classic-core`.
//!
//! The crate is layered:
//!
//! - [`frame`] — TS 07.10 address, control, length, credit, information, and
//!   frame-check-sequence coding.
//! - [`mcc`] — multiplexer control commands: PN, RPN, RLS, MSC, FCON/FCOFF,
//!   TEST, and NSC.
//! - [`session`] — the [`RfcommSession`] multiplexer and DLC state machine,
//!   credit-based flow control, bounded TX/RX buffers, and timers.
//! - [`sdp`] — RFCOMM `ProtocolDescriptorList` helpers and server-channel
//!   allocation.
//!
//! # Contract
//!
//! The application drives the core `Host` as usual and forwards the relevant
//! core [`Event`](bt_classic_core::Event) values to one [`RfcommSession`] per ACL
//! connection. The session returns [`bt_classic_core::L2capAction`] values that
//! are applied to the core (`l2cap_connect`, `l2cap_accept`, `l2cap_reject`,
//! `l2cap_send`, `l2cap_disconnect`). Actions must be delivered before polling
//! again.
//!
//! Register PSM [`PSM`] with [`bt_classic_core::PsmPolicy::new`] and
//! `auto_accept = false` when the application wants the session to decide
//! whether an inbound RFCOMM channel is wanted. An `auto_accept` policy also
//! works when at least one server channel is registered with
//! [`RfcommSession::listen`].
//!
//! The session owns no clock and performs no I/O. Data larger than the
//! negotiated frame size is fragmented across UIH frames and throttled by the
//! peer's credit grants.
//!
//! The crate is `no_std`, allocation-free, and denies `unsafe_code`.
//!
//! # See also
//!
//! `doc/profiles/RFCOMM.md` for framing, DLC, credit, and interoperability
//! details.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

mod error;
pub mod frame;
pub mod mcc;
pub mod mux;
pub mod router;
pub mod sdp;
pub mod session;

pub use error::{Error, FrameError};
pub use frame::{PSM, ServerChannel};
pub use mcc::{Mcc, MccType, Msc, Pn, Rls, Rpn};
pub use mux::{DefaultRfcommMux, MuxEvent, RfcommMux, RoutedRfcommEvent};
pub use router::{RfcommRouter, RouteError};
pub use sdp::ServerChannels;
pub use session::{
    DEFAULT_INITIAL_CREDITS, DEFAULT_L2CAP_MTU, DEFAULT_MAX_FRAME_SIZE, DEFAULT_PSM_POLICY,
    DefaultRfcommSession, MAX_DATA_EVENT, MAX_FRAME_PAYLOAD, RfcommConfig, RfcommEvent, RfcommRole,
    RfcommSession,
};
