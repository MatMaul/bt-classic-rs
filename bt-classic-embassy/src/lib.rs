//! `bt-classic-embassy` — `bt-hci` async and blocking adapters for
//! `bt-classic-core`.
//!
//! The core and profile crates are sans-IO: they consume HCI events, ACL
//! fragments, synchronous packets, and `Instant` values, and produce commands,
//! outbound packets, events, and deadlines. This crate translates at the packet
//! boundary so those crates can be driven unchanged by:
//!
//! - [`Runner`], an async runner built on [`bt_hci::transport::Transport`] and
//!   `embassy-time`; and
//! - [`blocking::BlockingRunner`], a non-blocking `step` loop for polled
//!   transports.
//!
//! Applications implement [`Application`] to forward core events into their
//! profile facades and apply the resulting actions from
//! [`Application::service`].
//!
//! # Driving the async runner
//!
//! ```no_run
//! use bt_classic_core::{DefaultStack, StackConfig};
//! use bt_classic_embassy::{Application, Runner};
//!
//! struct App;
//!
//! impl Application for App {
//!     type Stack = DefaultStack;
//!
//!     fn handle_event(
//!         &mut self,
//!         _now: bt_classic_core::Instant,
//!         _event: bt_classic_core::RoutedEvent<'_>,
//!     ) {
//!     }
//! }
//!
//! # async fn run<T: bt_hci::transport::Transport>(transport: T) {
//! let stack = DefaultStack::new(StackConfig::default());
//! let mut runner = Runner::new(stack, transport, App);
//! runner.run().await.unwrap();
//! # }
//! ```
//!
//! The runner initializes the stack on its first pass, selects between
//! controller input and the earliest core/profile deadline, and writes each
//! outbound packet before polling the next one. The application must provide an
//! `embassy-time` driver; the runner samples `embassy_time::Instant::now()` on
//! every pass and converts it to the core's microsecond clock. The default
//! buffers match `bt_classic_core::DefaultStack`; use `Runner::with_buffers`
//! to shrink them for a constrained target.
//!
//! # See also
//!
//! `doc/ARCHITECTURE.md` for the adapter design and `doc/TESTING.md` for the
//! adapter and runner test commands.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

mod adapter;
mod blocking;
mod runner;

pub use adapter::{RawAcl, RawCommand, RawSync, encode_command, ingest_controller_packet};
pub use blocking::BlockingRunner;
pub use runner::{
    ActionProfile, ActionSource, Actions, Application, BufferSet, Buffers, DefaultBuffers, Driver,
    Error, Listening, ListeningProfile, Profile, Registrar, Runner, StackAccess, StackAction,
    Timeline, core_duration, embassy_duration,
};
