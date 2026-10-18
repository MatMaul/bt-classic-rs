//! Application-facing events.

use core::marker::PhantomData;

use crate::addr::{BdAddr, ConnHandle};
use crate::hci::Status;
use crate::stack::InitStage;

/// An event produced by the stack for the application.
///
/// Events are drained with [`crate::Stack::poll_event`]. Later milestones add
/// payload-bearing variants that borrow stable internal storage; the lifetime on
/// this type makes that borrow explicit and prevents ingress methods from being
/// called while an event is alive.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event<'a> {
    /// Initialization completed and the controller is ready.
    Ready {
        /// Local BD_ADDR.
        bd_addr: BdAddr,
        /// Controller ACL payload limit reported by `Read Buffer Size`.
        acl_mtu: u16,
    },
    /// Initialization failed at the indicated stage.
    InitFailed {
        /// Stage that failed.
        stage: InitStage,
        /// Failure status. Host-internal failures use synthetic `HOST_*` values.
        status: Status,
    },
    /// Controller hardware error.
    HardwareError {
        /// Hardware error code.
        code: u8,
    },
    /// The controller's receive buffer overflowed.
    DataBufferOverflow {
        /// Link type value.
        link_type: u8,
    },
    /// An ACL packet was flushed.
    FlushOccurred {
        /// Connection handle.
        handle: ConnHandle,
    },
    /// Reserved for future payload-bearing variants.
    #[doc(hidden)]
    __NonExhaustive(PhantomData<&'a ()>),
}
