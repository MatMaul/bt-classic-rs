//! Application-facing events.

use core::marker::PhantomData;

use crate::addr::{BdAddr, ClassOfDevice, ConnHandle, Role};
use crate::gap::DeviceInfo;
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
    /// A device was discovered or an existing cache entry was updated.
    DeviceDiscovered(DeviceInfo<'a>),
    /// An inquiry procedure completed.
    InquiryComplete {
        /// Completion status.
        status: Status,
    },
    /// A remote name request completed.
    ///
    /// A failed request has an empty `raw` slice and `name == None`.
    RemoteName {
        /// Remote address.
        addr: BdAddr,
        /// The name when it is valid UTF-8, truncated at the first NUL.
        name: Option<&'a str>,
        /// The raw name bytes, trimmed at the first NUL.
        raw: &'a [u8],
    },
    /// A remote device requested an ACL connection.
    ConnectionRequest {
        /// Remote address.
        addr: BdAddr,
        /// Remote Class of Device.
        cod: ClassOfDevice,
    },
    /// An ACL connection was established.
    Connected {
        /// Connection handle.
        handle: ConnHandle,
        /// Remote address.
        addr: BdAddr,
        /// Local role.
        role: Role,
    },
    /// An outbound or accepted connection failed.
    ConnectionFailed {
        /// Remote address.
        addr: BdAddr,
        /// Failure status.
        status: Status,
    },
    /// An ACL connection was released.
    Disconnected {
        /// Connection handle.
        handle: ConnHandle,
        /// Remote address.
        addr: BdAddr,
        /// Disconnect reason.
        reason: Status,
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
