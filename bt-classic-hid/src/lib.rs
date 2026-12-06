//! `bt-classic-hid` — sans-IO HID Profile (HIDP) host and device.
//!
//! The crate is layered:
//!
//! - [`hidp`] — the HIDP message codec: transactions, report types, protocol
//!   modes, handshake statuses, and HID_CONTROL operations.
//! - [`descriptor`] — a bounded HID report-descriptor walker and the standard
//!   boot keyboard/mouse descriptors.
//! - [`sdp`] — HID Device service records and host-side discovery.
//! - [`HidHost`] — discovers a device's HID service, opens the control
//!   (`0x0011`) and interrupt (`0x0013`) channels, and exchanges reports.
//! - [`HidDevice`] — accepts those channels, answers host requests, and sends
//!   input reports.
//!
//! # Contract
//!
//! The application drives the core `Stack` as usual and forwards the relevant
//! core events through [`HidHost::handle_core_event`] or
//! [`HidDevice::handle_core_event`]. Both facades return
//! [`bt_classic_core::L2capAction`] values that the application applies to the
//! core; a HID profile has no operations beyond SDP and L2CAP. Actions must be
//! delivered before polling again, and operations that return
//! [`bt_classic_core::Error::WouldBlock`] should be retried with
//! [`bt_classic_core::PendingActions`].
//!
//! The profile never parses report descriptors for the application. The host
//! copies the descriptor for reference and uses [`descriptor::uses_report_ids`]
//! to decide whether report IDs precede report data; everything else is
//! application-owned.
//!
//! The crate is `no_std`, allocation-free, and denies `unsafe_code`.
//!
//! # See also
//!
//! `doc/profiles/HID.md` for HIDP host/device design, report IDs, SDP records,
//! and interoperability notes.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(test)]
extern crate std;

mod common;
pub mod descriptor;
mod device;
mod error;
pub mod hidp;
mod host;
mod profile;
pub mod sdp;

/// Composes a static SDP service record. See [`bt_classic_core::sdp_record`].
pub use bt_classic_core::sdp_record;
pub use bt_classic_core::sdp_record_value;

pub use bt_classic_core::L2capAction as HidAction;
pub use device::{DefaultHidDevice, HidDevice};
pub use error::Error;
pub use hidp::{
    ControlOperation, HandshakeStatus, Message as HidpMessage, Protocol, ReportType,
    TransactionType,
};
pub use host::{DefaultHidHost, HidHost};
pub use profile::{
    CONTROL_CHANNEL_PSM, HID_SERVICE_UUID, HidChannels, HidDeviceConfig, HidEvent, HidHostConfig,
    HidReportRequest, HidRole, HidState, INTERRUPT_CHANNEL_PSM,
};
pub use sdp::{
    HID_BATTERY_POWER, HID_BOOT_DEVICE, HID_COUNTRY_CODE, HID_DESCRIPTOR_LIST,
    HID_DEVICE_RELEASE_NUMBER, HID_DEVICE_SUBCLASS, HID_NORMALLY_CONNECTABLE, HID_PARSER_VERSION,
    HID_PROFILE_VERSION, HID_RECONNECT_INITIATE, HID_REMOTE_WAKE, HID_SDP_DISABLE,
    HID_SUPERVISION_TIMEOUT, HID_VIRTUAL_CABLE, HIDLANGID_BASE_LIST, HUMAN_INTERFACE_DEVICE,
    KEYBOARD_RECORD, MOUSE_RECORD, PROFILE_VERSION, RecordInfo,
};

/// The HID control-channel PSM.
pub const CONTROL_PSM: u16 = hidp::CONTROL_PSM;
/// The HID interrupt-channel PSM.
pub const INTERRUPT_PSM: u16 = hidp::INTERRUPT_PSM;
