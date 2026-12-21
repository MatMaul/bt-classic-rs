//! `bt-core` — the transport-agnostic substrate shared by Bluetooth host cores.
//!
//! This crate holds the pieces every sans-IO Bluetooth host core needs: bounded
//! byte cursors, bounded collections, time and error types, logging plumbing,
//! HCI value types and constants, UUID values, and the length-type-value codec
//! used by extended inquiry responses and LE advertising data.
//!
//! It contains no protocol state machine and no profile logic, so a BR/EDR core
//! and a future LE core can both depend on it. The stack still never performs
//! I/O and never reads a clock; callers supply bytes and `Instant` values.
//!
//! # Layers
//!
//! - [`addr`] — protocol value types: device addresses, connection handles,
//!   class of device, and security-related fixed-size values.
//! - [`collections`] — bounded `Vec`, `Deque`, `String`, and `ByteQueue`.
//! - [`mod@error`] — the shared [`Error`] type.
//! - [`eir`] — EIR/AD length-type-value parsing and construction.
//! - [`hci`] — HCI constants (`codes`) and ACL header helpers (`acl`).
//! - [`log`] — the opt-in logging module and the level macros.
//! - [`time`] — the caller-supplied [`Instant`] and [`Duration`] types.
//! - [`uuid`] — Bluetooth UUID values and well-known constants.
//! - [`wire`] — the bounded, fallible byte cursors.
//!
//! The crate is `no_std`, allocation-free by default, and denies `unsafe_code`.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod addr;
pub mod collections;
pub mod eir;
pub mod error;
pub mod hci;
pub mod time;
pub mod uuid;
pub mod wire;
// The `log` module is always available; the level macros and `Line`/`Level`
// types are unconditional so call sites stay unconditional. Only the shared
// `log_at!` expansion and the `record`/`emit` functions are backend-gated:
// without `log` or `defmt`, `log_at!` type-checks its arguments behind a dead
// branch instead of rendering a record.
pub mod log;
#[cfg(not(any(feature = "log", feature = "defmt")))]
mod log_noop;

pub use addr::{
    AuthenticationRequirements, BdAddr, ClassOfDevice, ConnHandle, IoCapabilities, LinkKey,
    LinkKeyType, MajorDeviceClass, OobDataPresent, Passkey, PinCode, Role, ServiceClass,
};
pub use eir::{
    EIR_CLASS_OF_DEVICE, EIR_FLAGS, EIR_MANUFACTURER_DATA, EIR_NAME_COMPLETE, EIR_NAME_SHORT,
    EIR_SERVICE_DATA, EIR_TX_POWER, EIR_UUID16_COMPLETE, EIR_UUID16_INCOMPLETE,
    EIR_UUID32_COMPLETE, EIR_UUID32_INCOMPLETE, EIR_UUID128_COMPLETE, EIR_UUID128_INCOMPLETE, Eir,
    EirAdvertisement, EirRecord, EirRecords, MAX_EIR_LEN, NameKind, ServiceUuidList16,
    ServiceUuidList32, ServiceUuidList128, ServiceUuidListKind, ServiceUuidLists16,
    ServiceUuidLists32, ServiceUuidLists128, Uuids16, Uuids32, Uuids128,
};
pub use error::Error;
pub use hci::{
    AclHeader, AclPacket, BroadcastFlag, DisconnectReason, HostRejectReason,
    IoCapabilityNegativeReplyReason, PbFlag, Status,
};
pub use time::{Duration, Instant, earliest};
pub use uuid::{BLUETOOTH_BASE_UUID, Uuid, well_known};
