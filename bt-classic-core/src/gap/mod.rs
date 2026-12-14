//! Generic Access Profile (BR/EDR).
//!
//! GAP covers local device configuration, device discovery, name discovery,
//! connection management, link information, and security. This module provides
//! the public GAP value types; the per-host state machine lives in
//! [`crate::Host`].

mod config;
mod eir;
mod security;
pub(crate) mod state;

pub use crate::addr::AuthenticationRequirements;
pub use crate::hci::ScanEnable;
pub use config::{PairingAuthorization, SecurityConfig};
pub use eir::{
    EIR_CLASS_OF_DEVICE, EIR_FLAGS, EIR_MANUFACTURER_DATA, EIR_NAME_COMPLETE, EIR_NAME_SHORT,
    EIR_SERVICE_DATA, EIR_TX_POWER, EIR_UUID16_COMPLETE, EIR_UUID16_INCOMPLETE,
    EIR_UUID32_COMPLETE, EIR_UUID32_INCOMPLETE, EIR_UUID128_COMPLETE, EIR_UUID128_INCOMPLETE, Eir,
    EirAdvertisement, EirRecord, EirRecords, NameKind, Uuids16, Uuids32, Uuids128,
};
pub use security::{
    AssociationModel, MAX_OOB_DATA, MIN_ENCRYPTION_KEY_SIZE, OobData, PeerOobData,
    STRONG_ENCRYPTION_KEY_SIZE, SecurityLevel, SecurityRequirements, SecurityState,
    association_model, link_key_meets_level,
};
pub use state::SecurityRequestKind;

use crate::addr::{BdAddr, ClassOfDevice, ConnHandle, Role};
use crate::error::Error;
use crate::time::{Duration, Instant};

/// Maximum length of a cached device name, in octets.
///
/// HCI allows names up to 248 octets. The cache uses a smaller bound to keep
/// the default memory footprint reasonable; applications that need the full
/// name should request it explicitly and use the `RemoteName` event's raw
/// bytes.
pub const DEVICE_NAME_MAX: usize = 64;

/// Maximum length of cached EIR data, in octets.
pub const MAX_EIR_LEN: usize = 240;

// `Create Connection` / `Change Connection Packet Type` packet-type bits
// (Vol 4 Part E §7.1.5). DM1 is always allowed regardless of its bit, but the
// bit is still set so the request matches the conventional BlueZ mask.
pub(crate) const ACL_PACKET_DM1: u16 = 1 << 3;
pub(crate) const ACL_PACKET_DH1: u16 = 1 << 4;
pub(crate) const ACL_PACKET_DM3: u16 = 1 << 10;
pub(crate) const ACL_PACKET_DH3: u16 = 1 << 11;
pub(crate) const ACL_PACKET_DM5: u16 = 1 << 14;
pub(crate) const ACL_PACKET_DH5: u16 = 1 << 15;

/// The Basic Rate ACL packet types requested for `Create Connection`.
///
/// The mask covers DM1, DH1, DM3, DH3, DM5, and DH5. Enhanced Data Rate
/// (2-DH/3-DH) types are deliberately left out, matching the conventional
/// BlueZ-style Basic Rate request.
///
/// Vol 4 Part E §7.1.5 requires the Host not to specify packet types the local
/// Controller does not support, so [`crate::Host::connect`] intersects this set
/// with the controller's 3-slot and 5-slot LMP feature bits.
pub const BR_EDR_ACL_PACKET_TYPES: u16 = ACL_PACKET_DM1
    | ACL_PACKET_DH1
    | ACL_PACKET_DM3
    | ACL_PACKET_DH3
    | ACL_PACKET_DM5
    | ACL_PACKET_DH5;

/// A Bluetooth inquiry access code (LAP).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct InquiryAccessCode(u32);

impl InquiryAccessCode {
    /// The General Inquiry Access Code.
    pub const GIAC: Self = Self(0x009e_8b33);

    /// The Limited Inquiry Access Code.
    pub const LIAC: Self = Self(0x009e_8b00);

    /// Creates an inquiry access code from an assigned LAP.
    ///
    /// The Inquiry command only accepts LAPs in the assigned range
    /// `0x9E8B00..=0x9E8B3F` (Vol 4 Part E §7.1.1). Returns
    /// [`Error::InvalidParameter`] for any other value.
    pub const fn new(lap: u32) -> Result<Self, Error> {
        if lap >= 0x009e_8b00 && lap <= 0x009e_8b3f {
            Ok(Self(lap))
        } else {
            Err(Error::InvalidParameter)
        }
    }

    /// Returns the 24-bit LAP.
    #[must_use]
    pub const fn lap(self) -> u32 {
        self.0
    }
}

/// Parameters for an inquiry procedure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct InquiryParams {
    /// Inquiry access code (an assigned IAC such as GIAC or LIAC).
    pub lap: InquiryAccessCode,
    /// Requested inquiry duration.
    ///
    /// HCI expresses the duration in 1.28-second units. The value is rounded
    /// up and raised to at least T_GAP(100) (10.24 s, 8 units) and clamped to
    /// at most 48 units. GAP requires the INQUIRY state to last T_GAP(100) or
    /// longer unless the inquirer aborts early after collecting enough
    /// responses, so shorter requests are raised to the T_GAP(100) floor.
    ///
    /// To finish an inquiry sooner, abort it once enough devices have been
    /// found by setting [`max_responses`](Self::max_responses) or by calling
    /// `Host::cancel_inquiry`.
    pub duration: Duration,
    /// Maximum number of responses, or zero for unlimited.
    pub max_responses: u8,
}

/// T_GAP(100), the minimum inquiry duration required by GAP, in 1.28-second
/// HCI units (10.24 s).
const TGAP_100_UNITS: u64 = 8;

impl InquiryParams {
    /// The default inquiry duration (10.24 seconds, exactly T_GAP(100)).
    pub const DEFAULT_DURATION: Duration = Duration::from_millis(10_240);

    /// Creates inquiry parameters.
    ///
    /// The duration is raised to at least [`DEFAULT_DURATION`](Self::DEFAULT_DURATION)
    /// (the T_GAP(100) floor) when encoded; see [`duration_units`](Self::duration_units).
    #[must_use]
    pub const fn new(lap: InquiryAccessCode, duration: Duration, max_responses: u8) -> Self {
        Self {
            lap,
            duration,
            max_responses,
        }
    }

    /// Returns the inquiry duration in 1.28-second HCI units.
    ///
    /// The result is rounded up and clamped to the range 8–48 units: never
    /// below T_GAP(100) (10.24 s) and never above the HCI maximum (61.44 s).
    #[must_use]
    pub const fn duration_units(self) -> u8 {
        let micros = self.duration.as_micros();
        let mut units = micros / 1_280_000;
        if !micros.is_multiple_of(1_280_000) {
            units += 1;
        }
        if units < TGAP_100_UNITS {
            TGAP_100_UNITS as u8
        } else if units > 0x30 {
            0x30
        } else {
            units as u8
        }
    }
}

impl Default for InquiryParams {
    fn default() -> Self {
        Self {
            lap: InquiryAccessCode::GIAC,
            duration: Self::DEFAULT_DURATION,
            max_responses: 0,
        }
    }
}

/// A discovered device, borrowed from the stack's bounded device cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceInfo<'a> {
    /// Device address.
    pub addr: BdAddr,
    /// Last reported Class of Device.
    pub class_of_device: ClassOfDevice,
    /// Last reported RSSI, if available.
    pub rssi: Option<i8>,
    /// Last reported page scan repetition mode.
    pub page_scan_repetition_mode: u8,
    /// Last reported clock offset.
    pub clock_offset: u16,
    /// Cached name, if it is valid UTF-8.
    pub name: Option<&'a str>,
    /// Whether the stored name was truncated to fit the cache.
    ///
    /// This only reports cache truncation (`DEVICE_NAME_MAX`); it does not
    /// indicate that the peer sent a shortened name. See
    /// [`DeviceInfo::name_is_shortened`] for that.
    pub name_truncated: bool,
    /// Whether the current name came from a shortened EIR local-name tag.
    ///
    /// When `true`, the name is not authoritative and a Remote Name Request is
    /// required to obtain the full name (Vol 3 Part C §8). A full name from a
    /// Remote Name Request clears this flag, and is never replaced by a
    /// shortened EIR name.
    pub name_is_shortened: bool,
    /// Raw EIR data, if a later inquiry result provided it.
    pub eir: Option<Eir<'a>>,
    /// Time of the most recent inquiry result for this device.
    pub last_seen: Instant,
}

/// Remote LMP version information.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RemoteVersion {
    /// LMP version.
    pub lmp_version: u8,
    /// Manufacturer identifier.
    pub manufacturer: u16,
    /// LMP subversion.
    pub lmp_subversion: u16,
}

/// Remote LMP feature pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RemoteFeatures {
    /// Feature page 0, from `Read Remote Supported Features`.
    pub page0: [u8; 8],
    /// Feature page 1, when the peer exposes it.
    pub page1: Option<[u8; 8]>,
    /// Feature page 2, when the peer exposes it.
    pub page2: Option<[u8; 8]>,
}

/// A snapshot of an established ACL connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ConnectionInfo {
    /// Connection handle.
    pub handle: ConnHandle,
    /// Remote address.
    pub addr: BdAddr,
    /// Local role.
    pub role: Role,
    /// Whether the controller reported encryption enabled at connection setup.
    pub encryption_enabled: bool,
    /// Current link security properties.
    pub security: SecurityState,
    /// Remote feature pages, once read.
    pub features: Option<RemoteFeatures>,
    /// Remote version information, once read.
    pub version: Option<RemoteVersion>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inquiry_duration_is_raised_to_t_gap_100_floor() {
        for duration in [
            Duration::ZERO,
            Duration::from_millis(1_280),
            Duration::from_secs(10),
            InquiryParams::DEFAULT_DURATION,
        ] {
            let params = InquiryParams::new(InquiryAccessCode::GIAC, duration, 0);
            assert_eq!(params.duration_units(), 8, "duration {duration:?}");
        }

        let params = InquiryParams::new(InquiryAccessCode::LIAC, Duration::ZERO, 1);
        assert_eq!(params.duration_units(), 8);
    }

    #[test]
    fn inquiry_duration_rounds_up_and_clamps_to_hci_range() {
        let round_up =
            InquiryParams::new(InquiryAccessCode::GIAC, Duration::from_millis(10_241), 0);
        assert_eq!(round_up.duration_units(), 9);

        let too_long = InquiryParams::new(InquiryAccessCode::GIAC, Duration::from_secs(100), 0);
        assert_eq!(too_long.duration_units(), 0x30);
    }

    #[test]
    fn inquiry_access_code_accepts_only_assigned_laps() {
        assert_eq!(InquiryAccessCode::GIAC.lap(), 0x009e_8b33);
        assert_eq!(InquiryAccessCode::LIAC.lap(), 0x009e_8b00);
        assert_eq!(
            InquiryAccessCode::new(0x009e_8b00),
            Ok(InquiryAccessCode::LIAC)
        );
        assert_eq!(
            InquiryAccessCode::new(0x009e_8b33),
            Ok(InquiryAccessCode::GIAC)
        );
        assert_eq!(
            InquiryAccessCode::new(0x009e_8b3f).map(InquiryAccessCode::lap),
            Ok(0x009e_8b3f)
        );
        assert_eq!(
            InquiryAccessCode::new(0x009e_8aff),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            InquiryAccessCode::new(0x009e_8b40),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            InquiryAccessCode::new(0x0000_0000),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            InquiryAccessCode::new(0x00ff_ffff),
            Err(Error::InvalidParameter)
        );
    }
}
