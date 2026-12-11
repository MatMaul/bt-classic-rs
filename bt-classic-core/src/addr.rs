//! Basic protocol value types: addresses, handles, class of device, and
//! security-related fixed-size values.

use crate::error::Error;

/// A Bluetooth device address (BD_ADDR).
///
/// The six octets are stored in HCI wire order, that is, least-significant
/// octet first. [`core::fmt::Display`] prints them in conventional
/// `AA:BB:CC:DD:EE:FF` order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, derive_more::Display, derive_more::Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[display(
    "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
    _0[5],
    _0[4],
    _0[3],
    _0[2],
    _0[1],
    _0[0]
)]
#[debug("BdAddr({})", self)]
pub struct BdAddr([u8; 6]);

impl BdAddr {
    /// The all-zero address.
    pub const NULL: Self = Self([0; 6]);

    /// Creates an address from HCI wire-order octets.
    #[must_use]
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Returns the address in HCI wire order.
    #[must_use]
    pub const fn octets(self) -> [u8; 6] {
        self.0
    }

    /// Returns a reference to the address in HCI wire order.
    #[must_use]
    pub const fn as_octets(&self) -> &[u8; 6] {
        &self.0
    }
}

/// A 12-bit HCI connection handle.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[debug("ConnHandle(0x{:03x})", _0)]
pub struct ConnHandle(u16);

impl ConnHandle {
    /// Creates a handle if `raw` fits in 12 bits.
    pub const fn new(raw: u16) -> Option<Self> {
        if raw <= 0x0fff { Some(Self(raw)) } else { None }
    }

    /// Creates a handle, masking away the reserved upper four bits.
    ///
    /// This is appropriate when decoding an HCI field that combines the handle
    /// with flags.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits & 0x0fff)
    }

    /// Returns the 12-bit handle value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }
}

/// A 24-bit Bluetooth Class of Device value.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, derive_more::Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[debug("ClassOfDevice(0x{:06x})", _0)]
pub struct ClassOfDevice(u32);

impl ClassOfDevice {
    /// A zero Class of Device.
    pub const UNSPECIFIED: Self = Self(0);

    /// Creates a Class of Device from its 24-bit value.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw & 0x00ff_ffff)
    }

    /// Creates a Class of Device from the three HCI octets, least-significant
    /// octet first.
    #[must_use]
    pub const fn from_hci_bytes(bytes: [u8; 3]) -> Self {
        Self(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], 0]))
    }

    /// Returns the 24-bit value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Returns the three HCI octets, least-significant octet first.
    #[must_use]
    pub const fn to_hci_bytes(self) -> [u8; 3] {
        let bytes = self.0.to_le_bytes();
        [bytes[0], bytes[1], bytes[2]]
    }
}

/// The local or remote role of an ACL connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Role {
    /// The local device is the piconet central (master).
    Central,
    /// The local device is a piconet peripheral (slave).
    Peripheral,
    /// A reserved value this host does not define.
    Unknown(u8),
}

impl Role {
    /// Decodes the HCI role value.
    pub const fn from_hci(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Central),
            0x01 => Some(Self::Peripheral),
            _ => None,
        }
    }

    /// Returns the HCI role value.
    #[must_use]
    pub const fn to_hci(self) -> u8 {
        match self {
            Self::Central => 0x00,
            Self::Peripheral => 0x01,
            Self::Unknown(raw) => raw,
        }
    }
}

/// A 128-bit BR/EDR link key.
///
/// The key is secret material. Its `Debug` and `defmt` representations are
/// always redacted; use [`LinkKey::as_bytes`] when the application needs the
/// actual value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, derive_more::Debug)]
#[debug("LinkKey(***)")]
pub struct LinkKey([u8; 16]);

impl LinkKey {
    /// Creates a link key from 16 octets.
    #[must_use]
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the link key as 16 octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for LinkKey {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "LinkKey(***)");
    }
}

/// A legacy PIN code of 1 to 16 octets.
///
/// The HCI `PIN_Code_Length` parameter ranges from `0x01` to `0x10`, so empty
/// PINs are rejected. The PIN is secret material; its `Debug` and `defmt`
/// representations are always redacted.
#[derive(Clone, Copy, PartialEq, Eq, Hash, derive_more::Debug)]
#[debug("PinCode(***)")]
pub struct PinCode {
    bytes: [u8; 16],
    len: u8,
}

impl PinCode {
    /// The longest PIN code, in octets.
    pub const MAX_LEN: usize = 16;

    /// The default legacy PIN, `0000`.
    pub const DEFAULT: Self = Self {
        bytes: [b'0', b'0', b'0', b'0', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        len: 4,
    };

    /// Creates a PIN code from 1 to 16 octets.
    ///
    /// Returns [`Error::InvalidParameter`] for an empty PIN or one longer than
    /// [`Self::MAX_LEN`].
    pub fn new(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > Self::MAX_LEN {
            return Err(Error::InvalidParameter);
        }

        let mut pin = [0u8; 16];
        pin[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            bytes: pin,
            len: bytes.len() as u8,
        })
    }

    /// Returns the PIN bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Returns the PIN length in octets.
    ///
    /// A `PinCode` always holds at least one octet ([`Self::new`] rejects an
    /// empty slice), so there is no meaningful `is_empty` counterpart.
    #[must_use]
    #[allow(clippy::len_without_is_empty)]
    pub const fn len(&self) -> usize {
        self.len as usize
    }
}

impl Default for PinCode {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for PinCode {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "PinCode(***)");
    }
}

/// The type of a link key reported by the controller.
///
/// Vol 4 Part E §7.7.24 assigns `0x00` and `0x03`–`0x08`; all other values are
/// reserved. The legacy unit key values `0x01`/`0x02` are not defined by Core
/// 6.3 and unit keys are removed from BR/EDR, so the event parser reports them
/// as [`Self::Unknown`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum LinkKeyType {
    /// Combination key.
    Combination = 0x00,
    /// Debug combination key.
    DebugCombination = 0x03,
    /// Unauthenticated combination key from Secure Simple Pairing.
    UnauthenticatedCombination = 0x04,
    /// Authenticated combination key from Secure Simple Pairing.
    AuthenticatedCombination = 0x05,
    /// Changed combination key.
    ChangedCombination = 0x06,
    /// Unauthenticated combination key generated from P-256 (Secure Connections).
    UnauthenticatedCombinationP256 = 0x07,
    /// Authenticated combination key generated from P-256 (Secure Connections).
    AuthenticatedCombinationP256 = 0x08,
    /// A reserved value this host does not define.
    Unknown(u8),
}

impl LinkKeyType {
    /// Decodes a defined HCI key type value.
    ///
    /// Returns `None` for reserved values, including the removed BR/EDR unit
    /// key values `0x01`/`0x02`.
    pub const fn from_hci(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Combination),
            0x03 => Some(Self::DebugCombination),
            0x04 => Some(Self::UnauthenticatedCombination),
            0x05 => Some(Self::AuthenticatedCombination),
            0x06 => Some(Self::ChangedCombination),
            0x07 => Some(Self::UnauthenticatedCombinationP256),
            0x08 => Some(Self::AuthenticatedCombinationP256),
            _ => None,
        }
    }

    /// Returns the HCI key type value.
    #[must_use]
    pub const fn to_hci(self) -> u8 {
        match self {
            Self::Combination => 0x00,
            Self::DebugCombination => 0x03,
            Self::UnauthenticatedCombination => 0x04,
            Self::AuthenticatedCombination => 0x05,
            Self::ChangedCombination => 0x06,
            Self::UnauthenticatedCombinationP256 => 0x07,
            Self::AuthenticatedCombinationP256 => 0x08,
            Self::Unknown(raw) => raw,
        }
    }
}

/// Secure Simple Pairing IO capabilities for BR/EDR.
///
/// Vol 4 Part E §7.1.29 and §7.7.41 define only `0x00`–`0x03`; all other
/// values are reserved. In particular, `KeyboardDisplay` (`0x04`) is an LE-only
/// capability and is not valid in a BR/EDR IO capability field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum IoCapabilities {
    /// Display only.
    DisplayOnly = 0x00,
    /// Display with a yes/no confirmation.
    DisplayYesNo = 0x01,
    /// Keyboard only.
    KeyboardOnly = 0x02,
    /// No input and no output.
    NoInputNoOutput = 0x03,
}

impl IoCapabilities {
    /// Decodes a defined BR/EDR HCI IO capability value.
    ///
    /// Returns `None` for reserved values, including the LE-only
    /// `KeyboardDisplay` (`0x04`).
    pub const fn from_hci(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::DisplayOnly),
            0x01 => Some(Self::DisplayYesNo),
            0x02 => Some(Self::KeyboardOnly),
            0x03 => Some(Self::NoInputNoOutput),
            _ => None,
        }
    }

    /// Returns the HCI IO capability value.
    #[must_use]
    pub const fn to_hci(self) -> u8 {
        self as u8
    }
}

/// The `Authentication_Requirements` sent in `IO Capability Request Reply` and
/// reported in `IO Capability Response` (Vol 4 Part E §7.1.29).
///
/// The parameter is not a bit field: `0x02`/`0x03` request dedicated bonding and
/// `0x04`/`0x05` request general bonding, while bit 0 requires MITM protection.
/// A device in non-bondable mode must decline a peer that requests bonding
/// (Vol 3 Part C §4.3.1.1). Reserved and unknown values are preserved so they
/// can be inspected with [`Self::raw`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(transparent)]
pub struct AuthenticationRequirements(u8);

impl AuthenticationRequirements {
    /// No bonding and no MITM protection required.
    pub const NONE: Self = Self(0x00);
    /// Dedicated bonding, MITM protection not required.
    pub const DEDICATED_BONDING: Self = Self(0x02);
    /// Dedicated bonding with MITM protection required.
    pub const DEDICATED_BONDING_MITM: Self = Self(0x03);
    /// General bonding, MITM protection not required.
    pub const GENERAL_BONDING: Self = Self(0x04);
    /// General bonding with MITM protection required.
    pub const GENERAL_BONDING_MITM: Self = Self(0x05);

    /// Creates a value from a raw HCI byte.
    ///
    /// This is infallible: reserved and unknown values are preserved so the
    /// host can inspect them with [`Self::raw`].
    #[must_use]
    pub const fn from_hci(raw: u8) -> Self {
        Self(raw)
    }

    /// Returns the raw HCI byte.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Returns whether this value requests bonding (`0x02..=0x05`).
    ///
    /// The parameter is not a bit field, so only the four defined bonding
    /// values are recognized (Vol 4 Part E §7.1.29).
    #[must_use]
    pub const fn request_bonding(self) -> bool {
        matches!(self.0, 0x02..=0x05)
    }

    /// Returns whether this value requires MITM protection (bit 0).
    #[must_use]
    pub const fn require_mitm(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// Returns this value with MITM protection required (bit 0 set).
    #[must_use]
    pub const fn with_mitm(self) -> Self {
        Self(self.0 | 0x01)
    }

    /// Returns this value with the bonding bits cleared.
    ///
    /// Both the dedicated (`0x02`) and general (`0x04`) bonding bits are
    /// cleared, leaving only the MITM requirement, if any.
    #[must_use]
    pub const fn without_bonding(self) -> Self {
        Self(self.0 & !0x06)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{format, string::ToString};

    #[test]
    fn address_display_uses_conventional_order() {
        let address = BdAddr::new([0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
        assert_eq!(address.to_string(), "11:22:33:44:55:66");
    }

    #[test]
    fn handle_is_12_bits() {
        assert_eq!(ConnHandle::new(0x0fff).map(ConnHandle::raw), Some(0x0fff));
        assert_eq!(ConnHandle::new(0x1000), None);
        assert_eq!(ConnHandle::from_bits(0xf123).raw(), 0x0123);
    }

    #[test]
    fn class_of_device_round_trips_hci_bytes() {
        let cod = ClassOfDevice::from_hci_bytes([0x34, 0x12, 0x00]);
        assert_eq!(cod.raw(), 0x1234);
        assert_eq!(cod.to_hci_bytes(), [0x34, 0x12, 0x00]);
    }

    #[test]
    fn secret_types_are_redacted() {
        let key = LinkKey::new([0xaa; 16]);
        let pin = PinCode::new(b"1234").unwrap();
        assert_eq!(format!("{key:?}"), "LinkKey(***)");
        assert_eq!(format!("{pin:?}"), "PinCode(***)");
        assert_eq!(pin.as_bytes(), b"1234");
    }

    #[test]
    fn pin_length_is_bounded() {
        assert_eq!(PinCode::new(b""), Err(Error::InvalidParameter));
        assert!(PinCode::new(&[0u8; 1]).is_ok());
        assert!(PinCode::new(&[0u8; 16]).is_ok());
        assert_eq!(PinCode::new(&[0u8; 17]), Err(Error::InvalidParameter));
        assert_eq!(PinCode::default().as_bytes(), b"0000");
    }

    #[test]
    fn link_key_types_accept_only_defined_hci_values() {
        // Core Vol 4 Part E §7.7.24 assigns 0x00 and 0x03-0x08.
        for (raw, key_type) in [
            (0x00, LinkKeyType::Combination),
            (0x03, LinkKeyType::DebugCombination),
            (0x04, LinkKeyType::UnauthenticatedCombination),
            (0x05, LinkKeyType::AuthenticatedCombination),
            (0x06, LinkKeyType::ChangedCombination),
            (0x07, LinkKeyType::UnauthenticatedCombinationP256),
            (0x08, LinkKeyType::AuthenticatedCombinationP256),
        ] {
            assert_eq!(LinkKeyType::from_hci(raw), Some(key_type));
            assert_eq!(key_type.to_hci(), raw);
        }
        // 0x01/0x02 are the removed BR/EDR unit keys; 0x09 and above are
        // reserved. The raw octet is still round-trippable through `Unknown`.
        for raw in [0x01, 0x02, 0x09, 0xff] {
            assert_eq!(LinkKeyType::from_hci(raw), None, "value {raw:#04x}");
            assert_eq!(LinkKeyType::Unknown(raw).to_hci(), raw);
        }
    }

    #[test]
    fn io_capabilities_reject_reserved_br_edr_values() {
        // Core Vol 4 Part E §7.1.29/§7.7.41 define 0x00-0x03 for BR/EDR.
        for (raw, capability) in [
            (0x00, IoCapabilities::DisplayOnly),
            (0x01, IoCapabilities::DisplayYesNo),
            (0x02, IoCapabilities::KeyboardOnly),
            (0x03, IoCapabilities::NoInputNoOutput),
        ] {
            assert_eq!(IoCapabilities::from_hci(raw), Some(capability));
            assert_eq!(capability.to_hci(), raw);
        }
        for raw in [0x04, 0x05, 0xff] {
            assert_eq!(IoCapabilities::from_hci(raw), None, "value {raw:#04x}");
        }
    }

    #[test]
    fn authentication_requirements_classify_the_hci_values() {
        // Core Vol 4 Part E §7.1.29 `Authentication_Requirements`.
        assert_eq!(AuthenticationRequirements::NONE.raw(), 0x00);
        assert_eq!(AuthenticationRequirements::DEDICATED_BONDING.raw(), 0x02);
        assert_eq!(
            AuthenticationRequirements::DEDICATED_BONDING_MITM.raw(),
            0x03
        );
        assert_eq!(AuthenticationRequirements::GENERAL_BONDING.raw(), 0x04);
        assert_eq!(AuthenticationRequirements::GENERAL_BONDING_MITM.raw(), 0x05);

        for raw in [0x02, 0x03, 0x04, 0x05] {
            assert!(AuthenticationRequirements::from_hci(raw).request_bonding());
        }
        for raw in [0x00, 0x01, 0x06, 0xff] {
            assert!(!AuthenticationRequirements::from_hci(raw).request_bonding());
        }
        for raw in [0x01, 0x03, 0x05] {
            assert!(AuthenticationRequirements::from_hci(raw).require_mitm());
        }
        for raw in [0x00, 0x02, 0x04] {
            assert!(!AuthenticationRequirements::from_hci(raw).require_mitm());
        }

        let mitm = AuthenticationRequirements::GENERAL_BONDING.with_mitm();
        assert_eq!(mitm, AuthenticationRequirements::GENERAL_BONDING_MITM);
        assert_eq!(
            mitm.without_bonding(),
            AuthenticationRequirements::from_hci(0x01)
        );
        assert_eq!(
            AuthenticationRequirements::from_hci(0xff)
                .without_bonding()
                .raw(),
            0xf9
        );
    }
}
