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
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns whether the PIN is empty.
    ///
    /// Always `false`: [`Self::new`] rejects empty PINs.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum LinkKeyType {
    /// Combination key.
    Combination = 0x00,
    /// Local unit key.
    LocalUnit = 0x01,
    /// Remote unit key.
    RemoteUnit = 0x02,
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
    /// Decodes the HCI key type value.
    pub const fn from_hci(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Combination),
            0x01 => Some(Self::LocalUnit),
            0x02 => Some(Self::RemoteUnit),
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
            Self::LocalUnit => 0x01,
            Self::RemoteUnit => 0x02,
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

/// Secure Simple Pairing IO capabilities.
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
    /// Keyboard and display.
    KeyboardDisplay = 0x04,
}

impl IoCapabilities {
    /// Decodes the HCI IO capability value.
    pub const fn from_hci(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::DisplayOnly),
            0x01 => Some(Self::DisplayYesNo),
            0x02 => Some(Self::KeyboardOnly),
            0x03 => Some(Self::NoInputNoOutput),
            0x04 => Some(Self::KeyboardDisplay),
            _ => None,
        }
    }

    /// Returns the HCI IO capability value.
    #[must_use]
    pub const fn to_hci(self) -> u8 {
        self as u8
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
}
