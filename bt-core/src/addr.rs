//! Basic protocol value types: addresses, handles, class of device, and
//! security-related fixed-size values.

use crate::error::Error;

/// A Bluetooth device address (BD_ADDR).
///
/// The six octets are stored in HCI wire order, that is, least-significant
/// octet first. [`core::fmt::Display`] prints them in conventional
/// `AA:BB:CC:DD:EE:FF` order.
///
/// The low-order 24 bits form the LAP, UAP, and NAP fields (Vol 2 Part B
/// §1.2). Per Vol 2 Part B §1.2.1, a BD_ADDR may take any value except a LAP
/// in the reserved inquiry range `0x9E8B00..=0x9E8B3F` (64 LAPs for general
/// and dedicated inquiry); the general inquiry LAP itself is `0x9E8B33`.
///
/// [`BdAddr::new`] is deliberately permissive so wire values received from a
/// controller or peer can always be represented and displayed. Use
/// [`BdAddr::try_new`] when validating a locally configured address, or
/// [`BdAddr::is_reserved_inquiry_lap`] to inspect a value.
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
    /// The first LAP reserved for general and dedicated inquiries.
    pub const RESERVED_INQUIRY_LAP_START: u32 = 0x009e_8b00;

    /// The last LAP reserved for general and dedicated inquiries.
    pub const RESERVED_INQUIRY_LAP_END: u32 = 0x009e_8b3f;

    /// The all-zero placeholder address.
    ///
    /// This is not an assigned address. It is used as a sentinel before the
    /// local address is known, and an LE-only controller without a public
    /// device address returns it from `Read BD_ADDR` (Vol 4 Part E §7.4.6).
    /// Test for it with [`Self::is_null`].
    pub const NULL: Self = Self([0; 6]);

    /// Creates an address from HCI wire-order octets.
    ///
    /// This constructor accepts any octets, including the reserved inquiry
    /// LAP range and [`Self::NULL`], so values received from a controller or
    /// peer can always be represented. Use [`Self::try_new`] to validate an
    /// address destined for local configuration.
    #[must_use]
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Creates an address from HCI wire-order octets after rejecting the
    /// reserved inquiry LAP range `0x9E8B00..=0x9E8B3F`.
    ///
    /// Returns [`Error::InvalidParameter`] when the LAP is in that range,
    /// which Vol 2 Part B §1.2/§1.2.1 forbids for a user BD_ADDR. Every other
    /// value, including [`Self::NULL`], is accepted.
    pub const fn try_new(octets: [u8; 6]) -> Result<Self, Error> {
        let addr = Self(octets);
        if addr.is_reserved_inquiry_lap() {
            Err(Error::InvalidParameter)
        } else {
            Ok(addr)
        }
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

    /// Returns the 24-bit LAP (low-order part of the address).
    ///
    /// The LAP occupies the first three wire-order octets, least-significant
    /// octet first (Vol 2 Part B §1.2).
    #[must_use]
    pub const fn lap(self) -> u32 {
        (self.0[0] as u32) | ((self.0[1] as u32) << 8) | ((self.0[2] as u32) << 16)
    }

    /// Returns whether the LAP is in the reserved inquiry range
    /// `0x9E8B00..=0x9E8B3F`.
    ///
    /// Such a value is not allowed for a user BD_ADDR (Vol 2 Part B §1.2.1).
    #[must_use]
    pub const fn is_reserved_inquiry_lap(self) -> bool {
        self.lap() >= Self::RESERVED_INQUIRY_LAP_START
            && self.lap() <= Self::RESERVED_INQUIRY_LAP_END
    }

    /// Returns whether this is the all-zero placeholder address [`Self::NULL`].
    #[must_use]
    pub const fn is_null(self) -> bool {
        matches!(self.0, [0, 0, 0, 0, 0, 0])
    }
}

/// A 12-bit HCI connection handle.
///
/// `Connection_Handle` values are 12 bits wide, but the valid range is
/// `0x0000..=0x0EFF`; `0x0F00..=0x0FFF` is reserved for future use (Core
/// spec, Vol 4, Part E, sections 5.4.2 and 5.4.3). [`ConnHandle::new`]
/// enforces the valid range, while [`ConnHandle::from_bits`] decodes the raw
/// wire field and preserves reserved values for pass-through.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[debug("ConnHandle(0x{:03x})", _0)]
pub struct ConnHandle(u16);

impl ConnHandle {
    /// The largest valid connection handle (`0x0EFF`).
    pub const MAX: u16 = 0x0eff;

    /// Creates a handle if `raw` is in the valid range `0x0000..=0x0EFF`.
    ///
    /// Returns `None` for the reserved `0x0F00..=0x0FFF` range and for values
    /// that do not fit in 12 bits.
    pub const fn new(raw: u16) -> Option<Self> {
        if raw <= Self::MAX {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Decodes a handle field, masking away the upper four bits.
    ///
    /// This is appropriate when decoding an HCI field that combines the handle
    /// with flags. Reserved handle values (`0x0F00..=0x0FFF`) are preserved
    /// rather than rejected so a value reported by a controller can be carried
    /// and inspected with [`Self::is_reserved`]; use [`Self::new`] when
    /// constructing a handle to send to a controller.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits & 0x0fff)
    }

    /// Returns the 12-bit handle value.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Returns whether this handle holds a reserved wire value
    /// (`0x0F00..=0x0FFF`).
    ///
    /// Such a value can only come from [`Self::from_bits`] and must not be
    /// sent to a controller.
    #[must_use]
    pub const fn is_reserved(self) -> bool {
        self.0 > Self::MAX
    }
}

/// A 24-bit Bluetooth Class of Device value.
///
/// Vol 4 Part E §6.26 defines the wire value as a 3-octet
/// `Class_Of_Device`; Vol 3 Part C §3.2.4 defers its bit layout to the
/// Bluetooth Assigned Numbers "Class of Device" table. The fields follow the
/// conventional layout: format type in bits 0-1, minor device class in bits
/// 2-7, major device class in bits 8-12, and major service class in bits 13-23
/// (the same masks as the in-repo BlueDroid reference,
/// `oi_bt_spec.h`).
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, derive_more::Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[debug("ClassOfDevice(0x{:06x})", _0)]
pub struct ClassOfDevice(u32);

/// The Major Service Class bits of a [`ClassOfDevice`].
///
/// The bits keep their position in the 24-bit Class of Device value (bits
/// 13-23), so they can be combined and compared against the raw value
/// directly. Vol 3 Part C §3.2.4 defers the assignments to the Bluetooth
/// Assigned Numbers "Class of Device" table; §4.1.2.2 requires bit 13 to be
/// set while the device is in limited discoverable mode.
///
/// Multiple services may be advertised at once. Bits 14-15 have no named
/// constant here; they are preserved by [`ServiceClass::from_bits`].
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, derive_more::Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[debug("ServiceClass(0x{:06x})", _0)]
pub struct ServiceClass(u32);

/// The Major Device Class of a [`ClassOfDevice`] (bits 8-12).
///
/// The values are assigned by the Bluetooth Assigned Numbers "Class of
/// Device" table; see Vol 3 Part C §3.2.4. Unassigned values are preserved as
/// [`Self::Reserved`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum MajorDeviceClass {
    /// Miscellaneous device.
    Miscellaneous,
    /// Computer (desktop, notebook, PDA, organizer, and so on).
    Computer,
    /// Phone (cellular, cordless, payphone, modem).
    Phone,
    /// LAN or network access point.
    LanNetworkAccessPoint,
    /// Audio/video device (headset, speaker, stereo, display, and so on).
    AudioVideo,
    /// Peripheral (mouse, joystick, keyboard, and so on).
    Peripheral,
    /// Imaging device (printer, scanner, camera, display).
    Imaging,
    /// Wearable device.
    Wearable,
    /// Toy.
    Toy,
    /// Health device.
    Health,
    /// Device class not otherwise categorized.
    Uncategorized,
    /// A reserved Major Device Class value.
    Reserved(u8),
}

/// Minor Device Class values for [`MajorDeviceClass::AudioVideo`].
///
/// Bluetooth Assigned Numbers, "Class of Device" (Vol 3 Part C §3.2.4).
/// Values not listed are reserved.
pub mod audio_video_minor {
    /// Uncategorized audio/video device.
    pub const UNCATEGORIZED: u8 = 0x00;
    /// Wearable headset device.
    pub const WEARABLE_HEADSET: u8 = 0x01;
    /// Hands-free device.
    pub const HANDS_FREE: u8 = 0x02;
    /// Microphone.
    pub const MICROPHONE: u8 = 0x04;
    /// Loudspeaker.
    pub const LOUDSPEAKER: u8 = 0x05;
    /// Headphones.
    pub const HEADPHONES: u8 = 0x06;
    /// Portable audio.
    pub const PORTABLE_AUDIO: u8 = 0x07;
    /// Car audio.
    pub const CAR_AUDIO: u8 = 0x08;
    /// Set-top box.
    pub const SET_TOP_BOX: u8 = 0x09;
    /// HiFi audio device.
    pub const HIFI_AUDIO: u8 = 0x0a;
    /// VCR.
    pub const VCR: u8 = 0x0b;
    /// Video camera.
    pub const VIDEO_CAMERA: u8 = 0x0c;
    /// Camcorder.
    pub const CAMCORDER: u8 = 0x0d;
    /// Video monitor.
    pub const VIDEO_MONITOR: u8 = 0x0e;
    /// Video display and loudspeaker.
    pub const VIDEO_DISPLAY_AND_LOUDSPEAKER: u8 = 0x0f;
    /// Video conferencing.
    pub const VIDEO_CONFERENCING: u8 = 0x10;
    /// Gaming/toy.
    pub const GAMING_TOY: u8 = 0x12;
}

/// Minor Device Class values for [`MajorDeviceClass::Peripheral`].
///
/// The six-bit field is split into a two-bit device category (bits 4-5) and a
/// four-bit subtype (bits 0-3), so category and subtype constants combine with
/// `|`. Bluetooth Assigned Numbers, "Class of Device" (Vol 3 Part C §3.2.4).
pub mod peripheral_minor {
    /// Uncategorized peripheral.
    pub const UNCATEGORIZED: u8 = 0x00;
    /// Keyboard category (bits 4-5).
    pub const KEYBOARD: u8 = 0x10;
    /// Pointing-device category (bits 4-5).
    pub const POINTING_DEVICE: u8 = 0x20;
    /// Combo keyboard/pointing-device category (bits 4-5).
    pub const COMBO_KEYBOARD_POINTING: u8 = 0x30;
    /// Joystick subtype.
    pub const JOYSTICK: u8 = 0x01;
    /// Gamepad subtype.
    pub const GAMEPAD: u8 = 0x02;
    /// Remote-control subtype.
    pub const REMOTE_CONTROL: u8 = 0x03;
    /// Sensing-device subtype.
    pub const SENSING_DEVICE: u8 = 0x04;
    /// Digitizer-tablet subtype.
    pub const DIGITIZER_TABLET: u8 = 0x05;
    /// Card-reader subtype.
    pub const CARD_READER: u8 = 0x06;
    /// Standalone keyboard (no subtype).
    pub const STANDALONE_KEYBOARD: u8 = KEYBOARD;
    /// Standalone pointing device (no subtype).
    pub const POINTING: u8 = POINTING_DEVICE;
}

impl MajorDeviceClass {
    /// Decodes the 5-bit Major Device Class field.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0x1f {
            0x00 => Self::Miscellaneous,
            0x01 => Self::Computer,
            0x02 => Self::Phone,
            0x03 => Self::LanNetworkAccessPoint,
            0x04 => Self::AudioVideo,
            0x05 => Self::Peripheral,
            0x06 => Self::Imaging,
            0x07 => Self::Wearable,
            0x08 => Self::Toy,
            0x09 => Self::Health,
            0x1f => Self::Uncategorized,
            other => Self::Reserved(other),
        }
    }

    /// Returns the 5-bit Major Device Class field.
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::Miscellaneous => 0x00,
            Self::Computer => 0x01,
            Self::Phone => 0x02,
            Self::LanNetworkAccessPoint => 0x03,
            Self::AudioVideo => 0x04,
            Self::Peripheral => 0x05,
            Self::Imaging => 0x06,
            Self::Wearable => 0x07,
            Self::Toy => 0x08,
            Self::Health => 0x09,
            Self::Uncategorized => 0x1f,
            Self::Reserved(raw) => raw & 0x1f,
        }
    }
}

impl ServiceClass {
    /// No service class bit set.
    pub const NONE: Self = Self(0);
    /// Limited discoverable mode (bit 13), required while the device is in
    /// limited discoverable mode (Vol 3 Part C §4.1.2.2).
    pub const LIMITED_DISCOVERABLE: Self = Self(1 << 13);
    /// Positioning (bit 16).
    pub const POSITIONING: Self = Self(1 << 16);
    /// Networking, for example LAN or ad hoc (bit 17).
    pub const NETWORKING: Self = Self(1 << 17);
    /// Rendering, for example printing or speakers (bit 18).
    pub const RENDERING: Self = Self(1 << 18);
    /// Capturing, for example scanners or microphones (bit 19).
    pub const CAPTURING: Self = Self(1 << 19);
    /// Object transfer (bit 20).
    pub const OBJECT_TRANSFER: Self = Self(1 << 20);
    /// Audio, for example speakers, microphones, or a headset service (bit 21).
    pub const AUDIO: Self = Self(1 << 21);
    /// Telephony (bit 22).
    pub const TELEPHONY: Self = Self(1 << 22);
    /// Information, for example a web or WAP server (bit 23).
    pub const INFORMATION: Self = Self(1 << 23);

    /// Creates a service class from Class of Device bits.
    ///
    /// Only bits 13-23 are retained; the field, device, and format bits are
    /// masked away.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits & Self::MASK)
    }

    /// Returns the service class in its Class of Device bit positions.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns whether no service class bit is set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns whether all bits in `other` are set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns whether any bit in `other` is set.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Returns the union of two service classes.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    const MASK: u32 = 0x00ff_e000;
}

impl core::ops::BitOr for ServiceClass {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl core::ops::BitOrAssign for ServiceClass {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl ClassOfDevice {
    /// A zero Class of Device.
    pub const UNSPECIFIED: Self = Self(0);

    /// Creates a Class of Device from its 24-bit value.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw & 0x00ff_ffff)
    }

    /// Creates a Class of Device from its Major Service Class, Major Device
    /// Class, and Minor Device Class fields.
    ///
    /// The format type is set to `0`. `minor` is truncated to six bits.
    #[must_use]
    pub const fn from_parts(service: ServiceClass, major: MajorDeviceClass, minor: u8) -> Self {
        Self(service.bits() | ((major.bits() as u32) << 8) | ((minor & 0x3f) as u32) << 2)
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

    /// Returns the format type (bits 0-1).
    #[must_use]
    pub const fn format_type(self) -> u8 {
        (self.0 & 0x03) as u8
    }

    /// Returns the Minor Device Class field (bits 2-7).
    ///
    /// The meaning depends on [`Self::major_device_class`].
    #[must_use]
    pub const fn minor_device_class(self) -> u8 {
        ((self.0 >> 2) & 0x3f) as u8
    }

    /// Returns the Major Device Class field (bits 8-12).
    #[must_use]
    pub const fn major_device_class(self) -> MajorDeviceClass {
        MajorDeviceClass::from_bits(((self.0 >> 8) & 0x1f) as u8)
    }

    /// Returns the Major Service Class bits (bits 13-23).
    #[must_use]
    pub const fn service_class(self) -> ServiceClass {
        ServiceClass::from_bits(self.0)
    }

    /// Returns whether the limited discoverable bit (bit 13) is set.
    #[must_use]
    pub const fn limited_discoverable(self) -> bool {
        self.service_class()
            .contains(ServiceClass::LIMITED_DISCOVERABLE)
    }

    /// Returns this value with the given Major Service Class bits.
    #[must_use]
    pub const fn with_service_class(self, service: ServiceClass) -> Self {
        Self((self.0 & !ServiceClass::MASK) | service.bits())
    }

    /// Returns this value with the given Major Device Class.
    #[must_use]
    pub const fn with_major_device_class(self, major: MajorDeviceClass) -> Self {
        Self((self.0 & !(0x1f << 8)) | ((major.bits() as u32) << 8))
    }

    /// Returns this value with the given Minor Device Class.
    ///
    /// `minor` is truncated to six bits.
    #[must_use]
    pub const fn with_minor_device_class(self, minor: u8) -> Self {
        Self((self.0 & !(0x3f << 2)) | ((minor & 0x3f) as u32) << 2)
    }

    /// Returns this value with the limited discoverable bit (bit 13) set or
    /// cleared.
    #[must_use]
    pub const fn with_limited_discoverable(self, limited: bool) -> Self {
        let service = self.service_class();
        let service = if limited {
            service.union(ServiceClass::LIMITED_DISCOVERABLE)
        } else {
            ServiceClass::from_bits(service.bits() & !ServiceClass::LIMITED_DISCOVERABLE.bits())
        };
        self.with_service_class(service)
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
    ///
    /// Reserved values are preserved as [`Self::Unknown`], matching the HCI
    /// event parser (Vol 4 Part E §7.7.18 reserves every value above `0x01`).
    #[must_use]
    pub const fn from_hci(value: u8) -> Self {
        match value {
            0x00 => Self::Central,
            0x01 => Self::Peripheral,
            raw => Self::Unknown(raw),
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

    /// Returns whether this is the all-zero (NULL) key.
    ///
    /// The all-zero key is never a usable secret. A controller that reports
    /// one is either malfunctioning or has been forced into the BR/EDR
    /// PIN-pairing downgrade of CVE-2020-26555; callers must not treat it as a
    /// bond.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        let mut index = 0;
        while index < self.0.len() {
            if self.0[index] != 0 {
                return false;
            }
            index += 1;
        }
        true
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

    /// The default legacy PIN, a single zero octet.
    ///
    /// Vol 2 Part H §3.1: "If no PIN is available, a default value of zero
    /// may be used. The length of this default PIN is one byte, PIN (default)
    /// = 0x00." This is not the four-octet ASCII string `0000`; callers that
    /// want a different fixed PIN must construct it explicitly with
    /// [`Self::new`].
    pub const DEFAULT: Self = Self {
        bytes: [0; 16],
        len: 1,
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

#[cfg(feature = "defmt")]
impl defmt::Format for PinCode {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "PinCode(***)");
    }
}

/// The `Numeric_Value` (passkey) sent in `User Passkey Request Reply`
/// (Vol 4 Part E §7.1.32).
///
/// Valid values are the six-digit decimal range `000000`–`999999`; larger
/// values are reserved. A passkey is secret material, so its `Debug` and
/// `defmt` representations are always redacted.
#[derive(Clone, Copy, PartialEq, Eq, Hash, derive_more::Debug)]
#[debug("Passkey(***)")]
pub struct Passkey(u32);

impl Passkey {
    /// The largest valid passkey, `999999`.
    pub const MAX: u32 = 999_999;

    /// Creates a passkey if `value` is at most [`Self::MAX`].
    #[must_use]
    pub const fn new(value: u32) -> Option<Self> {
        if value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Returns the passkey value.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for Passkey {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "Passkey(***)");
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

/// The `OOB_Data_Present` value sent in `IO Capability Request Reply`
/// (Vol 4 Part E §7.1.29).
///
/// The parameter is a two-bit mask: bit 0 means P-192 OOB data from the remote
/// device is present and bit 1 means P-256 OOB data is present. Only `0x00` to
/// `0x03` are defined; [`Self::new`] rejects the reserved values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(transparent)]
pub struct OobDataPresent(u8);

impl OobDataPresent {
    /// No OOB authentication data is present.
    pub const NONE: Self = Self(0x00);
    /// P-192 OOB authentication data from the remote device is present.
    pub const P192: Self = Self(0x01);
    /// P-256 OOB authentication data from the remote device is present.
    pub const P256: Self = Self(0x02);
    /// Both P-192 and P-256 OOB authentication data are present.
    pub const BOTH: Self = Self(0x03);

    /// Creates a value if `raw` is one of the four defined values.
    #[must_use]
    pub const fn new(raw: u8) -> Option<Self> {
        if raw <= 0x03 { Some(Self(raw)) } else { None }
    }

    /// Returns the HCI value.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Returns whether P-192 OOB data is present.
    #[must_use]
    pub const fn p192(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// Returns whether P-256 OOB data is present.
    #[must_use]
    pub const fn p256(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// Returns this value with the P-192 flag set or cleared.
    #[must_use]
    pub const fn with_p192(self, present: bool) -> Self {
        if present {
            Self(self.0 | 0x01)
        } else {
            Self(self.0 & !0x01)
        }
    }

    /// Returns this value with the P-256 flag set or cleared.
    #[must_use]
    pub const fn with_p256(self, present: bool) -> Self {
        if present {
            Self(self.0 | 0x02)
        } else {
            Self(self.0 & !0x02)
        }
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
    fn address_lap_is_the_low_three_wire_octets() {
        let address = BdAddr::new([0x33, 0x8b, 0x9e, 0xaa, 0xbb, 0xcc]);
        assert_eq!(address.lap(), 0x009e_8b33);
        assert_eq!(BdAddr::NULL.lap(), 0);
    }

    #[test]
    fn reserved_inquiry_laps_are_rejected_only_at_construction_validation() {
        for lap in [0x009e_8b00, 0x009e_8b33, 0x009e_8b3f] {
            let octets = [
                lap as u8,
                (lap >> 8) as u8,
                (lap >> 16) as u8,
                0xaa,
                0xbb,
                0xcc,
            ];
            let address = BdAddr::new(octets);
            assert_eq!(address.lap(), lap);
            assert!(address.is_reserved_inquiry_lap(), "lap {lap:#08x}");
            assert_eq!(BdAddr::try_new(octets), Err(Error::InvalidParameter));
        }
        for lap in [
            0x009e_8aff,
            0x009e_8b40,
            0x009e_8bff,
            0x0000_0000,
            0x0100_0000,
        ] {
            let octets = [
                lap as u8,
                (lap >> 8) as u8,
                (lap >> 16) as u8,
                0xaa,
                0xbb,
                0xcc,
            ];
            let address = BdAddr::new(octets);
            assert!(!address.is_reserved_inquiry_lap(), "lap {lap:#08x}");
            assert_eq!(BdAddr::try_new(octets), Ok(address));
        }
    }

    #[test]
    fn null_address_is_detected_as_a_sentinel() {
        assert!(BdAddr::NULL.is_null());
        assert!(BdAddr::new([0; 6]).is_null());
        assert!(!BdAddr::new([1, 0, 0, 0, 0, 0]).is_null());
    }

    #[test]
    fn handle_accepts_only_the_valid_range() {
        assert_eq!(ConnHandle::new(0x0000).map(ConnHandle::raw), Some(0x0000));
        assert_eq!(ConnHandle::new(0x0eff).map(ConnHandle::raw), Some(0x0eff));
        assert_eq!(ConnHandle::new(0x0f00), None);
        assert_eq!(ConnHandle::new(0x0fff), None);
        assert_eq!(ConnHandle::new(0x1000), None);
        assert!(!ConnHandle::new(0x0eff).unwrap().is_reserved());
    }

    #[test]
    fn reserved_handles_can_be_decoded_from_wire_fields() {
        assert_eq!(ConnHandle::from_bits(0xf123).raw(), 0x0123);
        let reserved = ConnHandle::from_bits(0xff00);
        assert_eq!(reserved.raw(), 0x0f00);
        assert!(reserved.is_reserved());
    }

    #[test]
    fn class_of_device_round_trips_hci_bytes() {
        let cod = ClassOfDevice::from_hci_bytes([0x34, 0x12, 0x00]);
        assert_eq!(cod.raw(), 0x1234);
        assert_eq!(cod.to_hci_bytes(), [0x34, 0x12, 0x00]);
    }

    #[test]
    fn class_of_device_fields_decode_a_speaker() {
        // Audio/Video, Loudspeaker, Rendering + Audio.
        let cod = ClassOfDevice::new(0x24_04_14);

        assert_eq!(cod.format_type(), 0);
        assert_eq!(cod.minor_device_class(), 0x05);
        assert_eq!(cod.major_device_class(), MajorDeviceClass::AudioVideo);
        assert!(cod.service_class().contains(ServiceClass::RENDERING));
        assert!(cod.service_class().contains(ServiceClass::AUDIO));
        assert!(!cod.service_class().contains(ServiceClass::TELEPHONY));
        assert_eq!(
            cod.service_class(),
            ServiceClass::RENDERING.union(ServiceClass::AUDIO)
        );
    }

    #[test]
    fn class_of_device_from_parts_round_trips() {
        let cod = ClassOfDevice::from_parts(
            ServiceClass::RENDERING.union(ServiceClass::AUDIO),
            MajorDeviceClass::AudioVideo,
            0x05,
        );
        assert_eq!(cod, ClassOfDevice::new(0x24_04_14));
    }

    #[test]
    fn class_of_device_builders_replace_only_their_field() {
        let cod = ClassOfDevice::new(0x24_04_14)
            .with_major_device_class(MajorDeviceClass::Phone)
            .with_minor_device_class(0x03);

        assert_eq!(cod.raw(), 0x24_02_0c);
        assert_eq!(cod.major_device_class(), MajorDeviceClass::Phone);
        assert_eq!(cod.minor_device_class(), 0x03);
        assert!(cod.service_class().contains(ServiceClass::AUDIO));
    }

    #[test]
    fn class_of_device_limited_discoverable_is_bit_13() {
        let cod = ClassOfDevice::UNSPECIFIED.with_limited_discoverable(true);
        assert_eq!(cod.raw(), 1 << 13);
        assert!(cod.limited_discoverable());
        assert!(
            cod.service_class()
                .contains(ServiceClass::LIMITED_DISCOVERABLE)
        );

        let cod = cod.with_limited_discoverable(false);
        assert_eq!(cod, ClassOfDevice::UNSPECIFIED);
        assert!(!cod.limited_discoverable());
    }

    #[test]
    fn minor_device_class_constants_build_known_device_classes() {
        let headset = ClassOfDevice::from_parts(
            ServiceClass::AUDIO | ServiceClass::RENDERING,
            MajorDeviceClass::AudioVideo,
            audio_video_minor::WEARABLE_HEADSET,
        );
        assert_eq!(headset.major_device_class(), MajorDeviceClass::AudioVideo);
        assert_eq!(
            headset.minor_device_class(),
            audio_video_minor::WEARABLE_HEADSET
        );
        assert_eq!(headset.format_type(), 0);

        let keyboard_mouse = ClassOfDevice::from_parts(
            ServiceClass::NONE,
            MajorDeviceClass::Peripheral,
            peripheral_minor::KEYBOARD
                | peripheral_minor::POINTING_DEVICE
                | peripheral_minor::GAMEPAD,
        );
        assert_eq!(
            keyboard_mouse.minor_device_class(),
            0x32,
            "categories and subtypes combine in the six-bit minor field"
        );
    }

    #[test]
    fn role_preserves_reserved_wire_values() {
        assert_eq!(Role::from_hci(0x00), Role::Central);
        assert_eq!(Role::from_hci(0x01), Role::Peripheral);
        assert_eq!(Role::from_hci(0x05), Role::Unknown(0x05));
        assert_eq!(Role::from_hci(0x05).to_hci(), 0x05);
    }

    #[test]
    fn major_device_class_preserves_reserved_values() {
        assert_eq!(MajorDeviceClass::from_bits(0x0a).bits(), 0x0a);
        assert_eq!(
            MajorDeviceClass::from_bits(0x1f),
            MajorDeviceClass::Uncategorized
        );
        assert_eq!(MajorDeviceClass::from_bits(0x24).bits(), 0x04);
    }

    #[test]
    fn only_the_all_zero_link_key_is_null() {
        assert!(LinkKey::new([0; 16]).is_zero());
        assert!(!LinkKey::new([0xaa; 16]).is_zero());
        // A single non-zero octet, in any position, makes the key usable.
        for index in 0..16 {
            let mut bytes = [0u8; 16];
            bytes[index] = 0x01;
            assert!(!LinkKey::new(bytes).is_zero());
        }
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
    }

    #[test]
    fn default_pin_is_the_spec_single_zero_octet() {
        assert_eq!(PinCode::DEFAULT.len(), 1);
        assert_eq!(PinCode::DEFAULT.as_bytes(), &[0x00]);
        assert_eq!(PinCode::new(&[0x00]).unwrap(), PinCode::DEFAULT);
    }

    #[test]
    fn passkey_is_a_six_digit_decimal_and_redacted() {
        assert_eq!(Passkey::new(0).map(Passkey::raw), Some(0));
        assert_eq!(Passkey::new(999_999).map(Passkey::raw), Some(999_999));
        assert_eq!(Passkey::new(1_000_000), None);
        assert_eq!(Passkey::new(u32::MAX), None);
        assert_eq!(format!("{:?}", Passkey::new(42).unwrap()), "Passkey(***)");
    }

    #[test]
    fn oob_data_present_accepts_only_the_two_bit_mask() {
        for (raw, value) in [
            (0x00, OobDataPresent::NONE),
            (0x01, OobDataPresent::P192),
            (0x02, OobDataPresent::P256),
            (0x03, OobDataPresent::BOTH),
        ] {
            assert_eq!(OobDataPresent::new(raw), Some(value));
            assert_eq!(value.raw(), raw);
        }
        for raw in [0x04, 0x05, 0xff] {
            assert_eq!(OobDataPresent::new(raw), None, "value {raw:#04x}");
        }

        let both = OobDataPresent::NONE.with_p192(true).with_p256(true);
        assert_eq!(both, OobDataPresent::BOTH);
        assert!(both.p192() && both.p256());
        let none = both.with_p192(false).with_p256(false);
        assert_eq!(none, OobDataPresent::NONE);
        assert!(!none.p192() && !none.p256());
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
