//! SDP UUID values and well-known constants.

use core::fmt;

/// The Bluetooth base UUID: `00000000-0000-1000-8000-00805F9B34FB`.
pub const BLUETOOTH_BASE_UUID: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb,
];

/// A Bluetooth UUID in its compact or 128-bit form.
///
/// 16-bit and 32-bit UUIDs are aliases for a value in the Bluetooth base UUID
/// range. [`Uuid::matches`] compares UUIDs after expanding them to 128 bits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Uuid {
    /// A 16-bit UUID.
    Uuid16(u16),
    /// A 32-bit UUID.
    Uuid32(u32),
    /// A 128-bit UUID in big-endian byte order.
    Uuid128([u8; 16]),
}

impl Uuid {
    /// Expands the UUID to its 128-bit big-endian representation.
    pub const fn to_128(self) -> [u8; 16] {
        let mut value = BLUETOOTH_BASE_UUID;
        match self {
            Self::Uuid16(uuid) => {
                let bytes = uuid.to_be_bytes();
                value[2] = bytes[0];
                value[3] = bytes[1];
            }
            Self::Uuid32(uuid) => {
                let bytes = uuid.to_be_bytes();
                value[0] = bytes[0];
                value[1] = bytes[1];
                value[2] = bytes[2];
                value[3] = bytes[3];
            }
            Self::Uuid128(uuid) => value = uuid,
        }
        value
    }

    /// Returns the 16-bit alias when the UUID has the Bluetooth base prefix.
    pub const fn as_u16(self) -> Option<u16> {
        match self {
            Self::Uuid16(uuid) => Some(uuid),
            Self::Uuid32(uuid) if uuid <= 0xffff => Some(uuid as u16),
            _ => None,
        }
    }

    /// Returns the 32-bit alias when the UUID has the Bluetooth base prefix.
    pub const fn as_u32(self) -> Option<u32> {
        match self {
            Self::Uuid16(uuid) => Some(uuid as u32),
            Self::Uuid32(uuid) => Some(uuid),
            _ => None,
        }
    }

    /// Returns whether two UUIDs denote the same 128-bit value.
    pub const fn matches(self, other: Self) -> bool {
        let left = self.to_128();
        let right = other.to_128();
        let mut index = 0;
        while index < 16 {
            if left[index] != right[index] {
                return false;
            }
            index += 1;
        }
        true
    }

    /// Returns the size in octets of the compact encoding.
    pub const fn compact_len(self) -> usize {
        match self {
            Self::Uuid16(_) => 2,
            Self::Uuid32(_) => 4,
            Self::Uuid128(_) => 16,
        }
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uuid16(value) => write!(f, "Uuid16(0x{value:04x})"),
            Self::Uuid32(value) => write!(f, "Uuid32(0x{value:08x})"),
            Self::Uuid128(value) => {
                f.write_str("Uuid128(")?;
                for (index, byte) in value.iter().enumerate() {
                    if matches!(index, 4 | 6 | 8 | 10) {
                        f.write_str("-")?;
                    }
                    write!(f, "{byte:02x}")?;
                }
                f.write_str(")")
            }
        }
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for Uuid {
    fn format(&self, f: defmt::Formatter<'_>) {
        match self {
            Self::Uuid16(value) => defmt::write!(f, "Uuid16(0x{=u16:04x})", value),
            Self::Uuid32(value) => defmt::write!(f, "Uuid32(0x{=u32:08x})", value),
            Self::Uuid128(value) => defmt::write!(f, "Uuid128({=[u8]:02x})", &value[..]),
        }
    }
}

/// Well-known UUIDs used by SDP, GAP, and common profiles.
pub mod well_known {
    use super::Uuid;

    /// Service Discovery Server service class.
    pub const SERVICE_DISCOVERY_SERVER: Uuid = Uuid::Uuid16(0x1000);
    /// Browse Group Descriptor service class.
    pub const BROWSE_GROUP_DESCRIPTOR: Uuid = Uuid::Uuid16(0x1001);
    /// Public Browse Group.
    pub const PUBLIC_BROWSE_GROUP: Uuid = Uuid::Uuid16(0x1002);
    /// SDP protocol.
    pub const SDP: Uuid = Uuid::Uuid16(0x0001);
    /// RFCOMM protocol.
    pub const RFCOMM: Uuid = Uuid::Uuid16(0x0003);
    /// OBEX protocol.
    pub const OBEX: Uuid = Uuid::Uuid16(0x0008);
    /// L2CAP protocol.
    pub const L2CAP: Uuid = Uuid::Uuid16(0x0100);
    /// Serial Port profile.
    pub const SERIAL_PORT: Uuid = Uuid::Uuid16(0x1101);
    /// Dial-up Networking profile.
    pub const DIAL_UP_NETWORKING: Uuid = Uuid::Uuid16(0x1103);
    /// Advanced Audio Distribution Source.
    pub const A2DP_SOURCE: Uuid = Uuid::Uuid16(0x110a);
    /// Advanced Audio Distribution Sink.
    pub const A2DP_SINK: Uuid = Uuid::Uuid16(0x110b);
    /// A/V Remote Control Target.
    pub const AVRCP_TARGET: Uuid = Uuid::Uuid16(0x110c);
    /// A/V Remote Control.
    pub const AVRCP: Uuid = Uuid::Uuid16(0x110e);
    /// Hands-Free Profile.
    pub const HANDS_FREE: Uuid = Uuid::Uuid16(0x111e);
    /// Hands-Free Audio Gateway.
    pub const HANDS_FREE_AUDIO_GATEWAY: Uuid = Uuid::Uuid16(0x111f);
    /// Human Interface Device service.
    pub const HUMAN_INTERFACE_DEVICE: Uuid = Uuid::Uuid16(0x1124);
    /// PnP Information service.
    pub const PNP_INFORMATION: Uuid = Uuid::Uuid16(0x1200);
    /// Generic Access service.
    pub const GENERIC_ACCESS: Uuid = Uuid::Uuid16(0x1800);
    /// Generic Attribute service.
    pub const GENERIC_ATTRIBUTE: Uuid = Uuid::Uuid16(0x1801);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_16_bit_uuid() {
        let uuid = Uuid::Uuid16(0x1101);
        let bytes = uuid.to_128();
        assert_eq!(
            bytes,
            [
                0x00, 0x00, 0x11, 0x01, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b,
                0x34, 0xfb,
            ]
        );
        assert!(uuid.matches(Uuid::Uuid32(0x0000_1101)));
    }

    #[test]
    fn expands_32_bit_uuid() {
        let uuid = Uuid::Uuid32(0x0000_1101);
        assert_eq!(uuid.to_128()[0..4], [0x00, 0x00, 0x11, 0x01]);
        assert!(uuid.matches(Uuid::Uuid16(0x1101)));
    }

    #[test]
    fn different_uuids_do_not_match() {
        assert!(!Uuid::Uuid16(0x1101).matches(Uuid::Uuid16(0x1102)));
        let mut custom = BLUETOOTH_BASE_UUID;
        custom[0] = 0x01;
        assert!(!Uuid::Uuid128(custom).matches(Uuid::Uuid16(0x1101)));
    }
}
