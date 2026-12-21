//! SDP UUID values and well-known constants.

/// The Bluetooth base UUID: `00000000-0000-1000-8000-00805F9B34FB`.
pub const BLUETOOTH_BASE_UUID: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb,
];

/// Returns whether `bytes[start..]` matches the same suffix of the Bluetooth
/// base UUID.
const fn matches_base_suffix(bytes: &[u8; 16], start: usize) -> bool {
    let mut index = start;
    while index < 16 {
        if bytes[index] != BLUETOOTH_BASE_UUID[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// A Bluetooth UUID in its compact or 128-bit form.
///
/// 16-bit and 32-bit UUIDs are aliases for a value in the Bluetooth base UUID
/// range. [`Uuid::matches`] compares UUIDs after expanding them to 128 bits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, derive_more::Debug)]
pub enum Uuid {
    /// A 16-bit UUID.
    #[debug("Uuid16(0x{:04x})", _0)]
    Uuid16(u16),
    /// A 32-bit UUID.
    #[debug("Uuid32(0x{:08x})", _0)]
    Uuid32(u32),
    /// A 128-bit UUID in big-endian byte order.
    #[debug(
        "Uuid128({:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x})",
        _0[0], _0[1], _0[2], _0[3], _0[4], _0[5], _0[6], _0[7],
        _0[8], _0[9], _0[10], _0[11], _0[12], _0[13], _0[14], _0[15]
    )]
    Uuid128([u8; 16]),
}

impl Uuid {
    /// Expands the UUID to its 128-bit big-endian representation.
    #[must_use]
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

    /// Expands the UUID to its 128-bit little-endian representation, as used in
    /// EIR service-UUID lists.
    #[must_use]
    pub const fn to_le_128(self) -> [u8; 16] {
        let value = self.to_128();
        let mut reversed = [0u8; 16];
        let mut index = 0;
        while index < 16 {
            reversed[index] = value[15 - index];
            index += 1;
        }
        reversed
    }

    /// Returns the 16-bit alias of the UUID.
    ///
    /// A `Uuid32` is accepted when it fits in 16 bits (the zero-extended form
    /// from Core Spec Vol 3 Part B §2.5.1). A `Uuid128` is accepted when its
    /// 128-bit value lies in the Bluetooth base UUID range and its 32-bit alias
    /// fits in 16 bits.
    pub const fn as_u16(self) -> Option<u16> {
        match self.as_u32() {
            Some(uuid) if uuid <= 0xffff => Some(uuid as u16),
            _ => None,
        }
    }

    /// Returns the 32-bit alias of the UUID.
    ///
    /// This succeeds for a `Uuid16` (zero-extended), a `Uuid32`, and a
    /// `Uuid128` whose 128-bit value lies in the Bluetooth base UUID range:
    /// the base UUID with its top 32 bits replaced by the alias.
    pub const fn as_u32(self) -> Option<u32> {
        match self {
            Self::Uuid16(uuid) => Some(uuid as u32),
            Self::Uuid32(uuid) => Some(uuid),
            Self::Uuid128(bytes) => {
                if !matches_base_suffix(&bytes, 4) {
                    return None;
                }
                Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            }
        }
    }

    /// Returns whether two UUIDs denote the same 128-bit value.
    #[must_use]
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
    #[must_use]
    pub const fn compact_len(self) -> usize {
        match self {
            Self::Uuid16(_) => 2,
            Self::Uuid32(_) => 4,
            Self::Uuid128(_) => 16,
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
    /// Bluetooth Network Encapsulation Protocol (BNEP).
    pub const BNEP: Uuid = Uuid::Uuid16(0x000f);
    /// Human Interface Device Profile (HIDP) protocol.
    pub const HIDP: Uuid = Uuid::Uuid16(0x0011);
    /// AVCTP protocol.
    pub const AVCTP: Uuid = Uuid::Uuid16(0x0017);
    /// AVDTP protocol.
    pub const AVDTP: Uuid = Uuid::Uuid16(0x0019);
    /// L2CAP protocol.
    pub const L2CAP: Uuid = Uuid::Uuid16(0x0100);
    /// Serial Port profile.
    pub const SERIAL_PORT: Uuid = Uuid::Uuid16(0x1101);
    /// Dial-up Networking profile.
    pub const DIAL_UP_NETWORKING: Uuid = Uuid::Uuid16(0x1103);
    /// PAN User (PANU) service class.
    pub const PAN_USER: Uuid = Uuid::Uuid16(0x1115);
    /// Network Access Point (NAP) service class.
    pub const NETWORK_ACCESS_POINT: Uuid = Uuid::Uuid16(0x1116);
    /// Group Network (GN) service class.
    pub const GROUP_NETWORK: Uuid = Uuid::Uuid16(0x1117);
    /// Headset Profile (HSP) headset role.
    pub const HEADSET: Uuid = Uuid::Uuid16(0x1108);
    /// Advanced Audio Distribution Source.
    pub const A2DP_SOURCE: Uuid = Uuid::Uuid16(0x110a);
    /// Advanced Audio Distribution Sink.
    pub const A2DP_SINK: Uuid = Uuid::Uuid16(0x110b);
    /// A/V Remote Control Target.
    pub const AVRCP_TARGET: Uuid = Uuid::Uuid16(0x110c);
    /// Advanced Audio Distribution profile.
    pub const ADVANCED_AUDIO_DISTRIBUTION: Uuid = Uuid::Uuid16(0x110d);
    /// A/V Remote Control.
    pub const AVRCP: Uuid = Uuid::Uuid16(0x110e);
    /// A/V Remote Control Controller.
    pub const AVRCP_CONTROLLER: Uuid = Uuid::Uuid16(0x110f);
    /// Headset Profile (HSP) audio gateway role.
    pub const HEADSET_AUDIO_GATEWAY: Uuid = Uuid::Uuid16(0x1112);
    /// Basic Imaging Profile (BIP).
    pub const BASIC_IMAGING: Uuid = Uuid::Uuid16(0x111a);
    /// BIP imaging responder role.
    pub const IMAGING_RESPONDER: Uuid = Uuid::Uuid16(0x111b);
    /// BIP imaging automatic archive role.
    pub const IMAGING_AUTOMATIC_ARCHIVE: Uuid = Uuid::Uuid16(0x111c);
    /// BIP imaging referenced objects role.
    pub const IMAGING_REFERENCED_OBJECTS: Uuid = Uuid::Uuid16(0x111d);
    /// Hands-Free Profile.
    pub const HANDS_FREE: Uuid = Uuid::Uuid16(0x111e);
    /// Hands-Free Audio Gateway.
    pub const HANDS_FREE_AUDIO_GATEWAY: Uuid = Uuid::Uuid16(0x111f);
    /// Phonebook Access Profile (PBAP) client equipment role.
    pub const PHONEBOOK_ACCESS_PCE: Uuid = Uuid::Uuid16(0x112e);
    /// Phonebook Access Profile (PBAP) server equipment role.
    pub const PHONEBOOK_ACCESS_PSE: Uuid = Uuid::Uuid16(0x112f);
    /// Phonebook Access Profile (PBAP).
    pub const PHONEBOOK_ACCESS: Uuid = Uuid::Uuid16(0x1130);
    /// Message Access Profile (MAP) Message Access Server role.
    pub const MESSAGE_ACCESS_SERVER: Uuid = Uuid::Uuid16(0x1132);
    /// Message Access Profile (MAP) Message Notification Server role.
    pub const MESSAGE_NOTIFICATION_SERVER: Uuid = Uuid::Uuid16(0x1133);
    /// Message Access Profile (MAP).
    pub const MESSAGE_ACCESS_PROFILE: Uuid = Uuid::Uuid16(0x1134);
    /// Short alias for the MAP Message Access Server role (`0x1132`).
    pub const MAP_MAS: Uuid = Uuid::Uuid16(0x1132);
    /// Short alias for the MAP Message Notification Server role (`0x1133`).
    pub const MAP_MNS: Uuid = Uuid::Uuid16(0x1133);
    /// Short alias for the MAP service class (`0x1134`).
    pub const MAP: Uuid = Uuid::Uuid16(0x1134);
    /// AVRCP 1.6 cover-art OBEX target.
    pub const COVER_ART_OBEX: Uuid = Uuid::Uuid128([
        0x71, 0x63, 0xdd, 0x54, 0x4a, 0x7e, 0x11, 0xe2, 0xb4, 0x7c, 0x00, 0x50, 0xc2, 0x49, 0x00,
        0x48,
    ]);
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
    fn little_endian_expansion_is_reversed() {
        let uuid = Uuid::Uuid16(0x110a);
        assert_eq!(
            uuid.to_le_128(),
            [
                0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00, 0x0a, 0x11,
                0x00, 0x00,
            ]
        );
    }

    #[test]
    fn different_uuids_do_not_match() {
        assert!(!Uuid::Uuid16(0x1101).matches(Uuid::Uuid16(0x1102)));
        let mut custom = BLUETOOTH_BASE_UUID;
        custom[0] = 0x01;
        assert!(!Uuid::Uuid128(custom).matches(Uuid::Uuid16(0x1101)));
    }

    #[test]
    fn extracts_aliases_from_compact_uuids() {
        assert_eq!(Uuid::Uuid16(0x1101).as_u16(), Some(0x1101));
        assert_eq!(Uuid::Uuid16(0x1101).as_u32(), Some(0x0000_1101));
        assert_eq!(Uuid::Uuid32(0x0000_1101).as_u16(), Some(0x1101));
        assert_eq!(Uuid::Uuid32(0x0001_0000).as_u16(), None);
        assert_eq!(Uuid::Uuid32(0x0001_0000).as_u32(), Some(0x0001_0000));
    }

    #[test]
    fn extracts_aliases_from_128_bit_uuids_in_base_range() {
        let uuid16 = Uuid::Uuid16(0x1101);
        let uuid128 = Uuid::Uuid128(uuid16.to_128());
        assert_eq!(uuid128.as_u16(), Some(0x1101));
        assert_eq!(uuid128.as_u32(), Some(0x0000_1101));

        let uuid32 = Uuid::Uuid32(0x1234_5678);
        let uuid128 = Uuid::Uuid128(uuid32.to_128());
        assert_eq!(uuid128.as_u32(), Some(0x1234_5678));
        assert_eq!(uuid128.as_u16(), None);

        let uuid128 = Uuid::Uuid128(Uuid::Uuid32(0x0001_0000).to_128());
        assert_eq!(uuid128.as_u32(), Some(0x0001_0000));
        assert_eq!(uuid128.as_u16(), None);

        let base = Uuid::Uuid128(BLUETOOTH_BASE_UUID);
        assert_eq!(base.as_u16(), Some(0));
        assert_eq!(base.as_u32(), Some(0));
    }

    #[test]
    fn rejects_128_bit_uuids_outside_base_range() {
        let mut custom = BLUETOOTH_BASE_UUID;
        custom[15] = 0xfc;
        assert_eq!(Uuid::Uuid128(custom).as_u16(), None);
        assert_eq!(Uuid::Uuid128(custom).as_u32(), None);

        assert_eq!(Uuid::Uuid128([0x11; 16]).as_u16(), None);
        assert_eq!(Uuid::Uuid128([0x11; 16]).as_u32(), None);
    }
}
