//! HCI Synchronous Data packet header helpers.

use bt_core::addr::ConnHandle;
use bt_core::error::Error;
use bt_core::wire::Writer;

/// The `Packet_Status_Flag` of an HCI Synchronous Data packet.
///
/// Core spec, Vol 4, Part E, section 5.4.3. A host-originated packet always
/// carries [`Self::CorrectlyReceived`] (`0b00`); the controller may report any
/// of the other values when erroneous data reporting is enabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum PacketStatusFlag {
    /// Correctly received data (`0b00`).
    CorrectlyReceived = 0b00,
    /// At least one (e)SCO packet was marked as possibly invalid (`0b01`).
    PossiblyInvalid = 0b01,
    /// No data was received for the interval (`0b10`).
    NoData = 0b10,
    /// Part of the data was lost for the interval (`0b11`).
    PartiallyLost = 0b11,
}

impl PacketStatusFlag {
    /// Decodes the two flag bits.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b00 => Self::CorrectlyReceived,
            0b01 => Self::PossiblyInvalid,
            0b10 => Self::NoData,
            _ => Self::PartiallyLost,
        }
    }

    /// Returns the two flag bits.
    #[must_use]
    pub const fn to_bits(self) -> u8 {
        self as u8
    }
}

/// The three-byte HCI Synchronous Data packet header.
///
/// Core spec, Vol 4, Part E, section 5.4.3: a 12-bit `Connection_Handle`, a
/// two-bit `Packet_Status_Flag` in bits 12-13 of the little-endian handle
/// field, two reserved bits, and a one-octet `Data_Total_Length`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ScoHeader {
    /// Synchronous connection handle.
    pub handle: ConnHandle,
    /// Controller-to-host packet status.
    ///
    /// A host-originated header uses [`PacketStatusFlag::CorrectlyReceived`].
    pub packet_status: PacketStatusFlag,
}

impl ScoHeader {
    /// The synchronous packet header length.
    pub const LEN: usize = 3;

    /// Creates a header from its fields.
    #[must_use]
    pub const fn new(handle: ConnHandle, packet_status: PacketStatusFlag) -> Self {
        Self {
            handle,
            packet_status,
        }
    }

    /// Decodes the 16-bit handle/flags field.
    ///
    /// The two reserved bits (bits 14-15) are ignored on receive (Vol 1 Part E
    /// §2.4.1: a receiver shall ignore a reserved-for-future-use field rather
    /// than reject the structure). The caller still owns any connection-handle
    /// range check; this codec only decodes the header layout.
    pub const fn from_raw(raw: u16) -> Result<Self, Error> {
        Ok(Self {
            handle: ConnHandle::from_bits(raw),
            packet_status: PacketStatusFlag::from_bits(((raw >> 12) & 0b11) as u8),
        })
    }

    /// Encodes the 16-bit handle/flags field, with both reserved bits clear.
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        self.handle.raw() | ((self.packet_status.to_bits() as u16) << 12)
    }

    /// Writes the complete three-byte synchronous header.
    ///
    /// Returns the number of bytes written.
    pub fn write(self, out: &mut [u8], data_len: u8) -> Result<usize, Error> {
        if out.len() < Self::LEN {
            return Err(Error::BufferTooSmall);
        }

        let mut writer = Writer::new(out);
        writer.le_u16(self.to_raw())?;
        writer.u8(data_len)?;
        Ok(writer.written())
    }
}

/// A parsed synchronous packet, borrowing from the input buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoPacket<'a> {
    /// Parsed header.
    pub header: ScoHeader,
    /// Synchronous payload.
    pub data: &'a [u8],
}

impl<'a> ScoPacket<'a> {
    /// Parses a complete synchronous packet.
    ///
    /// Extra trailing bytes after the declared payload length are ignored.
    pub fn parse(packet: &'a [u8]) -> Result<Self, Error> {
        if packet.len() < ScoHeader::LEN {
            return Err(Error::Malformed);
        }

        let raw = u16::from_le_bytes([packet[0], packet[1]]);
        let data_len = usize::from(packet[2]);
        let end = ScoHeader::LEN
            .checked_add(data_len)
            .ok_or(Error::Malformed)?;
        let data = packet.get(ScoHeader::LEN..end).ok_or(Error::Malformed)?;

        Ok(Self {
            header: ScoHeader::from_raw(raw)?,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trips() {
        let header = ScoHeader::new(
            ConnHandle::new(0x0123).unwrap(),
            PacketStatusFlag::CorrectlyReceived,
        );
        assert_eq!(header.to_raw(), 0x0123);
        assert_eq!(ScoHeader::from_raw(0x0123), Ok(header));
    }

    #[test]
    fn packet_status_flag_is_packed_at_bits_12_and_13() {
        let handle = ConnHandle::new(0x0123).unwrap();
        for flag in [
            PacketStatusFlag::CorrectlyReceived,
            PacketStatusFlag::PossiblyInvalid,
            PacketStatusFlag::NoData,
            PacketStatusFlag::PartiallyLost,
        ] {
            let header = ScoHeader::new(handle, flag);
            assert_eq!(
                header.to_raw(),
                handle.raw() | ((flag.to_bits() as u16) << 12)
            );
            assert_eq!(ScoHeader::from_raw(header.to_raw()).unwrap(), header);
        }
    }

    #[test]
    fn reserved_bits_are_ignored() {
        let handle = ConnHandle::new(0x0123).unwrap();
        let correctly_received = ScoHeader::new(handle, PacketStatusFlag::CorrectlyReceived);
        assert_eq!(ScoHeader::from_raw(0x4123), Ok(correctly_received));
        assert_eq!(ScoHeader::from_raw(0x8123), Ok(correctly_received));
        assert_eq!(
            ScoHeader::from_raw(0xd123),
            Ok(ScoHeader::new(handle, PacketStatusFlag::PossiblyInvalid))
        );
    }

    #[test]
    fn write_header() {
        let header = ScoHeader::new(
            ConnHandle::new(0x0123).unwrap(),
            PacketStatusFlag::PossiblyInvalid,
        );
        let mut out = [0u8; 3];
        header.write(&mut out, 0x12).unwrap();
        assert_eq!(out, [0x23, 0x11, 0x12]);
    }

    #[test]
    fn write_header_rejects_short_buffer() {
        let header = ScoHeader::new(
            ConnHandle::new(0x0123).unwrap(),
            PacketStatusFlag::CorrectlyReceived,
        );
        let mut out = [0u8; 2];
        assert_eq!(header.write(&mut out, 0), Err(Error::BufferTooSmall));
    }

    #[test]
    fn parse_packet_returns_payload() {
        let packet = [0x23, 0x01, 0x03, 1, 2, 3];
        let parsed = ScoPacket::parse(&packet).unwrap();
        assert_eq!(parsed.header.handle.raw(), 0x0123);
        assert_eq!(
            parsed.header.packet_status,
            PacketStatusFlag::CorrectlyReceived
        );
        assert_eq!(parsed.data, &[1, 2, 3]);
    }

    #[test]
    fn parse_packet_accepts_trailing_bytes() {
        let packet = [0x23, 0x01, 0x01, 0xaa, 0xbb, 0xcc];
        let parsed = ScoPacket::parse(&packet).unwrap();
        assert_eq!(parsed.data, &[0xaa]);
    }

    #[test]
    fn parse_packet_rejects_truncation() {
        assert_eq!(ScoPacket::parse(&[0x23, 0x01]), Err(Error::Malformed));
        assert_eq!(
            ScoPacket::parse(&[0x23, 0x01, 0x03, 1, 2]),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn parse_packet_ignores_reserved_bits() {
        let parsed = ScoPacket::parse(&[0x23, 0x41, 0x00]).unwrap();
        assert_eq!(parsed.header.handle.raw(), 0x0123);
        assert_eq!(
            parsed.header.packet_status,
            PacketStatusFlag::CorrectlyReceived
        );
        assert!(parsed.data.is_empty());
    }
}
