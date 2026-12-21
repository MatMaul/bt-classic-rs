//! HCI ACL packet header helpers.

use crate::addr::ConnHandle;
use crate::error::Error;
use crate::wire::Writer;

/// The ACL packet-boundary flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PbFlag {
    /// First fragment of a higher-layer PDU; not automatically flushable.
    FirstNonFlushable,
    /// Continuing fragment.
    Continuing,
    /// First fragment of a higher-layer PDU; automatically flushable.
    FirstFlushable,
    /// Complete higher-layer PDU in a single packet (host-side convenience).
    ///
    /// This is not a wire value: a transmitted header encodes it as
    /// [`Self::FirstNonFlushable`] for point-to-point links, or as
    /// [`Self::FirstFlushable`] for active-peripheral broadcast (APB-U),
    /// where `0b10` is the only start-of-PDU value the specification allows
    /// from a Host (Core spec, Vol 4, Part E, section 5.4.2). Inbound headers
    /// decode the wire value `0b11` as [`Self::Reserved`] instead.
    Complete,
    /// The reserved wire value `0b11` ("Previously used" in Vol 4 Part E
    /// §5.4.2). It is never valid on ACL-U and must be dropped on receive.
    Reserved,
}

impl PbFlag {
    /// Decodes the two flag bits.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b00 => Self::FirstNonFlushable,
            0b01 => Self::Continuing,
            0b10 => Self::FirstFlushable,
            _ => Self::Reserved,
        }
    }

    /// Returns the two flag bits.
    #[must_use]
    pub const fn to_bits(self) -> u8 {
        match self {
            Self::FirstNonFlushable => 0b00,
            Self::Continuing => 0b01,
            Self::FirstFlushable => 0b10,
            Self::Complete | Self::Reserved => 0b11,
        }
    }

    /// Returns whether this is the first fragment of a higher-layer PDU.
    #[must_use]
    pub const fn is_first(self) -> bool {
        matches!(
            self,
            Self::FirstNonFlushable | Self::FirstFlushable | Self::Complete
        )
    }

    /// Returns whether this is a complete higher-layer PDU.
    #[must_use]
    pub const fn is_complete(self) -> bool {
        matches!(self, Self::Complete)
    }

    /// Returns whether this is the reserved wire value `0b11`.
    #[must_use]
    pub const fn is_reserved(self) -> bool {
        matches!(self, Self::Reserved)
    }
}

/// The ACL broadcast flag.
///
/// Core spec, Vol 4, Part E, section 5.4.2 defines only [`Self::PointToPoint`]
/// (`0b00`) and [`Self::ActivePeripheral`] (`0b01`); `0b10` and `0b11` are
/// reserved for future use. The reserved values are kept as distinct variants
/// so a received packet can still be decoded and inspected, but they must not
/// be transmitted: [`AclHeader::to_raw`] and [`AclHeader::write`] reject them
/// with [`Error::InvalidParameter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum BroadcastFlag {
    /// Point-to-point (ACL-U or LE-U).
    PointToPoint = 0b00,
    /// BR/EDR broadcast (APB-U).
    ActivePeripheral = 0b01,
    /// Reserved for future use; must not be transmitted.
    Reserved10 = 0b10,
    /// Reserved for future use; must not be transmitted.
    Reserved11 = 0b11,
}

impl BroadcastFlag {
    /// Decodes the two broadcast bits.
    ///
    /// Reserved values decode to [`Self::Reserved10`] or [`Self::Reserved11`]
    /// rather than mapping onto a usable broadcast mode.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0b00 => Self::PointToPoint,
            0b01 => Self::ActivePeripheral,
            0b10 => Self::Reserved10,
            _ => Self::Reserved11,
        }
    }

    /// Returns the two broadcast bits.
    ///
    /// Reserved values return their preserved wire bits for diagnostics;
    /// encoding a header carrying one is rejected.
    #[must_use]
    pub const fn to_bits(self) -> u8 {
        self as u8
    }

    /// Returns whether this value is reserved by the specification.
    ///
    /// Reserved values are only meaningful for decoding; a packet must not be
    /// sent with them.
    #[must_use]
    pub const fn is_reserved(self) -> bool {
        matches!(self, Self::Reserved10 | Self::Reserved11)
    }
}

/// The four-byte ACL packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct AclHeader {
    /// Connection handle.
    pub handle: ConnHandle,
    /// Packet-boundary flag.
    pub pb: PbFlag,
    /// Broadcast flag.
    pub bc: BroadcastFlag,
}

impl AclHeader {
    /// The ACL packet header length.
    pub const LEN: usize = 4;

    /// Creates a header from its fields.
    #[must_use]
    pub const fn new(handle: ConnHandle, pb: PbFlag, bc: BroadcastFlag) -> Self {
        Self { handle, pb, bc }
    }

    /// Decodes the 16-bit handle/flags field.
    ///
    /// Reserved connection handles (`0x0F00..=0x0FFF`) and reserved flag
    /// values are preserved for inspection; check [`ConnHandle::is_reserved`]
    /// and [`BroadcastFlag::is_reserved`] before treating a decoded header as
    /// valid. Reserved connection handles and broadcast flags cannot be
    /// re-encoded.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        Self {
            handle: ConnHandle::from_bits(raw),
            pb: PbFlag::from_bits(((raw >> 12) & 0b11) as u8),
            bc: BroadcastFlag::from_bits(((raw >> 14) & 0b11) as u8),
        }
    }

    /// Encodes the 16-bit handle/flags field.
    ///
    /// Returns [`Error::InvalidParameter`] when the connection handle is in
    /// the reserved `0x0F00..=0x0FFF` range, when the broadcast flag is
    /// reserved (`0b10` or `0b11`), or when an explicit
    /// [`PbFlag::FirstNonFlushable`] is paired with
    /// [`BroadcastFlag::ActivePeripheral`] (Core spec, Vol 4, Part E, section
    /// 5.4.2 marks PB `0b00` not allowed for APB-U). A decoded header carrying
    /// any of those is kept for diagnostics but cannot be re-encoded.
    ///
    /// [`PbFlag::Complete`] is a host-side convenience for an unfragmented
    /// higher-layer PDU. `0b11` is reserved for ACL data packets (Core spec,
    /// Vol 4, Part E, section 5.4.2), and peers such as Bumble and Zephyr
    /// reject it on receive, so `Complete` is written as
    /// [`PbFlag::FirstNonFlushable`] (`0b00`) for point-to-point links, or as
    /// [`PbFlag::FirstFlushable`] (`0b10`) for APB-U
    /// ([`BroadcastFlag::ActivePeripheral`]), where `0b00` is not allowed from
    /// a Host and `0b10` is the only allowed start-of-PDU value. A caller that
    /// wants the controller to be allowed to flush a point-to-point PDU
    /// automatically must ask for [`PbFlag::FirstFlushable`] explicitly.
    pub const fn to_raw(self) -> Result<u16, Error> {
        if self.handle.is_reserved() || self.bc.is_reserved() {
            return Err(Error::InvalidParameter);
        }
        let pb = match self.pb {
            PbFlag::Complete => match self.bc {
                BroadcastFlag::ActivePeripheral => PbFlag::FirstFlushable,
                _ => PbFlag::FirstNonFlushable,
            },
            PbFlag::Reserved => PbFlag::FirstNonFlushable,
            pb => pb,
        };
        if matches!(self.bc, BroadcastFlag::ActivePeripheral)
            && matches!(pb, PbFlag::FirstNonFlushable)
        {
            return Err(Error::InvalidParameter);
        }
        Ok(self.handle.raw() | ((pb.to_bits() as u16) << 12) | ((self.bc.to_bits() as u16) << 14))
    }

    /// Writes the complete four-byte ACL header.
    ///
    /// Returns the number of bytes written, [`Error::InvalidParameter`] if the
    /// header cannot be encoded for transmission, or [`Error::BufferTooSmall`]
    /// if `out` is shorter than [`Self::LEN`].
    pub fn write(self, out: &mut [u8], data_len: u16) -> Result<usize, Error> {
        let raw = self.to_raw()?;
        if out.len() < Self::LEN {
            return Err(Error::BufferTooSmall);
        }

        let mut writer = Writer::new(out);
        writer.le_u16(raw)?;
        writer.le_u16(data_len)?;
        Ok(writer.written())
    }
}

/// A parsed ACL packet, borrowing from the input buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AclPacket<'a> {
    /// Parsed header.
    pub header: AclHeader,
    /// ACL payload.
    pub data: &'a [u8],
}

impl<'a> AclPacket<'a> {
    /// Parses a complete ACL packet.
    ///
    /// Extra trailing bytes after the declared payload length are ignored.
    /// Reserved fields are preserved rather than rejected so a packet from a
    /// controller can be inspected; callers must check
    /// [`ConnHandle::is_reserved`] (and the flag `is_reserved` helpers) before
    /// treating the packet as valid.
    pub fn parse(packet: &'a [u8]) -> Result<Self, Error> {
        if packet.len() < AclHeader::LEN {
            return Err(Error::Malformed);
        }

        let raw = u16::from_le_bytes([packet[0], packet[1]]);
        let data_len = usize::from(u16::from_le_bytes([packet[2], packet[3]]));
        let end = AclHeader::LEN
            .checked_add(data_len)
            .ok_or(Error::Malformed)?;
        let data = packet.get(AclHeader::LEN..end).ok_or(Error::Malformed)?;

        Ok(Self {
            header: AclHeader::from_raw(raw),
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trips() {
        let header = AclHeader::new(
            ConnHandle::new(0x0123).unwrap(),
            PbFlag::FirstFlushable,
            BroadcastFlag::PointToPoint,
        );
        assert_eq!(header.to_raw(), Ok(0x2123));
        assert_eq!(AclHeader::from_raw(0x2123), header);
    }

    #[test]
    fn reserved_handle_is_decoded_but_cannot_be_encoded() {
        let header = AclHeader::from_raw(0x0f23);
        assert_eq!(header.handle.raw(), 0x0f23);
        assert!(header.handle.is_reserved());
        assert_eq!(header.to_raw(), Err(Error::InvalidParameter));

        let mut out = [0xaa; 4];
        assert_eq!(header.write(&mut out, 1), Err(Error::InvalidParameter));
        assert_eq!(out, [0xaa; 4]);
    }

    #[test]
    fn parse_preserves_reserved_handle_for_inspection() {
        let packet = [0x00, 0x0f, 0x00, 0x00];
        let parsed = AclPacket::parse(&packet).unwrap();
        assert_eq!(parsed.header.handle.raw(), 0x0f00);
        assert!(parsed.header.handle.is_reserved());
        assert!(parsed.data.is_empty());
    }

    #[test]
    fn parse_packet_returns_payload() {
        let packet = [0x23, 0x21, 0x03, 0x00, 1, 2, 3];
        let parsed = AclPacket::parse(&packet).unwrap();
        assert_eq!(parsed.header.handle.raw(), 0x0123);
        assert_eq!(parsed.header.pb, PbFlag::FirstFlushable);
        assert_eq!(parsed.header.bc, BroadcastFlag::PointToPoint);
        assert_eq!(parsed.data, &[1, 2, 3]);
    }

    #[test]
    fn parse_packet_accepts_trailing_bytes() {
        let packet = [0x23, 0x21, 0x01, 0x00, 0xaa, 0xbb, 0xcc];
        let parsed = AclPacket::parse(&packet).unwrap();
        assert_eq!(parsed.data, &[0xaa]);
    }

    #[test]
    fn parse_packet_rejects_truncation() {
        assert_eq!(AclPacket::parse(&[0x23, 0x21, 0x03]), Err(Error::Malformed));
        assert_eq!(
            AclPacket::parse(&[0x23, 0x21, 0x03, 0x00, 1, 2]),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn complete_flag_is_encoded_as_non_flushable_for_point_to_point() {
        // Core spec, Vol 4, Part E, 5.4.2: `0b11` is reserved for ACL data, so
        // a whole PDU defaults to the non-flushable value on the wire. Basic
        // mode traffic that may be flushed requests `FirstFlushable` instead.
        let header = AclHeader::new(
            ConnHandle::new(0x0123).unwrap(),
            PbFlag::Complete,
            BroadcastFlag::PointToPoint,
        );
        assert_eq!(header.to_raw(), Ok(0x0123));
        assert_eq!(
            AclHeader::from_raw(header.to_raw().unwrap()).pb,
            PbFlag::FirstNonFlushable
        );
    }

    #[test]
    fn complete_flag_is_encoded_as_first_flushable_for_apb_u() {
        // Core spec, Vol 4, Part E, 5.4.2: PB `0b00` is not allowed for APB-U,
        // so a complete broadcast PDU uses the allowed automatically flushable
        // value `0b10`.
        let header = AclHeader::new(
            ConnHandle::new(0x0abc).unwrap(),
            PbFlag::Complete,
            BroadcastFlag::ActivePeripheral,
        );
        let raw = header.to_raw().unwrap();
        assert_eq!(raw, 0x6abc);
        let decoded = AclHeader::from_raw(raw);
        assert_eq!(decoded.pb, PbFlag::FirstFlushable);
        assert_eq!(decoded.bc, BroadcastFlag::ActivePeripheral);
    }

    #[test]
    fn non_flushable_apb_u_header_cannot_be_encoded() {
        // Core spec, Vol 4, Part E, 5.4.2: PB `0b00` is marked not allowed for
        // APB-U in both directions.
        let header = AclHeader::new(
            ConnHandle::new(0x0abc).unwrap(),
            PbFlag::FirstNonFlushable,
            BroadcastFlag::ActivePeripheral,
        );
        assert_eq!(header.to_raw(), Err(Error::InvalidParameter));

        let mut out = [0xaa; 4];
        assert_eq!(header.write(&mut out, 1), Err(Error::InvalidParameter));
        assert_eq!(out, [0xaa; 4]);
    }

    #[test]
    fn reserved_boundary_flag_is_decoded_distinctly() {
        // Vol 4 Part E §5.4.2: `0b11` is reserved on ACL-U.
        let header = AclHeader::from_raw(0x3123);
        assert_eq!(header.pb, PbFlag::Reserved);
        assert!(header.pb.is_reserved());
        assert!(!header.pb.is_first());
        assert!(!header.pb.is_complete());
        assert_eq!(
            header.to_raw(),
            Ok(0x0123),
            "never re-emit the reserved value"
        );
    }

    #[test]
    fn write_header() {
        let header = AclHeader::new(
            ConnHandle::new(0x0123).unwrap(),
            PbFlag::FirstFlushable,
            BroadcastFlag::PointToPoint,
        );
        let mut out = [0u8; 4];
        header.write(&mut out, 0x1234).unwrap();
        assert_eq!(out, [0x23, 0x21, 0x34, 0x12]);
    }

    #[test]
    fn reserved_broadcast_values_are_flagged() {
        assert_eq!(BroadcastFlag::from_bits(0b00), BroadcastFlag::PointToPoint);
        assert_eq!(
            BroadcastFlag::from_bits(0b01),
            BroadcastFlag::ActivePeripheral
        );
        assert_eq!(BroadcastFlag::from_bits(0b10), BroadcastFlag::Reserved10);
        assert_eq!(BroadcastFlag::from_bits(0b11), BroadcastFlag::Reserved11);

        assert!(!BroadcastFlag::PointToPoint.is_reserved());
        assert!(!BroadcastFlag::ActivePeripheral.is_reserved());
        assert!(BroadcastFlag::Reserved10.is_reserved());
        assert!(BroadcastFlag::Reserved11.is_reserved());
    }

    #[test]
    fn reserved_broadcast_values_decode_but_cannot_be_encoded() {
        // Core spec, Vol 4, Part E, 5.4.2: `0b10` and `0b11` are reserved for
        // future use, but a received packet still has to decode without being
        // relabelled as a usable broadcast mode. Outbound encoding rejects
        // those values instead of putting them on the wire.
        for bc in [BroadcastFlag::Reserved10, BroadcastFlag::Reserved11] {
            let header = AclHeader::new(ConnHandle::new(0x0abc).unwrap(), PbFlag::Continuing, bc);
            assert_eq!(header.to_raw(), Err(Error::InvalidParameter));

            let mut out = [0xaa; 4];
            assert_eq!(header.write(&mut out, 1), Err(Error::InvalidParameter));
            assert_eq!(out, [0xaa; 4]);

            let raw = 0x0abc | (0b01 << 12) | (u16::from(bc.to_bits()) << 14);
            let decoded = AclHeader::from_raw(raw);
            assert_eq!(decoded.pb, PbFlag::Continuing);
            assert_eq!(decoded.bc, bc);
        }
    }
}
