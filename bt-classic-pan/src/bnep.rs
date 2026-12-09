//! Bluetooth Network Encapsulation Protocol (BNEP) codec.
//!
//! BNEP multiplexes Ethernet frames and control messages over one L2CAP
//! channel on PSM `0x000F`. A frame starts with a type octet whose high bit
//! signals the presence of one or more extension headers. The remaining seven
//! bits select a general or compressed Ethernet header, or a control packet.
//!
//! This codec decodes every defined packet type. Ethernet headers are reported
//! with the addresses they carry; a compressed frame reports `None` for a
//! header field that equals the link endpoint: the local BD_ADDR for the
//! destination or the remote BD_ADDR for the source. The facade fills those
//! fields in per link before delivering a frame to the application. Frames are
//! always encoded in the general form, which every peer accepts.
//!
//! All multi-octet fields are big-endian, matching the BNEP specification and
//! the Linux and BlueZ implementations.

use bt_classic_core::Uuid;
use bt_classic_core::sdp::well_known;
use bt_classic_core::wire::{Full, Reader, Writer};

/// The L2CAP PSM used by BNEP.
pub const PSM: u16 = 0x000f;
const _: () = assert!(PSM == bt_classic_core::Psm::BNEP.get());

/// The minimum L2CAP MTU a BNEP endpoint should advertise.
pub const MTU: u16 = 1691;

/// The BNEP protocol version advertised in a PAN service record.
pub const PROFILE_VERSION: u16 = 0x0100;

/// IPv4 EtherType.
pub const NET_PROTOCOL_IPV4: u16 = 0x0800;
/// ARP EtherType.
pub const NET_PROTOCOL_ARP: u16 = 0x0806;

/// Size of a general Ethernet header, excluding extension headers.
pub const GENERAL_HEADER_LEN: usize = 1 + MAC_LEN + MAC_LEN + 2;
/// Size of one network-type filter range on the wire.
pub const NET_TYPE_RANGE_LEN: usize = 4;
/// Size of one multicast-address filter range on the wire.
pub const MULTICAST_RANGE_LEN: usize = 2 * MAC_LEN;

/// Length of an Ethernet MAC address.
pub const MAC_LEN: usize = 6;

/// The high bit of a BNEP type octet marks a following extension header.
const EXTENSION_FLAG: u8 = 0x80;
/// The packet-type mask in a BNEP type octet.
const TYPE_MASK: u8 = 0x7f;

const PACKET_GENERAL: u8 = 0x00;
const PACKET_CONTROL: u8 = 0x01;
const PACKET_COMPRESSED: u8 = 0x02;
const PACKET_COMPRESSED_SOURCE_ONLY: u8 = 0x03;
const PACKET_COMPRESSED_DESTINATION_ONLY: u8 = 0x04;

const CONTROL_COMMAND_NOT_UNDERSTOOD: u8 = 0x00;
const CONTROL_SETUP_CONNECTION_REQUEST: u8 = 0x01;
const CONTROL_SETUP_CONNECTION_RESPONSE: u8 = 0x02;
const CONTROL_FILTER_NET_TYPE_SET: u8 = 0x03;
const CONTROL_FILTER_NET_TYPE_RESPONSE: u8 = 0x04;
const CONTROL_FILTER_MULTICAST_SET: u8 = 0x05;
const CONTROL_FILTER_MULTICAST_RESPONSE: u8 = 0x06;

const UUID_SIZE_16: u8 = 2;
const UUID_SIZE_32: u8 = 4;
const UUID_SIZE_128: u8 = 16;

/// A PAN role and its BNEP service UUID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PanRole {
    /// PAN User (`0x1115`).
    #[display("PANU")]
    Panu,
    /// Network Access Point (`0x1116`).
    #[display("NAP")]
    Nap,
    /// Group Network (`0x1117`).
    #[display("GN")]
    Gn,
}

impl PanRole {
    /// Returns the role's 16-bit service UUID value.
    #[must_use]
    pub const fn uuid16(self) -> u16 {
        match self {
            Self::Panu => 0x1115,
            Self::Nap => 0x1116,
            Self::Gn => 0x1117,
        }
    }

    /// Returns the role's service UUID.
    #[must_use]
    pub const fn uuid(self) -> Uuid {
        Uuid::Uuid16(self.uuid16())
    }

    /// Maps a compact or 128-bit service UUID to a PAN role.
    #[must_use]
    pub const fn from_uuid(uuid: Uuid) -> Option<Self> {
        if uuid.matches(well_known::PAN_USER) {
            Some(Self::Panu)
        } else if uuid.matches(well_known::NETWORK_ACCESS_POINT) {
            Some(Self::Nap)
        } else if uuid.matches(well_known::GROUP_NETWORK) {
            Some(Self::Gn)
        } else {
            None
        }
    }

    /// Maps a 16-bit service UUID to a PAN role.
    #[must_use]
    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            0x1115 => Some(Self::Panu),
            0x1116 => Some(Self::Nap),
            0x1117 => Some(Self::Gn),
            _ => None,
        }
    }
}

/// Returns whether BNEP permits `source` to connect to `destination`.
///
/// The allowed scenarios match the Linux and BlueZ implementations: a PAN user
/// may connect to any role, and a NAP or group network accepts PAN users only.
#[must_use]
pub const fn role_pair_allowed(destination: PanRole, source: PanRole) -> bool {
    match destination {
        PanRole::Nap | PanRole::Gn => matches!(source, PanRole::Panu),
        PanRole::Panu => true,
    }
}

/// An Ethernet MAC address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct MacAddr(pub [u8; MAC_LEN]);

impl MacAddr {
    /// Creates a MAC address from its octets.
    #[must_use]
    pub const fn new(octets: [u8; MAC_LEN]) -> Self {
        Self(octets)
    }

    /// Returns the octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MAC_LEN] {
        &self.0
    }

    /// Returns whether the group bit is set.
    #[must_use]
    pub const fn is_multicast(self) -> bool {
        self.0[0] & 0x01 != 0
    }
}

/// A general-form Ethernet frame carried by BNEP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct EthernetFrame<'a> {
    /// Destination MAC address.
    pub destination: MacAddr,
    /// Source MAC address.
    pub source: MacAddr,
    /// Network protocol type, such as `0x0800` for IPv4 or `0x0806` for ARP.
    pub protocol: u16,
    /// Frame payload after the Ethernet header.
    pub payload: &'a [u8],
}

impl EthernetFrame<'_> {
    /// Returns the number of bytes the general BNEP encoding uses.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        GENERAL_HEADER_LEN + self.payload.len()
    }
}

/// A network-type filter range carried by `FilterNetTypeSet`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NetTypeRange {
    /// First protocol type in the range.
    pub start: u16,
    /// Last protocol type in the range.
    pub end: u16,
}

impl NetTypeRange {
    /// Returns whether `protocol` falls inside the range.
    #[must_use]
    pub const fn contains(self, protocol: u16) -> bool {
        self.start <= protocol && protocol <= self.end
    }
}

/// A multicast-address filter range carried by `FilterMulticastSet`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct MulticastRange {
    /// First address in the range.
    pub start: MacAddr,
    /// Last address in the range.
    pub end: MacAddr,
}

impl MulticastRange {
    /// Returns whether `address` falls inside the range.
    #[must_use]
    pub const fn contains(self, address: MacAddr) -> bool {
        let start = self.start.0;
        let end = self.end.0;
        let address = address.0;
        let mut index = 0;
        while index < MAC_LEN {
            if address[index] < start[index] {
                return false;
            }
            if address[index] > end[index] {
                return false;
            }
            index += 1;
        }
        true
    }
}

/// The response code of a setup connection response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SetupResponse {
    /// The connection was accepted.
    #[display("success")]
    Success,
    /// The destination service UUID is not supported.
    #[display("invalid destination service UUID")]
    InvalidDestinationService,
    /// The source service UUID is not allowed.
    #[display("invalid source service UUID")]
    InvalidSourceService,
    /// The requested UUID size is not 2, 4, or 16 octets.
    #[display("invalid service UUID size")]
    InvalidUuidSize,
    /// The connection is not allowed.
    #[display("connection not allowed")]
    NotAllowed,
    /// An unassigned response code.
    #[display("unknown response 0x{_0:04x}")]
    Unknown(u16),
}

impl SetupResponse {
    /// Decodes a response code.
    #[must_use]
    pub const fn from_raw(value: u16) -> Self {
        match value {
            0x0000 => Self::Success,
            0x0001 => Self::InvalidDestinationService,
            0x0002 => Self::InvalidSourceService,
            0x0003 => Self::InvalidUuidSize,
            0x0004 => Self::NotAllowed,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn as_raw(self) -> u16 {
        match self {
            Self::Success => 0x0000,
            Self::InvalidDestinationService => 0x0001,
            Self::InvalidSourceService => 0x0002,
            Self::InvalidUuidSize => 0x0003,
            Self::NotAllowed => 0x0004,
            Self::Unknown(value) => value,
        }
    }
}

/// The response code of a filter response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum FilterResponse {
    /// The filter was accepted.
    #[display("success")]
    Success,
    /// The peer does not support the requested filter.
    #[display("unsupported request")]
    UnsupportedRequest,
    /// A range is invalid.
    #[display("invalid range")]
    InvalidRange,
    /// The peer's filter table is full.
    #[display("filter limit reached")]
    LimitReached,
    /// The filter was denied for security reasons.
    #[display("denied for security reasons")]
    DeniedSecurity,
    /// An unassigned response code.
    #[display("unknown response 0x{_0:04x}")]
    Unknown(u16),
}

impl FilterResponse {
    /// Decodes a response code.
    #[must_use]
    pub const fn from_raw(value: u16) -> Self {
        match value {
            0x0000 => Self::Success,
            0x0001 => Self::UnsupportedRequest,
            0x0002 => Self::InvalidRange,
            0x0003 => Self::LimitReached,
            0x0004 => Self::DeniedSecurity,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn as_raw(self) -> u16 {
        match self {
            Self::Success => 0x0000,
            Self::UnsupportedRequest => 0x0001,
            Self::InvalidRange => 0x0002,
            Self::LimitReached => 0x0003,
            Self::DeniedSecurity => 0x0004,
            Self::Unknown(value) => value,
        }
    }
}

/// A BNEP control message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ControlMessage<'a> {
    /// The peer did not understand a control type.
    CommandNotUnderstood(u8),
    /// A setup connection request.
    SetupConnectionRequest {
        /// Size in octets of each service UUID (2, 4, or 16).
        uuid_size: u8,
        /// Destination service UUID, or `None` when `uuid_size` is unsupported.
        destination: Option<Uuid>,
        /// Source service UUID, or `None` when `uuid_size` is unsupported.
        source: Option<Uuid>,
    },
    /// A setup connection response.
    SetupConnectionResponse(SetupResponse),
    /// A network-type filter request. `data` holds the raw range list.
    FilterNetTypeSet(&'a [u8]),
    /// A network-type filter response.
    FilterNetTypeResponse(FilterResponse),
    /// A multicast-address filter request. `data` holds the raw range list.
    FilterMulticastSet(&'a [u8]),
    /// A multicast-address filter response.
    FilterMulticastResponse(FilterResponse),
    /// An unassigned control type.
    Other(u8),
}

/// A decoded BNEP packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Packet<'a> {
    /// A general-form Ethernet frame.
    Ethernet(EthernetFrame<'a>),
    /// A compressed Ethernet frame.
    ///
    /// A `None` address is omitted on the wire because it equals the link
    /// endpoint: the local BD_ADDR for the destination or the remote BD_ADDR
    /// for the source.
    Compressed {
        /// Destination address, when carried.
        destination: Option<MacAddr>,
        /// Source address, when carried.
        source: Option<MacAddr>,
        /// Network protocol type.
        protocol: u16,
        /// Frame payload after the header.
        payload: &'a [u8],
    },
    /// A control message.
    Control(ControlMessage<'a>),
    /// An unassigned packet type.
    Other {
        /// The low seven bits of the type octet.
        kind: u8,
        /// Bytes after the extension headers.
        payload: &'a [u8],
    },
}

/// A BNEP parse error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[display("malformed BNEP packet")]
pub struct ParseError;

/// Decodes one BNEP packet.
pub fn parse(data: &[u8]) -> Result<Packet<'_>, ParseError> {
    let mut reader = Reader::new(data);
    let type_octet = reader.u8().map_err(|_| ParseError)?;
    let extension = type_octet & EXTENSION_FLAG != 0;
    match type_octet & TYPE_MASK {
        PACKET_GENERAL => {
            let destination = MacAddr(reader.array::<MAC_LEN>().map_err(|_| ParseError)?);
            let source = MacAddr(reader.array::<MAC_LEN>().map_err(|_| ParseError)?);
            let protocol = reader.be_u16().map_err(|_| ParseError)?;
            skip_extensions(&mut reader, extension)?;
            Ok(Packet::Ethernet(EthernetFrame {
                destination,
                source,
                protocol,
                payload: reader.rest(),
            }))
        }
        PACKET_COMPRESSED => {
            let protocol = reader.be_u16().map_err(|_| ParseError)?;
            skip_extensions(&mut reader, extension)?;
            Ok(Packet::Compressed {
                destination: None,
                source: None,
                protocol,
                payload: reader.rest(),
            })
        }
        PACKET_COMPRESSED_SOURCE_ONLY => {
            let source = MacAddr(reader.array::<MAC_LEN>().map_err(|_| ParseError)?);
            let protocol = reader.be_u16().map_err(|_| ParseError)?;
            skip_extensions(&mut reader, extension)?;
            Ok(Packet::Compressed {
                destination: None,
                source: Some(source),
                protocol,
                payload: reader.rest(),
            })
        }
        PACKET_COMPRESSED_DESTINATION_ONLY => {
            let destination = MacAddr(reader.array::<MAC_LEN>().map_err(|_| ParseError)?);
            let protocol = reader.be_u16().map_err(|_| ParseError)?;
            skip_extensions(&mut reader, extension)?;
            Ok(Packet::Compressed {
                destination: Some(destination),
                source: None,
                protocol,
                payload: reader.rest(),
            })
        }
        PACKET_CONTROL => {
            let control = parse_control(&mut reader)?;
            skip_extensions(&mut reader, extension)?;
            Ok(Packet::Control(control))
        }
        kind => {
            skip_extensions(&mut reader, extension)?;
            Ok(Packet::Other {
                kind,
                payload: reader.rest(),
            })
        }
    }
}

fn parse_control<'a>(reader: &mut Reader<'a>) -> Result<ControlMessage<'a>, ParseError> {
    let control = reader.u8().map_err(|_| ParseError)?;
    Ok(match control {
        CONTROL_COMMAND_NOT_UNDERSTOOD => {
            ControlMessage::CommandNotUnderstood(reader.u8().map_err(|_| ParseError)?)
        }
        CONTROL_SETUP_CONNECTION_REQUEST => {
            let uuid_size = reader.u8().map_err(|_| ParseError)?;
            let (destination, source) = match uuid_size {
                UUID_SIZE_16 => (
                    Some(Uuid::Uuid16(reader.be_u16().map_err(|_| ParseError)?)),
                    Some(Uuid::Uuid16(reader.be_u16().map_err(|_| ParseError)?)),
                ),
                UUID_SIZE_32 => (
                    Some(Uuid::Uuid32(reader.be_u32().map_err(|_| ParseError)?)),
                    Some(Uuid::Uuid32(reader.be_u32().map_err(|_| ParseError)?)),
                ),
                UUID_SIZE_128 => (
                    Some(Uuid::Uuid128(reader.array::<16>().map_err(|_| ParseError)?)),
                    Some(Uuid::Uuid128(reader.array::<16>().map_err(|_| ParseError)?)),
                ),
                _ => (None, None),
            };
            ControlMessage::SetupConnectionRequest {
                uuid_size,
                destination,
                source,
            }
        }
        CONTROL_SETUP_CONNECTION_RESPONSE => ControlMessage::SetupConnectionResponse(
            SetupResponse::from_raw(reader.be_u16().map_err(|_| ParseError)?),
        ),
        CONTROL_FILTER_NET_TYPE_SET => {
            let length = reader.be_u16().map_err(|_| ParseError)? as usize;
            ControlMessage::FilterNetTypeSet(reader.take(length).map_err(|_| ParseError)?)
        }
        CONTROL_FILTER_NET_TYPE_RESPONSE => ControlMessage::FilterNetTypeResponse(
            FilterResponse::from_raw(reader.be_u16().map_err(|_| ParseError)?),
        ),
        CONTROL_FILTER_MULTICAST_SET => {
            let length = reader.be_u16().map_err(|_| ParseError)? as usize;
            ControlMessage::FilterMulticastSet(reader.take(length).map_err(|_| ParseError)?)
        }
        CONTROL_FILTER_MULTICAST_RESPONSE => ControlMessage::FilterMulticastResponse(
            FilterResponse::from_raw(reader.be_u16().map_err(|_| ParseError)?),
        ),
        other => ControlMessage::Other(other),
    })
}

fn skip_extensions(reader: &mut Reader<'_>, mut extension: bool) -> Result<(), ParseError> {
    while extension {
        let header = reader.u8().map_err(|_| ParseError)?;
        let length = reader.u8().map_err(|_| ParseError)? as usize;
        reader.take(length).map_err(|_| ParseError)?;
        extension = header & EXTENSION_FLAG != 0;
    }
    Ok(())
}

/// Encodes a general Ethernet frame.
pub fn encode_ethernet(frame: &EthernetFrame<'_>, out: &mut [u8]) -> Result<usize, Full> {
    let mut writer = Writer::new(out);
    writer.u8(PACKET_GENERAL)?;
    writer.bytes(&frame.destination.0)?;
    writer.bytes(&frame.source.0)?;
    writer.be_u16(frame.protocol)?;
    writer.bytes(frame.payload)?;
    Ok(writer.written())
}

/// Encodes a setup connection request.
pub fn encode_setup_connection_request(
    destination: PanRole,
    source: PanRole,
    out: &mut [u8],
) -> Result<usize, Full> {
    let mut writer = Writer::new(out);
    writer.u8(PACKET_CONTROL)?;
    writer.u8(CONTROL_SETUP_CONNECTION_REQUEST)?;
    writer.u8(UUID_SIZE_16)?;
    writer.be_u16(destination.uuid16())?;
    writer.be_u16(source.uuid16())?;
    Ok(writer.written())
}

/// Encodes a setup connection response.
pub fn encode_setup_connection_response(
    response: SetupResponse,
    out: &mut [u8],
) -> Result<usize, Full> {
    let mut writer = Writer::new(out);
    writer.u8(PACKET_CONTROL)?;
    writer.u8(CONTROL_SETUP_CONNECTION_RESPONSE)?;
    writer.be_u16(response.as_raw())?;
    Ok(writer.written())
}

/// Encodes a command-not-understood response.
pub fn encode_command_not_understood(control: u8, out: &mut [u8]) -> Result<usize, Full> {
    let mut writer = Writer::new(out);
    writer.u8(PACKET_CONTROL)?;
    writer.u8(CONTROL_COMMAND_NOT_UNDERSTOOD)?;
    writer.u8(control)?;
    Ok(writer.written())
}

/// Encodes a network-type filter request.
pub fn encode_filter_net_type_set(ranges: &[NetTypeRange], out: &mut [u8]) -> Result<usize, Full> {
    let length = ranges
        .len()
        .checked_mul(NET_TYPE_RANGE_LEN)
        .and_then(|length| u16::try_from(length).ok())
        .ok_or(Full)?;
    let mut writer = Writer::new(out);
    writer.u8(PACKET_CONTROL)?;
    writer.u8(CONTROL_FILTER_NET_TYPE_SET)?;
    writer.be_u16(length)?;
    for range in ranges {
        writer.be_u16(range.start)?;
        writer.be_u16(range.end)?;
    }
    Ok(writer.written())
}

/// Encodes a multicast-address filter request.
pub fn encode_filter_multicast_set(
    ranges: &[MulticastRange],
    out: &mut [u8],
) -> Result<usize, Full> {
    let length = ranges
        .len()
        .checked_mul(MULTICAST_RANGE_LEN)
        .and_then(|length| u16::try_from(length).ok())
        .ok_or(Full)?;
    let mut writer = Writer::new(out);
    writer.u8(PACKET_CONTROL)?;
    writer.u8(CONTROL_FILTER_MULTICAST_SET)?;
    writer.be_u16(length)?;
    for range in ranges {
        writer.bytes(&range.start.0)?;
        writer.bytes(&range.end.0)?;
    }
    Ok(writer.written())
}

/// Encodes a network-type filter response.
pub fn encode_filter_net_type_response(
    response: FilterResponse,
    out: &mut [u8],
) -> Result<usize, Full> {
    let mut writer = Writer::new(out);
    writer.u8(PACKET_CONTROL)?;
    writer.u8(CONTROL_FILTER_NET_TYPE_RESPONSE)?;
    writer.be_u16(response.as_raw())?;
    Ok(writer.written())
}

/// Encodes a multicast-address filter response.
pub fn encode_filter_multicast_response(
    response: FilterResponse,
    out: &mut [u8],
) -> Result<usize, Full> {
    let mut writer = Writer::new(out);
    writer.u8(PACKET_CONTROL)?;
    writer.u8(CONTROL_FILTER_MULTICAST_RESPONSE)?;
    writer.be_u16(response.as_raw())?;
    Ok(writer.written())
}

/// Iterates over the network-type ranges in a `FilterNetTypeSet` payload.
///
/// The iterator yields one item per complete four-octet range. Callers should
/// reject a payload whose length is not a multiple of four before using it.
pub fn net_type_ranges(data: &[u8]) -> impl Iterator<Item = NetTypeRange> + '_ {
    data.as_chunks::<NET_TYPE_RANGE_LEN>()
        .0
        .iter()
        .map(|chunk| NetTypeRange {
            start: u16::from_be_bytes([chunk[0], chunk[1]]),
            end: u16::from_be_bytes([chunk[2], chunk[3]]),
        })
}

/// Iterates over the multicast ranges in a `FilterMulticastSet` payload.
///
/// The iterator yields one item per complete twelve-octet range. Callers should
/// reject a payload whose length is not a multiple of twelve before using it.
pub fn multicast_ranges(data: &[u8]) -> impl Iterator<Item = MulticastRange> + '_ {
    data.as_chunks::<MULTICAST_RANGE_LEN>()
        .0
        .iter()
        .map(|chunk| MulticastRange {
            start: MacAddr([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5]]),
            end: MacAddr([chunk[6], chunk[7], chunk[8], chunk[9], chunk[10], chunk[11]]),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn general_frame_round_trips() {
        let frame = EthernetFrame {
            destination: MacAddr::new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            source: MacAddr::new([0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]),
            protocol: NET_PROTOCOL_IPV4,
            payload: &[0x45, 0x00, 0x00, 0x14],
        };
        let mut buffer = [0u8; 64];
        let len = encode_ethernet(&frame, &mut buffer).unwrap();
        assert_eq!(len, frame.encoded_len());
        assert_eq!(parse(&buffer[..len]).unwrap(), Packet::Ethernet(frame));
    }

    #[test]
    fn compressed_frame_types_report_omitted_addresses() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        writer.u8(PACKET_COMPRESSED_SOURCE_ONLY).unwrap();
        writer.bytes(&[1, 2, 3, 4, 5, 6]).unwrap();
        writer.be_u16(NET_PROTOCOL_ARP).unwrap();
        writer.bytes(&[0xaa]).unwrap();
        let len = writer.written();

        assert_eq!(
            parse(&buffer[..len]).unwrap(),
            Packet::Compressed {
                destination: None,
                source: Some(MacAddr::new([1, 2, 3, 4, 5, 6])),
                protocol: NET_PROTOCOL_ARP,
                payload: &[0xaa],
            }
        );
    }

    #[test]
    fn extension_headers_are_skipped() {
        let mut buffer = [0u8; 32];
        let mut writer = Writer::new(&mut buffer);
        writer.u8(PACKET_GENERAL | EXTENSION_FLAG).unwrap();
        writer.bytes(&[1, 2, 3, 4, 5, 6]).unwrap();
        writer.bytes(&[7, 8, 9, 10, 11, 12]).unwrap();
        writer.be_u16(NET_PROTOCOL_IPV4).unwrap();
        writer.u8(0x00).unwrap();
        writer.u8(0x02).unwrap();
        writer.bytes(&[0xde, 0xad]).unwrap();
        writer.bytes(&[0x42]).unwrap();
        let len = writer.written();

        let Packet::Ethernet(frame) = parse(&buffer[..len]).unwrap() else {
            panic!("expected an Ethernet frame");
        };
        assert_eq!(frame.payload, &[0x42]);
    }

    #[test]
    fn setup_request_round_trips_for_each_uuid_size() {
        let roles = [PanRole::Panu, PanRole::Nap, PanRole::Gn];
        for destination in roles {
            for source in roles {
                let mut buffer = [0u8; 40];
                let mut writer = Writer::new(&mut buffer);
                writer.u8(PACKET_CONTROL).unwrap();
                writer.u8(CONTROL_SETUP_CONNECTION_REQUEST).unwrap();
                writer.u8(UUID_SIZE_16).unwrap();
                writer.be_u16(destination.uuid16()).unwrap();
                writer.be_u16(source.uuid16()).unwrap();
                let len = writer.written();
                assert_eq!(
                    parse(&buffer[..len]).unwrap(),
                    Packet::Control(ControlMessage::SetupConnectionRequest {
                        uuid_size: UUID_SIZE_16,
                        destination: Some(destination.uuid()),
                        source: Some(source.uuid()),
                    })
                );
            }
        }
    }

    #[test]
    fn setup_response_round_trips() {
        for response in [
            SetupResponse::Success,
            SetupResponse::InvalidDestinationService,
            SetupResponse::InvalidSourceService,
            SetupResponse::InvalidUuidSize,
            SetupResponse::NotAllowed,
            SetupResponse::Unknown(0x1234),
        ] {
            let mut buffer = [0u8; 8];
            let len = encode_setup_connection_response(response, &mut buffer).unwrap();
            assert_eq!(
                parse(&buffer[..len]).unwrap(),
                Packet::Control(ControlMessage::SetupConnectionResponse(response))
            );
        }
    }

    #[test]
    fn filter_requests_round_trip() {
        let ranges = [
            NetTypeRange {
                start: NET_PROTOCOL_IPV4,
                end: NET_PROTOCOL_IPV4,
            },
            NetTypeRange {
                start: NET_PROTOCOL_ARP,
                end: NET_PROTOCOL_ARP,
            },
        ];
        let mut buffer = [0u8; 32];
        let len = encode_filter_net_type_set(&ranges, &mut buffer).unwrap();
        let Packet::Control(ControlMessage::FilterNetTypeSet(data)) =
            parse(&buffer[..len]).unwrap()
        else {
            panic!("expected a network-type filter request");
        };
        assert_eq!(net_type_ranges(data).collect::<std::vec::Vec<_>>(), ranges);

        let multicast = [MulticastRange {
            start: MacAddr::new([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]),
            end: MacAddr::new([0x01, 0x00, 0x5e, 0x7f, 0xff, 0xff]),
        }];
        let len = encode_filter_multicast_set(&multicast, &mut buffer).unwrap();
        let Packet::Control(ControlMessage::FilterMulticastSet(data)) =
            parse(&buffer[..len]).unwrap()
        else {
            panic!("expected a multicast filter request");
        };
        assert_eq!(
            multicast_ranges(data).collect::<std::vec::Vec<_>>(),
            multicast
        );
    }

    #[test]
    fn short_packets_are_rejected() {
        assert_eq!(parse(&[]), Err(ParseError));
        assert_eq!(parse(&[PACKET_GENERAL]), Err(ParseError));
        assert_eq!(parse(&[PACKET_COMPRESSED, 0x08]), Err(ParseError));
        assert_eq!(
            parse(&[PACKET_CONTROL, CONTROL_SETUP_CONNECTION_REQUEST, 2, 0x11]),
            Err(ParseError)
        );
    }

    #[test]
    fn unsupported_uuid_size_is_reported() {
        let packet = [
            PACKET_CONTROL,
            CONTROL_SETUP_CONNECTION_REQUEST,
            3,
            0x11,
            0x15,
            0x11,
            0x16,
        ];
        assert_eq!(
            parse(&packet).unwrap(),
            Packet::Control(ControlMessage::SetupConnectionRequest {
                uuid_size: 3,
                destination: None,
                source: None,
            })
        );
    }

    #[test]
    fn role_pairs_match_the_profile_scenarios() {
        assert!(role_pair_allowed(PanRole::Nap, PanRole::Panu));
        assert!(role_pair_allowed(PanRole::Gn, PanRole::Panu));
        assert!(!role_pair_allowed(PanRole::Nap, PanRole::Gn));
        assert!(role_pair_allowed(PanRole::Panu, PanRole::Nap));
        assert!(role_pair_allowed(PanRole::Panu, PanRole::Gn));
        assert!(role_pair_allowed(PanRole::Panu, PanRole::Panu));
    }

    #[test]
    fn ranges_report_membership() {
        let range = NetTypeRange {
            start: 0x0800,
            end: 0x0806,
        };
        assert!(range.contains(0x0800));
        assert!(range.contains(0x0806));
        assert!(!range.contains(0x0807));

        let multicast = MulticastRange {
            start: MacAddr::new([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]),
            end: MacAddr::new([0x01, 0x00, 0x5e, 0x00, 0x00, 0xff]),
        };
        assert!(multicast.contains(MacAddr::new([0x01, 0x00, 0x5e, 0x00, 0x00, 0x80])));
        assert!(!multicast.contains(MacAddr::new([0x01, 0x00, 0x5e, 0x00, 0x01, 0x00])));
    }
}
