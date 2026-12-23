//! AVDTP signaling packet, capability, and SEP-info codecs.
//!
//! A signaling packet starts with one header octet:
//!
//! ```text
//! bits 7..4  transaction label
//! bits 3..2  packet type (single, start, continue, end)
//! bits 1..0  message type (command, general reject, accept, reject)
//! ```
//!
//! A single packet carries the signal identifier in the next octet followed by
//! the signal-specific data. Start packets carry the number of signal packets
//! after the header, then the signal identifier, then the signal-specific data;
//! this implementation accepts the A2DP convention of one structure per
//! message. Continue and end packets carry raw signal data only. General Reject
//! packets carry the rejected invalid Signal Identifier as their single body
//! octet (§8.18).
//!
//! Service capabilities use AVDTP's `category, length, data` encoding. The
//! codec never interprets the data bytes, so media-codec knowledge stays in the
//! profile layer.

use bt_core::wire::{Reader, Writer};

/// The L2CAP PSM reserved for AVDTP signaling and media transport.
pub const AVDTP_PSM: u16 = 0x0019;
const _: () = assert!(AVDTP_PSM == bt_classic_core::Psm::AVDTP.get());

/// Maximum encoded signaling packet accepted by a session.
pub const MAX_SIGNAL_PACKET: usize = 672;

/// Maximum signal-specific body accepted by a session.
///
/// AVDTP fragments oversized signaling messages to fit the L2CAP MTU. This
/// bound matches the default signaling MTU/packet budget so a legal message
/// up to one MTU is accepted and queued.
pub const MAX_SIGNAL_MESSAGE: usize = MAX_SIGNAL_PACKET;

/// AVDTP packet type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PacketType {
    /// A complete signaling message.
    Single,
    /// The first fragment of a signaling message.
    Start,
    /// A continuation fragment.
    Continue,
    /// The final fragment.
    End,
}

impl PacketType {
    /// Returns the two-bit wire value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Single => 0,
            Self::Start => 1,
            Self::Continue => 2,
            Self::End => 3,
        }
    }

    /// Decodes the two-bit wire value.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x03 {
            0 => Self::Single,
            1 => Self::Start,
            2 => Self::Continue,
            _ => Self::End,
        }
    }
}

/// AVDTP message type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum MessageType {
    /// A command.
    Command,
    /// A general reject response carrying the invalid Signal Identifier.
    GeneralReject,
    /// A positive response.
    Accept,
    /// A negative response carrying an AVDTP error code.
    Reject,
}

impl MessageType {
    /// Returns the two-bit wire value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Command => 0,
            Self::GeneralReject => 1,
            Self::Accept => 2,
            Self::Reject => 3,
        }
    }

    /// Decodes the two-bit wire value.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x03 {
            0 => Self::Command,
            1 => Self::GeneralReject,
            2 => Self::Accept,
            _ => Self::Reject,
        }
    }

    /// Returns whether this is a response to a command.
    #[must_use]
    pub const fn is_response(self) -> bool {
        matches!(self, Self::GeneralReject | Self::Accept | Self::Reject)
    }
}

/// AVDTP signal identifiers.
#[derive(Clone, Copy, PartialEq, Eq, Hash, derive_more::Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SignalId {
    /// Discover stream endpoints.
    Discover,
    /// Get the capabilities of one endpoint.
    GetCapabilities,
    /// Configure a stream.
    SetConfiguration,
    /// Read the current configuration.
    GetConfiguration,
    /// Change the configuration of an open stream.
    Reconfigure,
    /// Open a configured stream.
    Open,
    /// Start a stream.
    Start,
    /// Close a stream.
    Close,
    /// Suspend a stream.
    Suspend,
    /// Abort a stream.
    Abort,
    /// Security control (unsupported).
    SecurityControl,
    /// Get every capability of one endpoint.
    GetAllCapabilities,
    /// Report the sink latency.
    DelayReporting,
    /// An identifier this revision does not define.
    #[debug("Unknown(0x{:02x})", _0)]
    Unknown(u8),
}

impl SignalId {
    /// Returns the six-bit wire value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Discover => 0x01,
            Self::GetCapabilities => 0x02,
            Self::SetConfiguration => 0x03,
            Self::GetConfiguration => 0x04,
            Self::Reconfigure => 0x05,
            Self::Open => 0x06,
            Self::Start => 0x07,
            Self::Close => 0x08,
            Self::Suspend => 0x09,
            Self::Abort => 0x0a,
            Self::SecurityControl => 0x0b,
            Self::GetAllCapabilities => 0x0c,
            Self::DelayReporting => 0x0d,
            Self::Unknown(raw) => raw & 0x3f,
        }
    }

    /// Decodes a six-bit wire value.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x3f {
            0x01 => Self::Discover,
            0x02 => Self::GetCapabilities,
            0x03 => Self::SetConfiguration,
            0x04 => Self::GetConfiguration,
            0x05 => Self::Reconfigure,
            0x06 => Self::Open,
            0x07 => Self::Start,
            0x08 => Self::Close,
            0x09 => Self::Suspend,
            0x0a => Self::Abort,
            0x0b => Self::SecurityControl,
            0x0c => Self::GetAllCapabilities,
            0x0d => Self::DelayReporting,
            other => Self::Unknown(other),
        }
    }

    /// Returns whether the identifier is defined by AVDTP 1.3.
    #[must_use]
    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

/// AVDTP error codes carried by Reject responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[display("AVDTP error 0x{:02x}", self.as_raw())]
pub enum ProtocolError {
    /// The packet header is malformed.
    BadHeaderFormat,
    /// A length field or signal body is malformed.
    BadLength,
    /// The referenced SEP identifier does not exist.
    BadAcpSeid,
    /// The referenced SEP is already in use.
    SepInUse,
    /// The referenced SEP is not in use.
    SepNotInUse,
    /// A service category is unknown.
    BadServiceCategory,
    /// The requested recovery type is not defined.
    BadRecoveryType,
    /// The Media Transport capability payload has the wrong length.
    BadMediaTransportFormat,
    /// A capability payload is malformed.
    BadPayloadFormat,
    /// The signal identifier is not supported.
    NotSupportedCommand,
    /// A capability is not valid in this context.
    InvalidCapabilities,
    /// The format of the Recovery capability is not correct.
    BadRecoveryFormat,
    /// The format of the Header Compression capability is not correct.
    BadRohcFormat,
    /// The format of the Content Protection capability is not correct.
    BadContentProtectionFormat,
    /// The format of the Multiplexing capability is not correct.
    BadMultiplexingFormat,
    /// The requested configuration is not supported.
    UnsupportedConfiguration,
    /// The signal is not valid for the current stream state.
    BadState,
    /// A codec-specific error code from a media-codec reject (0xC1-0xE5,
    /// excluding the RFU values 0xDE-0xDF).
    #[error(ignore)]
    CodecSpecific(u8),
    /// An unassigned, reserved, or RFU error code, preserved losslessly.
    #[error(ignore)]
    Unknown(u8),
}

impl ProtocolError {
    /// Returns the AVDTP error code.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::BadHeaderFormat => 0x01,
            Self::BadLength => 0x11,
            Self::BadAcpSeid => 0x12,
            Self::SepInUse => 0x13,
            Self::SepNotInUse => 0x14,
            Self::BadServiceCategory => 0x17,
            Self::BadRecoveryType => 0x22,
            Self::BadMediaTransportFormat => 0x23,
            Self::BadPayloadFormat => 0x18,
            Self::NotSupportedCommand => 0x19,
            Self::InvalidCapabilities => 0x1A,
            Self::BadRecoveryFormat => 0x25,
            Self::BadRohcFormat => 0x26,
            Self::BadContentProtectionFormat => 0x27,
            Self::BadMultiplexingFormat => 0x28,
            Self::UnsupportedConfiguration => 0x29,
            Self::BadState => 0x31,
            Self::CodecSpecific(raw) | Self::Unknown(raw) => raw,
        }
    }

    /// Decodes an AVDTP error code.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0x01 => Self::BadHeaderFormat,
            0x11 => Self::BadLength,
            0x12 => Self::BadAcpSeid,
            0x13 => Self::SepInUse,
            0x14 => Self::SepNotInUse,
            0x17 => Self::BadServiceCategory,
            0x18 => Self::BadPayloadFormat,
            0x19 => Self::NotSupportedCommand,
            0x1A => Self::InvalidCapabilities,
            0x22 => Self::BadRecoveryType,
            0x23 => Self::BadMediaTransportFormat,
            0x25 => Self::BadRecoveryFormat,
            0x26 => Self::BadRohcFormat,
            0x27 => Self::BadContentProtectionFormat,
            0x28 => Self::BadMultiplexingFormat,
            0x29 => Self::UnsupportedConfiguration,
            0x31 => Self::BadState,
            0xC1..=0xDD | 0xE0..=0xE5 => Self::CodecSpecific(raw),
            _ => Self::Unknown(raw),
        }
    }
}

/// A decoded signaling packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Header {
    /// Transaction label, 0–15.
    pub transaction: u8,
    /// Packet type.
    pub packet_type: PacketType,
    /// Message type.
    pub message_type: MessageType,
}

impl Header {
    /// Creates a header, validating the transaction label.
    pub const fn new(
        transaction: u8,
        packet_type: PacketType,
        message_type: MessageType,
    ) -> Option<Self> {
        if transaction > 0x0f {
            return None;
        }
        Some(Self {
            transaction,
            packet_type,
            message_type,
        })
    }

    /// Encodes the first packet octet.
    #[must_use]
    pub const fn encode(self) -> u8 {
        (self.transaction << 4) | (self.packet_type.as_raw() << 2) | self.message_type.as_raw()
    }

    /// Decodes the first packet octet.
    #[must_use]
    pub const fn decode(octet: u8) -> Self {
        Self {
            transaction: octet >> 4,
            packet_type: PacketType::from_raw(octet >> 2),
            message_type: MessageType::from_raw(octet),
        }
    }
}

/// A decoded signaling packet or fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignalPacket<'a> {
    /// Transaction label.
    pub transaction: u8,
    /// Packet type.
    pub packet_type: PacketType,
    /// Message type.
    pub message_type: MessageType,
    /// Signal identifier, absent on continue/end fragments and General Reject
    /// (whose single body octet is the rejected invalid Signal Identifier).
    pub signal: Option<SignalId>,
    /// Signal-specific data carried by this packet.
    pub data: &'a [u8],
    /// Number of signal packets announced by a Start packet.
    pub num_packets: Option<u8>,
    /// Length of the complete L2CAP payload of this packet, including the
    /// signaling header. Used to check the §8.4.5 fragment size rules.
    pub payload_len: usize,
}

/// Decodes one signaling packet.
pub fn decode(packet: &[u8]) -> Result<SignalPacket<'_>, ProtocolError> {
    let mut reader = Reader::new(packet);
    let first = reader.u8().map_err(|_| ProtocolError::BadHeaderFormat)?;
    let header = Header::decode(first);

    match header.packet_type {
        PacketType::Single => {
            if header.message_type == MessageType::GeneralReject {
                return Ok(SignalPacket {
                    transaction: header.transaction,
                    packet_type: header.packet_type,
                    message_type: header.message_type,
                    signal: None,
                    data: reader.rest(),
                    num_packets: None,
                    payload_len: packet.len(),
                });
            }
            // Bits 7..6 are RFA and ignored on receive (§4.16).
            let signal_octet = reader.u8().map_err(|_| ProtocolError::BadLength)?;
            Ok(SignalPacket {
                transaction: header.transaction,
                packet_type: header.packet_type,
                message_type: header.message_type,
                signal: Some(SignalId::from_raw(signal_octet)),
                data: reader.rest(),
                num_packets: None,
                payload_len: packet.len(),
            })
        }
        PacketType::Start => {
            if header.message_type == MessageType::GeneralReject {
                return Err(ProtocolError::BadHeaderFormat);
            }
            let num = reader.u8().map_err(|_| ProtocolError::BadLength)?;
            if num == 0 {
                return Err(ProtocolError::BadLength);
            }
            // Bits 7..6 are RFA and ignored on receive (§4.16).
            let signal_octet = reader.u8().map_err(|_| ProtocolError::BadLength)?;
            Ok(SignalPacket {
                transaction: header.transaction,
                packet_type: header.packet_type,
                message_type: header.message_type,
                signal: Some(SignalId::from_raw(signal_octet)),
                data: reader.rest(),
                num_packets: Some(num),
                payload_len: packet.len(),
            })
        }
        PacketType::Continue | PacketType::End => {
            if header.message_type == MessageType::GeneralReject {
                return Err(ProtocolError::BadHeaderFormat);
            }
            Ok(SignalPacket {
                transaction: header.transaction,
                packet_type: header.packet_type,
                message_type: header.message_type,
                signal: None,
                data: reader.rest(),
                num_packets: None,
                payload_len: packet.len(),
            })
        }
    }
}

/// Encodes a Single packet.
pub fn encode_single(
    out: &mut [u8],
    header: Header,
    signal: Option<SignalId>,
    data: &[u8],
) -> Result<usize, ProtocolError> {
    let signal = if header.message_type == MessageType::GeneralReject {
        if signal.is_some() {
            return Err(ProtocolError::BadHeaderFormat);
        }
        None
    } else {
        Some(signal.ok_or(ProtocolError::BadHeaderFormat)?)
    };

    let mut writer = Writer::new(out);
    writer
        .u8(header.encode())
        .map_err(|_| ProtocolError::BadLength)?;
    if let Some(signal) = signal {
        writer
            .u8(signal.as_raw())
            .map_err(|_| ProtocolError::BadLength)?;
    }
    writer.bytes(data).map_err(|_| ProtocolError::BadLength)?;
    Ok(writer.written())
}

/// Encodes a Start packet carrying one signal structure.
pub fn encode_start(
    out: &mut [u8],
    header: Header,
    signal: SignalId,
    num_packets: u8,
    data: &[u8],
) -> Result<usize, ProtocolError> {
    if header.message_type == MessageType::GeneralReject || num_packets == 0 {
        return Err(ProtocolError::BadHeaderFormat);
    }

    let mut writer = Writer::new(out);
    writer
        .u8(header.encode())
        .map_err(|_| ProtocolError::BadLength)?;
    writer
        .u8(num_packets)
        .map_err(|_| ProtocolError::BadLength)?;
    writer
        .u8(signal.as_raw())
        .map_err(|_| ProtocolError::BadLength)?;
    writer.bytes(data).map_err(|_| ProtocolError::BadLength)?;
    Ok(writer.written())
}

/// Encodes a Continue packet.
pub fn encode_continue(
    out: &mut [u8],
    header: Header,
    data: &[u8],
) -> Result<usize, ProtocolError> {
    let mut writer = Writer::new(out);
    writer
        .u8(header.encode())
        .map_err(|_| ProtocolError::BadLength)?;
    writer.bytes(data).map_err(|_| ProtocolError::BadLength)?;
    Ok(writer.written())
}

/// Encodes an End packet.
pub fn encode_end(out: &mut [u8], header: Header, data: &[u8]) -> Result<usize, ProtocolError> {
    encode_continue(out, header, data)
}

/// Encodes a packet of the given type.
///
/// `num_packets` is only meaningful for a Start packet, where it announces the
/// total number of fragments in the message.
pub fn encode(
    out: &mut [u8],
    header: Header,
    signal: Option<SignalId>,
    num_packets: u8,
    data: &[u8],
) -> Result<usize, ProtocolError> {
    match header.packet_type {
        PacketType::Single => encode_single(out, header, signal, data),
        PacketType::Start => {
            let signal = signal.ok_or(ProtocolError::BadHeaderFormat)?;
            encode_start(out, header, signal, num_packets, data)
        }
        PacketType::Continue => encode_continue(out, header, data),
        PacketType::End => encode_end(out, header, data),
    }
}

/// A stream endpoint type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SepType {
    /// A source endpoint.
    Source,
    /// A sink endpoint.
    Sink,
}

impl SepType {
    /// Returns the opposite endpoint type.
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Source => Self::Sink,
            Self::Sink => Self::Source,
        }
    }
}

/// An AVDTP media type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum MediaType {
    /// Audio.
    Audio,
    /// Video.
    Video,
    /// Multimedia.
    Multimedia,
    /// A media type this revision does not define.
    Unknown(u8),
}

impl MediaType {
    /// Returns the four-bit wire value.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Audio => 0x00,
            Self::Video => 0x01,
            Self::Multimedia => 0x02,
            Self::Unknown(raw) => raw & 0x0f,
        }
    }

    /// Decodes the four-bit wire value.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw & 0x0f {
            0x00 => Self::Audio,
            0x01 => Self::Video,
            0x02 => Self::Multimedia,
            other => Self::Unknown(other),
        }
    }
}

/// The two-octet SEP Information entry returned by Discover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SepInfo {
    /// Stream endpoint identifier, 1–62.
    pub seid: u8,
    /// Whether the endpoint is in use.
    pub in_use: bool,
    /// Media type.
    pub media_type: MediaType,
    /// Endpoint type.
    pub tsep: SepType,
}

/// Encoded length of a SEP Information entry.
pub const SEP_INFO_LEN: usize = 2;

impl SepInfo {
    /// Encodes the SEP Information entry.
    #[must_use]
    pub const fn encode(self) -> [u8; SEP_INFO_LEN] {
        let first = ((self.seid & 0x3f) << 2) | if self.in_use { 0x02 } else { 0 };
        let second = (self.media_type.as_raw() << 4)
            | match self.tsep {
                SepType::Source => 0x00,
                SepType::Sink => 0x08,
            };
        [first, second]
    }

    /// Decodes a SEP Information entry.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(bytes);
        let first = reader.u8().map_err(|_| ProtocolError::BadLength)?;
        let second = reader.u8().map_err(|_| ProtocolError::BadLength)?;
        if !reader.is_empty() {
            return Err(ProtocolError::BadLength);
        }
        // RFA bits are ignored on receive (§4.16).
        let seid = first >> 2;
        if seid == 0 || seid > 62 {
            return Err(ProtocolError::BadAcpSeid);
        }
        Ok(Self {
            seid,
            in_use: first & 0x02 != 0,
            media_type: MediaType::from_raw(second >> 4),
            tsep: if second & 0x08 != 0 {
                SepType::Sink
            } else {
                SepType::Source
            },
        })
    }
}

/// AVDTP service category identifiers.
pub mod category {
    /// Media Transport.
    pub const MEDIA_TRANSPORT: u8 = 0x01;
    /// Reporting.
    pub const REPORTING: u8 = 0x02;
    /// Recovery.
    pub const RECOVERY: u8 = 0x03;
    /// Content Protection.
    pub const CONTENT_PROTECTION: u8 = 0x04;
    /// Header Compression.
    pub const HEADER_COMPRESSION: u8 = 0x05;
    /// Multiplexing.
    pub const MULTIPLEXING: u8 = 0x06;
    /// Media Codec.
    pub const MEDIA_CODEC: u8 = 0x07;
    /// Delay Reporting.
    pub const DELAY_REPORTING: u8 = 0x08;
}

/// A service capability in an AVDTP capability list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capability<'a> {
    /// Service category.
    pub category: u8,
    /// Category-specific data.
    pub data: &'a [u8],
}

/// Iterator over a service capability list.
#[derive(Clone, Copy, Debug)]
pub struct CapabilityIter<'a> {
    reader: Reader<'a>,
    failed: bool,
}

impl<'a> CapabilityIter<'a> {
    /// Marks the iterator failed and returns `error`.
    fn fail(&mut self, error: ProtocolError) -> Result<Capability<'a>, ProtocolError> {
        self.failed = true;
        self.reader = Reader::new(&[]);
        Err(error)
    }
}

impl<'a> Iterator for CapabilityIter<'a> {
    type Item = Result<Capability<'a>, ProtocolError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.reader.is_empty() {
            return None;
        }
        let Ok(category) = self.reader.u8() else {
            return Some(self.fail(ProtocolError::BadLength));
        };
        let Ok(length) = self.reader.u8() else {
            return Some(self.fail(ProtocolError::BadLength));
        };
        let Ok(data) = self.reader.take(usize::from(length)) else {
            return Some(self.fail(ProtocolError::BadLength));
        };
        Some(Ok(Capability { category, data }))
    }
}

/// Iterates over a service capability list.
#[must_use]
pub const fn capabilities(data: &[u8]) -> CapabilityIter<'_> {
    CapabilityIter {
        reader: Reader::new(data),
        failed: false,
    }
}

/// Validates that `data` is a structurally well-formed capability list.
pub fn validate_capabilities(data: &[u8]) -> Result<(), ProtocolError> {
    for capability in capabilities(data) {
        let capability = capability?;
        if capability.category == 0 {
            return Err(ProtocolError::BadServiceCategory);
        }
    }
    Ok(())
}

/// The signaling context a capability list belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityContext {
    /// A capability list advertised in a Get Capabilities, Get All
    /// Capabilities, or Get Configuration response, or stored on a local SEP.
    Advertised,
    /// A capability list in a Set Configuration or Reconfigure request.
    Configuration,
}

/// A capability-list validation failure with the first failing category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityListError {
    /// First failing service category, or `0` when none applies.
    pub category: u8,
    /// AVDTP error code describing the failure.
    pub error: ProtocolError,
}

impl CapabilityListError {
    /// Creates a failure for `category` with `error`.
    #[must_use]
    pub const fn new(category: u8, error: ProtocolError) -> Self {
        Self { category, error }
    }
}

/// Validates a capability list structurally and semantically.
///
/// §8.21.1 nominally allows at most one service capability element per
/// category in a payload, except that a Get Capabilities response may repeat
/// Content Protection. For leniency against buggy peers, repeated categories
/// are accepted in both advertised and configuration lists (the first matching
/// element wins in [`find_capability`]), and empty advertised lists are
/// accepted. Each category's length and payload format is checked against
/// §8.21.2-§8.21.9. In [`CapabilityContext::Advertised`] reserved category 0
/// and unknown/RFD categories are ignored as §4.17 requires; in
/// [`CapabilityContext::Configuration`] they are rejected with
/// `BAD_SERV_CATEGORY`.
pub fn validate_service_capabilities(
    data: &[u8],
    context: CapabilityContext,
) -> Result<(), CapabilityListError> {
    for capability in capabilities(data) {
        let capability = capability.map_err(|error| CapabilityListError::new(0, error))?;
        let category = capability.category;
        let reserved = category == 0 || category > category::DELAY_REPORTING;
        if reserved {
            if context == CapabilityContext::Configuration {
                return Err(CapabilityListError::new(
                    category,
                    ProtocolError::BadServiceCategory,
                ));
            }
            // Unknown/RFD/reserved categories are ignored in advertisements.
            continue;
        }
        validate_capability_payload(category, capability.data, context)
            .map_err(|error| CapabilityListError::new(category, error))?;
    }
    Ok(())
}

fn validate_capability_payload(
    category: u8,
    data: &[u8],
    context: CapabilityContext,
) -> Result<(), ProtocolError> {
    match category {
        category::MEDIA_TRANSPORT => {
            if !data.is_empty() {
                return Err(ProtocolError::BadMediaTransportFormat);
            }
        }
        category::REPORTING | category::DELAY_REPORTING => {
            if !data.is_empty() {
                return Err(ProtocolError::BadLength);
            }
        }
        category::RECOVERY => {
            if data.len() != 3 {
                return Err(ProtocolError::BadRecoveryFormat);
            }
            // Table 8.51: type 0x01 (RFC2733); 0x00 is Forbidden and other
            // values are undefined. MRWS/MNMP are 0x01..=0x18.
            if data[0] != 0x01 {
                return Err(ProtocolError::BadRecoveryType);
            }
            if !(0x01..=0x18).contains(&data[1]) || !(0x01..=0x18).contains(&data[2]) {
                return Err(ProtocolError::BadRecoveryFormat);
            }
        }
        category::CONTENT_PROTECTION => {
            if data.len() < 2 {
                return Err(ProtocolError::BadContentProtectionFormat);
            }
        }
        category::HEADER_COMPRESSION => {
            if data.len() != 1 {
                return Err(ProtocolError::BadRohcFormat);
            }
        }
        category::MULTIPLEXING => {
            // Table 8.56: a media entry plus optional reporting/recovery
            // entries, 2 to 7 capability octets.
            if !(2..=7).contains(&data.len()) {
                return Err(ProtocolError::BadMultiplexingFormat);
            }
        }
        category::MEDIA_CODEC => {
            if data.len() < 2 {
                return Err(ProtocolError::BadPayloadFormat);
            }
        }
        _ => {
            // In an advertisement, RFD categories are ignored (§4.17).
            if context == CapabilityContext::Configuration {
                return Err(ProtocolError::BadServiceCategory);
            }
        }
    }
    Ok(())
}

/// Returns whether a capability list contains `category`.
pub fn find_capability(data: &[u8], category: u8) -> Option<&[u8]> {
    for capability in capabilities(data).flatten() {
        if capability.category == category {
            return Some(capability.data);
        }
    }
    None
}

/// Encodes one service capability.
pub fn encode_capability(
    out: &mut [u8],
    category: u8,
    data: &[u8],
) -> Result<usize, ProtocolError> {
    if category == 0 || category > category::DELAY_REPORTING {
        return Err(ProtocolError::BadServiceCategory);
    }
    validate_capability_payload(category, data, CapabilityContext::Configuration)?;
    if data.len() > 0xff {
        return Err(ProtocolError::BadLength);
    }
    let mut writer = Writer::new(out);
    writer.u8(category).map_err(|_| ProtocolError::BadLength)?;
    writer
        .u8(data.len() as u8)
        .map_err(|_| ProtocolError::BadLength)?;
    writer.bytes(data).map_err(|_| ProtocolError::BadLength)?;
    Ok(writer.written())
}

/// Maximum number of ACP SEIDs carried by one Start or Suspend command.
pub const MAX_SEIDS: usize = 62;

/// A bounded list of ACP SEIDs carried by a Start or Suspend command.
#[derive(Clone, Copy, PartialEq, Eq, derive_more::Debug)]
pub struct SeidList {
    len: u8,
    #[debug("{:?}", self.as_slice())]
    seids: [u8; MAX_SEIDS],
}

impl SeidList {
    /// An empty SEID list.
    pub const EMPTY: Self = Self {
        len: 0,
        seids: [0; MAX_SEIDS],
    };

    /// Validates and copies a non-empty list of SEIDs.
    pub fn new(seids: &[u8]) -> Result<Self, ProtocolError> {
        if seids.is_empty() || seids.len() > MAX_SEIDS {
            return Err(ProtocolError::BadLength);
        }
        let mut list = Self::EMPTY;
        for &seid in seids {
            list.push(seid)?;
        }
        Ok(list)
    }

    fn push(&mut self, seid: u8) -> Result<(), ProtocolError> {
        if seid == 0 || seid > 62 {
            return Err(ProtocolError::BadAcpSeid);
        }
        if usize::from(self.len) >= MAX_SEIDS {
            return Err(ProtocolError::BadLength);
        }
        self.seids[usize::from(self.len)] = seid;
        self.len += 1;
        Ok(())
    }

    /// Returns the SEIDs in command order.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.seids[..usize::from(self.len)]
    }

    /// Returns the number of SEIDs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Returns whether the list is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the first SEID, if any.
    #[must_use]
    pub fn first(&self) -> Option<u8> {
        self.as_slice().first().copied()
    }

    /// Iterates over the SEIDs in command order.
    pub fn iter(&self) -> impl Iterator<Item = u8> + '_ {
        self.as_slice().iter().copied()
    }
}

/// The leading identifier of a signal-specific Reject body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RejectDetail {
    /// Service Category from a Set Configuration or Reconfigure Reject.
    ServiceCategory(u8),
    /// ACP SEID from a Start or Suspend Reject.
    AcpSeid(u8),
}

/// A Reject response body.
///
/// Set Configuration and Reconfigure Rejects carry the first failing Service
/// Category before the error code; Start and Suspend Rejects carry the first
/// failing ACP SEID. All other Rejects carry only the error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RejectBody {
    /// ERROR_CODE only.
    Error(u8),
    /// Service Category followed by ERROR_CODE.
    Category {
        /// First Service Category that failed, or 0 when none applies.
        category: u8,
        /// ERROR_CODE.
        error: u8,
    },
    /// ACP SEID followed by ERROR_CODE.
    Seid {
        /// First ACP SEID that failed, or 0 when none applies.
        seid: u8,
        /// ERROR_CODE.
        error: u8,
    },
}

impl RejectBody {
    /// Returns the ERROR_CODE.
    #[must_use]
    pub const fn error(self) -> u8 {
        match self {
            Self::Error(error) | Self::Category { error, .. } | Self::Seid { error, .. } => error,
        }
    }

    /// Returns the leading Service Category or ACP SEID, when present.
    #[must_use]
    pub const fn detail(self) -> Option<RejectDetail> {
        match self {
            Self::Error(_) => None,
            Self::Category { category, .. } => Some(RejectDetail::ServiceCategory(category)),
            Self::Seid { seid, .. } if seid != 0 => Some(RejectDetail::AcpSeid(seid)),
            Self::Seid { .. } => None,
        }
    }

    /// Returns the Reject body form required for `signal`.
    #[must_use]
    pub const fn for_signal(signal: SignalId, error: u8) -> Self {
        match signal {
            SignalId::SetConfiguration | SignalId::Reconfigure => {
                Self::Category { category: 0, error }
            }
            SignalId::Start | SignalId::Suspend => Self::Seid { seid: 0, error },
            _ => Self::Error(error),
        }
    }
}

/// A decoded signal-specific body.
///
/// `Discover`, `Capabilities`, and `Configuration` carry raw bytes or
/// caller-interpreted capability lists. The session parses SEP-information
/// lists and capability lists with the helpers in this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body<'a> {
    /// No body bytes.
    Empty,
    /// A single SEP identifier.
    Seid(u8),
    /// One or more ACP SEIDs in a Start or Suspend command.
    Seids(SeidList),
    /// Configuration data. `int_seid` is absent for Reconfigure.
    Configuration {
        /// The acceptor SEP identifier.
        acp_seid: u8,
        /// The initiator SEP identifier, when present.
        int_seid: Option<u8>,
        /// Service capability list.
        capabilities: &'a [u8],
    },
    /// A raw capability list in a Get (All) Capabilities response.
    Capabilities(&'a [u8]),
    /// A raw SEP-information list in a Discover response.
    Discover(&'a [u8]),
    /// Security Control command data.
    Security {
        /// The acceptor SEP identifier.
        acp_seid: u8,
        /// Security-specific data.
        data: &'a [u8],
    },
    /// Security Control Accept response data.
    SecurityResponse(&'a [u8]),
    /// Delay Reporting data.
    Delay {
        /// The acceptor SEP identifier.
        acp_seid: u8,
        /// Reported delay in tenths of a millisecond.
        delay: u16,
    },
    /// The invalid Signal Identifier echoed by a General Reject response.
    InvalidSignal(SignalId),
    /// A signal-specific Reject response body.
    Reject(RejectBody),
}

impl Body<'_> {
    /// Returns the stream endpoint identifier addressed by this body, when it
    /// carries one.
    #[must_use]
    pub fn seid(self) -> Option<u8> {
        match self {
            Self::Seid(seid) => Some(seid),
            Self::Seids(seids) => seids.first(),
            Self::Configuration { acp_seid, .. } => Some(acp_seid),
            Self::Security { acp_seid, .. } => Some(acp_seid),
            Self::Delay { acp_seid, .. } => Some(acp_seid),
            Self::Reject(RejectBody::Seid { seid, .. }) if seid != 0 => Some(seid),
            Self::Empty
            | Self::Capabilities(_)
            | Self::Discover(_)
            | Self::SecurityResponse(_)
            | Self::InvalidSignal(_)
            | Self::Reject(_) => None,
        }
    }

    /// Returns the encoded body length.
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Seid(_) => 1,
            Self::Seids(seids) => seids.len(),
            Self::Configuration {
                int_seid,
                capabilities,
                ..
            } => {
                if int_seid.is_some() {
                    2 + capabilities.len()
                } else {
                    1 + capabilities.len()
                }
            }
            Self::Capabilities(data) | Self::Discover(data) | Self::SecurityResponse(data) => {
                data.len()
            }
            Self::Security { data, .. } => 1 + data.len(),
            Self::Delay { .. } => 3,
            Self::InvalidSignal(_) => 1,
            Self::Reject(RejectBody::Error(_)) => 1,
            Self::Reject(RejectBody::Category { .. } | RejectBody::Seid { .. }) => 2,
        }
    }
}

/// Encodes a signal-specific body.
pub fn encode_body(out: &mut [u8], body: Body<'_>) -> Result<usize, ProtocolError> {
    // Check the buffer first so a short buffer is always reported as
    // `BadLength`, whatever the body contents are.
    if out.len() < body.encoded_len() {
        return Err(ProtocolError::BadLength);
    }

    let mut writer = Writer::new(out);
    match body {
        Body::Empty => {}
        Body::Seid(seid) => writer
            .u8(encode_seid(seid)?)
            .map_err(|_| ProtocolError::BadLength)?,
        Body::Seids(seids) => {
            if seids.is_empty() {
                return Err(ProtocolError::BadLength);
            }
            for seid in seids.iter() {
                writer
                    .u8(encode_seid(seid)?)
                    .map_err(|_| ProtocolError::BadLength)?;
            }
        }
        Body::Configuration {
            acp_seid,
            int_seid,
            capabilities,
        } => {
            writer
                .u8(encode_seid(acp_seid)?)
                .map_err(|_| ProtocolError::BadLength)?;
            if let Some(int_seid) = int_seid {
                writer
                    .u8(encode_seid(int_seid)?)
                    .map_err(|_| ProtocolError::BadLength)?;
            }
            writer
                .bytes(capabilities)
                .map_err(|_| ProtocolError::BadLength)?;
        }
        Body::Capabilities(data) | Body::Discover(data) | Body::SecurityResponse(data) => {
            writer.bytes(data).map_err(|_| ProtocolError::BadLength)?
        }
        Body::Security { acp_seid, data } => {
            writer
                .u8(encode_seid(acp_seid)?)
                .map_err(|_| ProtocolError::BadLength)?;
            writer.bytes(data).map_err(|_| ProtocolError::BadLength)?;
        }
        Body::Delay { acp_seid, delay } => {
            writer
                .u8(encode_seid(acp_seid)?)
                .map_err(|_| ProtocolError::BadLength)?;
            writer.be_u16(delay).map_err(|_| ProtocolError::BadLength)?;
        }
        Body::InvalidSignal(signal) => writer
            .u8(signal.as_raw())
            .map_err(|_| ProtocolError::BadLength)?,
        Body::Reject(reject) => match reject {
            RejectBody::Error(error) => {
                writer.u8(error).map_err(|_| ProtocolError::BadLength)?;
            }
            RejectBody::Category { category, error } => {
                writer.u8(category).map_err(|_| ProtocolError::BadLength)?;
                writer.u8(error).map_err(|_| ProtocolError::BadLength)?;
            }
            RejectBody::Seid { seid, error } => {
                writer
                    .u8(encode_reject_seid(seid)?)
                    .map_err(|_| ProtocolError::BadLength)?;
                writer.u8(error).map_err(|_| ProtocolError::BadLength)?;
            }
        },
    }
    Ok(writer.written())
}

fn encode_reject_seid(seid: u8) -> Result<u8, ProtocolError> {
    if seid > 62 {
        return Err(ProtocolError::BadAcpSeid);
    }
    Ok(seid << 2)
}

fn decode_reject_seid(octet: u8) -> Result<u8, ProtocolError> {
    // Bits 1..0 are RFA and ignored on receive (§4.16).
    let seid = octet >> 2;
    if seid > 62 {
        return Err(ProtocolError::BadAcpSeid);
    }
    Ok(seid)
}

fn encode_seid(seid: u8) -> Result<u8, ProtocolError> {
    if seid == 0 || seid > 62 {
        return Err(ProtocolError::BadAcpSeid);
    }
    Ok(seid << 2)
}

fn decode_seid(octet: u8) -> Result<u8, ProtocolError> {
    // Bits 1..0 are RFA and ignored on receive (§4.16).
    let seid = octet >> 2;
    if seid == 0 || seid > 62 {
        return Err(ProtocolError::BadAcpSeid);
    }
    Ok(seid)
}

/// Decodes a signal-specific body for `signal` and `message_type`.
pub fn decode_body(
    signal: SignalId,
    message_type: MessageType,
    data: &[u8],
) -> Result<Body<'_>, ProtocolError> {
    match message_type {
        MessageType::GeneralReject => {
            let mut reader = Reader::new(data);
            let signal = reader.u8().map_err(|_| ProtocolError::BadLength)?;
            if !reader.is_empty() {
                return Err(ProtocolError::BadLength);
            }
            // Bits 7..6 are RFA and ignored on receive (§4.16).
            Ok(Body::InvalidSignal(SignalId::from_raw(signal)))
        }
        MessageType::Reject => match signal {
            SignalId::SetConfiguration | SignalId::Reconfigure => {
                // Service Category (1) + Error Code (1). Some peers omit the
                // leading service category and send the error code alone, or
                // append trailing bytes; both are tolerated.
                match data {
                    [] => Err(ProtocolError::BadLength),
                    [error] => Ok(Body::Reject(RejectBody::Error(*error))),
                    [category, error, ..] => Ok(Body::Reject(RejectBody::Category {
                        category: *category,
                        error: *error,
                    })),
                }
            }
            SignalId::Start | SignalId::Suspend => {
                // ACP SEID (1) + Error Code (1). Some peers omit the ACP SEID
                // or append trailing bytes.
                match data {
                    [] => Err(ProtocolError::BadLength),
                    [error] => Ok(Body::Reject(RejectBody::Error(*error))),
                    [seid, error, ..] => Ok(Body::Reject(RejectBody::Seid {
                        seid: decode_reject_seid(*seid)?,
                        error: *error,
                    })),
                }
            }
            _ => {
                let error = *data.first().ok_or(ProtocolError::BadLength)?;
                // Trailing bytes after the error code are ignored.
                Ok(Body::Reject(RejectBody::Error(error)))
            }
        },
        MessageType::Command => match signal {
            SignalId::Discover => {
                // Some peers append trailing bytes; ignore them.
                Ok(Body::Empty)
            }
            SignalId::Start | SignalId::Suspend => {
                if data.is_empty() {
                    return Err(ProtocolError::BadLength);
                }
                let mut list = SeidList::EMPTY;
                let mut reader = Reader::new(data);
                while !reader.is_empty() {
                    let seid = reader.u8().map_err(|_| ProtocolError::BadLength)?;
                    list.push(decode_seid(seid)?)?;
                }
                Ok(Body::Seids(list))
            }
            SignalId::GetCapabilities
            | SignalId::GetAllCapabilities
            | SignalId::GetConfiguration
            | SignalId::Open
            | SignalId::Close
            | SignalId::Abort => {
                let seid = *data.first().ok_or(ProtocolError::BadLength)?;
                // Trailing bytes after the SEID are ignored for leniency.
                Ok(Body::Seid(decode_seid(seid)?))
            }
            SignalId::SetConfiguration => {
                let mut reader = Reader::new(data);
                let acp_seid = reader.u8().map_err(|_| ProtocolError::BadLength)?;
                let int_seid = reader.u8().map_err(|_| ProtocolError::BadLength)?;
                Ok(Body::Configuration {
                    acp_seid: decode_seid(acp_seid)?,
                    int_seid: Some(decode_seid(int_seid)?),
                    capabilities: reader.rest(),
                })
            }
            SignalId::Reconfigure => {
                let mut reader = Reader::new(data);
                let acp_seid = reader.u8().map_err(|_| ProtocolError::BadLength)?;
                Ok(Body::Configuration {
                    acp_seid: decode_seid(acp_seid)?,
                    int_seid: None,
                    capabilities: reader.rest(),
                })
            }
            SignalId::SecurityControl => {
                let mut reader = Reader::new(data);
                let acp_seid = reader.u8().map_err(|_| ProtocolError::BadLength)?;
                Ok(Body::Security {
                    acp_seid: decode_seid(acp_seid)?,
                    data: reader.rest(),
                })
            }
            SignalId::DelayReporting => {
                let mut reader = Reader::new(data);
                let acp_seid = reader.u8().map_err(|_| ProtocolError::BadLength)?;
                let delay = reader.be_u16().map_err(|_| ProtocolError::BadLength)?;
                // Trailing bytes after the delay are ignored for leniency.
                Ok(Body::Delay {
                    acp_seid: decode_seid(acp_seid)?,
                    delay,
                })
            }
            SignalId::Unknown(_) => Err(ProtocolError::NotSupportedCommand),
        },
        MessageType::Accept => match signal {
            SignalId::Discover => {
                // §8.6.2 requires at least one 2-octet SEP Information entry,
                // but some peers send an empty response; accept it leniently.
                if !data.len().is_multiple_of(SEP_INFO_LEN) {
                    return Err(ProtocolError::BadLength);
                }
                Ok(Body::Discover(data))
            }
            SignalId::GetCapabilities | SignalId::GetAllCapabilities => {
                Ok(Body::Capabilities(data))
            }
            SignalId::GetConfiguration => Ok(Body::Capabilities(data)),
            SignalId::SecurityControl => Ok(Body::SecurityResponse(data)),
            SignalId::SetConfiguration
            | SignalId::Reconfigure
            | SignalId::Open
            | SignalId::Start
            | SignalId::Close
            | SignalId::Suspend
            | SignalId::Abort
            | SignalId::DelayReporting => {
                // AVDTP defines an empty Accept body for these signals, but
                // some peers echo the ACP SEID. The response itself already
                // identifies the outcome, so ignore any trailing bytes instead
                // of failing the transaction. The session counts tolerated
                // trailing bytes as malformed.
                Ok(Body::Empty)
            }
            SignalId::Unknown(_) => Err(ProtocolError::NotSupportedCommand),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(packet_type: PacketType, message_type: MessageType) -> Header {
        Header::new(3, packet_type, message_type).unwrap()
    }

    #[test]
    fn header_round_trips() {
        for packet_type in [
            PacketType::Single,
            PacketType::Start,
            PacketType::Continue,
            PacketType::End,
        ] {
            for message_type in [
                MessageType::Command,
                MessageType::GeneralReject,
                MessageType::Accept,
                MessageType::Reject,
            ] {
                let header = Header::new(0x0a, packet_type, message_type).unwrap();
                assert_eq!(Header::decode(header.encode()), header);
            }
        }
    }

    #[test]
    fn single_packet_round_trips() {
        let mut buffer = [0u8; 16];
        let header = header(PacketType::Single, MessageType::Command);
        let len = encode_single(&mut buffer, header, Some(SignalId::Open), &[0x21]).unwrap();
        assert_eq!(&buffer[..len], &[0x30, 0x06, 0x21]);
        let decoded = decode(&buffer[..len]).unwrap();
        assert_eq!(decoded.transaction, 3);
        assert_eq!(decoded.signal, Some(SignalId::Open));
        assert_eq!(decoded.data, &[0x21]);
    }

    #[test]
    fn rfa_bits_are_ignored_on_receive() {
        // RFA bits in the signal identifier octet are ignored (§4.16).
        assert_eq!(
            decode(&[0x00, 0xc1]).unwrap().signal,
            Some(SignalId::Discover)
        );
        assert_eq!(
            decode(&[0x34, 0x01, 0x4b, 0x04]).unwrap().signal,
            Some(SignalId::SecurityControl)
        );
        // RFA bits in a SEP Information entry are ignored.
        let info = SepInfo::decode(&[0x07, 0x09]).unwrap();
        assert_eq!(info.seid, 1);
        assert!(info.in_use);
        assert_eq!(info.media_type, MediaType::Audio);
        assert_eq!(info.tsep, SepType::Sink);
        // RFA bits in an encoded SEID octet are ignored.
        assert_eq!(
            decode_body(SignalId::Open, MessageType::Command, &[0x07]),
            Ok(Body::Seid(1))
        );
    }

    #[test]
    fn signal_identifier_uses_the_low_six_bits() {
        // AVDTP 1.3, section 8.4: the signal identifier occupies bits 5..0 of
        // the second octet; bits 7..6 are reserved.
        let decoded = decode(&[0x00, 0x01]).unwrap();
        assert_eq!(decoded.signal, Some(SignalId::Discover));

        let mut buffer = [0u8; 2];
        let len = encode_single(
            &mut buffer,
            header(PacketType::Single, MessageType::Command),
            Some(SignalId::Discover),
            &[],
        )
        .unwrap();
        assert_eq!(&buffer[..len], &[0x30, 0x01]);
    }

    #[test]
    fn start_packet_round_trips() {
        let mut buffer = [0u8; 16];
        let header = header(PacketType::Start, MessageType::Command);
        let len =
            encode_start(&mut buffer, header, SignalId::SetConfiguration, 1, &[1, 2]).unwrap();
        assert_eq!(&buffer[..len], &[0x34, 0x01, 0x03, 1, 2]);
        let decoded = decode(&buffer[..len]).unwrap();
        assert_eq!(decoded.num_packets, Some(1));
        assert_eq!(decoded.signal, Some(SignalId::SetConfiguration));
    }

    #[test]
    fn start_packet_carries_the_packet_count_before_the_signal() {
        let mut buffer = [0u8; 16];
        let header = header(PacketType::Start, MessageType::Command);
        let len = encode_start(&mut buffer, header, SignalId::GetCapabilities, 3, &[1]).unwrap();
        assert_eq!(&buffer[..len], &[0x34, 0x03, 0x02, 1]);
        let decoded = decode(&buffer[..len]).unwrap();
        assert_eq!(decoded.signal, Some(SignalId::GetCapabilities));
        assert_eq!(decoded.num_packets, Some(3));
        assert_eq!(decoded.data, &[1]);
    }

    #[test]
    fn general_reject_packet_has_no_signal_field() {
        let mut buffer = [0u8; 8];
        let header = header(PacketType::Single, MessageType::GeneralReject);
        let len = encode_single(&mut buffer, header, None, &[0x19]).unwrap();
        let decoded = decode(&buffer[..len]).unwrap();
        assert_eq!(decoded.signal, None);
        assert_eq!(decoded.data, &[0x19]);
    }

    #[test]
    fn general_reject_body_carries_the_invalid_signal_identifier() {
        assert_eq!(
            decode_body(SignalId::Unknown(0x1f), MessageType::GeneralReject, &[0x1f]),
            Ok(Body::InvalidSignal(SignalId::Unknown(0x1f)))
        );
        // RFA bits are ignored on receive.
        assert_eq!(
            decode_body(SignalId::Unknown(0x1f), MessageType::GeneralReject, &[0xc1]),
            Ok(Body::InvalidSignal(SignalId::Discover))
        );
        assert_eq!(
            decode_body(SignalId::Discover, MessageType::GeneralReject, &[]),
            Err(ProtocolError::BadLength)
        );
        let mut buffer = [0u8; 4];
        let len = encode_body(&mut buffer, Body::InvalidSignal(SignalId::Unknown(0x1f))).unwrap();
        assert_eq!(&buffer[..len], &[0x1f]);
    }

    #[test]
    fn sep_info_round_trips() {
        let info = SepInfo {
            seid: 7,
            in_use: true,
            media_type: MediaType::Audio,
            tsep: SepType::Sink,
        };
        let encoded = info.encode();
        assert_eq!(SepInfo::decode(&encoded).unwrap(), info);
    }

    #[test]
    fn capability_list_round_trips() {
        let mut buffer = [0u8; 32];
        let first = encode_capability(&mut buffer, category::MEDIA_TRANSPORT, &[]).unwrap();
        let second =
            encode_capability(&mut buffer[first..], category::MEDIA_CODEC, &[0x3f, 0x00]).unwrap();
        let total = first + second;
        validate_capabilities(&buffer[..total]).unwrap();
        let parsed: bt_core::collections::Vec<_, 4> = capabilities(&buffer[..total])
            .map(|capability| capability.unwrap())
            .collect();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].category, category::MEDIA_CODEC);
        assert_eq!(parsed[1].data, &[0x3f, 0x00]);
    }

    #[test]
    fn malformed_capability_list_is_rejected() {
        assert_eq!(
            validate_capabilities(&[category::MEDIA_CODEC, 4, 1]),
            Err(ProtocolError::BadLength)
        );
        assert_eq!(
            validate_capabilities(&[0, 0]),
            Err(ProtocolError::BadServiceCategory)
        );
    }

    #[test]
    fn body_round_trips() {
        let mut buffer = [0u8; 32];
        let lengths = [
            Body::Empty,
            Body::Seid(4),
            Body::Seids(SeidList::new(&[1, 2, 3]).unwrap()),
            Body::Configuration {
                acp_seid: 1,
                int_seid: Some(2),
                capabilities: &[7, 0],
            },
            Body::Capabilities(&[1, 0]),
            Body::Discover(&[0x04, 0x00]),
            Body::Security {
                acp_seid: 3,
                data: &[9],
            },
            Body::SecurityResponse(&[9, 8]),
            Body::Delay {
                acp_seid: 5,
                delay: 200,
            },
            Body::InvalidSignal(SignalId::Unknown(0x19)),
            Body::Reject(RejectBody::Error(0x19)),
            Body::Reject(RejectBody::Category {
                category: category::MEDIA_CODEC,
                error: 0xC3,
            }),
            Body::Reject(RejectBody::Seid {
                seid: 1,
                error: 0x31,
            }),
            Body::Reject(RejectBody::Seid {
                seid: 0,
                error: 0x31,
            }),
        ];
        for body in lengths {
            let len = encode_body(&mut buffer, body).unwrap();
            assert_eq!(len, body.encoded_len());
        }
    }

    #[test]
    fn reject_bodies_are_signal_specific() {
        assert_eq!(
            decode_body(SignalId::GetCapabilities, MessageType::Reject, &[0x12]),
            Ok(Body::Reject(RejectBody::Error(0x12)))
        );
        assert_eq!(
            decode_body(SignalId::Start, MessageType::Reject, &[0x04, 0x32]),
            Ok(Body::Reject(RejectBody::Seid {
                seid: 1,
                error: 0x32,
            }))
        );
        assert_eq!(
            decode_body(SignalId::Suspend, MessageType::Reject, &[0x04, 0x13]),
            Ok(Body::Reject(RejectBody::Seid {
                seid: 1,
                error: 0x13,
            }))
        );
        assert_eq!(
            decode_body(
                SignalId::SetConfiguration,
                MessageType::Reject,
                &[category::MEDIA_CODEC, 0xC3]
            ),
            Ok(Body::Reject(RejectBody::Category {
                category: category::MEDIA_CODEC,
                error: 0xC3,
            }))
        );
        assert_eq!(
            decode_body(SignalId::Reconfigure, MessageType::Reject, &[0, 0x32]),
            Ok(Body::Reject(RejectBody::Category {
                category: 0,
                error: 0x32,
            }))
        );
        // RFA bits in the ACP SEID octet are ignored, and 0 marks an absent
        // SEID.
        assert_eq!(
            decode_body(SignalId::Start, MessageType::Reject, &[0x07, 0x32]),
            Ok(Body::Reject(RejectBody::Seid {
                seid: 1,
                error: 0x32,
            }))
        );
        assert_eq!(
            decode_body(SignalId::Start, MessageType::Reject, &[0x00, 0x32]),
            Ok(Body::Reject(RejectBody::Seid {
                seid: 0,
                error: 0x32,
            }))
        );
        // A peer may omit the ACP SEID or service category and send only the
        // error code.
        assert_eq!(
            decode_body(SignalId::Start, MessageType::Reject, &[0x32]),
            Ok(Body::Reject(RejectBody::Error(0x32)))
        );
        assert_eq!(
            decode_body(SignalId::SetConfiguration, MessageType::Reject, &[0x18]),
            Ok(Body::Reject(RejectBody::Error(0x18)))
        );
        assert_eq!(
            decode_body(SignalId::Start, MessageType::Reject, &[]),
            Err(ProtocolError::BadLength)
        );
        assert_eq!(
            decode_body(SignalId::Start, MessageType::Reject, &[0xfc, 0x32]),
            Err(ProtocolError::BadAcpSeid)
        );
    }

    #[test]
    fn reject_bodies_encode_the_mandatory_prefix() {
        let mut buffer = [0u8; 8];
        let body = Body::Reject(RejectBody::Category {
            category: category::MEDIA_CODEC,
            error: 0xC3,
        });
        let len = encode_body(&mut buffer, body).unwrap();
        assert_eq!(&buffer[..len], &[category::MEDIA_CODEC, 0xC3]);

        let body = Body::Reject(RejectBody::Seid {
            seid: 1,
            error: 0x31,
        });
        let len = encode_body(&mut buffer, body).unwrap();
        assert_eq!(&buffer[..len], &[0x04, 0x31]);

        let body = Body::Reject(RejectBody::Seid {
            seid: 0,
            error: 0x31,
        });
        let len = encode_body(&mut buffer, body).unwrap();
        assert_eq!(&buffer[..len], &[0x00, 0x31]);

        let body = Body::Reject(RejectBody::Seid {
            seid: 63,
            error: 0x31,
        });
        assert_eq!(
            encode_body(&mut buffer, body),
            Err(ProtocolError::BadAcpSeid)
        );

        let body = Body::Reject(RejectBody::for_signal(
            SignalId::Start,
            ProtocolError::BadState.as_raw(),
        ));
        assert_eq!(
            body,
            Body::Reject(RejectBody::Seid {
                seid: 0,
                error: 0x31,
            })
        );
        let body = Body::Reject(RejectBody::for_signal(
            SignalId::SetConfiguration,
            ProtocolError::BadPayloadFormat.as_raw(),
        ));
        assert_eq!(
            body,
            Body::Reject(RejectBody::Category {
                category: 0,
                error: 0x18,
            })
        );
        let body = Body::Reject(RejectBody::for_signal(
            SignalId::Open,
            ProtocolError::BadState.as_raw(),
        ));
        assert_eq!(body, Body::Reject(RejectBody::Error(0x31)));
    }

    #[test]
    fn start_and_suspend_commands_carry_seid_lists() {
        let list = SeidList::new(&[1, 2, 3]).unwrap();
        assert_eq!(list.as_slice(), &[1, 2, 3]);
        assert_eq!(list.first(), Some(1));
        let collected: bt_core::collections::Vec<_, 4> = list.iter().collect();
        assert_eq!(collected.as_slice(), &[1, 2, 3]);

        for signal in [SignalId::Start, SignalId::Suspend] {
            let body = Body::Seids(list);
            let mut buffer = [0u8; 8];
            let len = encode_body(&mut buffer, body).unwrap();
            assert_eq!(&buffer[..len], &[0x04, 0x08, 0x0c]);
            assert_eq!(
                decode_body(signal, MessageType::Command, &buffer[..len]),
                Ok(body)
            );
            assert_eq!(
                decode_body(signal, MessageType::Command, &[]),
                Err(ProtocolError::BadLength)
            );
            assert_eq!(
                decode_body(signal, MessageType::Command, &[0x00]),
                Err(ProtocolError::BadAcpSeid)
            );
            assert_eq!(
                decode_body(signal, MessageType::Command, &[0xfc]),
                Err(ProtocolError::BadAcpSeid)
            );
            assert_eq!(
                decode_body(signal, MessageType::Command, &[0x01]),
                Err(ProtocolError::BadAcpSeid)
            );
        }

        assert_eq!(SeidList::new(&[]), Err(ProtocolError::BadLength));
        assert_eq!(SeidList::new(&[0]), Err(ProtocolError::BadAcpSeid));
        assert_eq!(SeidList::new(&[63]), Err(ProtocolError::BadAcpSeid));
        let mut buffer = [0u8; 8];
        assert_eq!(
            encode_body(&mut buffer, Body::Seids(SeidList::EMPTY)),
            Err(ProtocolError::BadLength)
        );
    }

    #[test]
    fn security_control_accept_carries_method_data() {
        let data = [0xaa, 0xbb];
        assert_eq!(
            decode_body(SignalId::SecurityControl, MessageType::Accept, &data),
            Ok(Body::SecurityResponse(&data))
        );
        let mut buffer = [0u8; 4];
        let len = encode_body(&mut buffer, Body::SecurityResponse(&data)).unwrap();
        assert_eq!(&buffer[..len], &data);
    }

    #[test]
    fn accept_bodies_ignore_an_echoed_seid() {
        // Start, Open, Close, Suspend, Set Configuration, and Reconfigure have
        // an empty Accept body. Some peers echo the ACP SEID anyway.
        for signal in [
            SignalId::SetConfiguration,
            SignalId::Reconfigure,
            SignalId::Open,
            SignalId::Start,
            SignalId::Close,
            SignalId::Suspend,
            SignalId::Abort,
            SignalId::DelayReporting,
        ] {
            assert_eq!(
                decode_body(signal, MessageType::Accept, &[0x04]),
                Ok(Body::Empty),
                "{signal:?}"
            );
            assert_eq!(
                decode_body(signal, MessageType::Accept, &[]),
                Ok(Body::Empty),
                "{signal:?}"
            );
        }
    }

    #[test]
    fn codec_specific_errors_round_trip() {
        let error = ProtocolError::from_raw(0xC3);
        assert_eq!(error, ProtocolError::CodecSpecific(0xC3));
        assert_eq!(error.as_raw(), 0xC3);
    }

    #[test]
    fn error_code_boundaries_round_trip() {
        for (raw, expected) in [
            (0x22, ProtocolError::BadRecoveryType),
            (0x23, ProtocolError::BadMediaTransportFormat),
            (0x25, ProtocolError::BadRecoveryFormat),
            (0x26, ProtocolError::BadRohcFormat),
            (0x27, ProtocolError::BadContentProtectionFormat),
            (0x28, ProtocolError::BadMultiplexingFormat),
            (0x29, ProtocolError::UnsupportedConfiguration),
            (0xC1, ProtocolError::CodecSpecific(0xC1)),
            (0xDD, ProtocolError::CodecSpecific(0xDD)),
            (0xE0, ProtocolError::CodecSpecific(0xE0)),
            (0xE5, ProtocolError::CodecSpecific(0xE5)),
        ] {
            let error = ProtocolError::from_raw(raw);
            assert_eq!(error, expected, "0x{raw:02x}");
            assert_eq!(error.as_raw(), raw, "0x{raw:02x}");
        }
        for raw in [0x00, 0x15, 0x20, 0xC0, 0xDE, 0xDF, 0xE6, 0xFF] {
            let error = ProtocolError::from_raw(raw);
            assert_eq!(error, ProtocolError::Unknown(raw), "0x{raw:02x}");
            assert_eq!(error.as_raw(), raw, "0x{raw:02x}");
        }
    }

    #[test]
    fn capability_validation_checks_formats_and_is_lenient_about_duplicates() {
        use CapabilityContext::{Advertised, Configuration};
        // Duplicate categories are tolerated in both contexts for leniency.
        let duplicate = [category::MEDIA_TRANSPORT, 0, category::MEDIA_TRANSPORT, 0];
        assert!(validate_service_capabilities(&duplicate, Advertised).is_ok());
        assert!(validate_service_capabilities(&duplicate, Configuration).is_ok());
        let cp = [
            category::CONTENT_PROTECTION,
            2,
            0,
            1,
            category::CONTENT_PROTECTION,
            2,
            0,
            2,
        ];
        assert!(validate_service_capabilities(&cp, Advertised).is_ok());
        assert!(validate_service_capabilities(&cp, Configuration).is_ok());

        // Empty advertised lists are accepted; reserved category 0 is ignored
        // in an advertisement but rejected in a configuration.
        assert!(validate_service_capabilities(&[], Advertised).is_ok());
        let reserved = [0, 0, category::MEDIA_TRANSPORT, 0];
        assert!(validate_service_capabilities(&reserved, Advertised).is_ok());
        assert_eq!(
            validate_service_capabilities(&reserved, Configuration)
                .unwrap_err()
                .error,
            ProtocolError::BadServiceCategory
        );

        // Category-specific lengths.
        assert_eq!(
            validate_service_capabilities(&[category::MEDIA_TRANSPORT, 1, 0], Configuration)
                .unwrap_err()
                .error,
            ProtocolError::BadMediaTransportFormat
        );
        assert_eq!(
            validate_service_capabilities(
                &[category::RECOVERY, 3, 0x01, 0x00, 0x01],
                Configuration
            )
            .unwrap_err()
            .error,
            ProtocolError::BadRecoveryFormat
        );
        assert_eq!(
            validate_service_capabilities(
                &[category::RECOVERY, 3, 0x02, 0x01, 0x01],
                Configuration
            )
            .unwrap_err()
            .error,
            ProtocolError::BadRecoveryType
        );
        assert_eq!(
            validate_service_capabilities(&[category::HEADER_COMPRESSION, 0], Configuration)
                .unwrap_err()
                .error,
            ProtocolError::BadRohcFormat
        );
        assert_eq!(
            validate_service_capabilities(&[category::CONTENT_PROTECTION, 1, 0], Configuration)
                .unwrap_err()
                .error,
            ProtocolError::BadContentProtectionFormat
        );
        assert_eq!(
            validate_service_capabilities(
                &[category::MULTIPLEXING, 8, 0, 0, 0, 0, 0, 0, 0, 0],
                Configuration
            )
            .unwrap_err()
            .error,
            ProtocolError::BadMultiplexingFormat
        );
        assert_eq!(
            validate_service_capabilities(&[category::MEDIA_CODEC, 1, 0], Configuration)
                .unwrap_err()
                .error,
            ProtocolError::BadPayloadFormat
        );

        // Unknown/RFD categories are ignored in advertisements but rejected in
        // a configuration request.
        let unknown = [0x0f, 2, 0xaa, 0xbb];
        assert!(validate_service_capabilities(&unknown, Advertised).is_ok());
        assert_eq!(
            validate_service_capabilities(&unknown, Configuration)
                .unwrap_err()
                .error,
            ProtocolError::BadServiceCategory
        );
    }

    #[test]
    fn discover_response_accepts_empty_and_rejects_odd_lengths() {
        assert_eq!(
            decode_body(SignalId::Discover, MessageType::Accept, &[]),
            Ok(Body::Discover(&[]))
        );
        assert_eq!(
            decode_body(SignalId::Discover, MessageType::Accept, &[0x04]),
            Err(ProtocolError::BadLength)
        );
        assert_eq!(
            decode_body(SignalId::Discover, MessageType::Accept, &[0x04, 0x00]),
            Ok(Body::Discover(&[0x04, 0x00]))
        );
    }

    #[test]
    fn general_reject_must_be_a_single_packet() {
        // Continue/End with General Reject are malformed.
        for header_octet in [0x09, 0x0d] {
            assert_eq!(
                decode(&[header_octet, 0x01]),
                Err(ProtocolError::BadHeaderFormat)
            );
        }
        // The packet length is exposed for §8.4.5 reassembly checks.
        let decoded = decode(&[0x34, 0x01, 0x03, 0x01, 0x02]).unwrap();
        assert_eq!(decoded.payload_len, 5);
    }
}
