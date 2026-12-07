//! AVCTP framing, fragmentation, and reassembly.
//!
//! AVCTP carries AVRCP messages over L2CAP. A frame starts with one transport
//! octet:
//!
//! ```text
//! bits 7..4  transaction label
//! bits 3..2  packet type (single, start, continue, end)
//! bit  1     command (0) or response (1)
//! bit  0     invalid profile identifier
//! ```
//!
//! A single or start packet carries the 16-bit profile identifier after the
//! transport octet. A start packet also carries the total number of AVCTP
//! packets in the message. Continue and end packets carry no profile
//! identifier.
//!
//! The codec never allocates: the message reassembler and framer use
//! caller-supplied fixed-size buffers.

use bt_classic_core::collections::Vec;
use bt_classic_core::wire::{Reader, Writer};

/// The L2CAP PSM used by the AVCTP control channel.
pub const CONTROL_PSM: u16 = 0x0017;
/// The L2CAP PSM used by the optional AVCTP browsing channel.
pub const BROWSING_PSM: u16 = 0x001b;
const _: () = assert!(CONTROL_PSM == bt_classic_core::Psm::AVCTP.get());
const _: () = assert!(BROWSING_PSM == bt_classic_core::Psm::AVCTP_BROWSING.get());

/// The AVRCP profile identifier carried in AVCTP single and start packets.
pub const PROFILE_ID: u16 = 0x110e;

/// Number of distinct transaction labels.
pub const TRANSACTION_LABELS: u8 = 16;

/// The largest valid transaction label.
pub const MAX_TRANSACTION_LABEL: u8 = TRANSACTION_LABELS - 1;

/// Encoded length of the AVCTP header of a single packet.
pub const SINGLE_HEADER_LEN: usize = 3;

/// Encoded length of the AVCTP header of a start packet.
pub const START_HEADER_LEN: usize = 4;

/// Encoded length of the AVCTP header of a continue or end packet.
pub const CONTINUATION_HEADER_LEN: usize = 1;

/// An error produced while coding or reassembling AVCTP frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AvctpError {
    /// The packet is shorter than its header requires.
    #[display("malformed AVCTP packet")]
    BadLength,
    /// A fragment arrived without a matching start packet.
    #[display("unexpected AVCTP fragment")]
    UnexpectedFragment,
    /// A complete packet arrived while a fragmented message was active.
    #[display("unexpected AVCTP packet")]
    UnexpectedPacket,
    /// Fragments disagree about the transaction label.
    #[display("AVCTP transaction label mismatch")]
    TransactionMismatch,
    /// The profile identifier is not AVRCP.
    #[display("unsupported AVCTP profile")]
    ProfileMismatch,
    /// The reassembled message exceeds the configured buffer.
    #[display("AVCTP message too large")]
    MessageTooLarge,
    /// The output buffer cannot hold the encoded packet.
    #[display("AVCTP output buffer too small")]
    BufferTooSmall,
    /// The L2CAP MTU is too small for an AVCTP packet.
    #[display("L2CAP MTU too small for AVCTP")]
    MtuTooSmall,
    /// The transaction label is outside the four-bit range.
    #[display("invalid AVCTP transaction label")]
    InvalidTransaction,
    /// The message does not fit in 255 AVCTP packets.
    #[display("too many AVCTP fragments")]
    TooManyFragments,
}

impl From<bt_classic_core::wire::Full> for AvctpError {
    fn from(_: bt_classic_core::wire::Full) -> Self {
        Self::BufferTooSmall
    }
}

/// The AVCTP packet type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PacketType {
    /// A complete message.
    Single,
    /// The first fragment of a message.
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

    /// Returns whether the packet is the first of a message.
    #[must_use]
    pub const fn is_first(self) -> bool {
        matches!(self, Self::Single | Self::Start)
    }
}

/// The AVCTP command/response direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum MessageType {
    /// A command sent by a controller.
    Command,
    /// A response sent by a target.
    Response,
}

impl MessageType {
    /// Returns the wire value of the command/response bit.
    #[must_use]
    pub const fn as_raw(self) -> u8 {
        match self {
            Self::Command => 0,
            Self::Response => 1,
        }
    }

    /// Decodes the command/response bit.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        if raw & 0x01 == 0 {
            Self::Command
        } else {
            Self::Response
        }
    }
}

/// An AVCTP header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Header {
    /// Transaction label, 0 through 15.
    pub transaction: u8,
    /// Packet type.
    pub packet_type: PacketType,
    /// Command or response.
    pub message_type: MessageType,
    /// Profile identifier. Only meaningful for single and start packets.
    pub profile_id: u16,
    /// Number of packets in the message. Only meaningful for start packets.
    pub fragments: u8,
    /// Whether the invalid-profile-identifier bit is set.
    pub invalid_profile: bool,
}

impl Header {
    /// Creates a header for a message.
    #[must_use]
    pub const fn new(transaction: u8, packet_type: PacketType, message_type: MessageType) -> Self {
        Self {
            transaction,
            packet_type,
            message_type,
            profile_id: PROFILE_ID,
            fragments: 1,
            invalid_profile: false,
        }
    }

    /// Sets the profile identifier.
    #[must_use]
    pub const fn with_profile_id(mut self, profile_id: u16) -> Self {
        self.profile_id = profile_id;
        self
    }

    /// Sets the number of packets in a fragmented message.
    #[must_use]
    pub const fn with_fragments(mut self, fragments: u8) -> Self {
        self.fragments = fragments;
        self
    }

    /// Marks the profile identifier as invalid.
    #[must_use]
    pub const fn with_invalid_profile(mut self, invalid: bool) -> Self {
        self.invalid_profile = invalid;
        self
    }

    /// Returns the encoded header length.
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        match self.packet_type {
            PacketType::Single => SINGLE_HEADER_LEN,
            PacketType::Start => START_HEADER_LEN,
            PacketType::Continue | PacketType::End => CONTINUATION_HEADER_LEN,
        }
    }
}

/// A borrowed AVCTP frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Frame header.
    pub header: Header,
    /// Message payload carried by this frame.
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Decodes one AVCTP frame.
    pub fn decode(data: &'a [u8]) -> Result<Self, AvctpError> {
        let mut reader = Reader::new(data);
        let transport = reader.u8().map_err(|_| AvctpError::BadLength)?;

        let transaction = transport >> 4;
        let packet_type = PacketType::from_raw((transport >> 2) & 0x03);
        let message_type = MessageType::from_raw(transport >> 1);
        let invalid_profile = transport & 0x01 != 0;

        let mut header = Header {
            transaction,
            packet_type,
            message_type,
            profile_id: 0,
            fragments: 1,
            invalid_profile,
        };

        match packet_type {
            PacketType::Single => {
                header.profile_id = reader.be_u16().map_err(|_| AvctpError::BadLength)?;
            }
            PacketType::Start => {
                header.fragments = reader.u8().map_err(|_| AvctpError::BadLength)?;
                header.profile_id = reader.be_u16().map_err(|_| AvctpError::BadLength)?;
            }
            PacketType::Continue | PacketType::End => {}
        }

        Ok(Self {
            header,
            payload: reader.rest(),
        })
    }

    /// Returns the encoded frame length.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.header.encoded_len() + self.payload.len()
    }

    /// Encodes the frame at the start of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AvctpError> {
        let needed = self.encoded_len();
        if needed > out.len() {
            return Err(AvctpError::BufferTooSmall);
        }
        if self.header.transaction > MAX_TRANSACTION_LABEL {
            return Err(AvctpError::InvalidTransaction);
        }

        let mut writer = Writer::new(out);
        writer.u8((self.header.transaction << 4)
            | (self.header.packet_type.as_raw() << 2)
            | (self.header.message_type.as_raw() << 1)
            | u8::from(self.header.invalid_profile))?;

        match self.header.packet_type {
            PacketType::Single => {
                writer.be_u16(self.header.profile_id)?;
            }
            PacketType::Start => {
                writer.u8(self.header.fragments)?;
                writer.be_u16(self.header.profile_id)?;
            }
            PacketType::Continue | PacketType::End => {}
        }

        writer.bytes(self.payload)?;
        Ok(writer.written())
    }
}

/// Reassembles fragmented AVCTP messages.
#[derive(Clone, Debug)]
pub struct Reassembler<const MAX: usize> {
    active: bool,
    ready: bool,
    transaction: u8,
    message_type: MessageType,
    profile_id: u16,
    invalid_profile: bool,
    remaining: u8,
    buffer: Vec<u8, MAX>,
}

impl<const MAX: usize> Default for Reassembler<MAX> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX: usize> Reassembler<MAX> {
    /// Creates an empty reassembler.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: false,
            ready: false,
            transaction: 0,
            message_type: MessageType::Command,
            profile_id: 0,
            invalid_profile: false,
            remaining: 0,
            buffer: Vec::new(),
        }
    }

    /// Returns whether a fragmented message is being assembled.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Returns whether a complete message is available.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        self.ready
    }

    /// Returns the transaction label of the current message.
    #[must_use]
    pub const fn transaction(&self) -> u8 {
        self.transaction
    }

    /// Returns the direction of the current message.
    #[must_use]
    pub const fn message_type(&self) -> MessageType {
        self.message_type
    }

    /// Returns the profile identifier of the current message.
    #[must_use]
    pub const fn profile_id(&self) -> u16 {
        self.profile_id
    }

    /// Returns whether the current message has an invalid profile identifier.
    #[must_use]
    pub const fn invalid_profile(&self) -> bool {
        self.invalid_profile
    }

    /// Returns the reassembled payload.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.buffer
    }

    /// Clears the reassembler.
    pub fn reset(&mut self) {
        self.active = false;
        self.ready = false;
        self.remaining = 0;
        self.buffer.clear();
    }

    /// Feeds one frame.
    ///
    /// Returns `true` when the message is complete and [`Self::payload`]
    /// returns its bytes.
    pub fn push(&mut self, frame: &Frame<'_>) -> Result<bool, AvctpError> {
        if frame.header.transaction > MAX_TRANSACTION_LABEL {
            self.reset();
            return Err(AvctpError::InvalidTransaction);
        }

        match frame.header.packet_type {
            PacketType::Single => {
                if self.active {
                    self.reset();
                    return Err(AvctpError::UnexpectedPacket);
                }
                self.buffer.clear();
                self.buffer.extend_from_slice(frame.payload).map_err(|_| {
                    self.reset();
                    AvctpError::MessageTooLarge
                })?;
                self.active = false;
                self.ready = true;
                self.transaction = frame.header.transaction;
                self.message_type = frame.header.message_type;
                self.profile_id = frame.header.profile_id;
                self.invalid_profile = frame.header.invalid_profile;
                self.remaining = 0;
                Ok(true)
            }
            PacketType::Start => {
                if self.active {
                    self.reset();
                    return Err(AvctpError::UnexpectedPacket);
                }
                self.buffer.clear();
                self.buffer.extend_from_slice(frame.payload).map_err(|_| {
                    self.reset();
                    AvctpError::MessageTooLarge
                })?;
                self.active = true;
                self.ready = false;
                self.transaction = frame.header.transaction;
                self.message_type = frame.header.message_type;
                self.profile_id = frame.header.profile_id;
                self.invalid_profile = frame.header.invalid_profile;
                self.remaining = frame.header.fragments.saturating_sub(1);
                Ok(false)
            }
            PacketType::Continue | PacketType::End => {
                if !self.active {
                    return Err(AvctpError::UnexpectedFragment);
                }
                if frame.header.transaction != self.transaction {
                    self.reset();
                    return Err(AvctpError::TransactionMismatch);
                }
                self.buffer.extend_from_slice(frame.payload).map_err(|_| {
                    self.reset();
                    AvctpError::MessageTooLarge
                })?;
                if self.remaining > 0 {
                    self.remaining -= 1;
                }
                if frame.header.packet_type == PacketType::End {
                    self.active = false;
                    self.ready = true;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    }
}

/// Splits a message into AVCTP packets sized for the L2CAP MTU.
#[derive(Clone, Debug)]
pub struct Framer<const MAX: usize> {
    data: [u8; MAX],
    len: usize,
    offset: usize,
    transaction: u8,
    message_type: MessageType,
    profile_id: u16,
    invalid_profile: bool,
    active: bool,
}

impl<const MAX: usize> Framer<MAX> {
    /// Creates an idle framer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            data: [0; MAX],
            len: 0,
            offset: 0,
            transaction: 0,
            message_type: MessageType::Command,
            profile_id: PROFILE_ID,
            invalid_profile: false,
            active: false,
        }
    }

    /// Starts a new message.
    pub fn start(
        &mut self,
        transaction: u8,
        message_type: MessageType,
        profile_id: u16,
        invalid_profile: bool,
        payload: &[u8],
    ) -> Result<(), AvctpError> {
        if transaction > MAX_TRANSACTION_LABEL {
            return Err(AvctpError::InvalidTransaction);
        }
        if payload.len() > MAX {
            return Err(AvctpError::MessageTooLarge);
        }
        self.data[..payload.len()].copy_from_slice(payload);
        self.len = payload.len();
        self.offset = 0;
        self.transaction = transaction;
        self.message_type = message_type;
        self.profile_id = profile_id;
        self.invalid_profile = invalid_profile;
        self.active = true;
        Ok(())
    }

    /// Returns whether a message is being emitted.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Writes the next packet into `out`.
    ///
    /// Returns `None` when the message has been fully emitted.
    pub fn next(&mut self, mtu: u16, out: &mut [u8]) -> Result<Option<usize>, AvctpError> {
        if !self.active {
            return Ok(None);
        }

        let mtu = usize::from(mtu);
        if mtu < START_HEADER_LEN {
            return Err(AvctpError::MtuTooSmall);
        }

        let (packet_type, header_len, fragments) = if self.offset == 0 {
            if self.len + SINGLE_HEADER_LEN <= mtu {
                (PacketType::Single, SINGLE_HEADER_LEN, 1)
            } else {
                let first_capacity = mtu - START_HEADER_LEN;
                if first_capacity == 0 {
                    return Err(AvctpError::MtuTooSmall);
                }
                let remaining = self.len - first_capacity;
                let later_capacity = mtu - CONTINUATION_HEADER_LEN;
                let later_packets = remaining.div_ceil(later_capacity);
                let total = later_packets + 1;
                if total > usize::from(u8::MAX) {
                    return Err(AvctpError::TooManyFragments);
                }
                (PacketType::Start, START_HEADER_LEN, total as u8)
            }
        } else {
            let remaining = self.len - self.offset;
            let capacity = mtu - CONTINUATION_HEADER_LEN;
            if remaining <= capacity {
                (PacketType::End, CONTINUATION_HEADER_LEN, 0)
            } else {
                (PacketType::Continue, CONTINUATION_HEADER_LEN, 0)
            }
        };

        let capacity = mtu - header_len;
        let mut writer = Writer::new(out);
        writer
            .u8((self.transaction << 4)
                | (packet_type.as_raw() << 2)
                | (self.message_type.as_raw() << 1)
                | u8::from(self.invalid_profile))
            .map_err(|_| AvctpError::BufferTooSmall)?;

        match packet_type {
            PacketType::Single => {
                writer
                    .be_u16(self.profile_id)
                    .map_err(|_| AvctpError::BufferTooSmall)?;
            }
            PacketType::Start => {
                writer
                    .u8(fragments)
                    .map_err(|_| AvctpError::BufferTooSmall)?;
                writer
                    .be_u16(self.profile_id)
                    .map_err(|_| AvctpError::BufferTooSmall)?;
            }
            PacketType::Continue | PacketType::End => {}
        }

        let remaining = self.len - self.offset;
        let count = remaining.min(capacity);
        writer
            .bytes(&self.data[self.offset..self.offset + count])
            .map_err(|_| AvctpError::BufferTooSmall)?;
        let position = writer.written();
        self.offset += count;

        if packet_type == PacketType::Single || packet_type == PacketType::End {
            self.active = false;
        }

        Ok(Some(position))
    }
}

impl<const MAX: usize> Default for Framer<MAX> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_packet_round_trips() {
        let payload = [0x00, 0x00, 0x7c, 0x44, 0x00];
        let frame = Frame {
            header: Header::new(3, PacketType::Single, MessageType::Command),
            payload: &payload,
        };
        let mut encoded = [0u8; 16];
        let len = frame.encode(&mut encoded).unwrap();
        assert_eq!(
            &encoded[..len],
            &[0x30, 0x11, 0x0e, 0x00, 0x00, 0x7c, 0x44, 0x00]
        );

        let decoded = Frame::decode(&encoded[..len]).unwrap();
        assert_eq!(decoded.header.transaction, 3);
        assert_eq!(decoded.header.packet_type, PacketType::Single);
        assert_eq!(decoded.header.message_type, MessageType::Command);
        assert_eq!(decoded.header.profile_id, PROFILE_ID);
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn framer_fragments_and_reassembles() {
        let message = [0xaa; 10];
        let mut framer = Framer::<32>::new();
        framer
            .start(5, MessageType::Response, PROFILE_ID, false, &message)
            .unwrap();

        let mut out = [0u8; 16];
        let first = framer.next(8, &mut out).unwrap().unwrap();
        assert_eq!(first, 8);
        assert_eq!(out[0], (5 << 4) | (1 << 2) | (1 << 1));
        assert_eq!(out[1], 2, "start packet reports two packets");
        assert_eq!(&out[4..8], &message[..4]);

        let first_packet = out[..first].to_vec();
        let second = framer.next(8, &mut out).unwrap().unwrap();
        assert_eq!(out[0], (5 << 4) | (3 << 2) | (1 << 1));
        assert_eq!(&out[1..second], &message[4..]);
        assert!(!framer.is_active());

        let mut reassembler = Reassembler::<32>::new();
        let frame = Frame::decode(&first_packet).unwrap();
        assert!(!reassembler.push(&frame).unwrap());
        let frame = Frame::decode(&out[..second]).unwrap();
        assert!(reassembler.push(&frame).unwrap());
        assert_eq!(reassembler.payload(), message);
        assert_eq!(reassembler.transaction(), 5);
    }

    #[test]
    fn reassembler_rejects_a_fragment_without_start() {
        let payload = [1, 2, 3];
        let frame = Frame {
            header: Header::new(1, PacketType::Continue, MessageType::Command),
            payload: &payload,
        };
        let mut reassembler = Reassembler::<16>::new();
        assert_eq!(
            reassembler.push(&frame),
            Err(AvctpError::UnexpectedFragment)
        );
    }

    #[test]
    fn reassembler_rejects_a_transaction_mismatch() {
        let mut reassembler = Reassembler::<16>::new();
        let start = Frame {
            header: Header::new(1, PacketType::Start, MessageType::Command).with_fragments(2),
            payload: &[1],
        };
        assert!(!reassembler.push(&start).unwrap());
        let end = Frame {
            header: Header::new(2, PacketType::End, MessageType::Command),
            payload: &[2],
        };
        assert_eq!(reassembler.push(&end), Err(AvctpError::TransactionMismatch));
        assert!(!reassembler.is_active());
    }

    #[test]
    fn reassembler_rejects_overflow() {
        let mut reassembler = Reassembler::<4>::new();
        let start = Frame {
            header: Header::new(1, PacketType::Start, MessageType::Command).with_fragments(2),
            payload: &[1, 2, 3],
        };
        assert!(!reassembler.push(&start).unwrap());
        let end = Frame {
            header: Header::new(1, PacketType::End, MessageType::Command),
            payload: &[4, 5],
        };
        assert_eq!(reassembler.push(&end), Err(AvctpError::MessageTooLarge));
    }

    #[test]
    fn invalid_transaction_label_is_rejected() {
        let frame = Frame {
            header: Header::new(16, PacketType::Single, MessageType::Command),
            payload: &[],
        };
        let mut encoded = [0u8; 8];
        assert_eq!(
            frame.encode(&mut encoded),
            Err(AvctpError::InvalidTransaction)
        );
    }

    #[test]
    fn single_packet_header_packs_the_direction_bits() {
        let frame = Frame {
            header: Header::new(0x0a, PacketType::Single, MessageType::Response)
                .with_profile_id(PROFILE_ID),
            payload: &[0xaa],
        };
        let mut encoded = [0u8; 8];
        let len = frame.encode(&mut encoded).unwrap();
        assert_eq!(encoded[0], 0xa2);
        assert_eq!(&encoded[1..3], &[0x11, 0x0e]);
        assert_eq!(encoded[3], 0xaa);
        assert_eq!(len, 4);
    }
}
