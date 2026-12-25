//! HCI H4 packet framing for integration tests that drive a real controller
//! transport (for example, Bumble over a Unix socket or a PTY).
//!
//! The core stack is sans-IO and exchanges typed commands, typed events, and
//! ACL fragments. This module is the small adapter between those values and the
//! four H4 packet types on the wire. It deliberately contains no socket code so
//! that the framing can be unit-tested, and so the same helpers can be reused by
//! a blocking adapter or the future embassy transport.
#![allow(dead_code)]

use std::io::{self, Read, Write};

use bt_classic_core::{Command, PacketStatusFlag, ScoHeader, ScoPacket};
use bt_core::{AclHeader, BroadcastFlag, ConnHandle, PbFlag};

/// HCI Command packet indicator.
pub const HCI_COMMAND_PACKET: u8 = 0x01;
/// HCI ACL Data packet indicator.
pub const HCI_ACL_DATA_PACKET: u8 = 0x02;
/// HCI Synchronous Data packet indicator.
pub const HCI_SYNC_DATA_PACKET: u8 = 0x03;
/// HCI Event packet indicator.
pub const HCI_EVENT_PACKET: u8 = 0x04;

/// A decoded H4 packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum H4Packet {
    /// A host-to-controller command.
    Command {
        /// HCI opcode.
        opcode: u16,
        /// Command parameters.
        params: Vec<u8>,
    },
    /// An ACL data fragment in either direction.
    Acl {
        /// Connection handle.
        handle: ConnHandle,
        /// Packet-boundary flag.
        pb: PbFlag,
        /// ACL payload.
        data: Vec<u8>,
    },
    /// A controller-to-host event.
    Event {
        /// HCI event code.
        code: u8,
        /// Event parameters.
        params: Vec<u8>,
    },
    /// A synchronous data packet in either direction.
    ///
    /// Both directions share the three-octet HCI Synchronous Data header and
    /// its `Packet_Status_Flag` (Core spec, Vol 4, Part E, section 5.4.3).
    Sco {
        /// Synchronous packet header.
        header: ScoHeader,
        /// Synchronous payload.
        data: Vec<u8>,
    },
}

/// Encodes a typed command as a complete H4 packet.
pub fn encode_command(command: &Command) -> Vec<u8> {
    let mut packet = vec![0u8; 1 + command.encoded_len()];
    packet[0] = HCI_COMMAND_PACKET;
    command
        .encode(&mut packet[1..])
        .expect("command buffer is sized from encoded_len");
    packet
}

/// Encodes one ACL fragment as a complete H4 packet.
pub fn encode_acl(handle: ConnHandle, pb: PbFlag, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len()).expect("ACL fragment fits in u16");
    let header = AclHeader::new(handle, pb, BroadcastFlag::PointToPoint);

    let mut packet = vec![0u8; 1 + AclHeader::LEN + data.len()];
    packet[0] = HCI_ACL_DATA_PACKET;
    header
        .write(&mut packet[1..1 + AclHeader::LEN], len)
        .expect("header buffer has room");
    packet[1 + AclHeader::LEN..].copy_from_slice(data);
    packet
}

/// Encodes one host-to-controller synchronous packet as a complete H4 packet.
///
/// The host sets `Packet_Status_Flag` to `0b00`.
pub fn encode_sco(handle: ConnHandle, data: &[u8]) -> Vec<u8> {
    encode_sco_packet(
        ScoHeader::new(handle, PacketStatusFlag::CorrectlyReceived),
        data,
    )
}

/// Encodes one controller-to-host synchronous packet, carrying the received
/// `Packet_Status_Flag` in the header rather than in the payload.
pub fn encode_sco_event(handle: ConnHandle, packet_status: u8, data: &[u8]) -> Vec<u8> {
    encode_sco_packet(
        ScoHeader::new(handle, PacketStatusFlag::from_bits(packet_status)),
        data,
    )
}

fn encode_sco_packet(header: ScoHeader, data: &[u8]) -> Vec<u8> {
    let len = u8::try_from(data.len()).expect("synchronous packet fits in u8");
    let mut packet = vec![0u8; 1 + ScoHeader::LEN + data.len()];
    packet[0] = HCI_SYNC_DATA_PACKET;
    header
        .write(&mut packet[1..1 + ScoHeader::LEN], len)
        .expect("header buffer has room");
    packet[1 + ScoHeader::LEN..].copy_from_slice(data);
    packet
}

/// Writes H4 packets to a transport, one `write_all` per packet.
pub struct H4Writer<W: Write> {
    output: W,
}

impl<W: Write> H4Writer<W> {
    /// Creates a writer around `output`.
    pub const fn new(output: W) -> Self {
        Self { output }
    }

    /// Sends one command.
    pub fn write_command(&mut self, command: &Command) -> io::Result<()> {
        self.output.write_all(&encode_command(command))
    }

    /// Sends one ACL fragment.
    pub fn write_acl(&mut self, handle: ConnHandle, pb: PbFlag, data: &[u8]) -> io::Result<()> {
        self.output.write_all(&encode_acl(handle, pb, data))
    }

    /// Sends one host-to-controller synchronous packet.
    pub fn write_sco(&mut self, handle: ConnHandle, data: &[u8]) -> io::Result<()> {
        self.output.write_all(&encode_sco(handle, data))
    }

    /// Flushes the underlying transport.
    pub fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }

    /// Returns the underlying transport.
    pub fn into_inner(self) -> W {
        self.output
    }
}

/// A buffered H4 reader.
///
/// Partial reads and read timeouts are preserved in the internal buffer, so a
/// caller may retry after [`io::ErrorKind::WouldBlock`] or
/// [`io::ErrorKind::TimedOut`] without losing bytes.
pub struct H4Reader<R: Read> {
    input: R,
    buffer: Vec<u8>,
}

impl<R: Read> H4Reader<R> {
    /// Creates a reader around `input`.
    pub const fn new(input: R) -> Self {
        Self {
            input,
            buffer: Vec::new(),
        }
    }

    /// Returns the number of buffered bytes that do not yet form a packet.
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Reads and decodes one packet.
    ///
    /// Returns the underlying I/O error unchanged when the read times out or
    /// would block; any bytes already consumed stay buffered.
    pub fn next_packet(&mut self) -> io::Result<H4Packet> {
        loop {
            if let Some((packet, consumed)) = parse(&self.buffer)? {
                self.buffer.drain(..consumed);
                return Ok(packet);
            }

            let mut chunk = [0u8; 512];
            let read = self.input.read(&mut chunk)?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "HCI transport closed with an incomplete packet",
                ));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

fn parse(buffer: &[u8]) -> io::Result<Option<(H4Packet, usize)>> {
    let Some(&packet_type) = buffer.first() else {
        return Ok(None);
    };

    match packet_type {
        HCI_COMMAND_PACKET => {
            if buffer.len() < 4 {
                return Ok(None);
            }
            let opcode = u16::from_le_bytes([buffer[1], buffer[2]]);
            let len = usize::from(buffer[3]);
            let total = 4 + len;
            if buffer.len() < total {
                return Ok(None);
            }
            Ok(Some((
                H4Packet::Command {
                    opcode,
                    params: buffer[4..total].to_vec(),
                },
                total,
            )))
        }
        HCI_ACL_DATA_PACKET => {
            if buffer.len() < 5 {
                return Ok(None);
            }
            let raw = u16::from_le_bytes([buffer[1], buffer[2]]);
            let len = usize::from(u16::from_le_bytes([buffer[3], buffer[4]]));
            let total = 5 + len;
            if buffer.len() < total {
                return Ok(None);
            }
            let header = AclHeader::from_raw(raw);
            Ok(Some((
                H4Packet::Acl {
                    handle: header.handle,
                    pb: header.pb,
                    data: buffer[5..total].to_vec(),
                },
                total,
            )))
        }
        HCI_EVENT_PACKET => {
            if buffer.len() < 3 {
                return Ok(None);
            }
            let len = usize::from(buffer[2]);
            let total = 3 + len;
            if buffer.len() < total {
                return Ok(None);
            }
            Ok(Some((
                H4Packet::Event {
                    code: buffer[1],
                    params: buffer[3..total].to_vec(),
                },
                total,
            )))
        }
        HCI_SYNC_DATA_PACKET => {
            if buffer.len() < 1 + ScoHeader::LEN {
                return Ok(None);
            }
            let len = usize::from(buffer[3]);
            let total = 1 + ScoHeader::LEN + len;
            if buffer.len() < total {
                return Ok(None);
            }
            let packet = ScoPacket::parse(&buffer[1..total]).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "malformed synchronous packet")
            })?;
            Ok(Some((
                H4Packet::Sco {
                    header: packet.header,
                    data: packet.data.to_vec(),
                },
                total,
            )))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown HCI packet type 0x{other:02x}"),
        )),
    }
}

/// A reader that returns at most one byte per `read` call.
struct OneByteReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl Read for OneByteReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.position >= self.data.len() || out.is_empty() {
            return Ok(0);
        }
        out[0] = self.data[self.position];
        self.position += 1;
        Ok(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_core::hci::codes::op;

    #[test]
    fn command_framing_round_trips() {
        let command = Command::ReadBdAddr;
        let packet = encode_command(&command);
        assert_eq!(packet[0], HCI_COMMAND_PACKET);
        assert_eq!(u16::from_le_bytes([packet[1], packet[2]]), op::READ_BD_ADDR);
        assert_eq!(packet[3], 0);

        let mut reader = H4Reader::new(io::Cursor::new(packet));
        assert_eq!(
            reader.next_packet().unwrap(),
            H4Packet::Command {
                opcode: op::READ_BD_ADDR,
                params: Vec::new(),
            }
        );
    }

    #[test]
    fn acl_framing_round_trips() {
        let handle = ConnHandle::new(0x0123).unwrap();
        let packet = encode_acl(handle, PbFlag::Complete, &[1, 2, 3, 4]);
        assert_eq!(packet[0], HCI_ACL_DATA_PACKET);
        assert_eq!(u16::from_le_bytes([packet[3], packet[4]]), 4);

        let mut reader = H4Reader::new(io::Cursor::new(packet));
        // HCI has no valid distinct packet-boundary value for an unfragmented
        // PDU; `Complete` is written as the first-non-flushable value on the
        // wire.
        assert_eq!(
            reader.next_packet().unwrap(),
            H4Packet::Acl {
                handle,
                pb: PbFlag::FirstNonFlushable,
                data: vec![1, 2, 3, 4],
            }
        );
    }

    #[test]
    fn reader_reassembles_packets_across_partial_reads() {
        let handle = ConnHandle::new(1).unwrap();
        let mut bytes = encode_acl(handle, PbFlag::Complete, &[0xaa; 32]);
        bytes.extend_from_slice(&[HCI_EVENT_PACKET, 0x0e, 0x04, 0x01, 0x00, 0x0c, 0x03]);

        let mut reader = H4Reader::new(OneByteReader {
            data: &bytes,
            position: 0,
        });

        assert_eq!(
            reader.next_packet().unwrap(),
            H4Packet::Acl {
                handle,
                pb: PbFlag::FirstNonFlushable,
                data: vec![0xaa; 32],
            }
        );
        assert_eq!(
            reader.next_packet().unwrap(),
            H4Packet::Event {
                code: 0x0e,
                params: vec![0x01, 0x00, 0x0c, 0x03],
            }
        );
        assert_eq!(reader.buffered_len(), 0);
    }

    #[test]
    fn sco_framing_round_trips() {
        let handle = ConnHandle::new(0x0042).unwrap();
        // The status lives in the header, so the declared length is the payload
        // length and the payload is not shifted.
        let packet = encode_sco_event(handle, 0x01, &[0xaa, 0xbb]);
        assert_eq!(packet[0], HCI_SYNC_DATA_PACKET);
        assert_eq!(packet[3], 2);
        assert_eq!(&packet[4..], &[0xaa, 0xbb]);

        let mut reader = H4Reader::new(io::Cursor::new(packet));
        assert_eq!(
            reader.next_packet().unwrap(),
            H4Packet::Sco {
                header: ScoHeader::new(handle, PacketStatusFlag::PossiblyInvalid),
                data: vec![0xaa, 0xbb],
            }
        );

        let packet = encode_sco(handle, &[0xcc, 0xdd]);
        let mut reader = H4Reader::new(io::Cursor::new(packet));
        assert_eq!(
            reader.next_packet().unwrap(),
            H4Packet::Sco {
                header: ScoHeader::new(handle, PacketStatusFlag::CorrectlyReceived),
                data: vec![0xcc, 0xdd],
            }
        );
    }

    #[test]
    fn sco_packet_status_is_not_a_payload_octet() {
        let handle = ConnHandle::new(0x0042).unwrap();
        let packet = encode_sco_event(handle, 0x00, &[1, 2, 3]);
        // Handle octets followed by the one-octet payload length.
        assert_eq!(&packet[1..4], &[0x42, 0x00, 3]);
        assert_eq!(&packet[4..], &[1, 2, 3]);
    }

    #[test]
    fn sco_reserved_header_bits_are_ignored() {
        let bytes = [HCI_SYNC_DATA_PACKET, 0x42, 0x40, 0x00];
        let mut reader = H4Reader::new(io::Cursor::new(bytes));
        assert_eq!(
            reader.next_packet().unwrap(),
            H4Packet::Sco {
                header: ScoHeader::new(
                    ConnHandle::new(0x0042).unwrap(),
                    PacketStatusFlag::CorrectlyReceived,
                ),
                data: vec![],
            }
        );
    }

    #[test]
    fn unknown_packet_type_is_rejected() {
        let mut reader = H4Reader::new(io::Cursor::new(vec![0x7f, 0x00]));
        assert_eq!(
            reader.next_packet().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
