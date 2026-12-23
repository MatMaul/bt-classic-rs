//! Packet translation between `bt-hci` and the sans-IO core.
//!
//! Ingress uses [`bt_hci::ControllerToHostPacket`]. Egress types
//! implement [`bt_hci::transport::PacketToController`] so the async and
//! blocking runners can hand them to any `bt-hci` transport.
//!
//! The conversion masks the 12-bit connection handle and preserves reserved
//! values for pass-through instead of calling `bt-hci`'s asserting
//! `AclPacket::handle`/`SyncPacket::handle` constructors. For synchronous
//! packets, whose raw header has no public accessor, the header is serialized
//! into a small scratch buffer to recover the handle and packet-status bits.

use bt_classic_core::{Command, PacketStatusFlag, ScoHeader};
use bt_core::{ConnHandle, Error as CoreError, Instant, PbFlag};
use bt_hci::data::{AclPacketBoundary, SyncPacket};
use bt_hci::transport::{PacketKind, PacketToController};
use bt_hci::{ControllerToHostPacket, WriteHci};
use embedded_io::Write as BlockingWrite;
use embedded_io_async::Write as AsyncWrite;

use crate::runner::HostAccess;

/// Recovers the raw handle and packet-status bits from a parsed synchronous
/// packet without calling the panicking `SyncPacket::handle` accessor.
fn sync_raw_handle(packet: &SyncPacket<'_>) -> u16 {
    let mut writer = HeaderWriter::new();
    // `HeaderWriter` is infallible and retains the leading header octets, so
    // this never actually fails.
    WriteHci::write_hci(packet, &mut writer).unwrap_or_else(|never| match never {});
    u16::from_le_bytes(writer.header)
}

/// Maps an ACL packet-boundary value to the core flag.
fn boundary(flag: AclPacketBoundary) -> PbFlag {
    match flag {
        AclPacketBoundary::FirstNonFlushable => PbFlag::FirstNonFlushable,
        AclPacketBoundary::Continuing => PbFlag::Continuing,
        AclPacketBoundary::FirstFlushable => PbFlag::FirstFlushable,
        AclPacketBoundary::Complete => PbFlag::Reserved,
    }
}

/// Decodes a raw 16-bit HCI handle field to the 12-bit connection handle.
///
/// Reserved handles `0xF00` through `0xFFF` are preserved for inspection and
/// pass-through, matching the core decoders; `bt-hci` asserts when those values
/// are converted, so read the raw header field here instead.
fn inbound_handle(raw: u16) -> ConnHandle {
    ConnHandle::from_bits(raw & 0x0fff)
}

/// Delivers one parsed controller packet to the host.
///
/// Events, ACL fragments, and synchronous packets are forwarded verbatim.
/// Isochronous packets are ignored because the BR/EDR core does not consume
/// them. Reserved connection handles are preserved for inspection rather than
/// rejected.
pub fn ingest_controller_packet<S: HostAccess>(
    host: &mut S,
    now: Instant,
    packet: ControllerToHostPacket<'_>,
) -> Result<(), CoreError> {
    match packet {
        ControllerToHostPacket::Event(event) => {
            host.handle_hci_event(now, event.kind.0, event.data)
        }
        ControllerToHostPacket::Acl(acl) => {
            let handle = inbound_handle(acl.header().handle);
            host.handle_acl_data(now, handle, boundary(acl.boundary_flag()), acl.data())
        }
        ControllerToHostPacket::Sync(sync) => {
            let header = ScoHeader::from_raw(sync_raw_handle(&sync))?;
            host.handle_sco_data(now, header, sync.data())
        }
        ControllerToHostPacket::Iso(_) => Ok(()),
    }
}

/// Encodes a command into `out` and returns the encoded bytes.
pub fn encode_command<'a>(command: &Command, out: &'a mut [u8]) -> Result<&'a [u8], CoreError> {
    let len = command.encode(out)?;
    Ok(&out[..len])
}

/// An already-encoded HCI command packet.
#[derive(Clone, Copy, Debug)]
pub struct RawCommand<'a> {
    /// Opcode, parameter length, and parameters.
    pub data: &'a [u8],
}

impl PacketToController for RawCommand<'_> {
    const KIND: PacketKind = PacketKind::Cmd;

    fn size(&self) -> usize {
        self.data.len()
    }

    fn write_hci<W: BlockingWrite>(&self, mut writer: W) -> Result<(), W::Error> {
        BlockingWrite::write_all(&mut writer, self.data)
    }

    async fn write_hci_async<W: AsyncWrite>(&self, mut writer: W) -> Result<(), W::Error> {
        AsyncWrite::write_all(&mut writer, self.data).await
    }
}

/// An outbound HCI ACL fragment.
///
/// The HCI length field is 16 bits. A payload longer than `u16::MAX` is
/// truncated to that length; the core never produces one because it sizes
/// fragments from `ACL_MTU`.
#[derive(Clone, Copy, Debug)]
pub struct RawAcl<'a> {
    /// Connection handle.
    pub handle: ConnHandle,
    /// Packet-boundary flag.
    pub pb: PbFlag,
    /// Payload bytes.
    pub data: &'a [u8],
}

impl PacketToController for RawAcl<'_> {
    const KIND: PacketKind = PacketKind::AclData;

    fn size(&self) -> usize {
        4 + self.data_len() as usize
    }

    fn write_hci<W: BlockingWrite>(&self, mut writer: W) -> Result<(), W::Error> {
        let raw = self.raw_header();
        BlockingWrite::write_all(&mut writer, &raw.to_le_bytes())?;
        BlockingWrite::write_all(&mut writer, &self.data_len().to_le_bytes())?;
        BlockingWrite::write_all(&mut writer, &self.data[..self.data_len() as usize])
    }

    async fn write_hci_async<W: AsyncWrite>(&self, mut writer: W) -> Result<(), W::Error> {
        let raw = self.raw_header();
        AsyncWrite::write_all(&mut writer, &raw.to_le_bytes()).await?;
        AsyncWrite::write_all(&mut writer, &self.data_len().to_le_bytes()).await?;
        AsyncWrite::write_all(&mut writer, &self.data[..self.data_len() as usize]).await
    }
}

impl RawAcl<'_> {
    fn raw_header(&self) -> u16 {
        // The core uses `Complete` as a host-side convenience for an
        // unfragmented PDU, and `Reserved` is the invalid `0b11` wire value.
        // Raw ACL packets are sent point-to-point, so both are written as
        // `FirstNonFlushable`, matching `bt_core::AclHeader::to_raw`.
        let pb = match self.pb {
            PbFlag::Complete | PbFlag::Reserved => PbFlag::FirstNonFlushable,
            other => other,
        };
        self.handle.raw() | ((pb.to_bits() as u16) << 12)
    }

    fn data_len(&self) -> u16 {
        self.data.len().min(u16::MAX as usize) as u16
    }
}

/// An outbound HCI synchronous packet.
///
/// The HCI synchronous length field is one octet. A payload longer than 255
/// octets is truncated; the core never produces one because synchronous
/// packets are bounded by `SCO_MTU`, which must fit the field.
#[derive(Clone, Copy, Debug)]
pub struct RawSync<'a> {
    /// SCO/eSCO connection handle.
    pub handle: ConnHandle,
    /// HCI packet-status value (`0` for correctly received data).
    pub packet_status: u8,
    /// Payload bytes.
    pub data: &'a [u8],
}

impl PacketToController for RawSync<'_> {
    const KIND: PacketKind = PacketKind::SyncData;

    fn size(&self) -> usize {
        3 + self.data_len() as usize
    }

    fn write_hci<W: BlockingWrite>(&self, mut writer: W) -> Result<(), W::Error> {
        let raw = self.raw_header();
        let len = self.data_len();
        BlockingWrite::write_all(&mut writer, &raw.to_le_bytes())?;
        BlockingWrite::write_all(&mut writer, &[len])?;
        BlockingWrite::write_all(&mut writer, &self.data[..len as usize])
    }

    async fn write_hci_async<W: AsyncWrite>(&self, mut writer: W) -> Result<(), W::Error> {
        let raw = self.raw_header();
        let len = self.data_len();
        AsyncWrite::write_all(&mut writer, &raw.to_le_bytes()).await?;
        AsyncWrite::write_all(&mut writer, &[len]).await?;
        AsyncWrite::write_all(&mut writer, &self.data[..len as usize]).await
    }
}

impl RawSync<'_> {
    fn raw_header(&self) -> u16 {
        ScoHeader::new(self.handle, PacketStatusFlag::from_bits(self.packet_status)).to_raw()
    }

    fn data_len(&self) -> u8 {
        self.data.len().min(u8::MAX as usize) as u8
    }
}

/// Captures the two header octets of a serialized packet and discards the
/// payload.
///
/// `bt-hci` 0.11 exposes no synchronous header accessor, so the only way to
/// recover the handle and packet-status bits is to serialize the packet. A
/// controller-to-host synchronous packet is mostly audio payload, so retaining
/// only the header avoids copying it on every received packet.
struct HeaderWriter {
    header: [u8; 2],
    pos: usize,
}

impl HeaderWriter {
    const fn new() -> Self {
        Self {
            header: [0; 2],
            pos: 0,
        }
    }
}

impl embedded_io::ErrorType for HeaderWriter {
    type Error = core::convert::Infallible;
}

impl BlockingWrite for HeaderWriter {
    fn write(&mut self, data: &[u8]) -> Result<usize, Self::Error> {
        let available = self.header.len() - self.pos;
        let len = data.len().min(available);
        self.header[self.pos..self.pos + len].copy_from_slice(&data[..len]);
        self.pos += len;
        // Report the payload as consumed: only the header is retained, and
        // reporting a short write would make `write_all` retry forever.
        Ok(data.len())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// A fixed-size, infallible writer used by tests to serialize whole packets.
#[cfg(test)]
struct FixedWriter<'a> {
    out: &'a mut [u8],
    pos: usize,
}

#[cfg(test)]
impl<'a> FixedWriter<'a> {
    const fn new(out: &'a mut [u8]) -> Self {
        Self { out, pos: 0 }
    }
}

#[cfg(test)]
impl embedded_io::ErrorType for FixedWriter<'_> {
    type Error = core::convert::Infallible;
}

#[cfg(test)]
impl BlockingWrite for FixedWriter<'_> {
    fn write(&mut self, data: &[u8]) -> Result<usize, Self::Error> {
        let available = self.out.len() - self.pos;
        let len = data.len().min(available);
        self.out[self.pos..self.pos + len].copy_from_slice(&data[..len]);
        self.pos += len;
        Ok(len)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_hci::FromHciBytes;
    use bt_hci::data::{AclPacket, SyncPacket};
    use bt_hci::event::EventPacket;

    #[derive(Default)]
    struct Recording {
        events: std::vec::Vec<(u8, std::vec::Vec<u8>)>,
        acl: std::vec::Vec<(u16, u8, std::vec::Vec<u8>)>,
        sco: std::vec::Vec<(u16, u8, std::vec::Vec<u8>)>,
    }

    impl HostAccess for Recording {
        const MAX_CONTROLLER_PACKET: usize = bt_classic_core::DefaultHost::MAX_CONTROLLER_PACKET;
        const MAX_COMMAND_LEN: usize = bt_classic_core::DefaultHost::MAX_COMMAND_LEN;
        const MAX_ACL_FRAGMENT: usize = bt_classic_core::DefaultHost::MAX_ACL_FRAGMENT;
        const MAX_SCO_PACKET: usize = bt_classic_core::DefaultHost::MAX_SCO_PACKET;

        fn init(&mut self, _now: Instant) {}

        fn handle_hci_event(
            &mut self,
            _now: Instant,
            code: u8,
            params: &[u8],
        ) -> Result<(), CoreError> {
            self.events.push((code, params.to_vec()));
            Ok(())
        }

        fn handle_acl_data(
            &mut self,
            _now: Instant,
            handle: ConnHandle,
            pb: PbFlag,
            data: &[u8],
        ) -> Result<(), CoreError> {
            self.acl.push((handle.raw(), pb.to_bits(), data.to_vec()));
            Ok(())
        }

        fn handle_sco_data(
            &mut self,
            _now: Instant,
            header: ScoHeader,
            data: &[u8],
        ) -> Result<(), CoreError> {
            self.sco.push((
                header.handle.raw(),
                header.packet_status.to_bits(),
                data.to_vec(),
            ));
            Ok(())
        }

        fn handle_timeout(&mut self, _now: Instant) {}

        fn next_deadline(&self) -> Option<Instant> {
            None
        }

        fn poll_command(&mut self) -> Option<Command> {
            None
        }

        fn poll_acl<'a>(&'a mut self, _out: &'a mut [u8]) -> Option<bt_classic_core::AclTx<'a>> {
            None
        }

        fn poll_sco<'a>(&'a mut self, _out: &'a mut [u8]) -> Option<bt_classic_core::ScoTx<'a>> {
            None
        }

        fn poll_event(&mut self) -> Option<bt_classic_core::Event<'_>> {
            None
        }

        fn poll_routed_event(&mut self) -> Option<bt_classic_core::RoutedEvent<'_>> {
            None
        }

        fn disconnect(
            &mut self,
            _handle: ConnHandle,
            _reason: bt_core::DisconnectReason,
        ) -> Result<(), CoreError> {
            Ok(())
        }

        fn accept_pairing(&mut self, _addr: bt_core::BdAddr) -> Result<(), CoreError> {
            Ok(())
        }

        fn reject_pairing(
            &mut self,
            _addr: bt_core::BdAddr,
            _reason: bt_core::IoCapabilityNegativeReplyReason,
        ) -> Result<(), CoreError> {
            Ok(())
        }
    }

    #[test]
    fn controller_packets_are_forwarded() {
        let mut host = Recording::default();
        let now = Instant::from_micros(7);

        let (event, _) = EventPacket::from_hci_bytes(&[0x03, 0x01, 0x09]).expect("event");
        ingest_controller_packet(&mut host, now, ControllerToHostPacket::Event(event))
            .expect("event ingestion");

        let (acl, _) =
            AclPacket::from_hci_bytes(&[0x23, 0x21, 0x02, 0x00, 0xaa, 0xbb]).expect("ACL packet");
        ingest_controller_packet(&mut host, now, ControllerToHostPacket::Acl(acl))
            .expect("ACL ingestion");

        // Raw handle 0x2042: ACL handle 0x042 and packet status 2.
        let (sync, _) =
            SyncPacket::from_hci_bytes(&[0x42, 0x20, 0x03, 9, 8, 7]).expect("sync packet");
        ingest_controller_packet(&mut host, now, ControllerToHostPacket::Sync(sync))
            .expect("sync ingestion");

        assert_eq!(host.events, std::vec![(0x03, std::vec![0x09])]);
        assert_eq!(
            host.acl,
            std::vec![(
                0x0123,
                PbFlag::FirstFlushable.to_bits(),
                std::vec![0xaa, 0xbb]
            )]
        );
        assert_eq!(host.sco, std::vec![(0x042, 2, std::vec![9, 8, 7])]);
    }

    #[test]
    fn reserved_sync_handle_is_preserved() {
        let mut host = Recording::default();
        // Raw handle 0x2f00 has the reserved 12-bit handle 0xf00.
        let (sync, _) = SyncPacket::from_hci_bytes(&[0x00, 0x2f, 0x01, 0x00]).expect("sync packet");
        let result = ingest_controller_packet(
            &mut host,
            Instant::from_micros(0),
            ControllerToHostPacket::Sync(sync),
        );
        assert_eq!(result, Ok(()));
        assert_eq!(host.sco, std::vec![(0x0f00, 2, std::vec![0x00])]);
    }

    #[test]
    fn acl_complete_is_encoded_as_non_flushable() {
        let packet = RawAcl {
            handle: ConnHandle::from_bits(0x0123),
            pb: PbFlag::Complete,
            data: &[1, 2, 3],
        };
        let mut out = [0u8; 32];
        let mut writer = FixedWriter::new(&mut out);
        packet
            .write_hci(&mut writer)
            .unwrap_or_else(|never| match never {});
        assert_eq!(out[0], 0x23);
        assert_eq!(out[1], 0x01);
        assert_eq!(out[2], 0x03);
        assert_eq!(out[3], 0x00);
        assert_eq!(&out[4..7], &[1, 2, 3]);
    }

    #[test]
    fn acl_reserved_pb_is_never_emitted_on_the_wire() {
        let packet = RawAcl {
            handle: ConnHandle::from_bits(0x0123),
            pb: PbFlag::Reserved,
            data: &[1, 2, 3],
        };
        let mut out = [0u8; 32];
        let mut writer = FixedWriter::new(&mut out);
        packet
            .write_hci(&mut writer)
            .unwrap_or_else(|never| match never {});
        // Packet-boundary flag `0b00` (non-flushable first fragment), not the
        // reserved `0b11` value (Vol 4 Part E §5.4.2).
        assert_eq!(out[0], 0x23);
        assert_eq!(out[1], 0x01);
    }

    #[test]
    fn sync_packet_header_round_trips() {
        let packet = RawSync {
            handle: ConnHandle::from_bits(0x0042),
            packet_status: 2,
            data: &[9, 8, 7],
        };
        let mut out = [0u8; 16];
        let mut writer = FixedWriter::new(&mut out);
        packet
            .write_hci(&mut writer)
            .unwrap_or_else(|never| match never {});
        assert_eq!(out[0], 0x42);
        assert_eq!(out[1], 0x20);
        assert_eq!(out[2], 3);
        assert_eq!(&out[3..6], &[9, 8, 7]);
    }

    #[test]
    fn reserved_acl_handle_is_preserved() {
        // HCI reserves handles 0xF00 through 0xFFF. `bt-hci` would assert in
        // `AclPacket::handle`, so decode the raw header field and preserve it.
        let bytes = [0x00, 0x2f, 0x01, 0x00, 0x00];
        let (packet, _) = AclPacket::from_hci_bytes(&bytes).expect("ACL packet should parse");
        let raw = packet.header().handle;
        assert_eq!(raw, 0x2f00);
        let handle = inbound_handle(raw);
        assert_eq!(handle.raw(), 0x0f00);
        assert!(handle.is_reserved());

        let mut host = Recording::default();
        let result = ingest_controller_packet(
            &mut host,
            Instant::from_micros(0),
            ControllerToHostPacket::Acl(packet),
        );
        assert_eq!(result, Ok(()));
        assert_eq!(host.acl, std::vec![(0x0f00, 2, std::vec![0x00])]);
    }

    #[test]
    fn event_packet_has_code_and_parameters() {
        let bytes = [0x03, 0x01, 0x00];
        let (packet, rest) =
            EventPacket::from_hci_bytes(&bytes).expect("event packet should parse");
        assert!(rest.is_empty());
        assert_eq!(packet.kind.0, 0x03);
        assert_eq!(packet.data, &[0x00]);
    }
}
