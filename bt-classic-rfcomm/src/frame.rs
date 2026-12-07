//! TS 07.10 frame coding and RFCOMM frame-check-sequence handling.
//!
//! RFCOMM frames are carried in L2CAP SDUs on PSM `0x0003`. One SDU may hold
//! several frames; [`parse`] decodes one frame and reports how many octets it
//! consumed.
//!
//! The frame check sequence is the ones' complement of the TS 07.10 CRC-8
//! (reflected polynomial `0x07`, initial value `0xFF`). RFCOMM deliberately
//! computes it over different octets depending on the frame type:
//!
//! - UIH frames cover only the address and control octets.
//! - SABM, UA, DM, and DISC frames cover the address, control, and first
//!   length octet.
//!
//! This matches the behaviour required by the RFCOMM specification and used
//! by BlueZ, BTstack, and Zephyr.

use core::num::NonZeroU8;

use bt_classic_core::wire::{Reader, Writer};

use crate::error::FrameError;

/// The L2CAP PSM used by RFCOMM.
pub const PSM: u16 = 0x0003;
const _: () = assert!(PSM == bt_classic_core::Psm::RFCOMM.get());

/// The DLCI of the multiplexer control channel.
pub const CONTROL_DLCI: u8 = 0;
/// The first data DLCI.
pub const MIN_DATA_DLCI: u8 = 2;
/// The last data DLCI.
pub const MAX_DATA_DLCI: u8 = 61;
/// The first RFCOMM server channel.
pub const MIN_SERVER_CHANNEL: u8 = 1;
/// The last RFCOMM server channel.
pub const MAX_SERVER_CHANNEL: u8 = 30;

/// A validated RFCOMM server channel.
///
/// RFCOMM server channels are numbered `1..=30`. The newtype makes an invalid
/// channel unrepresentable at the API boundary, so configuration, routing, and
/// SDP records all agree on the same value range.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, derive_more::Display)]
#[display("{_0}")]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ServerChannel(NonZeroU8);

impl ServerChannel {
    /// Creates a server channel from a raw value, returning `None` when it is
    /// outside `1..=30`.
    #[must_use]
    pub const fn new(raw: u8) -> Option<Self> {
        if is_server_channel(raw) {
            match NonZeroU8::new(raw) {
                Some(value) => Some(Self(value)),
                None => None,
            }
        } else {
            None
        }
    }

    /// Returns the raw server-channel number.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0.get()
    }
}

impl TryFrom<u8> for ServerChannel {
    type Error = FrameError;

    fn try_from(raw: u8) -> Result<Self, Self::Error> {
        Self::new(raw).ok_or(FrameError::InvalidParameter)
    }
}

impl From<ServerChannel> for u8 {
    fn from(channel: ServerChannel) -> Self {
        channel.get()
    }
}

/// Set Parameter/Frame bit in the control octet.
pub const PF: u8 = 0x10;

/// Set Asynchronous Balanced Mode (SABM) control value.
pub const SABM: u8 = 0x2f;
/// Disconnect (DISC) control value.
pub const DISC: u8 = 0x43;
/// Unnumbered Acknowledgement (UA) control value.
pub const UA: u8 = 0x63;
/// Disconnected Mode (DM) control value.
pub const DM: u8 = 0x0f;
/// Unnumbered Information with Header check (UIH) control value.
pub const UIH: u8 = 0xef;

/// The largest information field representable by the two-octet length field.
pub const MAX_INFORMATION_LEN: usize = 0x7fff;

/// A decoded RFCOMM frame type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum FrameType {
    /// Set Asynchronous Balanced Mode.
    #[display("SABM")]
    Sabm,
    /// Disconnect.
    #[display("DISC")]
    Disc,
    /// Unnumbered Acknowledgement.
    #[display("UA")]
    Ua,
    /// Disconnected Mode.
    #[display("DM")]
    Dm,
    /// Unnumbered Information with Header check.
    #[display("UIH")]
    Uih,
    /// A control value this implementation does not recognise.
    #[display("unknown({_0:#04x})")]
    Unknown(u8),
}

impl FrameType {
    /// Classifies a raw control octet, ignoring the P/F bit.
    #[must_use]
    pub const fn from_control(control: u8) -> Self {
        match control & !PF {
            SABM => Self::Sabm,
            DISC => Self::Disc,
            UA => Self::Ua,
            DM => Self::Dm,
            UIH => Self::Uih,
            other => Self::Unknown(other),
        }
    }

    /// Returns the control value without the P/F bit.
    #[must_use]
    pub const fn control(self) -> u8 {
        match self {
            Self::Sabm => SABM,
            Self::Disc => DISC,
            Self::Ua => UA,
            Self::Dm => DM,
            Self::Uih => UIH,
            Self::Unknown(other) => other,
        }
    }

    /// Returns whether the type is UIH.
    #[must_use]
    pub const fn is_uih(self) -> bool {
        matches!(self, Self::Uih)
    }
}

/// Builds an RFCOMM address octet.
///
/// `command` is the C/R bit: commands sent by the multiplexer initiator and
/// responses sent by the responder set it to `true`.
#[must_use]
pub const fn address(dlci: u8, command: bool) -> u8 {
    ((dlci & 0x3f) << 2) | ((command as u8) << 1) | 0x01
}

/// Extracts the DLCI from an address octet.
#[must_use]
pub const fn dlci(address: u8) -> u8 {
    (address >> 2) & 0x3f
}

/// Extracts the C/R bit from an address octet.
#[must_use]
pub const fn is_command(address: u8) -> bool {
    address & 0x02 != 0
}

/// Builds a control octet with the P/F bit set or cleared.
#[must_use]
pub const fn control(frame_type: FrameType, pf: bool) -> u8 {
    (frame_type.control() & !PF) | if pf { PF } else { 0 }
}

/// Returns whether the DLCI is a valid data DLCI.
#[must_use]
pub const fn is_data_dlci(dlci: u8) -> bool {
    dlci >= MIN_DATA_DLCI && dlci <= MAX_DATA_DLCI
}

/// Returns whether the value is a valid RFCOMM server channel.
#[must_use]
pub const fn is_server_channel(channel: u8) -> bool {
    channel >= MIN_SERVER_CHANNEL && channel <= MAX_SERVER_CHANNEL
}

/// Returns the DLCI for `server_channel`.
///
/// The direction bit is `1` when the local multiplexer is the RFCOMM responder
/// and `0` when it is the initiator, as described by TS 07.10 and implemented
/// by BlueZ and Zephyr.
#[must_use]
pub const fn dlci_for(server_channel: u8, initiator: bool) -> u8 {
    (server_channel << 1) | if initiator { 0 } else { 1 }
}

/// Returns the server channel encoded in `dlci`.
#[must_use]
pub const fn server_channel(dlci: u8) -> u8 {
    dlci >> 1
}

/// Computes the RFCOMM frame check sequence over `data`.
///
/// The result is the ones' complement of the CRC-8 remainder. Callers must
/// pass exactly the octets covered by the frame type.
#[must_use]
pub fn fcs(data: &[u8]) -> u8 {
    0xff - crc8(data)
}

fn crc8(data: &[u8]) -> u8 {
    let mut crc = 0xff;
    for &byte in data {
        crc ^= byte;
        for _ in 0..8 {
            if crc & 0x01 != 0 {
                crc = (crc >> 1) ^ 0xe0;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// Computes the frame check sequence for a frame header.
fn header_fcs(address: u8, control: u8, first_length: u8, frame_type: FrameType) -> u8 {
    if frame_type.is_uih() {
        fcs(&[address, control])
    } else {
        fcs(&[address, control, first_length])
    }
}

/// A decoded RFCOMM frame borrowing the input buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The DLCI encoded in the address octet.
    pub dlci: u8,
    /// The C/R bit from the address octet.
    pub command: bool,
    /// The raw control octet, including the P/F bit.
    pub control: u8,
    /// The decoded frame type.
    pub frame_type: FrameType,
    /// Whether the P/F bit is set.
    pub pf: bool,
    /// The credit octet, present only on UIH frames with P/F set.
    pub credit: Option<u8>,
    /// The information field.
    pub info: &'a [u8],
}

/// Parses one RFCOMM frame from `data`.
///
/// Returns the decoded frame and the number of octets it consumed. A partial
/// trailing frame reports [`FrameError::Incomplete`].
pub fn parse(data: &[u8]) -> Result<(Frame<'_>, usize), FrameError> {
    let mut reader = Reader::new(data);
    if reader.remaining() < 3 {
        return Err(FrameError::Incomplete);
    }

    let raw_address = reader.u8().map_err(|_| FrameError::Incomplete)?;
    if raw_address & 0x01 == 0 {
        return Err(FrameError::InvalidAddress);
    }
    let frame_dlci = dlci(raw_address);
    if frame_dlci != CONTROL_DLCI && !is_data_dlci(frame_dlci) {
        return Err(FrameError::InvalidAddress);
    }

    let raw_control = reader.u8().map_err(|_| FrameError::Incomplete)?;
    let frame_type = FrameType::from_control(raw_control);
    let pf = raw_control & PF != 0;

    // The first length octet also feeds the header FCS of non-UIH frames.
    let first_length = reader.peek(1).map_err(|_| FrameError::Incomplete)?[0];
    let (information_len, length_len) = decode_length(&mut reader)?;
    let credit_len = usize::from(frame_type.is_uih() && pf);
    let header_len = 2 + length_len + credit_len;
    let total = header_len
        .checked_add(information_len)
        .and_then(|value| value.checked_add(1))
        .ok_or(FrameError::InvalidLength)?;

    let credit = if credit_len == 1 {
        Some(reader.u8().map_err(|_| FrameError::Incomplete)?)
    } else {
        None
    };
    let info = reader
        .take(information_len)
        .map_err(|_| FrameError::Incomplete)?;
    let received = reader.u8().map_err(|_| FrameError::Incomplete)?;
    let expected = header_fcs(raw_address, raw_control, first_length, frame_type);
    if expected != received {
        return Err(FrameError::BadFcs);
    }

    Ok((
        Frame {
            dlci: frame_dlci,
            command: is_command(raw_address),
            control: raw_control,
            frame_type,
            pf,
            credit,
            info,
        },
        total,
    ))
}

/// Returns the total length of the frame at the start of `data`.
///
/// The header is inspected without validating the FCS, which lets a caller
/// decide whether a complete frame is available before parsing it.
pub fn frame_len(data: &[u8]) -> Result<usize, FrameError> {
    let mut reader = Reader::new(data);
    if reader.remaining() < 3 {
        return Err(FrameError::Incomplete);
    }
    let raw_address = reader.u8().map_err(|_| FrameError::Incomplete)?;
    if raw_address & 0x01 == 0 {
        return Err(FrameError::InvalidAddress);
    }
    let raw_control = reader.u8().map_err(|_| FrameError::Incomplete)?;
    let (information_len, length_len) = decode_length(&mut reader)?;
    let frame_type = FrameType::from_control(raw_control);
    let credit_len = usize::from(frame_type.is_uih() && raw_control & PF != 0);
    let total = 2 + length_len + credit_len + information_len + 1;
    if total > MAX_INFORMATION_LEN + 6 {
        return Err(FrameError::InvalidLength);
    }
    Ok(total)
}

fn decode_length(reader: &mut Reader<'_>) -> Result<(usize, usize), FrameError> {
    let first = reader.u8().map_err(|_| FrameError::Incomplete)?;
    if first & 0x01 != 0 {
        return Ok(((first >> 1) as usize, 1));
    }
    let second = reader.u8().map_err(|_| FrameError::Incomplete)?;
    let len = ((first >> 1) as usize) | ((second as usize) << 7);
    Ok((len, 2))
}

/// Encodes one RFCOMM frame into `out`.
///
/// `credit` must only be supplied for UIH frames with the P/F bit set. The
/// function returns the number of octets written.
pub fn encode(
    out: &mut [u8],
    frame_dlci: u8,
    command: bool,
    raw_control: u8,
    credit: Option<u8>,
    info: &[u8],
) -> Result<usize, FrameError> {
    if frame_dlci != CONTROL_DLCI && !is_data_dlci(frame_dlci) {
        return Err(FrameError::InvalidAddress);
    }
    if info.len() > MAX_INFORMATION_LEN {
        return Err(FrameError::InvalidLength);
    }
    let frame_type = FrameType::from_control(raw_control);
    if credit.is_some() && !frame_type.is_uih() {
        return Err(FrameError::InvalidParameter);
    }

    let (length_len, length_bytes) = if info.len() < 128 {
        (1, [((info.len() as u8) << 1) | 0x01, 0])
    } else {
        (
            2,
            [((info.len() as u8) & 0x7f) << 1, (info.len() >> 7) as u8],
        )
    };
    let credit_len = usize::from(credit.is_some());
    let header_len = 2 + length_len + credit_len;
    let total = header_len
        .checked_add(info.len())
        .and_then(|value| value.checked_add(1))
        .ok_or(FrameError::InvalidLength)?;
    if out.len() < total {
        return Err(FrameError::BufferTooSmall);
    }

    let address_octet = address(frame_dlci, command);
    let check = header_fcs(address_octet, raw_control, length_bytes[0], frame_type);

    let mut writer = Writer::new(out);
    writer
        .u8(address_octet)
        .map_err(|_| FrameError::BufferTooSmall)?;
    writer
        .u8(raw_control)
        .map_err(|_| FrameError::BufferTooSmall)?;
    writer
        .bytes(&length_bytes[..length_len])
        .map_err(|_| FrameError::BufferTooSmall)?;
    if let Some(value) = credit {
        writer.u8(value).map_err(|_| FrameError::BufferTooSmall)?;
    }
    writer.bytes(info).map_err(|_| FrameError::BufferTooSmall)?;
    writer.u8(check).map_err(|_| FrameError::BufferTooSmall)?;
    Ok(writer.written())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(frame_dlci: u8, command: bool, raw_control: u8, info: &[u8]) -> [u8; 32] {
        let mut buffer = [0u8; 32];
        let len = encode(&mut buffer, frame_dlci, command, raw_control, None, info).unwrap();
        let mut out = [0u8; 32];
        out[..len].copy_from_slice(&buffer[..len]);
        out
    }

    #[test]
    fn sabm_zero_matches_the_independent_vector() {
        let frame = encoded(0, true, control(FrameType::Sabm, true), &[]);
        assert_eq!(&frame[..4], &[0x03, 0x3f, 0x01, 0x1c]);
        let (parsed, consumed) = parse(&frame[..4]).unwrap();
        assert_eq!(consumed, 4);
        assert_eq!(parsed.dlci, 0);
        assert_eq!(parsed.frame_type, FrameType::Sabm);
        assert!(parsed.pf);
        assert!(parsed.command);
    }

    #[test]
    fn ua_zero_matches_the_independent_vector() {
        let frame = encoded(0, false, control(FrameType::Ua, true), &[]);
        assert_eq!(&frame[..4], &[0x01, 0x73, 0x01, 0xb6]);
        let (parsed, _) = parse(&frame[..4]).unwrap();
        assert_eq!(parsed.frame_type, FrameType::Ua);
        assert!(!parsed.command);
    }

    #[test]
    fn disc_zero_matches_the_independent_vector() {
        let frame = encoded(0, true, control(FrameType::Disc, true), &[]);
        assert_eq!(&frame[..4], &[0x03, 0x53, 0x01, 0xfd]);
    }

    #[test]
    fn uih_data_matches_the_independent_vector() {
        let frame = encoded(2, true, control(FrameType::Uih, false), b"hello");
        assert_eq!(
            &frame[..9],
            &[0x0b, 0xef, 0x0b, b'h', b'e', b'l', b'l', b'o', 0x9a]
        );
        let (parsed, consumed) = parse(&frame[..9]).unwrap();
        assert_eq!(consumed, 9);
        assert_eq!(parsed.info, b"hello");
        assert_eq!(parsed.credit, None);
    }

    #[test]
    fn credit_only_frame_matches_the_independent_vector() {
        let mut buffer = [0u8; 16];
        let len = encode(
            &mut buffer,
            2,
            true,
            control(FrameType::Uih, true),
            Some(7),
            &[],
        )
        .unwrap();
        assert_eq!(&buffer[..5], &[0x0b, 0xff, 0x01, 0x07, 0x86]);
        let (parsed, consumed) = parse(&buffer[..len]).unwrap();
        assert_eq!(consumed, 5);
        assert_eq!(parsed.credit, Some(7));
        assert!(parsed.info.is_empty());
    }

    #[test]
    fn extended_length_round_trips() {
        let info = [0x55u8; 200];
        let mut buffer = [0u8; 256];
        let len = encode(
            &mut buffer,
            2,
            true,
            control(FrameType::Uih, false),
            None,
            &info,
        )
        .unwrap();
        assert_eq!(buffer[2], (200u8 & 0x7f) << 1);
        assert_eq!(buffer[3], 1);
        let (parsed, consumed) = parse(&buffer[..len]).unwrap();
        assert_eq!(consumed, len);
        assert_eq!(parsed.info, &info[..]);
    }

    #[test]
    fn malformed_input_never_panics() {
        for len in 0..8 {
            let data = [0xffu8; 8];
            let _ = parse(&data[..len]);
            let _ = frame_len(&data[..len]);
        }
        // A length that claims more than the input contains.
        assert_eq!(
            parse(&[0x03, 0xef, 0x7f]).unwrap_err(),
            FrameError::Incomplete
        );
        // A reserved data DLCI.
        assert_eq!(
            parse(&[0x05, 0x3f, 0x01, 0x00]).unwrap_err(),
            FrameError::InvalidAddress
        );
        // Bad FCS.
        assert_eq!(
            parse(&[0x03, 0x3f, 0x01, 0x00]).unwrap_err(),
            FrameError::BadFcs
        );
    }

    #[test]
    fn dlci_direction_bits_follow_the_initiator() {
        assert_eq!(dlci_for(1, true), 2);
        assert_eq!(dlci_for(1, false), 3);
        assert_eq!(server_channel(dlci_for(30, false)), 30);
    }
}
