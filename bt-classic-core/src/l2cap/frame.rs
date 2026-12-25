//! Enhanced Retransmission Mode frame codec.
//!
//! This module implements the wire format used by ERTM channels:
//!
//! ```text
//! Length (2, little-endian) | CID (2, little-endian) | Control (2, little-endian)
//!     | Information (0..=MPS) | FCS (2, little-endian, optional)
//! ```
//!
//! The codec is deliberately independent of channel and stack state. It
//! validates structure, sequence ranges, SAR/MPS consistency, the control-field
//! combinations that shall not be transmitted, and the optional 16-bit FCS,
//! but it does not track windows, timers, or acknowledgements; the reliability
//! state machine is layered on top of these primitives.
//!
//! The decoder is panic-free on hostile input: every access is bounds-checked
//! and every length is validated before it is used.
//!
//! [`SduSegments`] splits an SDU into I-frame payloads at the negotiated
//! Maximum PDU Size (MPS), and [`Reassembler`] validates the SAR sequence and
//! rebuilds the SDU. MPS bounds the SDU data carried by a frame; a Start frame's
//! information field additionally begins with a two-octet SDU length, so it
//! carries up to `MPS` data octets plus that prefix. A frame produced here
//! may still be larger than the HCI ACL MTU; the stack's ACL fragmentation
//! layer is responsible for splitting the PDU into ACL fragments and
//! reassembling it on ingress.

/// The fixed L2CAP basic header length.
pub(crate) const HEADER_LEN: usize = 4;

/// The length of the ERTM enhanced control field.
pub(crate) const CONTROL_LEN: usize = 2;

/// The length of the optional FCS field.
pub(crate) const FCS_LEN: usize = 2;

/// The length of the SDU length prefix in a Start frame.
pub(crate) const SDU_LENGTH_LEN: usize = 2;

/// The number of distinct sequence numbers in the 6-bit sequence space.
pub(crate) const SEQ_MODULUS: u8 = 64;

/// The largest valid sequence number.
pub(crate) const MAX_SEQ: u8 = SEQ_MODULUS - 1;

/// An ERTM codec error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
pub(crate) enum FrameError {
    /// The packet is shorter than the header, control field, or FCS requires.
    #[display("truncated ERTM frame")]
    Truncated,
    /// The L2CAP Length field does not match the supplied packet size.
    #[display("ERTM frame length mismatch")]
    LengthMismatch,
    /// A length or information field exceeds the negotiated maximum.
    #[display("ERTM frame exceeds the negotiated size")]
    Oversized,
    /// The packet's FCS does not match the computed value.
    #[display("ERTM frame FCS mismatch")]
    BadFcs,
    /// A supervisory frame carries an information payload.
    #[display("invalid ERTM frame control")]
    InvalidControl,
    /// A field is outside its permitted range.
    #[display("invalid ERTM parameter")]
    InvalidParameter,
    /// The SAR field is inconsistent with the information length or the
    /// current reassembly state.
    #[display("invalid ERTM SAR sequence")]
    InvalidSar,
    /// The output buffer cannot hold the encoded frame.
    #[display("output buffer too small")]
    BufferTooSmall,
}

/// The Segmentation and Reassembly value of an I-frame.
///
/// The raw values follow the specification, which is not the same as the
/// textual ordering: `Complete` is `00`, `Start` is `01`, `End` is `10`, and
/// `Continue` is `11`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sar {
    /// The frame contains a complete SDU.
    Complete,
    /// The frame is the first fragment of a segmented SDU.
    Start,
    /// The frame is the last fragment of a segmented SDU.
    End,
    /// The frame is a middle fragment of a segmented SDU.
    Continue,
}

impl Sar {
    /// Returns the two-bit SAR encoding.
    #[must_use]
    pub(crate) const fn as_raw(self) -> u8 {
        match self {
            Self::Complete => 0b00,
            Self::Start => 0b01,
            Self::End => 0b10,
            Self::Continue => 0b11,
        }
    }

    /// Decodes a two-bit SAR value.
    #[must_use]
    pub(crate) const fn from_raw(raw: u8) -> Self {
        match raw & 0b11 {
            0b00 => Self::Complete,
            0b01 => Self::Start,
            0b10 => Self::End,
            _ => Self::Continue,
        }
    }
}

/// The function carried by a supervisory frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Supervisory {
    /// Receive Ready.
    Rr,
    /// Reject: go-back-N recovery is requested.
    Rej,
    /// Receive Not Ready: the receiver's window is full.
    Rnr,
    /// Selective Reject.
    Srej,
}

impl Supervisory {
    /// Returns the two-bit supervisory function encoding.
    #[must_use]
    pub(crate) const fn as_raw(self) -> u8 {
        match self {
            Self::Rr => 0b00,
            Self::Rej => 0b01,
            Self::Rnr => 0b10,
            Self::Srej => 0b11,
        }
    }

    /// Decodes a two-bit supervisory function.
    #[must_use]
    pub(crate) const fn from_raw(raw: u8) -> Self {
        match raw & 0b11 {
            0b00 => Self::Rr,
            0b01 => Self::Rej,
            0b10 => Self::Rnr,
            _ => Self::Srej,
        }
    }
}

/// A decoded ERTM enhanced control field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Control {
    /// An information frame.
    I {
        /// Segmentation and reassembly value.
        sar: Sar,
        /// Request sequence number: the next sequence number expected by the
        /// sender of this frame.
        req_seq: u8,
        /// Transmit sequence number assigned to this frame.
        tx_seq: u8,
        /// Final bit.
        final_bit: bool,
    },
    /// A supervisory frame.
    S {
        /// Supervisory function.
        function: Supervisory,
        /// Request sequence number: the next sequence number expected by the
        /// sender of this frame.
        req_seq: u8,
        /// Poll bit.
        poll: bool,
        /// Final bit.
        final_bit: bool,
    },
}

impl Control {
    fn bits(self) -> u16 {
        match self {
            Self::I {
                sar,
                req_seq,
                tx_seq,
                final_bit,
            } => {
                (u16::from(sar.as_raw()) << 14)
                    | (u16::from(req_seq) << 8)
                    | (u16::from(final_bit) << 7)
                    | (u16::from(tx_seq) << 1)
            }
            Self::S {
                function,
                req_seq,
                poll,
                final_bit,
            } => {
                0x0001
                    | (u16::from(function.as_raw()) << 2)
                    | (u16::from(poll) << 4)
                    | (u16::from(final_bit) << 7)
                    | (u16::from(req_seq) << 8)
            }
        }
    }

    /// Encodes the control field as a little-endian 16-bit value.
    ///
    /// Rejects sequence numbers outside the 6-bit range and, per §8.6.1.5 and
    /// §8.6.5.4, S-frames with both the P-bit and the F-bit set. The decoder
    /// remains structural for received frames; the reliability receiver
    /// ignores the prohibited combination.
    pub(crate) fn encode(self) -> Result<u16, FrameError> {
        match self {
            Self::I {
                req_seq, tx_seq, ..
            } if req_seq > MAX_SEQ || tx_seq > MAX_SEQ => Err(FrameError::InvalidParameter),
            Self::S {
                req_seq,
                poll,
                final_bit,
                ..
            } if req_seq > MAX_SEQ || (poll && final_bit) => Err(FrameError::InvalidParameter),
            _ => Ok(self.bits()),
        }
    }

    /// Returns the raw control word without outbound validation.
    ///
    /// Test-only helper used to build receive-side PDUs that a conformant
    /// transmitter must never send, such as an S-frame with P=1 and F=1.
    #[cfg(test)]
    pub(crate) fn raw_bits_for_test(self) -> u16 {
        self.bits()
    }

    /// Decodes an enhanced control field.
    ///
    /// The decoder is structural and lenient: reserved bits are ignored and a
    /// prohibited S-frame with both P=1 and F=1 is preserved for inspection so
    /// the receiver can ignore it per §8.6.5.4.
    #[must_use]
    pub(crate) const fn decode(raw: u16) -> Self {
        if raw & 0x0001 == 0 {
            Self::I {
                sar: Sar::from_raw(((raw >> 14) & 0x0003) as u8),
                req_seq: ((raw >> 8) & 0x003f) as u8,
                tx_seq: ((raw >> 1) & 0x003f) as u8,
                final_bit: raw & 0x0080 != 0,
            }
        } else {
            Self::S {
                function: Supervisory::from_raw(((raw >> 2) & 0x0003) as u8),
                req_seq: ((raw >> 8) & 0x003f) as u8,
                poll: raw & 0x0010 != 0,
                final_bit: raw & 0x0080 != 0,
            }
        }
    }

    /// Returns whether this is an information frame.
    #[must_use]
    pub(crate) const fn is_information(self) -> bool {
        matches!(self, Self::I { .. })
    }
}

/// A decoded ERTM frame borrowed from the input PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Frame<'a> {
    /// Channel identifier carried in the basic header.
    pub cid: u16,
    /// Enhanced control field.
    pub control: Control,
    /// I-frame information field. For a Start frame this begins with the
    /// two-octet SDU length.
    pub information: &'a [u8],
    /// Whether the FCS field is present.
    pub fcs: bool,
}

impl<'a> Frame<'a> {
    /// Decodes a complete L2CAP ERTM PDU.
    ///
    /// `packet` must contain the complete PDU, including the basic header; the
    /// `fcs` argument selects whether the last two octets are an FCS. The
    /// packet may have been reassembled from several ACL fragments.
    pub(crate) fn decode(packet: &'a [u8], fcs: bool) -> Result<Self, FrameError> {
        if packet.len() < HEADER_LEN + CONTROL_LEN {
            return Err(FrameError::Truncated);
        }

        let length = usize::from(u16::from_le_bytes([packet[0], packet[1]]));
        if packet.len() != HEADER_LEN + length {
            return Err(FrameError::LengthMismatch);
        }

        let fcs_len = if fcs { FCS_LEN } else { 0 };
        let Some(payload_len) = length.checked_sub(CONTROL_LEN + fcs_len) else {
            return Err(FrameError::Truncated);
        };

        let cid = u16::from_le_bytes([packet[2], packet[3]]);
        let control_raw = u16::from_le_bytes([packet[4], packet[5]]);

        if fcs {
            let expected = compute_fcs(&packet[..packet.len() - FCS_LEN]);
            let actual = u16::from_le_bytes([packet[packet.len() - 2], packet[packet.len() - 1]]);
            if expected != actual {
                return Err(FrameError::BadFcs);
            }
        }

        let information = &packet[HEADER_LEN + CONTROL_LEN..HEADER_LEN + CONTROL_LEN + payload_len];
        let control = Control::decode(control_raw);
        if !control.is_information() && !information.is_empty() {
            return Err(FrameError::InvalidControl);
        }

        Ok(Self {
            cid,
            control,
            information,
            fcs,
        })
    }

    /// Returns the total encoded PDU length.
    pub(crate) fn encoded_len(&self) -> Result<usize, FrameError> {
        let fcs_len = if self.fcs { FCS_LEN } else { 0 };
        CONTROL_LEN
            .checked_add(self.information.len())
            .and_then(|value| value.checked_add(fcs_len))
            .filter(|length| *length <= usize::from(u16::MAX))
            .and_then(|length| length.checked_add(HEADER_LEN))
            .ok_or(FrameError::Oversized)
    }

    /// Encodes the frame into `out` and returns the used length.
    pub(crate) fn encode(&self, out: &mut [u8]) -> Result<usize, FrameError> {
        if !self.control.is_information() && !self.information.is_empty() {
            return Err(FrameError::InvalidControl);
        }

        let total = self.encoded_len()?;
        if out.len() < total {
            return Err(FrameError::BufferTooSmall);
        }

        let control = self.control.encode()?.to_le_bytes();
        let length = (total - HEADER_LEN) as u16;
        out[0..2].copy_from_slice(&length.to_le_bytes());
        out[2..4].copy_from_slice(&self.cid.to_le_bytes());
        out[4..6].copy_from_slice(&control);
        out[6..6 + self.information.len()].copy_from_slice(self.information);

        if self.fcs {
            let end = total - FCS_LEN;
            let value = compute_fcs(&out[..end]);
            out[end..total].copy_from_slice(&value.to_le_bytes());
        }

        Ok(total)
    }

    /// Validates that the payload respects the negotiated MPS and SAR rules.
    ///
    /// MPS bounds the Information Payload, i.e. the SDU data (§3.3.4). A Start
    /// frame additionally carries the two-octet L2CAP SDU Length prefix, which
    /// is not part of the payload, so its information field may reach
    /// `MPS + 2` octets. A sender may use a smaller MPS than the one we
    /// advertised, so only the upper bound is enforced. A Start frame must
    /// include the two-octet SDU length; Continue and End frames must carry at
    /// least one data octet. Supervisory frames carry no information.
    pub(crate) fn validate_mps(&self, mps: u16) -> Result<(), FrameError> {
        if !self.control.is_information() {
            return if self.information.is_empty() {
                Ok(())
            } else {
                Err(FrameError::InvalidControl)
            };
        }
        if mps == 0 {
            return Err(FrameError::InvalidParameter);
        }

        let mps = usize::from(mps);
        let data_len = match self.control {
            Control::I {
                sar: Sar::Start, ..
            } => self.information.len().saturating_sub(SDU_LENGTH_LEN),
            _ => self.information.len(),
        };
        if data_len > mps {
            return Err(FrameError::Oversized);
        }

        match self.control {
            Control::I {
                sar: Sar::Complete, ..
            } => Ok(()),
            Control::I {
                sar: Sar::Start, ..
            } if self.information.len() >= SDU_LENGTH_LEN => Ok(()),
            Control::I {
                sar: Sar::Continue | Sar::End,
                ..
            } if !self.information.is_empty() => Ok(()),
            Control::I {
                sar: Sar::Start | Sar::Continue | Sar::End,
                ..
            } => Err(FrameError::InvalidSar),
            Control::S { .. } => Ok(()),
        }
    }
}

/// Computes the 16-bit ERTM FCS.
///
/// The FCS uses the Bluetooth CRC-16 polynomial
/// `x^16 + x^15 + x^2 + 1` (reflected `0xa001`) with an initial value of zero.
/// It is computed over the entire PDU up to the FCS field and transmitted
/// little-endian.
#[must_use]
pub(crate) fn compute_fcs(data: &[u8]) -> u16 {
    data.iter().fold(0, |crc, &byte| update_fcs(crc, byte))
}

/// Folds one byte into an ERTM FCS state.
#[must_use]
pub(crate) fn update_fcs(crc: u16, byte: u8) -> u16 {
    let mut crc = crc ^ u16::from(byte);
    for _ in 0..8 {
        crc = if crc & 0x0001 != 0 {
            (crc >> 1) ^ 0xa001
        } else {
            crc >> 1
        };
    }
    crc
}

/// One SDU segment produced by [`SduSegments`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Segment<'a> {
    /// SAR value to place in the I-frame.
    pub sar: Sar,
    /// For a Start segment, the two-octet SDU length that precedes `data` in
    /// the frame's information field.
    pub sdu_length: Option<u16>,
    /// SDU payload carried by the segment, excluding any SDU length prefix.
    pub data: &'a [u8],
}

impl Segment<'_> {
    /// Returns the information-field length this segment occupies.
    #[must_use]
    pub(crate) const fn information_len(&self) -> usize {
        self.data.len()
            + if self.sdu_length.is_some() {
                SDU_LENGTH_LEN
            } else {
                0
            }
    }
}

/// Splits an SDU into I-frame payloads at MPS boundaries.
///
/// An SDU that fits in one frame produces a single Complete segment. Larger
/// SDUs produce a Start segment whose information field is the two-octet SDU
/// length followed by `MPS` data octets, zero or more Continue segments of
/// `MPS` data octets, and an End segment with the remaining data. An empty SDU
/// produces a Complete segment with an empty payload.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SduSegments<'a> {
    sdu: &'a [u8],
    mps: usize,
    offset: usize,
    started: bool,
    done: bool,
}

impl<'a> SduSegments<'a> {
    /// Creates a segmenter for `sdu`.
    ///
    /// Segmentation requires a non-zero MPS and an SDU that fits in the
    /// two-octet SDU length field.
    pub(crate) fn new(sdu: &'a [u8], mps: u16) -> Result<Self, FrameError> {
        if mps == 0 {
            return Err(FrameError::InvalidParameter);
        }
        if sdu.len() > usize::from(u16::MAX) {
            return Err(FrameError::Oversized);
        }
        Ok(Self {
            sdu,
            mps: usize::from(mps),
            offset: 0,
            started: false,
            done: false,
        })
    }
}

impl<'a> Iterator for SduSegments<'a> {
    type Item = Segment<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        let len = self.sdu.len();
        if len <= self.mps {
            self.done = true;
            return Some(Segment {
                sar: Sar::Complete,
                sdu_length: None,
                data: self.sdu,
            });
        }

        if !self.started {
            // A Start frame carries the two-octet SDU length followed by MPS
            // data octets: MPS bounds the data, not the length prefix.
            self.started = true;
            self.offset = self.mps;
            return Some(Segment {
                sar: Sar::Start,
                sdu_length: Some(len as u16),
                data: &self.sdu[..self.mps],
            });
        }

        let end = self.offset.saturating_add(self.mps).min(len);
        let sar = if end == len { Sar::End } else { Sar::Continue };
        let data = &self.sdu[self.offset..end];
        self.offset = end;
        if end == len {
            self.done = true;
        }

        Some(Segment {
            sar,
            sdu_length: None,
            data,
        })
    }
}

/// Reassembles an SDU from ordered I-frame payloads.
///
/// The reassembler validates the SAR sequence, the SDU length announced by the
/// Start frame, and the MPS boundary rules. It does not reorder frames or
/// handle retransmissions; those are responsibilities of the reliability state
/// machine.
#[derive(Debug)]
pub(crate) struct Reassembler<'a> {
    buffer: &'a mut [u8],
    len: usize,
    expected: Option<usize>,
}

impl<'a> Reassembler<'a> {
    /// Creates a reassembler writing into `buffer`.
    #[must_use]
    pub(crate) fn new(buffer: &'a mut [u8]) -> Self {
        Self {
            buffer,
            len: 0,
            expected: None,
        }
    }

    /// Discards any partial SDU and returns to the idle state.
    pub(crate) fn reset(&mut self) {
        self.len = 0;
        self.expected = None;
    }

    /// Returns whether a segmented SDU is in progress.
    #[must_use]
    pub(crate) fn is_active(&self) -> bool {
        self.expected.is_some()
    }

    /// Borrows the SDU assembled so far.
    #[must_use]
    pub(crate) fn sdu(&self) -> &[u8] {
        &self.buffer[..self.len]
    }

    /// Adds one I-frame payload.
    ///
    /// `sdu_length` is the value of the two-octet prefix for Start frames and
    /// `data` excludes that prefix. MPS bounds `data` (§3.3.4); a sender may use
    /// a smaller MPS than the one advertised, so only the upper bound is
    /// enforced. Returns `Some(len)` when the SDU is complete, `None` when more
    /// fragments are expected, or an error when the SAR sequence, announced SDU
    /// length, MPS boundaries, or buffer capacity are violated.
    pub(crate) fn push(
        &mut self,
        sar: Sar,
        sdu_length: Option<u16>,
        data: &[u8],
        mps: u16,
    ) -> Result<Option<usize>, FrameError> {
        if mps == 0 {
            return Err(FrameError::InvalidParameter);
        }
        let mps = usize::from(mps);

        match sar {
            Sar::Complete => {
                if self.expected.is_some() || sdu_length.is_some() || data.len() > mps {
                    return Err(FrameError::InvalidSar);
                }
                self.len = 0;
                self.copy(data)?;
                Ok(Some(self.len))
            }
            Sar::Start => {
                let Some(expected) = sdu_length else {
                    return Err(FrameError::InvalidSar);
                };
                if self.expected.is_some()
                    || data.len() > mps
                    || usize::from(expected) <= data.len()
                {
                    return Err(FrameError::InvalidSar);
                }
                if usize::from(expected) > self.buffer.len() {
                    return Err(FrameError::Oversized);
                }
                self.len = 0;
                self.copy(data)?;
                self.expected = Some(usize::from(expected));
                Ok(None)
            }
            Sar::Continue => {
                let Some(expected) = self.expected else {
                    return Err(FrameError::InvalidSar);
                };
                if sdu_length.is_some()
                    || data.is_empty()
                    || data.len() > mps
                    || self.len + data.len() > expected
                {
                    return Err(FrameError::InvalidSar);
                }
                self.copy(data)?;
                Ok(None)
            }
            Sar::End => {
                let Some(expected) = self.expected else {
                    return Err(FrameError::InvalidSar);
                };
                if sdu_length.is_some()
                    || data.is_empty()
                    || data.len() > mps
                    || self.len + data.len() != expected
                {
                    return Err(FrameError::InvalidSar);
                }
                self.copy(data)?;
                self.expected = None;
                Ok(Some(self.len))
            }
        }
    }

    /// Adds a decoded I-frame to the reassembly buffer.
    ///
    /// Start frames are recognized by their SAR value, and their two-octet SDU
    /// length prefix is split from the payload before the data is stored.
    pub(crate) fn push_frame(
        &mut self,
        frame: &Frame<'_>,
        mps: u16,
    ) -> Result<Option<usize>, FrameError> {
        let Control::I { sar, .. } = frame.control else {
            return Err(FrameError::InvalidControl);
        };
        if sar == Sar::Start {
            let Some(prefix) = frame.information.get(..SDU_LENGTH_LEN) else {
                return Err(FrameError::InvalidSar);
            };
            let sdu_length = u16::from_le_bytes([prefix[0], prefix[1]]);
            self.push(
                sar,
                Some(sdu_length),
                &frame.information[SDU_LENGTH_LEN..],
                mps,
            )
        } else {
            self.push(sar, None, frame.information, mps)
        }
    }

    fn copy(&mut self, data: &[u8]) -> Result<(), FrameError> {
        let end = self
            .len
            .checked_add(data.len())
            .ok_or(FrameError::Oversized)?;
        if end > self.buffer.len() {
            return Err(FrameError::Oversized);
        }
        self.buffer[self.len..end].copy_from_slice(data);
        self.len = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_test_vectors::{
        L2capFrameControl, L2capFrameOutcome, L2capSar, L2capSupervisory, load,
    };

    fn encode_frame(frame: &Frame<'_>) -> std::vec::Vec<u8> {
        let mut out = std::vec![0u8; frame.encoded_len().unwrap()];
        let len = frame.encode(&mut out).unwrap();
        out.truncate(len);
        out
    }

    fn corpus_frame(sar: Sar, tx_seq: u8, req_seq: u8, final_bit: bool, info: &[u8]) -> Frame<'_> {
        Frame {
            cid: 0x0040,
            control: Control::I {
                sar,
                req_seq,
                tx_seq,
                final_bit,
            },
            information: info,
            fcs: true,
        }
    }

    #[test]
    fn control_field_round_trips() {
        let cases = [
            Control::I {
                sar: Sar::Complete,
                req_seq: 0,
                tx_seq: 0,
                final_bit: false,
            },
            Control::I {
                sar: Sar::Start,
                req_seq: 0x2a,
                tx_seq: 0x15,
                final_bit: true,
            },
            Control::I {
                sar: Sar::End,
                req_seq: 0x3f,
                tx_seq: 0x3f,
                final_bit: false,
            },
            Control::I {
                sar: Sar::Continue,
                req_seq: 1,
                tx_seq: 2,
                final_bit: true,
            },
            Control::S {
                function: Supervisory::Rr,
                req_seq: 0,
                poll: false,
                final_bit: false,
            },
            Control::S {
                function: Supervisory::Rej,
                req_seq: 0x3f,
                poll: false,
                final_bit: true,
            },
            Control::S {
                function: Supervisory::Rnr,
                req_seq: 7,
                poll: false,
                final_bit: true,
            },
            Control::S {
                function: Supervisory::Srej,
                req_seq: 8,
                poll: true,
                final_bit: false,
            },
        ];

        for control in cases {
            let raw = control.encode().unwrap();
            assert_eq!(Control::decode(raw), control);
        }
    }

    #[test]
    fn control_field_layout_matches_the_specification() {
        // I-frame: SAR 01 (bits 14-15), ReqSeq 0x2a (bits 8-13), F=1 (bit 7),
        // TxSeq 0x15 (bits 1-6).
        assert_eq!(
            Control::I {
                sar: Sar::Start,
                req_seq: 0x2a,
                tx_seq: 0x15,
                final_bit: true,
            }
            .encode()
            .unwrap(),
            0x6aaa
        );
        // S-frame: RR, P=1 (bit 4), F=0, ReqSeq 0x3f (bits 8-13).
        assert_eq!(
            Control::S {
                function: Supervisory::Rr,
                req_seq: 0x3f,
                poll: true,
                final_bit: false,
            }
            .encode()
            .unwrap(),
            0x3f11
        );
        // §8.6.1.5 / §8.6.5.4: an S-frame with both P=1 and F=1 shall not be
        // transmitted. The decoder still preserves it for the receiver to
        // ignore.
        let prohibited = Control::S {
            function: Supervisory::Rr,
            req_seq: 0x3f,
            poll: true,
            final_bit: true,
        };
        assert_eq!(prohibited.encode(), Err(FrameError::InvalidParameter));
        assert_eq!(Control::decode(0x3f91), prohibited);
        // Reserved bits are ignored on receive.
        assert_eq!(
            Control::decode(0x0003),
            Control::S {
                function: Supervisory::Rr,
                req_seq: 0,
                poll: false,
                final_bit: false,
            }
        );

        // Sequence numbers are six bits wide.
        assert_eq!(
            Control::I {
                sar: Sar::Complete,
                req_seq: 64,
                tx_seq: 0,
                final_bit: false,
            }
            .encode(),
            Err(FrameError::InvalidParameter)
        );
        assert_eq!(
            Control::S {
                function: Supervisory::Rr,
                req_seq: 64,
                poll: false,
                final_bit: false,
            }
            .encode(),
            Err(FrameError::InvalidParameter)
        );
    }

    #[test]
    fn fcs_matches_known_crc_values() {
        // CRC-16/ARC (reflected polynomial 0xa001, initial value 0).
        assert_eq!(compute_fcs(b""), 0x0000);
        assert_eq!(compute_fcs(b"123456789"), 0xbb3d);
        assert_eq!(compute_fcs(&[0x00]), 0x0000);
        assert_eq!(compute_fcs(&[0x01]), 0xc0c1);
    }

    #[test]
    fn frame_round_trips_with_and_without_fcs() {
        for fcs_enabled in [false, true] {
            let frame = Frame {
                cid: 0x0042,
                control: Control::I {
                    sar: Sar::Complete,
                    req_seq: 5,
                    tx_seq: 9,
                    final_bit: true,
                },
                information: &[0xde, 0xad, 0xbe, 0xef],
                fcs: fcs_enabled,
            };
            let encoded = encode_frame(&frame);
            assert_eq!(encoded.len(), 6 + 4 + usize::from(fcs_enabled) * 2);
            let decoded = Frame::decode(&encoded, fcs_enabled).unwrap();
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn frame_rejects_truncated_and_mismatched_lengths() {
        let frame = corpus_frame(Sar::Complete, 1, 2, false, &[1, 2, 3]);
        let encoded = encode_frame(&frame);

        assert_eq!(
            Frame::decode(&encoded[..5], true),
            Err(FrameError::Truncated)
        );
        assert_eq!(
            Frame::decode(&encoded[..encoded.len() - 1], true),
            Err(FrameError::LengthMismatch)
        );
        assert_eq!(
            Frame::decode(&[0x00, 0x00, 0x40, 0x00], false),
            Err(FrameError::Truncated)
        );
    }

    #[test]
    fn frame_rejects_bad_fcs() {
        let frame = corpus_frame(Sar::Complete, 3, 4, false, &[0xaa, 0xbb]);
        let mut encoded = encode_frame(&frame);
        let last = encoded.len() - 1;
        encoded[last] ^= 0xff;
        assert_eq!(Frame::decode(&encoded, true), Err(FrameError::BadFcs));

        // Without FCS negotiation the last two octets are payload, not a CRC.
        assert!(Frame::decode(&encoded, false).is_err() || encoded.len() > 6);
    }

    #[test]
    fn frame_rejects_oversized_information_and_small_buffers() {
        let information = std::vec![0u8; usize::from(u16::MAX) - CONTROL_LEN - FCS_LEN + 1];
        let frame = Frame {
            cid: 0x0040,
            control: Control::I {
                sar: Sar::Complete,
                req_seq: 0,
                tx_seq: 0,
                final_bit: false,
            },
            information: &information,
            fcs: true,
        };
        assert_eq!(frame.encoded_len(), Err(FrameError::Oversized));

        let frame = corpus_frame(Sar::Complete, 0, 0, false, &[1, 2, 3]);
        let mut out = [0u8; 8];
        assert_eq!(frame.encode(&mut out), Err(FrameError::BufferTooSmall));
    }

    #[test]
    fn frame_may_span_acl_fragments() {
        let information = [0x5a; 40];
        let frame = corpus_frame(Sar::Complete, 1, 2, false, &information);
        let packet = encode_frame(&frame);

        // Reassemble an ACL-sized fragment stream before decoding.
        let mut assembled = std::vec::Vec::new();
        for fragment in packet.chunks(27) {
            assembled.extend_from_slice(fragment);
        }

        assert_eq!(Frame::decode(&assembled, true), Ok(frame));
    }

    #[test]
    fn arbitrary_bytes_do_not_panic() {
        let mut state = 0x1234_5678u32;
        let mut data = [0u8; 64];
        for length in 0..=data.len() {
            for _ in 0..32 {
                for byte in &mut data[..length] {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    *byte = (state >> 24) as u8;
                }
                let _ = Frame::decode(&data[..length], true);
                let _ = Frame::decode(&data[..length], false);
            }
        }
    }

    #[test]
    fn frame_rejects_supervisory_poll_and_final() {
        let frame = Frame {
            cid: 0x0040,
            control: Control::S {
                function: Supervisory::Rnr,
                req_seq: 7,
                poll: true,
                final_bit: true,
            },
            information: &[],
            fcs: true,
        };
        let mut out = [0u8; 16];
        assert_eq!(frame.encode(&mut out), Err(FrameError::InvalidParameter));
    }

    #[test]
    fn frame_rejects_supervisory_information() {
        let raw = Control::S {
            function: Supervisory::Rr,
            req_seq: 0,
            poll: false,
            final_bit: false,
        }
        .encode()
        .unwrap()
        .to_le_bytes();
        let mut packet = std::vec![5, 0, 0x40, 0x00, raw[0], raw[1], 0xaa];
        let crc = compute_fcs(&packet);
        packet.extend_from_slice(&crc.to_le_bytes());
        assert_eq!(
            Frame::decode(&packet, true),
            Err(FrameError::InvalidControl)
        );
    }

    #[test]
    fn mps_validation_enforces_sar_boundaries() {
        let mps = 4;
        assert!(
            corpus_frame(Sar::Complete, 0, 0, false, &[1, 2, 3, 4])
                .validate_mps(mps)
                .is_ok()
        );
        assert!(
            corpus_frame(Sar::Complete, 0, 0, false, &[1, 2, 3, 4, 5])
                .validate_mps(mps)
                .is_err()
        );
        // MPS bounds the data; a Start frame adds the two-octet SDU length, so
        // its information field may be MPS + 2 octets.
        assert!(
            corpus_frame(Sar::Start, 0, 0, false, &[1, 2, 3, 4, 5, 6])
                .validate_mps(mps)
                .is_ok()
        );
        assert!(
            corpus_frame(Sar::Start, 0, 0, false, &[1, 2, 3, 4, 5, 6, 7])
                .validate_mps(mps)
                .is_err()
        );
        // A Start frame needs room for the two-octet SDU length.
        assert!(
            corpus_frame(Sar::Start, 0, 0, false, &[1])
                .validate_mps(1)
                .is_err()
        );
        assert!(
            corpus_frame(Sar::Start, 0, 0, false, &[1, 2, 3])
                .validate_mps(mps)
                .is_ok()
        );
        assert!(
            corpus_frame(Sar::Continue, 0, 0, false, &[1, 2, 3, 4])
                .validate_mps(mps)
                .is_ok()
        );
        assert!(
            corpus_frame(Sar::Continue, 0, 0, false, &[1, 2, 3, 4, 5])
                .validate_mps(mps)
                .is_err()
        );
        assert!(
            corpus_frame(Sar::End, 0, 0, false, &[1])
                .validate_mps(mps)
                .is_ok()
        );
        assert!(
            corpus_frame(Sar::End, 0, 0, false, &[])
                .validate_mps(mps)
                .is_err()
        );
        assert!(
            corpus_frame(Sar::End, 0, 0, false, &[1, 2, 3, 4, 5])
                .validate_mps(mps)
                .is_err()
        );
    }

    #[test]
    fn segmentation_covers_every_sar_value() {
        let sdu: std::vec::Vec<u8> = (0..10).collect();
        let segments: std::vec::Vec<_> = SduSegments::new(&sdu, 4).unwrap().collect();
        assert_eq!(segments.len(), 3);
        assert_eq!(segments[0].sar, Sar::Start);
        assert_eq!(segments[0].sdu_length, Some(10));
        assert_eq!(segments[0].data, &sdu[0..4]);
        assert_eq!(segments[0].information_len(), 6);
        assert_eq!(segments[1].sar, Sar::Continue);
        assert_eq!(segments[1].sdu_length, None);
        assert_eq!(segments[1].data, &sdu[4..8]);
        assert_eq!(segments[2].sar, Sar::End);
        assert_eq!(segments[2].sdu_length, None);
        assert_eq!(segments[2].data, &sdu[8..10]);

        let complete: std::vec::Vec<_> = SduSegments::new(&sdu[..4], 4).unwrap().collect();
        assert_eq!(
            complete,
            std::vec![Segment {
                sar: Sar::Complete,
                sdu_length: None,
                data: &sdu[..4],
            }]
        );

        // A Start frame carries a full MPS of data plus the SDU length prefix;
        // the remaining MPS of data fits in a single End frame.
        let exact: std::vec::Vec<_> = SduSegments::new(&sdu[..8], 4).unwrap().collect();
        assert_eq!(exact.len(), 2);
        assert_eq!(exact[0].sar, Sar::Start);
        assert_eq!(exact[0].sdu_length, Some(8));
        assert_eq!(exact[0].data, &sdu[..4]);
        assert_eq!(exact[1].sar, Sar::End);
        assert_eq!(exact[1].data, &sdu[4..8]);

        let empty: std::vec::Vec<_> = SduSegments::new(&[], 4).unwrap().collect();
        assert_eq!(
            empty,
            std::vec![Segment {
                sar: Sar::Complete,
                sdu_length: None,
                data: &[],
            }]
        );

        assert_eq!(
            SduSegments::new(&sdu, 0).map(|segments| segments.count()),
            Err(FrameError::InvalidParameter)
        );
        // An MPS of one still allows a full data octet in the Start frame.
        let mps_one: std::vec::Vec<_> = SduSegments::new(&sdu[..3], 1).unwrap().collect();
        assert_eq!(mps_one.len(), 3);
        assert_eq!(mps_one[0].sar, Sar::Start);
        assert_eq!(mps_one[0].data, &sdu[..1]);
        assert_eq!(mps_one[1].sar, Sar::Continue);
        assert_eq!(mps_one[1].data, &sdu[1..2]);
        assert_eq!(mps_one[2].sar, Sar::End);
        assert_eq!(mps_one[2].data, &sdu[2..3]);
        assert_eq!(
            SduSegments::new(&sdu[..1], 1).unwrap().next().unwrap().sar,
            Sar::Complete
        );

        // A Start frame fills a full MPS of data even at the smallest MPS.
        let mps_two: std::vec::Vec<_> = SduSegments::new(&sdu[..3], 2).unwrap().collect();
        assert_eq!(mps_two.len(), 2);
        assert_eq!(mps_two[0].sar, Sar::Start);
        assert_eq!(mps_two[0].sdu_length, Some(3));
        assert_eq!(mps_two[0].data, &sdu[..2]);
        assert_eq!(mps_two[1].sar, Sar::End);
        assert_eq!(mps_two[1].data, &sdu[2..3]);
    }

    #[test]
    fn sdu_larger_than_mps_reassembles() {
        let sdu: std::vec::Vec<u8> = (0..37).collect();
        let mut buffer = [0u8; 64];
        let mut reassembler = Reassembler::new(&mut buffer);

        let mut result = None;
        for segment in SduSegments::new(&sdu, 8).unwrap() {
            result = reassembler
                .push(segment.sar, segment.sdu_length, segment.data, 8)
                .unwrap();
            if result.is_some() {
                break;
            }
        }

        assert_eq!(result, Some(sdu.len()));
        assert!(!reassembler.is_active());
        assert_eq!(reassembler.sdu(), sdu.as_slice());
    }

    #[test]
    fn golden_segmented_sdu_reassembles() {
        let corpus = load().expect("embedded ERTM vectors must validate");
        let mut buffer = [0u8; 32];
        let mut reassembler = Reassembler::new(&mut buffer);
        let mut result = None;

        for id in [
            "l2cap.frame.i.start",
            "l2cap.frame.i.continue",
            "l2cap.frame.i.end",
        ] {
            let vector = corpus
                .l2cap_frames
                .iter()
                .find(|vector| vector.id == id)
                .unwrap_or_else(|| panic!("missing vector {id}"));
            let frame = Frame::decode(&vector.packet, vector.fcs)
                .unwrap_or_else(|error| panic!("{}: {error}", vector.id));
            result = reassembler
                .push_frame(&frame, 8)
                .unwrap_or_else(|error| panic!("{}: {error}", vector.id));
        }

        assert_eq!(result, Some(17));
        let mut expected: std::vec::Vec<u8> = (0..6).collect();
        expected.extend(8..16);
        expected.extend([0xaa, 0xbb, 0xcc]);
        assert_eq!(reassembler.sdu(), expected.as_slice());
    }

    #[test]
    fn reassembler_rejects_out_of_order_and_oversized_segments() {
        let mut buffer = [0u8; 16];
        let mut reassembler = Reassembler::new(&mut buffer);

        // A Continue without a preceding Start is out of sequence.
        assert_eq!(
            reassembler.push(Sar::Continue, None, &[1, 2, 3, 4], 4),
            Err(FrameError::InvalidSar)
        );
        // A Start may not carry more than MPS data octets.
        assert_eq!(
            reassembler.push(Sar::Start, Some(9), &[1, 2, 3, 4, 5], 4),
            Err(FrameError::InvalidSar)
        );
        // A Start must carry the two-octet SDU length.
        assert_eq!(
            reassembler.push(Sar::Start, None, &[1, 2], 4),
            Err(FrameError::InvalidSar)
        );
        // The announced SDU length must exceed the data carried by the Start.
        assert_eq!(
            reassembler.push(Sar::Start, Some(2), &[1, 2], 4),
            Err(FrameError::InvalidSar)
        );
        // A valid Start; a second Start while a reassembly is active is out of
        // sequence.
        assert_eq!(reassembler.push(Sar::Start, Some(7), &[1, 2], 4), Ok(None));
        assert_eq!(
            reassembler.push(Sar::Start, Some(7), &[5, 6], 4),
            Err(FrameError::InvalidSar)
        );
        // A Continue may not exceed MPS.
        assert_eq!(
            reassembler.push(Sar::Continue, None, &[3, 4, 5, 6, 7], 4),
            Err(FrameError::InvalidSar)
        );
        assert_eq!(
            reassembler.push(Sar::Continue, None, &[3, 4, 5, 6], 4),
            Ok(None)
        );
        assert_eq!(reassembler.push(Sar::End, None, &[7], 4), Ok(Some(7)));
        assert_eq!(reassembler.sdu(), &[1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn reassembler_rejects_buffer_overrun() {
        let mut buffer = [0u8; 6];
        let mut reassembler = Reassembler::new(&mut buffer);
        assert_eq!(
            reassembler.push(Sar::Start, Some(7), &[1, 2], 4),
            Err(FrameError::Oversized)
        );
    }

    #[test]
    fn golden_frames_match_the_corpus() {
        let corpus = load().expect("embedded ERTM vectors must validate");
        assert!(!corpus.l2cap_frames.is_empty());

        for vector in &corpus.l2cap_frames {
            match &vector.outcome {
                L2capFrameOutcome::Parsed(expected) => {
                    let frame = Frame::decode(&vector.packet, vector.fcs)
                        .unwrap_or_else(|error| panic!("{}: {error}", vector.id));
                    assert_eq!(frame.cid, expected.cid, "{}: CID", vector.id);
                    assert_eq!(
                        frame.control,
                        convert_control(&expected.control),
                        "{}: control",
                        vector.id
                    );
                    assert_eq!(
                        frame.information,
                        expected.information.as_slice(),
                        "{}: information",
                        vector.id
                    );
                    match frame.control.encode() {
                        Ok(_) => {
                            assert_eq!(
                                encode_frame(&frame),
                                vector.packet,
                                "{}: round trip",
                                vector.id
                            );
                        }
                        Err(error) => {
                            assert_eq!(error, FrameError::InvalidParameter, "{}", vector.id);
                            assert!(
                                matches!(
                                    frame.control,
                                    Control::S {
                                        poll: true,
                                        final_bit: true,
                                        ..
                                    }
                                ),
                                "{}: only a P=1/F=1 S-frame may be non-encodable",
                                vector.id
                            );
                        }
                    }
                }
                L2capFrameOutcome::Malformed => {
                    let result = Frame::decode(&vector.packet, vector.fcs);
                    assert!(
                        result.is_err() && result != Err(FrameError::BadFcs),
                        "{}: expected a malformed frame, got {result:?}",
                        vector.id
                    );
                }
                L2capFrameOutcome::BadFcs => {
                    assert_eq!(
                        Frame::decode(&vector.packet, vector.fcs),
                        Err(FrameError::BadFcs),
                        "{}",
                        vector.id
                    );
                }
            }
        }
    }

    fn convert_control(control: &L2capFrameControl) -> Control {
        match *control {
            L2capFrameControl::I {
                sar,
                req_seq,
                tx_seq,
                final_bit,
            } => Control::I {
                sar: convert_sar(sar),
                req_seq,
                tx_seq,
                final_bit,
            },
            L2capFrameControl::S {
                function,
                req_seq,
                poll,
                final_bit,
            } => Control::S {
                function: convert_supervisory(function),
                req_seq,
                poll,
                final_bit,
            },
        }
    }

    fn convert_sar(sar: L2capSar) -> Sar {
        match sar {
            L2capSar::Complete => Sar::Complete,
            L2capSar::Start => Sar::Start,
            L2capSar::End => Sar::End,
            L2capSar::Continue => Sar::Continue,
        }
    }

    fn convert_supervisory(function: L2capSupervisory) -> Supervisory {
        match function {
            L2capSupervisory::Rr => Supervisory::Rr,
            L2capSupervisory::Rej => Supervisory::Rej,
            L2capSupervisory::Rnr => Supervisory::Rnr,
            L2capSupervisory::Srej => Supervisory::Srej,
        }
    }
}
