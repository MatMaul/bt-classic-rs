//! RTP framing for A2DP media transport.
//!
//! A2DP carries SBC frames in the payload of an RTP packet whose payload type
//! is negotiated out of band (96 by default). Every packet starts with one
//! octet holding the `F`/`S`/`L` flags and a 4-bit count of the SBC frames that
//! follow. The timestamp advances by the number of PCM samples in one SBC
//! frame, which is `blocks × subbands` (128 only for the common
//! 16-block/8-subband config).
//!
//! This module implements the fixed 12-octet RTP header and the A2DP media
//! payload header. It never allocates and rejects padding, header extensions,
//! CSRC lists, and version mismatches. A2DP requires the RTP marker bit to be
//! zero, so media senders must clear [`Header::marker`].

use bt_core::wire::{Reader, Writer};

/// The RTP version carried by A2DP media packets.
pub const VERSION: u8 = 2;

/// The length of the fixed RTP header, in octets.
pub const HEADER_LEN: usize = 12;

/// The default A2DP SBC payload type.
pub const DEFAULT_PAYLOAD_TYPE: u8 = 96;

/// The maximum number of SBC frames addressable by the 4-bit A2DP frame-count
/// field.
pub const MAX_FRAMES: usize = 15;

/// An error produced while parsing or encoding RTP data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RtpError {
    /// The input is shorter than the fixed header or payload header.
    #[display("truncated RTP data")]
    Truncated,
    /// The packet does not carry RTP version 2.
    #[display("unsupported RTP version")]
    BadVersion,
    /// Padding, a header extension, or a CSRC list is present.
    #[display("unsupported RTP header feature")]
    Unsupported,
    /// The caller-provided buffer is too small.
    #[display("RTP output buffer too small")]
    BufferTooSmall,
    /// The media payload is malformed.
    #[display("malformed A2DP media payload")]
    BadPayload,
}

/// A fixed RTP header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Header {
    /// Whether this packet starts a talkspurt.
    ///
    /// A2DP SBC requires the marker bit to be zero in every media packet.
    pub marker: bool,
    /// The 7-bit payload type.
    pub payload_type: u8,
    /// The 16-bit sequence number.
    pub sequence: u16,
    /// The 32-bit RTP timestamp.
    pub timestamp: u32,
    /// The synchronization source identifier.
    pub ssrc: u32,
}

impl Header {
    /// Creates a header with the A2DP defaults.
    #[must_use]
    pub const fn new(sequence: u16, timestamp: u32, ssrc: u32) -> Self {
        Self {
            marker: false,
            payload_type: DEFAULT_PAYLOAD_TYPE,
            sequence,
            timestamp,
            ssrc,
        }
    }

    /// Returns the number of octets written by [`Header::encode`].
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        HEADER_LEN
    }

    /// Encodes the header at the start of `out`.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, RtpError> {
        // Check the buffer first so a short buffer is always reported as
        // `BufferTooSmall`, whatever the field values are.
        if out.len() < HEADER_LEN {
            return Err(RtpError::BufferTooSmall);
        }
        if self.payload_type > 0x7f {
            return Err(RtpError::Unsupported);
        }

        let mut writer = Writer::new(out);
        writer
            .u8(VERSION << 6)
            .map_err(|_| RtpError::BufferTooSmall)?;
        writer
            .u8((u8::from(self.marker) << 7) | self.payload_type)
            .map_err(|_| RtpError::BufferTooSmall)?;
        writer
            .be_u16(self.sequence)
            .map_err(|_| RtpError::BufferTooSmall)?;
        writer
            .be_u32(self.timestamp)
            .map_err(|_| RtpError::BufferTooSmall)?;
        writer
            .be_u32(self.ssrc)
            .map_err(|_| RtpError::BufferTooSmall)?;
        Ok(writer.written())
    }

    /// Decodes a fixed header from the start of `data`.
    pub fn decode(data: &[u8]) -> Result<Self, RtpError> {
        let mut reader = Reader::new(data);
        // Read the whole header before validating any field so that a short
        // input is always reported as truncated.
        let first = reader.u8().map_err(|_| RtpError::Truncated)?;
        let second = reader.u8().map_err(|_| RtpError::Truncated)?;
        let sequence = reader.be_u16().map_err(|_| RtpError::Truncated)?;
        let timestamp = reader.be_u32().map_err(|_| RtpError::Truncated)?;
        let ssrc = reader.be_u32().map_err(|_| RtpError::Truncated)?;
        if first >> 6 != VERSION {
            return Err(RtpError::BadVersion);
        }
        if first & 0x20 != 0 || first & 0x10 != 0 || first & 0x0f != 0 {
            return Err(RtpError::Unsupported);
        }
        Ok(Self {
            marker: second & 0x80 != 0,
            payload_type: second & 0x7f,
            sequence,
            timestamp,
            ssrc,
        })
    }
}

/// An RTP packet borrowing its payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The fixed header.
    pub header: Header,
    /// The payload after the fixed header.
    pub payload: &'a [u8],
}

impl<'a> Packet<'a> {
    /// Parses a complete RTP packet.
    pub fn parse(data: &'a [u8]) -> Result<Self, RtpError> {
        let header = Header::decode(data)?;
        let mut reader = Reader::new(data);
        // `Header::decode` already proved the header is present.
        reader.take(HEADER_LEN).map_err(|_| RtpError::Truncated)?;
        Ok(Self {
            header,
            payload: reader.rest(),
        })
    }
}

/// The A2DP media payload header and data.
///
/// The header is one octet: bit 7 is `F` (fragmented), bit 6 is `S` (start),
/// bit 5 is `L` (last), bit 4 is reserved and ignored on receive, and bits
/// 3..0 hold the frame count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaPayload<'a> {
    /// The number of SBC frames or remaining fragments that follow.
    pub frame_count: u8,
    /// The concatenated SBC frames.
    pub data: &'a [u8],
}

impl<'a> MediaPayload<'a> {
    /// Parses the payload of an A2DP RTP packet.
    pub fn parse(payload: &'a [u8]) -> Result<Self, RtpError> {
        let mut reader = Reader::new(payload);
        let header = reader.u8().map_err(|_| RtpError::Truncated)?;
        // Bit 7 is F (fragmented), bit 6 is S (start), bit 5 is L (last), and
        // bit 4 is reserved. This implementation does not reassemble
        // fragmented SBC frames, so reject F/S/L before they can affect RTP
        // ordering state. Reserved bit 4 is ignored for leniency (RFU rule).
        if header & 0xE0 != 0 {
            return Err(RtpError::BadPayload);
        }
        let frame_count = header & 0x0F;
        if frame_count == 0 {
            return Err(RtpError::BadPayload);
        }
        Ok(Self {
            frame_count,
            data: reader.rest(),
        })
    }

    /// Returns the number of RTP timestamp units covered by this payload.
    ///
    /// `samples_per_frame` is the negotiated SBC frame size in PCM samples per
    /// channel (`blocks × subbands`). It is 128 for 16 blocks and 8 subbands,
    /// 64 for 16 blocks and 4 subbands, and so on.
    #[must_use]
    pub const fn timestamp_span(&self, samples_per_frame: u32) -> u32 {
        self.frame_count as u32 * samples_per_frame
    }
}

/// Returns the payload length for `frame_count` frames whose total is
/// `frames_len` octets, including the frame-count octet.
pub fn media_payload_len(frame_count: usize, frames_len: usize) -> Option<usize> {
    if frame_count == 0 || frame_count > MAX_FRAMES {
        return None;
    }
    Some(1 + frames_len)
}

/// Writes a non-fragmented A2DP media payload header into `out` and returns its
/// length.
///
/// `frame_count` must fit the 4-bit frame-count field (`1..=15`).
pub fn write_media_header(out: &mut [u8], frame_count: u8) -> Result<usize, RtpError> {
    if frame_count == 0 || usize::from(frame_count) > MAX_FRAMES {
        return Err(RtpError::BadPayload);
    }
    let mut writer = Writer::new(out);
    writer
        .u8(frame_count)
        .map_err(|_| RtpError::BufferTooSmall)?;
    Ok(writer.written())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trips() {
        let header = Header {
            marker: true,
            payload_type: 96,
            sequence: 0x1234,
            timestamp: 0x89ab_cdef,
            ssrc: 0x0102_0304,
        };
        let mut bytes = [0u8; HEADER_LEN];
        assert_eq!(header.encode(&mut bytes), Ok(HEADER_LEN));
        assert_eq!(
            bytes,
            [
                0x80, 0xe0, 0x12, 0x34, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x02, 0x03, 0x04
            ]
        );
        assert_eq!(Header::decode(&bytes), Ok(header));
    }

    #[test]
    fn rejects_unsupported_headers() {
        let mut bytes = [0u8; HEADER_LEN];
        Header::new(1, 0, 0).encode(&mut bytes).unwrap();

        let mut padding = bytes;
        padding[0] |= 0x20;
        assert_eq!(Header::decode(&padding), Err(RtpError::Unsupported));

        let mut extension = bytes;
        extension[0] |= 0x10;
        assert_eq!(Header::decode(&extension), Err(RtpError::Unsupported));

        let mut csrc = bytes;
        csrc[0] |= 1;
        assert_eq!(Header::decode(&csrc), Err(RtpError::Unsupported));

        let mut version = bytes;
        version[0] = 0x40;
        assert_eq!(Header::decode(&version), Err(RtpError::BadVersion));

        assert_eq!(Header::decode(&bytes[..11]), Err(RtpError::Truncated));
    }

    #[test]
    fn media_payload_header_enforces_the_four_bit_frame_count() {
        let mut header = [0u8; 1];
        assert_eq!(
            write_media_header(&mut header, 0),
            Err(RtpError::BadPayload)
        );
        assert_eq!(write_media_header(&mut header, MAX_FRAMES as u8), Ok(1));
        assert_eq!(header, [MAX_FRAMES as u8]);
        assert_eq!(
            write_media_header(&mut header, (MAX_FRAMES + 1) as u8),
            Err(RtpError::BadPayload)
        );
        assert_eq!(media_payload_len(0, 10), None);
        assert_eq!(media_payload_len(MAX_FRAMES, 10), Some(11));
        assert_eq!(media_payload_len(MAX_FRAMES + 1, 10), None);
    }

    #[test]
    fn media_payload_round_trips() {
        let payload = [2u8, 0x9c, 1, 2, 3, 0x9c, 4, 5, 6];
        let media = MediaPayload::parse(&payload).unwrap();
        assert_eq!(media.frame_count, 2);
        assert_eq!(media.data, &payload[1..]);
        assert_eq!(media.timestamp_span(128), 256);
        assert_eq!(media.timestamp_span(64), 128);

        assert_eq!(MediaPayload::parse(&[]).unwrap_err(), RtpError::Truncated);
        assert_eq!(MediaPayload::parse(&[0]).unwrap_err(), RtpError::BadPayload);
        assert_eq!(
            MediaPayload::parse(&[0x80, 0x9c, 1, 2, 3]).unwrap_err(),
            RtpError::BadPayload
        );
        // Reserved bit 4 is ignored when the frame count is valid.
        let media = MediaPayload::parse(&[0x12, 0x9c, 1, 2, 3]).unwrap();
        assert_eq!(media.frame_count, 2);
        assert_eq!(
            MediaPayload::parse(&[0x10, 0x9c, 1, 2, 3]).unwrap_err(),
            RtpError::BadPayload
        );
    }
}
