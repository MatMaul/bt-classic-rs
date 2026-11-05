//! mSBC framing for HFP wideband speech.
//!
//! mSBC is the SBC profile used by Hands-Free Profile wideband speech. It has
//! exactly one codec configuration — 16 kHz, mono, 15 blocks, 8 subbands,
//! loudness allocation, and bitpool 26 — and its SBC header octets are zero.
//! The [`Encoder`] and [`Decoder`] already
//! accept [`Config::msbc`] and raw 57-octet mSBC frames. This module adds the
//! HFP-specific pieces:
//!
//! - the two-octet H2 synchronization and sequence header;
//! - the fixed 60-octet SCO/eSCO packet layout (H2, SBC frame, one pad octet);
//! - sequence-gap reporting and simple repeat-and-decay packet-loss
//!   concealment.
//!
//! H2 packets are produced by [`MsbcEncoder::encode_packet`] and consumed by
//! [`MsbcDecoder::decode_packet`]. Use [`MsbcEncoder::encode_frame`] and
//! [`MsbcDecoder::decode_frame`] when the surrounding transport already
//! handles H2 framing.
//!
//! # Example
//!
//! ```
//! use bt_classic_sbc::msbc::{MSBC_PACKET_LEN, MSBC_PCM_SAMPLES, MsbcDecoder, MsbcEncoder};
//!
//! let pcm = [0i16; MSBC_PCM_SAMPLES];
//! let mut encoder = MsbcEncoder::new();
//! let mut decoder = MsbcDecoder::new();
//! let mut packet = [0u8; MSBC_PACKET_LEN];
//! let mut decoded = [0i16; MSBC_PCM_SAMPLES];
//!
//! let len = encoder.encode_packet(&pcm, &mut packet).unwrap();
//! let frame = decoder.decode_packet(&packet[..len], &mut decoded).unwrap();
//! assert_eq!(frame.samples, MSBC_PCM_SAMPLES);
//! assert_eq!(frame.sequence, Some(0));
//! ```

use crate::config::{Config, MSBC_SYNC_WORD};
use crate::decoder::Decoder;
use crate::encoder::Encoder;
use crate::error::Error;

/// The H2 synchronization octet.
pub const H2_SYNC: u8 = 0x01;

/// The H2 header length, in octets.
pub const H2_HEADER_LEN: usize = 2;

/// The mSBC SBC frame length, in octets.
pub const MSBC_FRAME_LEN: usize = Config::msbc().frame_len();

/// The trailing pad octet in an HFP mSBC packet.
pub const MSBC_PADDING_LEN: usize = 1;

/// The complete H2-framed mSBC packet length, in octets.
pub const MSBC_PACKET_LEN: usize = H2_HEADER_LEN + MSBC_FRAME_LEN + MSBC_PADDING_LEN;

/// The number of interleaved PCM samples in one mSBC frame.
pub const MSBC_PCM_SAMPLES: usize = Config::msbc().pcm_samples();

/// Returns the H2 header for `sequence`, which is taken modulo four.
///
/// The second octet has a fixed low nibble of `0x8`. Each bit of the two-bit
/// sequence number is duplicated in the high nibble (`0b00` for zero and
/// `0b11` for one), which lets a receiver validate and recover the sequence
/// number even when some bits are corrupted.
#[must_use]
pub const fn h2_header(sequence: u8) -> [u8; H2_HEADER_LEN] {
    [H2_SYNC, h2_second_byte(sequence)]
}

/// Returns the second H2 header octet for `sequence`.
#[must_use]
pub const fn h2_second_byte(sequence: u8) -> u8 {
    let sequence = sequence & 0x03;
    let high = if sequence & 0x02 != 0 { 0xC0 } else { 0x00 };
    let low = if sequence & 0x01 != 0 { 0x30 } else { 0x00 };
    0x08 | high | low
}

/// Recovers the sequence number from an H2 header's second octet.
///
/// Returns `None` if the octet is not a valid H2 sequence header.
pub const fn h2_sequence(second: u8) -> Option<u8> {
    if second & 0x0F != 0x08 {
        return None;
    }
    let high = second >> 4;
    if ((high >> 1) & 0x05) != (high & 0x05) {
        return None;
    }
    Some(((high & 0x04) >> 1) | (high & 0x01))
}

/// Metadata for one decoded mSBC frame or packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct MsbcFrame {
    /// The fixed mSBC codec configuration.
    pub config: Config,
    /// The H2 sequence number, or `None` for a raw frame without H2 framing.
    pub sequence: Option<u8>,
    /// The number of interleaved PCM samples written.
    pub samples: usize,
    /// The number of missing packets before this one, in `0..=3`.
    ///
    /// This is only non-zero for H2 packets. The caller can use
    /// [`MsbcDecoder::conceal`] to synthesize those missing frames when it
    /// needs a contiguous PCM stream.
    pub lost: u8,
    /// `true` when the output is packet-loss concealment rather than decoded
    /// audio.
    pub concealed: bool,
}

/// An mSBC encoder with H2 packet framing.
#[derive(Clone)]
pub struct MsbcEncoder {
    inner: Encoder,
    sequence: u8,
}

impl Default for MsbcEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl MsbcEncoder {
    /// Creates an mSBC encoder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Encoder::new_msbc(),
            sequence: 0,
        }
    }

    /// Returns the next H2 sequence number.
    #[must_use]
    pub const fn sequence(&self) -> u8 {
        self.sequence
    }

    /// Resets the codec history and the H2 sequence number.
    pub fn reset(&mut self) {
        self.inner.reset();
        self.sequence = 0;
    }

    /// Encodes one raw mSBC frame without H2 framing.
    ///
    /// `pcm` must contain exactly [`MSBC_PCM_SAMPLES`] interleaved samples.
    /// On success the number of bytes written (57) is returned.
    pub fn encode_frame(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, Error> {
        let len = self.inner.encode(pcm, out)?;
        debug_assert_eq!(len, MSBC_FRAME_LEN);
        Ok(len)
    }

    /// Encodes one H2-framed 60-octet mSBC packet.
    ///
    /// `pcm` must contain exactly [`MSBC_PCM_SAMPLES`] interleaved samples.
    /// On success the number of bytes written ([`MSBC_PACKET_LEN`]) is
    /// returned.
    pub fn encode_packet(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, Error> {
        if out.len() < MSBC_PACKET_LEN {
            return Err(Error::BufferTooSmall);
        }
        let frame = &mut out[H2_HEADER_LEN..H2_HEADER_LEN + MSBC_FRAME_LEN];
        let len = self.inner.encode(pcm, frame)?;
        debug_assert_eq!(len, MSBC_FRAME_LEN);
        let header = h2_header(self.sequence);
        self.sequence = (self.sequence + 1) & 0x03;
        out[0] = header[0];
        out[1] = header[1];
        out[MSBC_PACKET_LEN - 1] = 0;
        Ok(MSBC_PACKET_LEN)
    }
}

/// An mSBC decoder with H2 packet framing and basic concealment.
#[derive(Clone)]
pub struct MsbcDecoder {
    inner: Decoder,
    expected_sequence: Option<u8>,
    last: [i16; MSBC_PCM_SAMPLES],
    have_last: bool,
    conceal_count: u8,
}

impl Default for MsbcDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl MsbcDecoder {
    /// Creates an mSBC decoder.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Decoder::new(),
            expected_sequence: None,
            last: [0; MSBC_PCM_SAMPLES],
            have_last: false,
            conceal_count: 0,
        }
    }

    /// Resets the synthesis-filter history, sequence tracking, and
    /// concealment state.
    pub fn reset(&mut self) {
        self.inner.reset();
        self.expected_sequence = None;
        self.last = [0; MSBC_PCM_SAMPLES];
        self.have_last = false;
        self.conceal_count = 0;
    }

    /// Decodes one raw mSBC frame without H2 framing.
    ///
    /// `out` must have room for [`MSBC_PCM_SAMPLES`] samples. The frame must
    /// start with the mSBC sync word; standard `0x9C` SBC frames are rejected.
    pub fn decode_frame(&mut self, frame: &[u8], out: &mut [i16]) -> Result<MsbcFrame, Error> {
        if out.len() < MSBC_PCM_SAMPLES {
            return Err(Error::BufferTooSmall);
        }
        if frame.first() != Some(&MSBC_SYNC_WORD) {
            return Err(if frame.is_empty() {
                Error::Truncated
            } else {
                Error::BadSyncWord
            });
        }
        let info = self.inner.decode(frame, out)?;
        self.remember(out);
        Ok(MsbcFrame {
            config: info.config,
            sequence: None,
            samples: info.samples,
            lost: 0,
            concealed: false,
        })
    }

    /// Decodes one H2-framed mSBC packet.
    ///
    /// Packets normally carry 60 octets (two H2 octets, the 57-octet SBC
    /// frame, and one pad octet); trailing octets are ignored. If the SBC frame
    /// is corrupt or malformed, concealment is written to `out` and the
    /// returned frame has `concealed == true`.
    pub fn decode_packet(&mut self, packet: &[u8], out: &mut [i16]) -> Result<MsbcFrame, Error> {
        if out.len() < MSBC_PCM_SAMPLES {
            return Err(Error::BufferTooSmall);
        }
        if packet.len() < H2_HEADER_LEN + MSBC_FRAME_LEN {
            return Err(Error::Truncated);
        }
        if packet[0] != H2_SYNC {
            return Err(Error::InvalidHeader);
        }
        let sequence = h2_sequence(packet[1]).ok_or(Error::InvalidHeader)?;
        let lost = match self.expected_sequence {
            Some(expected) => (sequence + 4 - expected) & 0x03,
            None => 0,
        };
        self.expected_sequence = Some((sequence + 1) & 0x03);

        let frame = &packet[H2_HEADER_LEN..H2_HEADER_LEN + MSBC_FRAME_LEN];
        match self.inner.decode(frame, out) {
            Ok(info) => {
                self.remember(out);
                Ok(MsbcFrame {
                    config: info.config,
                    sequence: Some(sequence),
                    samples: info.samples,
                    lost,
                    concealed: false,
                })
            }
            Err(_) => {
                let samples = self.conceal(out)?;
                Ok(MsbcFrame {
                    config: Config::msbc(),
                    sequence: Some(sequence),
                    samples,
                    lost,
                    concealed: true,
                })
            }
        }
    }

    /// Writes one frame of packet-loss concealment.
    ///
    /// The concealment repeats the last good frame and halves its amplitude on
    /// each successive loss, reaching silence after several frames. Before any
    /// good frame has been decoded, this writes silence. This is a simple
    /// bounded concealment strategy, not the reference HFP PLC algorithm.
    pub fn conceal(&mut self, out: &mut [i16]) -> Result<usize, Error> {
        if out.len() < MSBC_PCM_SAMPLES {
            return Err(Error::BufferTooSmall);
        }
        if !self.have_last {
            out[..MSBC_PCM_SAMPLES].fill(0);
            return Ok(MSBC_PCM_SAMPLES);
        }
        let shift = self.conceal_count.min(15) as u32;
        let divisor = 1i32 << shift;
        for (dst, src) in out[..MSBC_PCM_SAMPLES].iter_mut().zip(self.last.iter()) {
            // Divide rather than shift so negative samples also decay to zero.
            *dst = (*src as i32 / divisor) as i16;
        }
        self.last.copy_from_slice(&out[..MSBC_PCM_SAMPLES]);
        self.conceal_count = self.conceal_count.saturating_add(1);
        Ok(MSBC_PCM_SAMPLES)
    }

    fn remember(&mut self, out: &[i16]) {
        self.last.copy_from_slice(&out[..MSBC_PCM_SAMPLES]);
        self.have_last = true;
        self.conceal_count = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h2_headers_match_the_hfp_sequence_table() {
        assert_eq!(h2_header(0), [0x01, 0x08]);
        assert_eq!(h2_header(1), [0x01, 0x38]);
        assert_eq!(h2_header(2), [0x01, 0xC8]);
        assert_eq!(h2_header(3), [0x01, 0xF8]);
        assert_eq!(h2_header(4), h2_header(0));
        for sequence in 0..4 {
            assert_eq!(h2_sequence(h2_second_byte(sequence)), Some(sequence));
        }
        assert_eq!(h2_sequence(0x00), None);
        assert_eq!(h2_sequence(0x18), None);
        assert_eq!(h2_sequence(0x28), None);
    }

    #[test]
    fn packet_round_trips_and_reports_sequence_gaps() {
        let mut encoder = MsbcEncoder::new();
        let mut decoder = MsbcDecoder::new();
        let pcm = [1234i16; MSBC_PCM_SAMPLES];
        let mut packets = [[0u8; MSBC_PACKET_LEN]; 4];
        for (index, packet) in packets.iter_mut().enumerate() {
            assert_eq!(encoder.encode_packet(&pcm, packet), Ok(MSBC_PACKET_LEN));
            assert_eq!(packet[0], H2_SYNC);
            assert_eq!(packet[1], h2_second_byte(index as u8));
            assert_eq!(packet[MSBC_PACKET_LEN - 1], 0);
        }

        let mut decoded = [0i16; MSBC_PCM_SAMPLES];
        let first = decoder
            .decode_packet(&packets[0], &mut decoded)
            .expect("first packet decodes");
        assert_eq!(first.sequence, Some(0));
        assert_eq!(first.lost, 0);
        assert!(!first.concealed);
        assert_eq!(first.samples, MSBC_PCM_SAMPLES);

        let third = decoder
            .decode_packet(&packets[2], &mut decoded)
            .expect("third packet decodes");
        assert_eq!(third.sequence, Some(2));
        assert_eq!(third.lost, 1);
        assert!(!third.concealed);
    }

    #[test]
    fn corrupt_frames_are_concealed() {
        let mut encoder = MsbcEncoder::new();
        let mut decoder = MsbcDecoder::new();
        let pcm = [1234i16; MSBC_PCM_SAMPLES];
        let mut packet = [0u8; MSBC_PACKET_LEN];
        encoder.encode_packet(&pcm, &mut packet).unwrap();

        let mut decoded = [0i16; MSBC_PCM_SAMPLES];
        decoder.decode_packet(&packet, &mut decoded).unwrap();

        let mut corrupt = packet;
        corrupt[H2_HEADER_LEN + 3] ^= 0xFF;
        let frame = decoder.decode_packet(&corrupt, &mut decoded).unwrap();
        assert!(frame.concealed);
        assert_eq!(frame.samples, MSBC_PCM_SAMPLES);

        let mut concealed = [0i16; MSBC_PCM_SAMPLES];
        assert_eq!(decoder.conceal(&mut concealed), Ok(MSBC_PCM_SAMPLES));
        assert!(concealed.iter().any(|sample| *sample != 0));
    }

    #[test]
    fn raw_frame_must_use_the_msbc_sync_word() {
        let mut decoder = MsbcDecoder::new();
        let mut out = [0i16; MSBC_PCM_SAMPLES];
        assert_eq!(
            decoder.decode_frame(&[0x9C, 0, 0, 0], &mut out),
            Err(Error::BadSyncWord)
        );
        assert_eq!(decoder.decode_frame(&[], &mut out), Err(Error::Truncated));
    }

    #[test]
    fn rejects_malformed_h2_packets() {
        let mut decoder = MsbcDecoder::new();
        let mut out = [0i16; MSBC_PCM_SAMPLES];
        assert_eq!(
            decoder.decode_packet(&[0x00; MSBC_PACKET_LEN], &mut out),
            Err(Error::InvalidHeader)
        );
        let mut packet = [0u8; MSBC_PACKET_LEN];
        packet[0] = H2_SYNC;
        packet[1] = 0x18;
        assert_eq!(
            decoder.decode_packet(&packet, &mut out),
            Err(Error::InvalidHeader)
        );
        assert_eq!(
            decoder.decode_packet(&packet[..10], &mut out),
            Err(Error::Truncated)
        );
        let mut tiny = [0i16; 1];
        assert_eq!(
            decoder.decode_packet(&packet, &mut tiny),
            Err(Error::BufferTooSmall)
        );
    }
}
