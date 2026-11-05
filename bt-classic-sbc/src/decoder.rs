//! Fixed-point SBC decoder.

use crate::config::{
    AllocationMethod, Blocks, ChannelMode, Config, MSBC_SYNC_WORD, SBC_SYNC_WORD,
    SamplingFrequency, Subbands,
};
use crate::crc::Crc8;
use crate::dim;
use crate::error::Error;
use crate::tables::{
    OFFSET_4, OFFSET_8, SYNTH_MATRIX_4_T, SYNTH_MATRIX_8_T, SYNTH_PROTO_4_M0, SYNTH_PROTO_4_M1,
    SYNTH_PROTO_8_M0, SYNTH_PROTO_8_M1,
};

const V_BUFFER_SIZE: usize = 170;
const DECODE_EXTRA_BITS: u32 = 2;

/// Extra shift for the fixed-point reciprocals in [`LEVELS_RECIPROCAL`].
const RECIPROCAL_SHIFT_BASE: u32 = 19;

/// Exact fixed-point reciprocals for `levels = 2^bits - 1`, indexed by `bits`.
///
/// Dequantization computes `floor((x << shift) / levels)` for
/// `x = 2 * audio + 1` (so `x < 2^(bits + 1)`) and `shift <= 18`. Entry `bits`
/// is `ceil(2^(2 * bits + 19) / levels)`, which makes
///
/// ```text
/// floor((x << shift) / levels) == (x * entry) >> (2 * bits + 19 - shift)
/// ```
///
/// exact for every valid `x` and `shift`. The product fits in 64 bits.
const LEVELS_RECIPROCAL: [u64; 17] = build_levels_reciprocals();

const fn build_levels_reciprocals() -> [u64; 17] {
    let mut table = [0u64; 17];
    let mut bits = 1u32;
    while bits <= 16 {
        let levels = (1u64 << bits) - 1;
        let shift = 2 * bits + RECIPROCAL_SHIFT_BASE;
        table[bits as usize] = (1u64 << shift).div_ceil(levels);
        bits += 1;
    }
    table
}

/// Metadata returned after decoding one SBC frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct DecodedFrame {
    /// The frame configuration read from the header.
    pub config: Config,
    /// The number of input bytes consumed by the frame, including padding.
    pub bytes_consumed: usize,
    /// The number of interleaved PCM samples written.
    pub samples: usize,
}

/// A fixed-point SBC decoder.
///
/// The decoder accepts any supported mandatory A2DP configuration. It verifies
/// the header CRC and returns [`Error::BadCrc`] on mismatch. Synthesis-filter
/// state is retained across frames and reset when the channel count or subband
/// count changes.
#[derive(Clone)]
pub struct Decoder {
    v: [[i32; V_BUFFER_SIZE]; 2],
    offset: [[usize; 16]; 2],
    last_subbands: Option<Subbands>,
    last_channels: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Decoder {
    /// Creates a decoder.
    #[must_use]
    pub fn new() -> Self {
        let mut offset = [[0usize; 16]; 2];
        for channel in &mut offset {
            let mut i = 0;
            while i < 16 {
                channel[i] = 10 * i + 10;
                i += 1;
            }
        }
        Self {
            v: [[0; V_BUFFER_SIZE]; 2],
            offset,
            last_subbands: None,
            last_channels: 0,
        }
    }

    /// Resets the synthesis-filter history.
    pub fn reset(&mut self) {
        for channel in &mut self.v {
            channel.fill(0);
        }
        for channel in &mut self.offset {
            let mut i = 0;
            while i < 16 {
                channel[i] = 10 * i + 10;
                i += 1;
            }
        }
        self.last_subbands = None;
        self.last_channels = 0;
    }

    /// Parses an SBC frame header without decoding the payload.
    ///
    /// Frames with the mSBC sync word are decoded with the fixed mSBC
    /// configuration. The mSBC header octets are not parsed because the codec
    /// parameters are implied by the sync word.
    pub fn parse_config(frame: &[u8]) -> Result<Config, Error> {
        if frame.len() < 4 {
            return Err(Error::Truncated);
        }
        if frame[0] == MSBC_SYNC_WORD {
            let config = Config::msbc();
            config.validate()?;
            return Ok(config);
        }
        if frame[0] != SBC_SYNC_WORD {
            return Err(Error::BadSyncWord);
        }
        let config = Config {
            frequency: SamplingFrequency::from_raw(frame[1] >> 6).ok_or(Error::InvalidHeader)?,
            blocks: Blocks::from_raw(frame[1] >> 4).ok_or(Error::InvalidHeader)?,
            channel_mode: ChannelMode::from_raw(frame[1] >> 2).ok_or(Error::InvalidHeader)?,
            allocation: AllocationMethod::from_raw(frame[1] >> 1),
            subbands: Subbands::from_raw(frame[1]),
            bitpool: frame[2],
        };
        config.validate()?;
        Ok(config)
    }

    /// Returns the complete frame length for `frame`, reading only its header.
    pub fn frame_len(frame: &[u8]) -> Result<usize, Error> {
        Ok(Self::parse_config(frame)?.frame_len())
    }

    /// Decodes one complete SBC frame into interleaved `i16` PCM samples.
    ///
    /// `out` must have room for `config.pcm_samples()` values. Trailing input
    /// bytes after the announced frame are ignored.
    pub fn decode(&mut self, frame: &[u8], out: &mut [i16]) -> Result<DecodedFrame, Error> {
        let config = Self::parse_config(frame)?;
        let frame_len = config.frame_len();
        if frame.len() < frame_len {
            return Err(Error::Truncated);
        }
        let frame = &frame[..frame_len];
        if out.len() < config.pcm_samples() {
            return Err(Error::BufferTooSmall);
        }

        // The A2DP mandatory shape and the fixed mSBC shape get a const-generic
        // instantiation, so the block, subband, and channel loops unroll and
        // their bounds and table selections become literals. Everything else
        // uses the generic instantiation, which reads the dimensions from the
        // header. Unlike the encoder, the configuration is chosen by the peer,
        // so the kernel is picked per frame rather than at construction.
        match (config.subbands, config.blocks.count(), config.channels()) {
            (Subbands::Eight, 16, 2) => self.decode_frame::<8, 16, 2>(&config, frame, out),
            (Subbands::Eight, 15, 1) => self.decode_frame::<8, 15, 1>(&config, frame, out),
            _ => self.decode_frame::<0, 0, 0>(&config, frame, out),
        }
    }

    /// Decodes one frame with the frame dimensions fixed at compile time.
    ///
    /// A zero const parameter means "read it from the header", which is the
    /// generic instantiation. The kernels stay out of line for the same reason
    /// the encoder's do: three inlined copies in one function thrash the
    /// instruction cache on small cores.
    #[inline(never)]
    fn decode_frame<const SB: usize, const BLK: usize, const CH: usize>(
        &mut self,
        config: &Config,
        frame: &[u8],
        out: &mut [i16],
    ) -> Result<DecodedFrame, Error> {
        let subbands = dim::<SB>(config.subbands.count());
        let channels = dim::<CH>(config.channels());
        let blocks = dim::<BLK>(config.blocks.count());

        let mut reader = BitReader::new(&frame[4..]);
        let mut crc = Crc8::new();
        crc.update_bits(frame[1] as u32, 8);
        crc.update_bits(frame[2] as u32, 8);

        let mut joint_mask = 0u16;
        if config.is_joint_stereo() {
            let joint = reader.read(subbands as u8)?;
            crc.update_bits(joint, subbands as u8);
            let mut sb = 0;
            while sb + 1 < subbands {
                if joint & (1 << (subbands - 1 - sb)) != 0 {
                    joint_mask |= 1 << sb;
                }
                sb += 1;
            }
        }

        let mut scale_factor = [[0u8; 8]; 2];
        for ch in 0..channels {
            for sb in 0..subbands {
                let value = reader.read(4)?;
                crc.update_bits(value, 4);
                scale_factor[ch][sb] = value as u8;
            }
        }

        if frame[3] != crc.value() {
            return Err(Error::BadCrc);
        }

        let bits = calculate_bits::<SB, CH>(config, &scale_factor);

        // The dequantizer constants depend only on the subband's bit allocation
        // and scale factor, so compute them once per subband instead of once per
        // sample. This mirrors the encoder's per-subband quantizer setup.
        let mut reciprocal = [[0u64; 8]; 2];
        let mut shift_amount = [[0u32; 8]; 2];
        let mut offset = [[0u64; 8]; 2];
        for ch in 0..channels {
            for sb in 0..subbands {
                let coded_bits = bits[ch][sb];
                if coded_bits == 0 {
                    continue;
                }
                let shift = scale_factor[ch][sb] as u32 + 1 + DECODE_EXTRA_BITS;
                let coded_bits = coded_bits as u32;
                reciprocal[ch][sb] = LEVELS_RECIPROCAL[coded_bits as usize];
                shift_amount[ch][sb] = 2 * coded_bits + RECIPROCAL_SHIFT_BASE - shift;
                offset[ch][sb] = 1u64 << shift;
            }
        }

        let mut sample = [[[0i32; 8]; 2]; 16];
        for blk in 0..blocks {
            for ch in 0..channels {
                for sb in 0..subbands {
                    let coded_bits = bits[ch][sb];
                    if coded_bits == 0 {
                        sample[blk][ch][sb] = 0;
                        continue;
                    }
                    let audio = reader.read(coded_bits as u8)?;
                    let x = ((audio as u64) << 1) | 1;
                    let quotient = (x * reciprocal[ch][sb]) >> shift_amount[ch][sb];
                    let value = quotient.wrapping_sub(offset[ch][sb]);
                    sample[blk][ch][sb] = value as i32;
                }
            }
        }

        if config.is_joint_stereo() {
            for blk in 0..blocks {
                for sb in 0..subbands - 1 {
                    if joint_mask & (1 << sb) != 0 {
                        let left = sample[blk][0][sb];
                        let right = sample[blk][1][sb];
                        sample[blk][0][sb] = left + right;
                        sample[blk][1][sb] = left - right;
                    }
                }
            }
        }

        if self.last_subbands != Some(config.subbands) || self.last_channels != channels {
            self.reset();
            self.last_subbands = Some(config.subbands);
            self.last_channels = channels;
        }

        if subbands == 4 {
            for ch in 0..channels {
                for blk in 0..blocks {
                    self.synthesize_4::<CH>(ch, channels, blk, &sample, out);
                }
            }
        } else {
            for ch in 0..channels {
                for blk in 0..blocks {
                    self.synthesize_8::<CH>(ch, channels, blk, &sample, out);
                }
            }
        }

        Ok(DecodedFrame {
            config: *config,
            bytes_consumed: frame.len(),
            samples: config.pcm_samples(),
        })
    }

    fn synthesize_4<const CH: usize>(
        &mut self,
        ch: usize,
        channels: usize,
        blk: usize,
        sample: &[[[i32; 8]; 2]; 16],
        out: &mut [i16],
    ) {
        let channels = dim::<CH>(channels);
        {
            let v = &mut self.v[ch];
            let offset = &mut self.offset[ch];
            let source = &sample[blk][ch];
            let mut acc = [0i32; 8];
            for k in 0..4 {
                let value = source[k];
                let row = &SYNTH_MATRIX_4_T[k];
                for i in 0..8 {
                    acc[i] = acc[i].wrapping_add(row[i].wrapping_mul(value));
                }
            }
            for i in 0..8 {
                if offset[i] == 0 {
                    offset[i] = 79;
                    let mut tail = [0i32; 9];
                    tail.copy_from_slice(&v[0..9]);
                    v[80..89].copy_from_slice(&tail);
                } else {
                    offset[i] -= 1;
                }
                v[offset[i]] = acc[i] >> 15;
            }

            let mut values = [0i16; 4];
            for i in 0..4 {
                let k = (i + 4) & 0xF;
                let idx = i * 5;
                let a: &[i32; 10] = v[offset[i]..offset[i] + 10]
                    .try_into()
                    .expect("synthesis window is in bounds");
                let b: &[i32; 10] = v[offset[k]..offset[k] + 10]
                    .try_into()
                    .expect("synthesis window is in bounds");
                let mut acc0 = 0u32;
                let mut acc1 = 0u32;
                for j in 0..5 {
                    acc0 = acc0.wrapping_add(
                        (a[2 * j] as u32).wrapping_mul(SYNTH_PROTO_4_M0[idx + j] as u32),
                    );
                    acc1 = acc1.wrapping_add(
                        (b[2 * j + 1] as u32).wrapping_mul(SYNTH_PROTO_4_M1[idx + j] as u32),
                    );
                }
                let acc = acc0.wrapping_add(acc1);
                let value = (acc as i32) >> 15;
                values[i] = value.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            }
            if channels == 1 {
                out[blk * 4..blk * 4 + 4].copy_from_slice(&values);
            } else {
                for i in 0..4 {
                    out[(blk * 4 + i) * channels + ch] = values[i];
                }
            }
        }
    }

    fn synthesize_8<const CH: usize>(
        &mut self,
        ch: usize,
        channels: usize,
        blk: usize,
        sample: &[[[i32; 8]; 2]; 16],
        out: &mut [i16],
    ) {
        let channels = dim::<CH>(channels);
        {
            let v = &mut self.v[ch];
            let offset = &mut self.offset[ch];
            let source = &sample[blk][ch];
            let mut acc = [0i32; 16];
            for k in 0..8 {
                let value = source[k];
                let row = &SYNTH_MATRIX_8_T[k];
                for i in 0..16 {
                    acc[i] = acc[i].wrapping_add(row[i].wrapping_mul(value));
                }
            }
            for i in 0..16 {
                if offset[i] == 0 {
                    offset[i] = 159;
                    let mut tail = [0i32; 9];
                    tail.copy_from_slice(&v[0..9]);
                    v[160..169].copy_from_slice(&tail);
                } else {
                    offset[i] -= 1;
                }
                v[offset[i]] = acc[i] >> 15;
            }

            let mut values = [0i16; 8];
            for i in 0..8 {
                let k = (i + 8) & 0xF;
                let idx = i * 5;
                let a: &[i32; 10] = v[offset[i]..offset[i] + 10]
                    .try_into()
                    .expect("synthesis window is in bounds");
                let b: &[i32; 10] = v[offset[k]..offset[k] + 10]
                    .try_into()
                    .expect("synthesis window is in bounds");
                let mut acc0 = 0u32;
                let mut acc1 = 0u32;
                for j in 0..5 {
                    acc0 = acc0.wrapping_add(
                        (a[2 * j] as u32).wrapping_mul(SYNTH_PROTO_8_M0[idx + j] as u32),
                    );
                    acc1 = acc1.wrapping_add(
                        (b[2 * j + 1] as u32).wrapping_mul(SYNTH_PROTO_8_M1[idx + j] as u32),
                    );
                }
                let acc = acc0.wrapping_add(acc1);
                let value = (acc as i32) >> 15;
                values[i] = value.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            }
            if channels == 1 {
                out[blk * 8..blk * 8 + 8].copy_from_slice(&values);
            } else {
                for i in 0..8 {
                    out[(blk * 8 + i) * channels + ch] = values[i];
                }
            }
        }
    }
}

/// MSB-first bit reader backed by a machine word.
///
/// Bytes are loaded into `acc` and fields are extracted directly, which avoids
/// the per-bit loop of a naive reader.
struct BitReader<'a> {
    data: &'a [u8],
    /// Index of the next byte to load.
    byte: usize,
    /// Buffered bits, right-aligned in the low `nbits` bits.
    acc: u64,
    /// Number of buffered bits.
    nbits: u32,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte: 0,
            acc: 0,
            nbits: 0,
        }
    }

    fn read(&mut self, bits: u8) -> Result<u32, Error> {
        let bits = bits as u32;
        debug_assert!(bits <= 32);
        while self.nbits < bits && self.byte < self.data.len() {
            self.acc = (self.acc << 8) | self.data[self.byte] as u64;
            self.byte += 1;
            self.nbits += 8;
        }
        if self.nbits < bits {
            return Err(Error::Truncated);
        }

        self.nbits -= bits;
        let value = (self.acc >> self.nbits) & ((1u64 << bits) - 1);
        Ok(value as u32)
    }
}

fn calculate_bits<const SB: usize, const CH: usize>(
    config: &Config,
    scale_factor: &[[u8; 8]; 2],
) -> [[i32; 8]; 2] {
    let subbands = dim::<SB>(config.subbands.count());
    let channels = dim::<CH>(config.channels());
    let bitpool = config.bitpool as i32;
    let mut bits = [[0i32; 8]; 2];

    // The loudness offset row depends only on the frequency and the subband
    // count, so select it once instead of once per subband.
    let frequency = config.frequency.raw() as usize;
    let offsets: &[i8] = if subbands == 4 {
        &OFFSET_4[frequency]
    } else {
        &OFFSET_8[frequency]
    };

    if channels == 1 || config.is_dual_channel() {
        for ch in 0..channels {
            calculate_channel_bits(
                config,
                scale_factor,
                ch,
                subbands,
                offsets,
                bitpool,
                &mut bits,
            );
        }
    } else {
        calculate_shared_bits(config, scale_factor, subbands, offsets, bitpool, &mut bits);
    }

    bits
}

fn bit_need(
    config: &Config,
    scale_factor: &[[u8; 8]; 2],
    ch: usize,
    sb: usize,
    offsets: &[i8],
) -> i32 {
    match config.allocation {
        AllocationMethod::Snr => scale_factor[ch][sb] as i32,
        AllocationMethod::Loudness => {
            let scale_factor = scale_factor[ch][sb] as i32;
            if scale_factor == 0 {
                -5
            } else {
                let loudness = scale_factor - offsets[sb] as i32;
                if loudness > 0 { loudness / 2 } else { loudness }
            }
        }
    }
}

fn calculate_channel_bits(
    config: &Config,
    scale_factor: &[[u8; 8]; 2],
    ch: usize,
    subbands: usize,
    offsets: &[i8],
    bitpool: i32,
    bits: &mut [[i32; 8]; 2],
) {
    let mut bitneed = [0i32; 8];
    let mut max_bitneed = 0;
    for sb in 0..subbands {
        bitneed[sb] = bit_need(config, scale_factor, ch, sb, offsets);
        max_bitneed = max_bitneed.max(bitneed[sb]);
    }

    let mut bitcount = 0;
    let mut slicecount = 0;
    let mut bitslice = max_bitneed + 1;
    loop {
        bitslice -= 1;
        bitcount += slicecount;
        slicecount = 0;
        for sb in 0..subbands {
            if bitneed[sb] > bitslice + 1 && bitneed[sb] < bitslice + 16 {
                slicecount += 1;
            } else if bitneed[sb] == bitslice + 1 {
                slicecount += 2;
            }
        }
        if bitcount + slicecount >= bitpool {
            break;
        }
    }
    if bitcount + slicecount == bitpool {
        bitcount += slicecount;
        bitslice -= 1;
    }

    for sb in 0..subbands {
        if bitneed[sb] < bitslice + 2 {
            bits[ch][sb] = 0;
        } else {
            bits[ch][sb] = (bitneed[sb] - bitslice).min(16);
        }
    }

    for sb in 0..subbands {
        if bitcount >= bitpool {
            break;
        }
        if (2..16).contains(&bits[ch][sb]) {
            bits[ch][sb] += 1;
            bitcount += 1;
        } else if bitneed[sb] == bitslice + 1 && bitpool > bitcount + 1 {
            bits[ch][sb] = 2;
            bitcount += 2;
        }
    }

    for sb in 0..subbands {
        if bitcount >= bitpool {
            break;
        }
        if bits[ch][sb] < 16 {
            bits[ch][sb] += 1;
            bitcount += 1;
        }
    }
}

fn calculate_shared_bits(
    config: &Config,
    scale_factor: &[[u8; 8]; 2],
    subbands: usize,
    offsets: &[i8],
    bitpool: i32,
    bits: &mut [[i32; 8]; 2],
) {
    let mut bitneed = [[0i32; 8]; 2];
    let mut max_bitneed = 0;
    for ch in 0..2 {
        for sb in 0..subbands {
            bitneed[ch][sb] = bit_need(config, scale_factor, ch, sb, offsets);
            max_bitneed = max_bitneed.max(bitneed[ch][sb]);
        }
    }

    let mut bitcount = 0;
    let mut slicecount = 0;
    let mut bitslice = max_bitneed + 1;
    loop {
        bitslice -= 1;
        bitcount += slicecount;
        slicecount = 0;
        for ch in 0..2 {
            for sb in 0..subbands {
                if bitneed[ch][sb] > bitslice + 1 && bitneed[ch][sb] < bitslice + 16 {
                    slicecount += 1;
                } else if bitneed[ch][sb] == bitslice + 1 {
                    slicecount += 2;
                }
            }
        }
        if bitcount + slicecount >= bitpool {
            break;
        }
    }
    if bitcount + slicecount == bitpool {
        bitcount += slicecount;
        bitslice -= 1;
    }

    for ch in 0..2 {
        for sb in 0..subbands {
            if bitneed[ch][sb] < bitslice + 2 {
                bits[ch][sb] = 0;
            } else {
                bits[ch][sb] = (bitneed[ch][sb] - bitslice).min(16);
            }
        }
    }

    let mut ch = 0;
    let mut sb = 0;
    while bitcount < bitpool {
        if (2..16).contains(&bits[ch][sb]) {
            bits[ch][sb] += 1;
            bitcount += 1;
        } else if bitneed[ch][sb] == bitslice + 1 && bitpool > bitcount + 1 {
            bits[ch][sb] = 2;
            bitcount += 2;
        }
        if ch == 1 {
            ch = 0;
            sb += 1;
            if sb >= subbands {
                break;
            }
        } else {
            ch = 1;
        }
    }

    ch = 0;
    sb = 0;
    while bitcount < bitpool {
        if bits[ch][sb] < 16 {
            bits[ch][sb] += 1;
            bitcount += 1;
        }
        if ch == 1 {
            ch = 0;
            sb += 1;
            if sb >= subbands {
                break;
            }
        } else {
            ch = 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ChannelMode;
    use crate::encoder::Encoder;

    fn read_bits_reference(data: &[u8], bit: &mut usize, bits: u8) -> u32 {
        let mut value = 0u32;
        let mut index = bits;
        while index > 0 {
            index -= 1;
            let byte = data[*bit >> 3];
            let bit_value = (byte >> (7 - (*bit & 7))) & 1;
            value = (value << 1) | bit_value as u32;
            *bit += 1;
        }
        value
    }

    #[test]
    fn bit_reader_matches_a_bit_by_bit_reference() {
        let data = [0b1011_0010, 0b0100_1111, 0xDE, 0xAD, 0xBE, 0xEF, 0x55, 0xAA];
        let widths = [3u8, 5, 8, 4, 4, 1, 7, 12, 16, 4];

        let mut reader = BitReader::new(&data);
        let mut bit = 0;
        for &bits in &widths {
            assert_eq!(
                reader.read(bits),
                Ok(read_bits_reference(&data, &mut bit, bits))
            );
        }
    }

    #[test]
    fn bit_reader_reads_unaligned_fields() {
        let data = [0xDE, 0xAD, 0xBE, 0xEF, 0x12];
        let widths = [3u8, 1, 32, 4];

        let mut reader = BitReader::new(&data);
        let mut bit = 0;
        for &bits in &widths {
            assert_eq!(
                reader.read(bits),
                Ok(read_bits_reference(&data, &mut bit, bits))
            );
        }
    }

    #[test]
    fn bit_reader_rejects_truncated_fields() {
        let mut reader = BitReader::new(&[0xFF]);
        assert_eq!(reader.read(8), Ok(0xFF));
        assert_eq!(reader.read(1), Err(Error::Truncated));

        let mut reader = BitReader::new(&[0xFF, 0x00]);
        assert_eq!(reader.read(12), Ok(0xFF0));
        assert_eq!(reader.read(5), Err(Error::Truncated));

        let mut reader = BitReader::new(&[]);
        assert_eq!(reader.read(1), Err(Error::Truncated));
    }

    #[test]
    fn levels_reciprocals_are_exact() {
        for bits in 1..=16u32 {
            let levels = (1u64 << bits) - 1;
            let reciprocal = LEVELS_RECIPROCAL[bits as usize];
            for audio in 0..(1u32 << bits) {
                let x = ((audio as u64) << 1) | 1;
                for shift in 3..=18u32 {
                    let expected = (x << shift) / levels;
                    let actual = (x * reciprocal) >> (2 * bits + RECIPROCAL_SHIFT_BASE - shift);
                    assert_eq!(actual, expected, "bits={bits} audio={audio} shift={shift}");
                }
            }
        }
    }

    #[test]
    fn parses_a_minimal_header() {
        let frame = [SBC_SYNC_WORD, 0xBD, 53, 0];
        let config = Decoder::parse_config(&frame).unwrap();
        assert_eq!(config.frequency, SamplingFrequency::Hz44100);
        assert_eq!(config.channel_mode, ChannelMode::JointStereo);
        assert_eq!(config.blocks, Blocks::Sixteen);
        assert_eq!(config.subbands, Subbands::Eight);
        assert_eq!(config.bitpool, 53);
        assert_eq!(Decoder::frame_len(&frame), Ok(119));
    }

    #[test]
    fn parses_and_round_trips_msbc() {
        let frame = [MSBC_SYNC_WORD, 0, 0, 0];
        let config = Decoder::parse_config(&frame).unwrap();
        assert_eq!(config, Config::msbc());
        assert_eq!(Decoder::frame_len(&frame), Ok(57));

        let pcm = [0i16; 120];
        let mut encoder = Encoder::new(Config::msbc()).unwrap();
        let mut encoded = [0u8; 57];
        let len = encoder.encode(&pcm, &mut encoded).unwrap();
        assert_eq!(len, 57);
        assert_eq!(encoded[0], MSBC_SYNC_WORD);
        assert_eq!(&encoded[..3], &[MSBC_SYNC_WORD, 0, 0]);

        let mut decoder = Decoder::new();
        let mut decoded = [0i16; 120];
        let info = decoder.decode(&encoded, &mut decoded).unwrap();
        assert_eq!(info.config, Config::msbc());
        assert_eq!(info.samples, 120);
        assert_eq!(info.bytes_consumed, 57);
    }

    #[test]
    fn rejects_bad_headers() {
        assert_eq!(
            Decoder::parse_config(&[0x00, 0xBD, 53, 0]),
            Err(Error::BadSyncWord)
        );
        assert_eq!(
            Decoder::parse_config(&[SBC_SYNC_WORD]),
            Err(Error::Truncated)
        );
        assert_eq!(
            Decoder::parse_config(&[SBC_SYNC_WORD, 0xBD, 0, 0]),
            Err(Error::InvalidParameter)
        );
    }

    #[test]
    fn round_trips_through_the_encoder() {
        let config = Config {
            frequency: SamplingFrequency::Hz44100,
            channel_mode: ChannelMode::JointStereo,
            blocks: Blocks::Sixteen,
            subbands: Subbands::Eight,
            allocation: AllocationMethod::Loudness,
            bitpool: 53,
        };
        let mut encoder = crate::Encoder::new(config).unwrap();
        let mut decoder = Decoder::new();
        let mut frame = [0u8; crate::MAX_FRAME_LEN];
        let mut encoded_pcm = std::vec::Vec::new();
        let mut decoded_pcm = std::vec::Vec::new();
        let mut phase = 0.0f64;
        let step = 2.0 * core::f64::consts::PI * 440.0 / 44100.0;
        for _ in 0..8 {
            let mut pcm = [0i16; 256];
            for i in 0..128 {
                let left = (phase.sin() * 12000.0) as i16;
                let right = (phase.sin() * 9000.0) as i16;
                phase += step;
                pcm[i * 2] = left;
                pcm[i * 2 + 1] = right;
            }
            let len = encoder.encode(&pcm, &mut frame).unwrap();
            let mut out = [0i16; 256];
            let info = decoder.decode(&frame[..len], &mut out).unwrap();
            assert_eq!(info.samples, 256);
            encoded_pcm.extend_from_slice(&pcm);
            decoded_pcm.extend_from_slice(&out);
        }

        // Encoder analysis plus decoder synthesis delays the waveform by
        // `blocks * subbands` samples relative to the input frame. Skip the
        // initial filter transient before measuring.
        let delay = 328 * 2;
        let mut signal = 0f64;
        let mut noise = 0f64;
        for i in (delay + 400)..encoded_pcm.len() {
            let expected = encoded_pcm[i] as f64;
            let actual = decoded_pcm[i - delay] as f64;
            signal += expected * expected;
            noise += (expected - actual) * (expected - actual);
        }
        let snr = 10.0 * (signal / noise.max(1.0)).log10();
        assert!(snr > 20.0, "round-trip SNR too low: {snr}");
    }

    #[test]
    fn rejects_bad_crc() {
        let mut decoder = Decoder::new();
        let mut out = [0i16; 256];
        let mut frame = [0u8; 119];
        frame[0] = SBC_SYNC_WORD;
        frame[1] = 0xBD;
        frame[2] = 53;
        assert_eq!(decoder.decode(&frame, &mut out), Err(Error::BadCrc));
    }
}
