//! Fixed-point SBC encoder.

use crate::config::{AllocationMethod, Blocks, Config, MAX_FRAME_LEN, SBC_SYNC_WORD, Subbands};
use crate::crc::Crc8;
use crate::error::Error;
use crate::tables::{
    ANALYSIS_4_EVEN, ANALYSIS_4_ODD, ANALYSIS_8_EVEN, ANALYSIS_8_ODD, OFFSET_4, OFFSET_8,
};

/// The SBC frame sync word.
pub const SYNC_WORD: u8 = SBC_SYNC_WORD;

const X_BUFFER_SIZE: usize = 328;
const SCALE_OUT_BITS: u32 = 15;

/// Returns `N` when it is a compile-time dimension, or `runtime` for the
/// generic kernel instantiation (which passes zero).
#[inline(always)]
const fn dim<const N: usize>(runtime: usize) -> usize {
    if N == 0 { runtime } else { N }
}

/// The encoder kernel selected at construction.
///
/// The two common configurations get a const-generic instantiation so the
/// block, subband, and channel loops unroll and their bounds become literal.
/// Everything else uses the generic instantiation, which reads the dimensions
/// from the configuration at run time.
#[derive(Clone, Copy)]
enum Kernel {
    Generic,
    /// Eight subbands, sixteen blocks, two channels (A2DP stereo and joint
    /// stereo).
    A2dpStereo,
    /// The fixed mSBC configuration: eight subbands, fifteen blocks, mono.
    Msbc,
}

/// A fixed-point SBC encoder.
///
/// The encoder owns a bounded analysis-filter history. [`encode`](Self::encode)
/// consumes exactly one frame of interleaved `i16` PCM samples and writes one
/// complete SBC frame, including the CRC octet. The output is deterministic:
/// the same input and configuration always produce the same bytes.
#[derive(Clone)]
pub struct Encoder {
    config: Config,
    kernel: Kernel,
    x: [[i16; X_BUFFER_SIZE]; 2],
    position: usize,
    sample: [[[i32; 8]; 2]; 16],
    scale_factor: [[u8; 8]; 2],
    bits: [[i32; 8]; 2],
    // Analysis constants alternate odd/even with every block. Standard SBC
    // block counts are multiples of four, so a frame always starts on the odd
    // set and this stays true. mSBC uses fifteen blocks, which toggles the
    // parity once per frame, so it has to persist across frames.
    analysis_odd: bool,
}

impl Encoder {
    /// Creates an encoder for `config`.
    pub fn new(config: Config) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self::from_config(config))
    }

    /// Creates an encoder for the fixed mSBC configuration.
    pub(crate) fn new_msbc() -> Self {
        Self::from_config(Config::msbc())
    }

    fn from_config(config: Config) -> Self {
        let mut x = [[0i16; X_BUFFER_SIZE]; 2];
        let position = (X_BUFFER_SIZE - config.subbands.count() * 9) & !7;
        // The C reference initializes its history to zero; keep that explicit.
        for channel in &mut x {
            channel.fill(0);
        }
        let kernel = if config.subbands == Subbands::Eight
            && config.blocks == Blocks::Sixteen
            && config.channels() == 2
        {
            Kernel::A2dpStereo
        } else if config.is_msbc() {
            Kernel::Msbc
        } else {
            Kernel::Generic
        };
        Self {
            config,
            kernel,
            x,
            position,
            sample: [[[0; 8]; 2]; 16],
            scale_factor: [[0; 8]; 2],
            bits: [[0; 8]; 2],
            analysis_odd: true,
        }
    }

    /// Returns the encoder configuration.
    pub const fn config(&self) -> Config {
        self.config
    }

    /// Returns the encoded frame length in bytes.
    pub const fn frame_len(&self) -> usize {
        self.config.frame_len()
    }

    /// Returns the number of interleaved PCM samples consumed by one frame.
    pub const fn pcm_samples(&self) -> usize {
        self.config.pcm_samples()
    }

    /// Resets the analysis-filter history.
    pub fn reset(&mut self) {
        for channel in &mut self.x {
            channel.fill(0);
        }
        self.position = (X_BUFFER_SIZE - self.config.subbands.count() * 9) & !7;
        self.sample = [[[0; 8]; 2]; 16];
        self.scale_factor = [[0; 8]; 2];
        self.bits = [[0; 8]; 2];
        self.analysis_odd = true;
    }

    /// Encodes one frame from interleaved PCM samples.
    ///
    /// `pcm` must contain exactly [`pcm_samples`](Self::pcm_samples) values.
    /// On success the number of bytes written (the frame length) is returned.
    pub fn encode(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, Error> {
        if pcm.len() != self.config.pcm_samples() {
            return Err(Error::InvalidSampleCount);
        }
        let frame_len = self.config.frame_len();
        if out.len() < frame_len {
            return Err(Error::BufferTooSmall);
        }

        match self.kernel {
            Kernel::A2dpStereo => self.encode_frame::<8, 16, 2>(pcm, out),
            Kernel::Msbc => self.encode_frame::<8, 15, 1>(pcm, out),
            Kernel::Generic => self.encode_frame::<0, 0, 0>(pcm, out),
        }
    }

    /// Encodes one frame with the frame dimensions fixed at compile time.
    ///
    /// A zero const parameter means "read it from the configuration", which is
    /// the generic kernel. Specialized instantiations pass the real values so
    /// the loops unroll and the bounds fold to literals.
    // The kernel bodies are dispatched from `encode`; keeping them out of line
    // stops the three instantiations from being merged into one oversized
    // function that thrashes the instruction cache on small cores.
    #[inline(never)]
    fn encode_frame<const SB: usize, const BLK: usize, const CH: usize>(
        &mut self,
        pcm: &[i16],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let frame_len = self.config.frame_len();
        let subbands = dim::<SB>(self.config.subbands.count());
        let channels = dim::<CH>(self.config.channels());
        let blocks = dim::<BLK>(self.config.blocks.count());

        if subbands == 4 {
            self.process_input_4s::<SB, BLK, CH>(pcm);
        } else {
            self.process_input_8s::<SB, BLK, CH>(pcm);
        }
        self.analyze::<SB, BLK, CH>();

        let joint = if self.config.is_joint_stereo() {
            self.calculate_scale_factors_joint::<SB, BLK>()
        } else {
            self.calculate_scale_factors::<SB, BLK, CH>();
            0
        };
        self.calculate_bits::<SB, CH>();

        let header = self.config.header_octet();
        let bitpool = self.config.header_bitpool();
        // The payload bit count is fixed by the configuration and the frame
        // length rounds it up to whole bytes, so every byte up to `frame_len`
        // is written below. No clearing pass is needed.
        out[0] = self.config.sync_word();
        out[1] = header;
        out[2] = bitpool;

        let mut crc = Crc8::new();
        crc.update_bits(header as u32, 8);
        crc.update_bits(bitpool as u32, 8);

        let mut writer = BitWriter::new(&mut out[4..]);
        if self.config.is_joint_stereo() {
            writer.write(joint as u32, subbands as u8);
            crc.update_bits(joint as u32, subbands as u8);
        }

        for ch in 0..channels {
            for sb in 0..subbands {
                let scale_factor = self.scale_factor[ch][sb] as u32;
                writer.write(scale_factor, 4);
                crc.update_bits(scale_factor, 4);
            }
        }

        // The quantizer constants only depend on the bit allocation and the
        // scale factors, so compute them once per subband instead of once per
        // sample.
        let mut levels = [[0u32; 8]; 2];
        let mut deltas = [[0u32; 8]; 2];
        let mut masks = [[0u32; 8]; 2];
        for ch in 0..channels {
            for sb in 0..subbands {
                let bits = self.bits[ch][sb];
                if bits == 0 {
                    continue;
                }
                let scale_factor = self.scale_factor[ch][sb] as u32;
                levels[ch][sb] = ((1u32 << bits) - 1) << (32 - (scale_factor + SCALE_OUT_BITS + 2));
                deltas[ch][sb] = 1u32 << (scale_factor + SCALE_OUT_BITS + 1);
                masks[ch][sb] = if bits >= 32 {
                    u32::MAX
                } else {
                    (1u32 << bits) - 1
                };
            }
        }

        for blk in 0..blocks {
            for ch in 0..channels {
                let bits_row = &self.bits[ch];
                let sample_row = &self.sample[blk][ch];
                for sb in 0..subbands {
                    let bits = bits_row[sb];
                    if bits == 0 {
                        continue;
                    }
                    let sample = deltas[ch][sb].wrapping_add(sample_row[sb] as u32) as u64;
                    let quantized = ((levels[ch][sb] as u64 * sample) >> 32) as u32;
                    writer.write(quantized & masks[ch][sb], bits as u8);
                }
            }
        }

        writer.pad();
        // The bit allocation fills exactly the advertised payload, which is
        // what lets `write` skip its per-field capacity check.
        debug_assert_eq!(writer.byte, frame_len - 4, "payload must fill the frame");
        out[3] = crc.value();
        Ok(frame_len)
    }

    fn process_input_4s<const SB: usize, const BLK: usize, const CH: usize>(
        &mut self,
        pcm: &[i16],
    ) {
        let channels = dim::<CH>(self.config.channels());
        let mut nsamples =
            dim::<SB>(self.config.subbands.count()) * dim::<BLK>(self.config.blocks.count());

        if self.position < nsamples {
            for ch in 0..channels {
                let mut k = 0;
                while k < 36 {
                    self.x[ch][X_BUFFER_SIZE - 40 + k] = self.x[ch][self.position + k];
                    k += 1;
                }
            }
            self.position = X_BUFFER_SIZE - 40;
        }

        let mut p = 0;
        while nsamples >= 8 {
            self.position -= 8;
            for ch in 0..channels {
                let x = &mut self.x[ch];
                let base = self.position;
                x[base] = pcm[p + 7 * channels + ch];
                x[base + 1] = pcm[p + 3 * channels + ch];
                x[base + 2] = pcm[p + 6 * channels + ch];
                x[base + 3] = pcm[p + 4 * channels + ch];
                x[base + 4] = pcm[p + ch];
                x[base + 5] = pcm[p + 2 * channels + ch];
                x[base + 6] = pcm[p + channels + ch];
                x[base + 7] = pcm[p + 5 * channels + ch];
            }
            p += 8 * channels;
            nsamples -= 8;
        }
    }

    fn process_input_8s<const SB: usize, const BLK: usize, const CH: usize>(
        &mut self,
        pcm: &[i16],
    ) {
        let channels = dim::<CH>(self.config.channels());
        let mut nsamples =
            dim::<SB>(self.config.subbands.count()) * dim::<BLK>(self.config.blocks.count());

        if self.position < nsamples {
            for ch in 0..channels {
                let mut k = 0;
                while k < 72 {
                    self.x[ch][X_BUFFER_SIZE - 72 + k] = self.x[ch][self.position + k];
                    k += 1;
                }
            }
            self.position = X_BUFFER_SIZE - 72;
        }

        let mut p = 0;
        if self.position % 16 == 8 {
            self.position -= 8;
            nsamples -= 8;
            for ch in 0..channels {
                let x = &mut self.x[ch];
                let base = self.position;
                x[base] = pcm[p + 7 * channels + ch];
                x[base + 2] = pcm[p + 6 * channels + ch];
                x[base + 3] = pcm[p + ch];
                x[base + 4] = pcm[p + 5 * channels + ch];
                x[base + 5] = pcm[p + channels + ch];
                x[base + 6] = pcm[p + 4 * channels + ch];
                x[base + 7] = pcm[p + 2 * channels + ch];
                x[base + 8] = pcm[p + 3 * channels + ch];
            }
            p += 8 * channels;
        }

        while nsamples >= 16 {
            self.position -= 16;
            for ch in 0..channels {
                let x = &mut self.x[ch];
                let base = self.position;
                x[base] = pcm[p + 15 * channels + ch];
                x[base + 1] = pcm[p + 7 * channels + ch];
                x[base + 2] = pcm[p + 14 * channels + ch];
                x[base + 3] = pcm[p + 8 * channels + ch];
                x[base + 4] = pcm[p + 13 * channels + ch];
                x[base + 5] = pcm[p + 9 * channels + ch];
                x[base + 6] = pcm[p + 12 * channels + ch];
                x[base + 7] = pcm[p + 10 * channels + ch];
                x[base + 8] = pcm[p + 11 * channels + ch];
                x[base + 9] = pcm[p + 3 * channels + ch];
                x[base + 10] = pcm[p + 6 * channels + ch];
                x[base + 11] = pcm[p + ch];
                x[base + 12] = pcm[p + 5 * channels + ch];
                x[base + 13] = pcm[p + channels + ch];
                x[base + 14] = pcm[p + 4 * channels + ch];
                x[base + 15] = pcm[p + 2 * channels + ch];
            }
            p += 16 * channels;
            nsamples -= 16;
        }

        if nsamples == 8 {
            self.position -= 8;
            for ch in 0..channels {
                let base = self.position;
                self.x[ch][base - 7] = pcm[p + 7 * channels + ch];
                self.x[ch][base + 1] = pcm[p + 3 * channels + ch];
                self.x[ch][base + 2] = pcm[p + 6 * channels + ch];
                self.x[ch][base + 3] = pcm[p + ch];
                self.x[ch][base + 4] = pcm[p + 5 * channels + ch];
                self.x[ch][base + 5] = pcm[p + channels + ch];
                self.x[ch][base + 6] = pcm[p + 4 * channels + ch];
                self.x[ch][base + 7] = pcm[p + 2 * channels + ch];
            }
        }
    }

    fn analyze<const SB: usize, const BLK: usize, const CH: usize>(&mut self) {
        let channels = dim::<CH>(self.config.channels());
        let blocks = dim::<BLK>(self.config.blocks.count());
        let subbands = dim::<SB>(self.config.subbands.count());
        // mSBC alone uses a block count that is not a multiple of four. Its
        // analysis parity carries across the frame boundary, mirroring the
        // reference encoder's one-block-at-a-time path.
        let per_block = !blocks.is_multiple_of(4);
        if subbands == 4 {
            for ch in 0..channels {
                if per_block {
                    let x = self.position as isize - 4 + (blocks * 4) as isize;
                    self.analyze_blocks_4s(ch, x, blocks, self.analysis_odd);
                } else {
                    let mut x = self.position as isize - 16 + (blocks * 4) as isize;
                    let mut blk = 0;
                    while blk < blocks {
                        self.analyze_4b_4s(ch, x, blk);
                        x -= 16;
                        blk += 4;
                    }
                }
            }
        } else {
            for ch in 0..channels {
                if per_block {
                    let x = self.position as isize - 8 + (blocks * 8) as isize;
                    self.analyze_blocks_8s(ch, x, blocks, self.analysis_odd);
                } else {
                    let mut x = self.position as isize - 32 + (blocks * 8) as isize;
                    let mut blk = 0;
                    while blk < blocks {
                        self.analyze_4b_8s(ch, x, blk);
                        x -= 32;
                        blk += 4;
                    }
                }
            }
        }
        if per_block && !blocks.is_multiple_of(2) {
            self.analysis_odd = !self.analysis_odd;
        }
    }

    /// Analyzes one block at a time with statically selected constants.
    ///
    /// The starting parity is the only thing that varies at runtime, so the
    /// branch is taken once per frame instead of once per block and the
    /// constant tables stay visible to the optimizer.
    fn analyze_blocks_4s(&mut self, ch: usize, mut x: isize, blocks: usize, start_odd: bool) {
        let mut blk = 0;
        if start_odd {
            while blk + 2 <= blocks {
                self.analyze_4(ch, x, blk, &ANALYSIS_4_ODD);
                self.analyze_4(ch, x - 4, blk + 1, &ANALYSIS_4_EVEN);
                x -= 8;
                blk += 2;
            }
            if blk < blocks {
                self.analyze_4(ch, x, blk, &ANALYSIS_4_ODD);
            }
        } else {
            while blk + 2 <= blocks {
                self.analyze_4(ch, x, blk, &ANALYSIS_4_EVEN);
                self.analyze_4(ch, x - 4, blk + 1, &ANALYSIS_4_ODD);
                x -= 8;
                blk += 2;
            }
            if blk < blocks {
                self.analyze_4(ch, x, blk, &ANALYSIS_4_EVEN);
            }
        }
    }

    fn analyze_blocks_8s(&mut self, ch: usize, mut x: isize, blocks: usize, start_odd: bool) {
        let mut blk = 0;
        if start_odd {
            while blk + 2 <= blocks {
                self.analyze_8(ch, x, blk, &ANALYSIS_8_ODD);
                self.analyze_8(ch, x - 8, blk + 1, &ANALYSIS_8_EVEN);
                x -= 16;
                blk += 2;
            }
            if blk < blocks {
                self.analyze_8(ch, x, blk, &ANALYSIS_8_ODD);
            }
        } else {
            while blk + 2 <= blocks {
                self.analyze_8(ch, x, blk, &ANALYSIS_8_EVEN);
                self.analyze_8(ch, x - 8, blk + 1, &ANALYSIS_8_ODD);
                x -= 16;
                blk += 2;
            }
            if blk < blocks {
                self.analyze_8(ch, x, blk, &ANALYSIS_8_EVEN);
            }
        }
    }

    fn analyze_4b_4s(&mut self, ch: usize, x: isize, blk: usize) {
        self.analyze_4(ch, x + 12, blk, &ANALYSIS_4_ODD);
        self.analyze_4(ch, x + 8, blk + 1, &ANALYSIS_4_EVEN);
        self.analyze_4(ch, x + 4, blk + 2, &ANALYSIS_4_ODD);
        self.analyze_4(ch, x, blk + 3, &ANALYSIS_4_EVEN);
    }

    fn analyze_4b_8s(&mut self, ch: usize, x: isize, blk: usize) {
        self.analyze_8(ch, x + 24, blk, &ANALYSIS_8_ODD);
        self.analyze_8(ch, x + 16, blk + 1, &ANALYSIS_8_EVEN);
        self.analyze_8(ch, x + 8, blk + 2, &ANALYSIS_8_ODD);
        self.analyze_8(ch, x, blk + 3, &ANALYSIS_8_EVEN);
    }

    #[inline(always)]
    fn analyze_4(&mut self, ch: usize, x: isize, blk: usize, constants: &[i16; 56]) {
        // The caller guarantees that a full 40-sample analysis window is in
        // bounds. Taking a fixed-size reference once removes the per-tap bounds
        // checks and exposes the paired multiply-accumulate pattern to the
        // auto-vectorizer.
        let start = x as usize;
        let window: &[i16; 40] = self.x[ch][start..start + 40]
            .try_into()
            .expect("analysis window is in bounds");

        let mut t1 = [1i32 << (16 - 1); 4];
        for hop in (0..40).step_by(8) {
            for j in 0..4 {
                let pair = (window[hop + 2 * j] as i32)
                    .wrapping_mul(constants[hop + 2 * j] as i32)
                    .wrapping_add(
                        (window[hop + 2 * j + 1] as i32)
                            .wrapping_mul(constants[hop + 2 * j + 1] as i32),
                    );
                t1[j] = t1[j].wrapping_add(pair);
            }
        }

        let mut t2 = [0i16; 4];
        for i in 0..4 {
            t2[i] = (t1[i] >> 16) as i16;
        }

        let mut out = [0i32; 4];
        for i in 0..2 {
            let even = t2[i * 2] as i32;
            let odd = t2[i * 2 + 1] as i32;
            let base = 40 + i * 8;
            for j in 0..4 {
                let pair = even
                    .wrapping_mul(constants[base + 2 * j] as i32)
                    .wrapping_add(odd.wrapping_mul(constants[base + 2 * j + 1] as i32));
                out[j] = out[j].wrapping_add(pair);
            }
        }

        self.sample[blk][ch][..4].copy_from_slice(&out);
    }

    #[inline(always)]
    fn analyze_8(&mut self, ch: usize, x: isize, blk: usize, constants: &[i16; 144]) {
        // See `analyze_4`: one fixed-size window reference, paired
        // multiply-accumulates, no per-tap bounds checks.
        let start = x as usize;
        let window: &[i16; 80] = self.x[ch][start..start + 80]
            .try_into()
            .expect("analysis window is in bounds");

        let mut t1 = [1i32 << (16 - 1); 8];
        for hop in (0..80).step_by(16) {
            for j in 0..8 {
                let pair = (window[hop + 2 * j] as i32)
                    .wrapping_mul(constants[hop + 2 * j] as i32)
                    .wrapping_add(
                        (window[hop + 2 * j + 1] as i32)
                            .wrapping_mul(constants[hop + 2 * j + 1] as i32),
                    );
                t1[j] = t1[j].wrapping_add(pair);
            }
        }

        let mut t2 = [0i16; 8];
        for i in 0..8 {
            t2[i] = (t1[i] >> 16) as i16;
        }

        let mut out = [0i32; 8];
        for i in 0..4 {
            let even = t2[i * 2] as i32;
            let odd = t2[i * 2 + 1] as i32;
            let base = 80 + i * 16;
            for j in 0..8 {
                let pair = even
                    .wrapping_mul(constants[base + 2 * j] as i32)
                    .wrapping_add(odd.wrapping_mul(constants[base + 2 * j + 1] as i32));
                out[j] = out[j].wrapping_add(pair);
            }
        }

        self.sample[blk][ch].copy_from_slice(&out);
    }

    fn calculate_scale_factors<const SB: usize, const BLK: usize, const CH: usize>(&mut self) {
        let channels = dim::<CH>(self.config.channels());
        let subbands = dim::<SB>(self.config.subbands.count());
        let blocks = dim::<BLK>(self.config.blocks.count());
        for ch in 0..channels {
            // Accumulate all subbands in one pass so the block loop exposes
            // eight independent, branch-free maximum searches.
            let mut x = [1u32 << SCALE_OUT_BITS; 8];
            for blk in 0..blocks {
                let sample = &self.sample[blk][ch];
                for sb in 0..subbands {
                    x[sb] |= sample[sb].unsigned_abs().saturating_sub(1);
                }
            }
            for sb in 0..subbands {
                let scale_factor = 31 - SCALE_OUT_BITS - x[sb].leading_zeros();
                self.scale_factor[ch][sb] = clamp_scale_factor(scale_factor);
            }
        }
    }

    fn calculate_scale_factors_joint<const SB: usize, const BLK: usize>(&mut self) -> u16 {
        let subbands = dim::<SB>(self.config.subbands.count());
        let blocks = dim::<BLK>(self.config.blocks.count());
        let last = subbands - 1;
        let mut joint = 0u16;

        let mut x = 1u32 << SCALE_OUT_BITS;
        let mut y = 1u32 << SCALE_OUT_BITS;
        for blk in 0..blocks {
            let left = self.sample[blk][0][last].unsigned_abs();
            let right = self.sample[blk][1][last].unsigned_abs();
            if left != 0 {
                x |= left - 1;
            }
            if right != 0 {
                y |= right - 1;
            }
        }
        self.scale_factor[0][last] = clamp_scale_factor(31 - SCALE_OUT_BITS - x.leading_zeros());
        self.scale_factor[1][last] = clamp_scale_factor(31 - SCALE_OUT_BITS - y.leading_zeros());

        let mut sb = last;
        while sb > 0 {
            sb -= 1;
            let mut sum = [0i32; 16];
            let mut diff = [0i32; 16];
            let mut x = 1u32 << SCALE_OUT_BITS;
            let mut y = 1u32 << SCALE_OUT_BITS;
            for blk in 0..blocks {
                let left = self.sample[blk][0][sb];
                let right = self.sample[blk][1][sb];
                sum[blk] = (left >> 1) + (right >> 1);
                diff[blk] = (left >> 1) - (right >> 1);
                let left = left.unsigned_abs();
                let right = right.unsigned_abs();
                if left != 0 {
                    x |= left - 1;
                }
                if right != 0 {
                    y |= right - 1;
                }
            }
            let normal_left = 31 - SCALE_OUT_BITS - x.leading_zeros();
            let normal_right = 31 - SCALE_OUT_BITS - y.leading_zeros();
            self.scale_factor[0][sb] = clamp_scale_factor(normal_left);
            self.scale_factor[1][sb] = clamp_scale_factor(normal_right);

            let mut x = 1u32 << SCALE_OUT_BITS;
            let mut y = 1u32 << SCALE_OUT_BITS;
            for blk in 0..blocks {
                let sum = sum[blk].unsigned_abs();
                let diff = diff[blk].unsigned_abs();
                if sum != 0 {
                    x |= sum - 1;
                }
                if diff != 0 {
                    y |= diff - 1;
                }
            }
            let joint_left = 31 - SCALE_OUT_BITS - x.leading_zeros();
            let joint_right = 31 - SCALE_OUT_BITS - y.leading_zeros();

            if normal_left + normal_right > joint_left + joint_right {
                joint |= 1 << (subbands - 1 - sb);
                self.scale_factor[0][sb] = clamp_scale_factor(joint_left);
                self.scale_factor[1][sb] = clamp_scale_factor(joint_right);
                for blk in 0..blocks {
                    self.sample[blk][0][sb] = sum[blk];
                    self.sample[blk][1][sb] = diff[blk];
                }
            }
        }

        joint
    }

    fn calculate_bits<const SB: usize, const CH: usize>(&mut self) {
        let bitpool = self.config.bitpool as i32;
        let frequency = self.config.frequency.raw() as usize;
        let channels = dim::<CH>(self.config.channels());

        if channels == 1 || self.config.is_dual_channel() {
            for ch in 0..channels {
                self.calculate_channel_bits::<SB>(ch, bitpool, frequency);
            }
        } else {
            self.calculate_shared_bits::<SB>(bitpool, frequency);
        }
    }

    fn calculate_channel_bits<const SB: usize>(
        &mut self,
        ch: usize,
        bitpool: i32,
        frequency: usize,
    ) {
        let subbands = dim::<SB>(self.config.subbands.count());
        let mut bitneed = [0i32; 8];
        let mut max_bitneed = 0;
        match self.config.allocation {
            AllocationMethod::Snr => {
                for sb in 0..subbands {
                    bitneed[sb] = self.scale_factor[ch][sb] as i32;
                    max_bitneed = max_bitneed.max(bitneed[sb]);
                }
            }
            AllocationMethod::Loudness => {
                for sb in 0..subbands {
                    let scale_factor = self.scale_factor[ch][sb] as i32;
                    let loudness = if scale_factor == 0 {
                        -5
                    } else {
                        let offset = match self.config.subbands {
                            Subbands::Four => OFFSET_4[frequency][sb] as i32,
                            Subbands::Eight => OFFSET_8[frequency][sb] as i32,
                        };
                        let loudness = scale_factor - offset;
                        if loudness > 0 { loudness / 2 } else { loudness }
                    };
                    bitneed[sb] = loudness;
                    max_bitneed = max_bitneed.max(loudness);
                }
            }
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
                self.bits[ch][sb] = 0;
            } else {
                let mut bits = bitneed[sb] - bitslice;
                if bits > 16 {
                    bits = 16;
                }
                self.bits[ch][sb] = bits;
            }
        }

        for sb in 0..subbands {
            if bitcount >= bitpool {
                break;
            }
            let bits = self.bits[ch][sb];
            if (2..16).contains(&bits) {
                self.bits[ch][sb] += 1;
                bitcount += 1;
            } else if bitneed[sb] == bitslice + 1 && bitpool > bitcount + 1 {
                self.bits[ch][sb] = 2;
                bitcount += 2;
            }
        }

        for sb in 0..subbands {
            if bitcount >= bitpool {
                break;
            }
            if self.bits[ch][sb] < 16 {
                self.bits[ch][sb] += 1;
                bitcount += 1;
            }
        }
    }

    fn calculate_shared_bits<const SB: usize>(&mut self, bitpool: i32, frequency: usize) {
        let subbands = dim::<SB>(self.config.subbands.count());
        let mut bitneed = [[0i32; 8]; 2];
        let mut max_bitneed = 0;
        match self.config.allocation {
            AllocationMethod::Snr => {
                for ch in 0..2 {
                    for sb in 0..subbands {
                        bitneed[ch][sb] = self.scale_factor[ch][sb] as i32;
                        max_bitneed = max_bitneed.max(bitneed[ch][sb]);
                    }
                }
            }
            AllocationMethod::Loudness => {
                for ch in 0..2 {
                    for sb in 0..subbands {
                        let scale_factor = self.scale_factor[ch][sb] as i32;
                        let loudness = if scale_factor == 0 {
                            -5
                        } else {
                            let offset = match self.config.subbands {
                                Subbands::Four => OFFSET_4[frequency][sb] as i32,
                                Subbands::Eight => OFFSET_8[frequency][sb] as i32,
                            };
                            let loudness = scale_factor - offset;
                            if loudness > 0 { loudness / 2 } else { loudness }
                        };
                        bitneed[ch][sb] = loudness;
                        max_bitneed = max_bitneed.max(loudness);
                    }
                }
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
                    self.bits[ch][sb] = 0;
                } else {
                    let mut bits = bitneed[ch][sb] - bitslice;
                    if bits > 16 {
                        bits = 16;
                    }
                    self.bits[ch][sb] = bits;
                }
            }
        }

        let mut ch = 0;
        let mut sb = 0;
        while bitcount < bitpool {
            let bits = self.bits[ch][sb];
            if (2..16).contains(&bits) {
                self.bits[ch][sb] += 1;
                bitcount += 1;
            } else if bitneed[ch][sb] == bitslice + 1 && bitpool > bitcount + 1 {
                self.bits[ch][sb] = 2;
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
            if self.bits[ch][sb] < 16 {
                self.bits[ch][sb] += 1;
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
}

/// Clamps a computed scale factor to the four-bit SBC field.
const fn clamp_scale_factor(value: u32) -> u8 {
    if value > 15 { 15 } else { value as u8 }
}

/// Returns the frame length for a configuration, capped to the largest frame
/// the encoder supports.
pub const fn max_frame_len() -> usize {
    MAX_FRAME_LEN
}

/// MSB-first bit writer backed by a machine word.
///
/// Bits are accumulated in `acc` and flushed one byte at a time, which avoids
/// the per-bit branch and shift of a naive writer. The buffer is expected to
/// hold the whole frame: the encoder checks the caller's buffer once against
/// the frame length and the bit allocation fills it exactly, so `write` does
/// not re-check capacity per field.
struct BitWriter<'a> {
    out: &'a mut [u8],
    /// Index of the next byte to flush.
    byte: usize,
    /// Pending bits, right-aligned in the low `nbits` bits.
    acc: u64,
    /// Number of pending bits. It is below eight between writes.
    nbits: u32,
}

impl<'a> BitWriter<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self {
            out,
            byte: 0,
            acc: 0,
            nbits: 0,
        }
    }

    #[inline]
    fn write(&mut self, value: u32, bits: u8) {
        let bits = bits as u32;
        debug_assert!(bits <= 32);
        debug_assert!(
            self.byte * 8 + self.nbits as usize + bits as usize <= self.out.len() * 8,
            "bit writer overflow; the frame length must cover the payload"
        );

        let mask = (1u64 << bits) - 1;
        self.acc = (self.acc << bits) | (value as u64 & mask);
        self.nbits += bits;
        while self.nbits >= 8 {
            self.nbits -= 8;
            self.out[self.byte] = (self.acc >> self.nbits) as u8;
            self.byte += 1;
        }
        // Drop the bits that were just flushed; only the low `nbits` remain
        // pending for the next write.
        self.acc &= (1u64 << self.nbits) - 1;
    }

    /// Writes the pending bits and zero-fills the rest of the last byte.
    fn pad(&mut self) {
        if self.nbits != 0 {
            let shift = 8 - self.nbits;
            self.out[self.byte] = (self.acc << shift) as u8;
            self.byte += 1;
            self.nbits = 0;
            self.acc = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Blocks, ChannelMode, SamplingFrequency, Subbands};

    #[test]
    fn encodes_a_silent_frame_deterministically() {
        let config = Config {
            frequency: SamplingFrequency::Hz44100,
            channel_mode: ChannelMode::JointStereo,
            blocks: Blocks::Sixteen,
            subbands: Subbands::Eight,
            allocation: AllocationMethod::Loudness,
            bitpool: 53,
        };
        let mut encoder = Encoder::new(config).unwrap();
        let pcm = [0i16; 256];
        let mut first = [0u8; MAX_FRAME_LEN];
        let mut second = [0u8; MAX_FRAME_LEN];
        let len = encoder.encode(&pcm, &mut first).unwrap();
        assert_eq!(len, config.frame_len());
        encoder.encode(&pcm, &mut second).unwrap();
        assert_eq!(first[..len], second[..len]);
        assert_eq!(first[0], SYNC_WORD);
        assert_eq!(first[1], 0xBD);
        assert_eq!(first[2], 53);
    }

    fn write_bits_reference(out: &mut [u8], fields: &[(u32, u8)]) -> usize {
        let mut bit = 0;
        for &(value, bits) in fields {
            let mut index = bits;
            while index > 0 {
                index -= 1;
                let byte = bit >> 3;
                let shift = 7 - (bit & 7);
                if (value >> index) & 1 != 0 {
                    out[byte] |= 1 << shift;
                }
                bit += 1;
            }
        }
        bit.div_ceil(8)
    }

    #[test]
    fn bit_writer_matches_a_bit_by_bit_reference() {
        let fields = [
            (0b0, 1u8),
            (0b101, 3),
            (0xFFFF, 16),
            (0xDEAD_BEEF, 32),
            (0, 0),
            (0xABCD, 12),
            (0x7F, 7),
            (0x1F, 5),
            (0x00, 8),
            (0b1111_1111_1111, 5),
        ];

        let mut actual = [0u8; 64];
        let mut writer = BitWriter::new(&mut actual);
        for &(value, bits) in &fields {
            writer.write(value, bits);
        }
        writer.pad();

        let mut expected = [0u8; 64];
        let used = write_bits_reference(&mut expected, &fields);
        assert_eq!(&actual[..used], &expected[..used]);
        assert!(actual[used..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn bit_writer_zero_pads_the_last_byte() {
        let mut out = [0u8; 1];
        let mut writer = BitWriter::new(&mut out);
        writer.write(0b101, 3);
        writer.pad();
        assert_eq!(out, [0b1010_0000]);
    }

    #[test]
    fn rejects_wrong_sample_count() {
        let config = Config {
            frequency: SamplingFrequency::Hz48000,
            channel_mode: ChannelMode::Mono,
            blocks: Blocks::Four,
            subbands: Subbands::Four,
            allocation: AllocationMethod::Snr,
            bitpool: 16,
        };
        let mut encoder = Encoder::new(config).unwrap();
        let mut out = [0u8; MAX_FRAME_LEN];
        assert_eq!(
            encoder.encode(&[0; 15], &mut out),
            Err(Error::InvalidSampleCount)
        );
        assert_eq!(
            encoder.encode(&[0; 16], &mut [0u8; 4]),
            Err(Error::BufferTooSmall)
        );
    }
}
