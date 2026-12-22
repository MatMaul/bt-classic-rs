//! SBC frame configuration types and validation.

use crate::error::Error;

/// The number of blocks in an SBC frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Blocks {
    /// Four blocks.
    Four,
    /// Eight blocks.
    Eight,
    /// Twelve blocks.
    Twelve,
    /// Sixteen blocks.
    Sixteen,
    /// Fifteen blocks, used only by mSBC.
    ///
    /// mSBC does not encode the block count in its frame header, so this
    /// variant is not part of [`Blocks::ALL`] and is never advertised in an
    /// AVDTP capability mask.
    Fifteen,
}

impl Blocks {
    /// All standard A2DP block lengths in ascending order.
    pub const ALL: [Self; 4] = [Self::Four, Self::Eight, Self::Twelve, Self::Sixteen];

    /// The number of blocks.
    #[must_use]
    pub const fn count(self) -> usize {
        match self {
            Self::Four => 4,
            Self::Eight => 8,
            Self::Twelve => 12,
            Self::Sixteen => 16,
            Self::Fifteen => 15,
        }
    }

    /// The two-bit frame-header encoding.
    ///
    /// [`Blocks::Fifteen`] is mSBC-only and has no standard frame-header
    /// encoding; this returns zero because the mSBC header bytes are fixed.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Four => 0,
            Self::Eight => 1,
            Self::Twelve => 2,
            Self::Sixteen => 3,
            Self::Fifteen => 0,
        }
    }

    /// The AVDTP capability bit.
    ///
    /// mSBC is negotiated by HFP rather than AVDTP, so
    /// [`Blocks::Fifteen`] has no capability bit.
    #[must_use]
    pub const fn mask(self) -> u8 {
        match self {
            Self::Four => 0x80,
            Self::Eight => 0x40,
            Self::Twelve => 0x20,
            Self::Sixteen => 0x10,
            Self::Fifteen => 0x00,
        }
    }

    /// Decodes the two-bit frame-header encoding.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw & 0x03 {
            0 => Some(Self::Four),
            1 => Some(Self::Eight),
            2 => Some(Self::Twelve),
            _ => Some(Self::Sixteen),
        }
    }
}

/// The number of subbands in an SBC frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Subbands {
    /// Four subbands.
    Four,
    /// Eight subbands.
    Eight,
}

impl Subbands {
    /// All subband counts in ascending order.
    pub const ALL: [Self; 2] = [Self::Four, Self::Eight];

    /// The number of subbands.
    #[must_use]
    pub const fn count(self) -> usize {
        match self {
            Self::Four => 4,
            Self::Eight => 8,
        }
    }

    /// The one-bit frame-header encoding.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Four => 0,
            Self::Eight => 1,
        }
    }

    /// The AVDTP capability bit.
    #[must_use]
    pub const fn mask(self) -> u8 {
        match self {
            Self::Four => 0x08,
            Self::Eight => 0x04,
        }
    }

    /// Decodes the one-bit frame-header encoding.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        if raw & 0x01 == 0 {
            Self::Four
        } else {
            Self::Eight
        }
    }
}

/// The SBC sampling frequency.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SamplingFrequency {
    /// 16 kHz.
    Hz16000,
    /// 32 kHz.
    Hz32000,
    /// 44.1 kHz.
    Hz44100,
    /// 48 kHz.
    Hz48000,
}

impl SamplingFrequency {
    /// All supported frequencies.
    pub const ALL: [Self; 4] = [Self::Hz16000, Self::Hz32000, Self::Hz44100, Self::Hz48000];

    /// The sampling rate in hertz.
    #[must_use]
    pub const fn hertz(self) -> u32 {
        match self {
            Self::Hz16000 => 16_000,
            Self::Hz32000 => 32_000,
            Self::Hz44100 => 44_100,
            Self::Hz48000 => 48_000,
        }
    }

    /// The two-bit frame-header encoding.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Hz16000 => 0,
            Self::Hz32000 => 1,
            Self::Hz44100 => 2,
            Self::Hz48000 => 3,
        }
    }

    /// The AVDTP capability bit.
    #[must_use]
    pub const fn mask(self) -> u8 {
        match self {
            Self::Hz16000 => 0x80,
            Self::Hz32000 => 0x40,
            Self::Hz44100 => 0x20,
            Self::Hz48000 => 0x10,
        }
    }

    /// Decodes the two-bit frame-header encoding.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw & 0x03 {
            0 => Some(Self::Hz16000),
            1 => Some(Self::Hz32000),
            2 => Some(Self::Hz44100),
            _ => Some(Self::Hz48000),
        }
    }
}

/// The SBC channel mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ChannelMode {
    /// Single channel.
    Mono,
    /// Two independent channels, each with its own bitpool.
    DualChannel,
    /// Two channels with a shared bitpool.
    Stereo,
    /// Stereo with per-subband mid/side coding.
    JointStereo,
}

impl ChannelMode {
    /// All channel modes.
    pub const ALL: [Self; 4] = [
        Self::Mono,
        Self::DualChannel,
        Self::Stereo,
        Self::JointStereo,
    ];

    /// The number of coded channels.
    #[must_use]
    pub const fn channels(self) -> usize {
        match self {
            Self::Mono => 1,
            Self::DualChannel | Self::Stereo | Self::JointStereo => 2,
        }
    }

    /// The two-bit frame-header encoding.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Mono => 0,
            Self::DualChannel => 1,
            Self::Stereo => 2,
            Self::JointStereo => 3,
        }
    }

    /// The AVDTP capability bit.
    #[must_use]
    pub const fn mask(self) -> u8 {
        match self {
            Self::Mono => 0x08,
            Self::DualChannel => 0x04,
            Self::Stereo => 0x02,
            Self::JointStereo => 0x01,
        }
    }

    /// Decodes the two-bit frame-header encoding.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw & 0x03 {
            0 => Some(Self::Mono),
            1 => Some(Self::DualChannel),
            2 => Some(Self::Stereo),
            _ => Some(Self::JointStereo),
        }
    }
}

/// The SBC bit-allocation method.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AllocationMethod {
    /// Signal-to-noise ratio allocation.
    Snr,
    /// Loudness allocation.
    Loudness,
}

impl AllocationMethod {
    /// Both allocation methods.
    pub const ALL: [Self; 2] = [Self::Loudness, Self::Snr];

    /// The one-bit frame-header encoding.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::Loudness => 0,
            Self::Snr => 1,
        }
    }

    /// The AVDTP capability bit.
    #[must_use]
    pub const fn mask(self) -> u8 {
        match self {
            Self::Snr => 0x02,
            Self::Loudness => 0x01,
        }
    }

    /// Decodes the one-bit frame-header encoding.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        if raw & 0x01 == 0 {
            Self::Loudness
        } else {
            Self::Snr
        }
    }
}

/// The minimum bitpool value in the A2DP SBC bitpool field.
pub const MIN_BITPOOL: u8 = 2;

/// The maximum bitpool value in the A2DP SBC bitpool field (§4.3.2.6).
pub const MAX_BITPOOL: u8 = 250;

/// The high-quality bitpool minimum an A2DP SNK must support.
///
/// A2DP §4.3.2.6 requires at least bitpool 2 through the High Quality value
/// in Table 4.7 (at most 53 for 44.1 kHz joint stereo). A decoder may support
/// larger values; this codec accepts every value within [`MAX_BITPOOL`] and
/// the B.5.1 mode/subband bound.
pub const A2DP_MANDATORY_MAX_BITPOOL: u8 = 53;

/// The mSBC bitpool.
pub const MSBC_BITPOOL: u8 = 26;

/// The SBC frame sync word.
pub const SBC_SYNC_WORD: u8 = 0x9C;

/// The mSBC frame sync word.
pub const MSBC_SYNC_WORD: u8 = 0xAD;

/// The largest supported SBC frame, in bytes.
///
/// Derived from the B.5.1 bitpool bounds with [`MAX_BITPOOL`]: dual channel,
/// 16 blocks, 8 subbands, bitpool 128 (`4 + 8 + 16 * 128 * 2 / 8 = 524`).
pub const MAX_FRAME_LEN: usize = 524;

/// Returns the B.5.1 maximum bitpool for `channel_mode` and `subbands`.
#[must_use]
pub const fn max_bitpool_for(channel_mode: ChannelMode, subbands: Subbands) -> u8 {
    let multiplier: usize = match channel_mode {
        ChannelMode::Mono | ChannelMode::DualChannel => 16,
        ChannelMode::Stereo | ChannelMode::JointStereo => 32,
    };
    let limit = multiplier * subbands.count();
    if limit > MAX_BITPOOL as usize {
        MAX_BITPOOL
    } else {
        limit as u8
    }
}

/// The largest interleaved PCM frame supported by the codec, in samples.
pub const MAX_PCM_SAMPLES: usize = 256;

/// A complete SBC frame configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Config {
    /// Sampling frequency.
    pub frequency: SamplingFrequency,
    /// Channel mode.
    pub channel_mode: ChannelMode,
    /// Number of blocks.
    pub blocks: Blocks,
    /// Number of subbands.
    pub subbands: Subbands,
    /// Bit-allocation method.
    pub allocation: AllocationMethod,
    /// Bitpool value.
    pub bitpool: u8,
}

impl Config {
    /// The fixed mSBC configuration: 16 kHz, mono, 15 blocks, 8 subbands,
    /// loudness allocation, and bitpool 26.
    #[must_use]
    pub const fn msbc() -> Self {
        Self {
            frequency: SamplingFrequency::Hz16000,
            channel_mode: ChannelMode::Mono,
            blocks: Blocks::Fifteen,
            subbands: Subbands::Eight,
            allocation: AllocationMethod::Loudness,
            bitpool: MSBC_BITPOOL,
        }
    }

    /// Returns `true` if this is the mSBC configuration.
    #[must_use]
    pub const fn is_msbc(&self) -> bool {
        matches!(self.blocks, Blocks::Fifteen)
    }

    /// Returns the sync word for this configuration.
    #[must_use]
    pub const fn sync_word(&self) -> u8 {
        if self.is_msbc() {
            MSBC_SYNC_WORD
        } else {
            SBC_SYNC_WORD
        }
    }

    /// Validates the configuration.
    pub fn validate(&self) -> Result<(), Error> {
        if self.is_msbc() {
            // mSBC has exactly one configuration. Rejecting everything else
            // keeps `Blocks::Fifteen` from leaking into standard SBC paths.
            if *self != Self::msbc() {
                return Err(Error::UnsupportedConfiguration);
            }
            return Ok(());
        }
        if self.bitpool < MIN_BITPOOL || self.bitpool > MAX_BITPOOL {
            return Err(Error::InvalidParameter);
        }
        if self.bitpool > max_bitpool_for(self.channel_mode, self.subbands) {
            return Err(Error::InvalidParameter);
        }
        if self.frame_len() > MAX_FRAME_LEN {
            return Err(Error::UnsupportedConfiguration);
        }
        Ok(())
    }

    /// Returns the number of coded channels.
    #[must_use]
    pub const fn channels(&self) -> usize {
        self.channel_mode.channels()
    }

    /// Returns `true` if the mode uses joint stereo coding.
    #[must_use]
    pub const fn is_joint_stereo(&self) -> bool {
        matches!(self.channel_mode, ChannelMode::JointStereo)
    }

    /// Returns `true` if each channel has its own bitpool.
    #[must_use]
    pub const fn is_dual_channel(&self) -> bool {
        matches!(self.channel_mode, ChannelMode::DualChannel)
    }

    /// Returns the number of interleaved PCM samples in one frame.
    #[must_use]
    pub const fn pcm_samples(&self) -> usize {
        self.blocks.count() * self.subbands.count() * self.channels()
    }

    /// Returns the number of PCM frames (one sample per channel) in one SBC frame.
    #[must_use]
    pub const fn pcm_frames(&self) -> usize {
        self.blocks.count() * self.subbands.count()
    }

    /// Returns the encoded frame length for the configured bitpool.
    #[must_use]
    pub const fn frame_len(&self) -> usize {
        self.frame_len_for(self.bitpool)
    }

    /// Returns the encoded frame length for an arbitrary bitpool.
    #[must_use]
    pub const fn frame_len_for(&self, bitpool: u8) -> usize {
        let subbands = self.subbands.count();
        let channels = self.channels();
        let blocks = self.blocks.count();
        let dual = if self.is_dual_channel() { 1 } else { 0 };
        let joint = if self.is_joint_stereo() { 1 } else { 0 };

        4 + (4 * subbands * channels) / 8
            + (blocks * bitpool as usize * (1 + dual) + joint * subbands).div_ceil(8)
    }

    /// Returns the first frame-header octet after the sync word.
    ///
    /// mSBC fixes this octet to zero; its codec parameters are implied by the
    /// `0xAD` sync word.
    #[must_use]
    pub const fn header_octet(&self) -> u8 {
        if self.is_msbc() {
            return 0;
        }
        (self.frequency.raw() << 6)
            | (self.blocks.raw() << 4)
            | (self.channel_mode.raw() << 2)
            | (self.allocation.raw() << 1)
            | self.subbands.raw()
    }

    /// Returns the bitpool octet written in the frame header.
    ///
    /// mSBC fixes this octet to zero; the coded bitpool is still
    /// [`Config::bitpool`].
    #[must_use]
    pub const fn header_bitpool(&self) -> u8 {
        if self.is_msbc() { 0 } else { self.bitpool }
    }

    /// Returns a copy of this configuration with a different bitpool.
    #[must_use]
    pub const fn with_bitpool(mut self, bitpool: u8) -> Self {
        self.bitpool = bitpool;
        self
    }
}

/// A deterministic preference list used when negotiating a single configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Preferences {
    /// Preferred sampling frequency.
    pub frequency: SamplingFrequency,
    /// Preferred channel mode.
    pub channel_mode: ChannelMode,
    /// Preferred block length.
    pub blocks: Blocks,
    /// Preferred subband count.
    pub subbands: Subbands,
    /// Preferred allocation method.
    pub allocation: AllocationMethod,
    /// Bitpool selection policy.
    pub bitpool: BitpoolPolicy,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            frequency: SamplingFrequency::Hz44100,
            channel_mode: ChannelMode::JointStereo,
            blocks: Blocks::Sixteen,
            subbands: Subbands::Eight,
            allocation: AllocationMethod::Loudness,
            bitpool: BitpoolPolicy::TargetBitrate(328_000),
        }
    }
}

/// The policy used to choose a bitpool from the negotiated range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum BitpoolPolicy {
    /// Choose the largest bitpool that fits the target bitrate, in bits per second.
    TargetBitrate(u32),
    /// Choose the largest bitpool whose frame fits the packet budget, in bytes.
    MaxPacketBytes(u16),
    /// Use this bitpool exactly; it must lie inside the negotiated range.
    Fixed(u8),
}

impl BitpoolPolicy {
    /// Chooses a bitpool for `config` within `[min, max]`.
    ///
    /// The default A2DP high-quality point is 328 kbit/s for 44.1/48 kHz
    /// joint-stereo audio. A policy never returns a value below `min`; if the
    /// requested budget cannot even carry `min`, `min` is returned so the caller
    /// can still stream at the lowest negotiated quality.
    pub const fn choose(self, config: Config, min: u8, max: u8) -> Result<u8, Error> {
        if min < MIN_BITPOOL
            || max > MAX_BITPOOL
            || min > max
            || max > max_bitpool_for(config.channel_mode, config.subbands)
        {
            return Err(Error::InvalidParameter);
        }
        match self {
            Self::Fixed(value) => {
                if value < min || value > max {
                    Err(Error::InvalidParameter)
                } else {
                    Ok(value)
                }
            }
            Self::MaxPacketBytes(bytes) => Ok(best_fit_bitpool(config, min, max, bytes as usize)),
            Self::TargetBitrate(rate) => {
                let samples = config.pcm_frames() as u64;
                let bytes = (rate as u64)
                    .saturating_mul(samples)
                    .saturating_div(config.frequency.hertz() as u64 * 8);
                Ok(best_fit_bitpool(config, min, max, bytes as usize))
            }
        }
    }
}

const fn best_fit_bitpool(config: Config, min: u8, max: u8, budget: usize) -> u8 {
    if budget < config.frame_len_for(min) {
        return min;
    }
    let mut bitpool = min;
    while bitpool < max {
        let next = bitpool + 1;
        if config.frame_len_for(next) > budget {
            break;
        }
        bitpool = next;
    }
    bitpool
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msbc_configuration_is_fixed() {
        let config = Config::msbc();
        assert!(config.is_msbc());
        assert_eq!(config.sync_word(), MSBC_SYNC_WORD);
        assert_eq!(config.frame_len(), 57);
        assert_eq!(config.pcm_samples(), 120);
        assert_eq!(config.pcm_frames(), 120);
        assert_eq!(config.header_octet(), 0);
        assert_eq!(config.header_bitpool(), 0);
        assert_eq!(config.validate(), Ok(()));
        assert_eq!(Blocks::Fifteen.count(), 15);
        assert_eq!(Blocks::Fifteen.mask(), 0);
        assert!(!Blocks::ALL.contains(&Blocks::Fifteen));

        let wrong_frequency = Config {
            frequency: SamplingFrequency::Hz44100,
            ..config
        };
        assert_eq!(
            wrong_frequency.validate(),
            Err(Error::UnsupportedConfiguration)
        );
        let wrong_bitpool = config.with_bitpool(27);
        assert_eq!(
            wrong_bitpool.validate(),
            Err(Error::UnsupportedConfiguration)
        );
    }

    #[test]
    fn header_round_trips() {
        let config = Config {
            frequency: SamplingFrequency::Hz44100,
            channel_mode: ChannelMode::JointStereo,
            blocks: Blocks::Sixteen,
            subbands: Subbands::Eight,
            allocation: AllocationMethod::Loudness,
            bitpool: 53,
        };
        assert_eq!(config.header_octet(), 0xBD);
        assert_eq!(Blocks::Sixteen.raw(), 3);
        assert_eq!(Subbands::Eight.raw(), 1);
        assert_eq!(ChannelMode::JointStereo.raw(), 3);
        assert_eq!(AllocationMethod::Loudness.raw(), 0);
    }

    #[test]
    fn frame_lengths_match_the_a2dp_formula() {
        let config = Config {
            frequency: SamplingFrequency::Hz44100,
            channel_mode: ChannelMode::JointStereo,
            blocks: Blocks::Sixteen,
            subbands: Subbands::Eight,
            allocation: AllocationMethod::Loudness,
            bitpool: 53,
        };
        assert_eq!(config.frame_len(), 119);

        let mono = Config {
            channel_mode: ChannelMode::Mono,
            subbands: Subbands::Four,
            blocks: Blocks::Sixteen,
            bitpool: 53,
            ..config
        };
        assert_eq!(mono.frame_len(), 112);

        let dual = Config {
            channel_mode: ChannelMode::DualChannel,
            subbands: Subbands::Eight,
            blocks: Blocks::Sixteen,
            bitpool: 53,
            ..config
        };
        assert_eq!(dual.frame_len(), 224);
    }

    #[test]
    fn validates_bitpool_range() {
        let config = Config {
            frequency: SamplingFrequency::Hz48000,
            channel_mode: ChannelMode::Stereo,
            blocks: Blocks::Eight,
            subbands: Subbands::Eight,
            allocation: AllocationMethod::Snr,
            bitpool: 2,
        };
        assert_eq!(config.validate(), Ok(()));
        assert_eq!(
            config.with_bitpool(1).validate(),
            Err(Error::InvalidParameter)
        );
        assert_eq!(config.with_bitpool(54).validate(), Ok(()));
        assert_eq!(config.with_bitpool(250).validate(), Ok(()));
        assert_eq!(
            config.with_bitpool(251).validate(),
            Err(Error::InvalidParameter)
        );

        // B.5.1: mono with four subbands allows at most 16 * 4 = 64.
        let mono = Config {
            channel_mode: ChannelMode::Mono,
            subbands: Subbands::Four,
            bitpool: 64,
            ..config
        };
        assert_eq!(mono.validate(), Ok(()));
        assert_eq!(
            mono.with_bitpool(65).validate(),
            Err(Error::InvalidParameter)
        );
    }

    #[test]
    fn high_bitpool_frames_fit_the_frame_buffer() {
        let dual = Config {
            frequency: SamplingFrequency::Hz44100,
            channel_mode: ChannelMode::DualChannel,
            blocks: Blocks::Sixteen,
            subbands: Subbands::Eight,
            allocation: AllocationMethod::Loudness,
            bitpool: 128,
        };
        assert_eq!(dual.validate(), Ok(()));
        assert_eq!(dual.frame_len(), MAX_FRAME_LEN);

        let stereo = Config {
            channel_mode: ChannelMode::JointStereo,
            bitpool: 250,
            ..dual
        };
        assert_eq!(stereo.validate(), Ok(()));
        assert!(stereo.frame_len() <= MAX_FRAME_LEN);
    }

    #[test]
    fn bitpool_policy_prefers_the_budget() {
        let config = Config {
            frequency: SamplingFrequency::Hz44100,
            channel_mode: ChannelMode::JointStereo,
            blocks: Blocks::Sixteen,
            subbands: Subbands::Eight,
            allocation: AllocationMethod::Loudness,
            bitpool: 53,
        };
        // 328 kbit/s at 44.1 kHz with 128 samples per frame is about 119 bytes.
        assert_eq!(
            BitpoolPolicy::TargetBitrate(328_000).choose(config, 2, 53),
            Ok(53)
        );
        assert_eq!(
            BitpoolPolicy::MaxPacketBytes(64).choose(config, 2, 53),
            Ok(25)
        );
        assert_eq!(BitpoolPolicy::Fixed(30).choose(config, 2, 53), Ok(30));
        assert_eq!(
            BitpoolPolicy::Fixed(60).choose(config, 2, 53),
            Err(Error::InvalidParameter)
        );
    }
}
