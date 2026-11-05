//! AVDTP SBC codec capabilities and deterministic negotiation.

use crate::config::{
    AllocationMethod, BitpoolPolicy, Blocks, ChannelMode, Config, MAX_BITPOOL, MIN_BITPOOL,
    Preferences, SamplingFrequency, Subbands,
};
use crate::error::Error;

/// The length of an SBC Media Codec capability element, in octets.
pub const CAPABILITY_LEN: usize = 6;

/// Media type Audio in the first capability octet.
pub const MEDIA_TYPE_AUDIO: u8 = 0x00;

/// Media codec type SBC in the second capability octet.
pub const CODEC_TYPE_SBC: u8 = 0x00;

/// The set of SBC configurations advertised in AVDTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Capabilities {
    /// Sampling-frequency mask (`0xF0`).
    pub sampling_frequencies: u8,
    /// Channel-mode mask (`0x0F`).
    pub channel_modes: u8,
    /// Block-length mask (`0xF0`).
    pub blocks: u8,
    /// Subband mask (`0x0C`).
    pub subbands: u8,
    /// Allocation-method mask (`0x03`).
    pub allocation_methods: u8,
    /// Minimum bitpool.
    pub min_bitpool: u8,
    /// Maximum bitpool.
    pub max_bitpool: u8,
}

impl Capabilities {
    /// The mandatory A2DP SBC capability set: 44.1/48 kHz, every channel mode,
    /// 4/8/12/16 blocks, 4/8 subbands, SNR and loudness allocation, bitpool 2-53.
    #[must_use]
    pub const fn a2dp_mandatory() -> Self {
        Self {
            sampling_frequencies: SamplingFrequency::Hz44100.mask()
                | SamplingFrequency::Hz48000.mask(),
            channel_modes: ChannelMode::Mono.mask()
                | ChannelMode::DualChannel.mask()
                | ChannelMode::Stereo.mask()
                | ChannelMode::JointStereo.mask(),
            blocks: Blocks::Four.mask()
                | Blocks::Eight.mask()
                | Blocks::Twelve.mask()
                | Blocks::Sixteen.mask(),
            subbands: Subbands::Four.mask() | Subbands::Eight.mask(),
            allocation_methods: AllocationMethod::Loudness.mask() | AllocationMethod::Snr.mask(),
            min_bitpool: MIN_BITPOOL,
            max_bitpool: MAX_BITPOOL,
        }
    }

    /// Builds capabilities that advertise exactly one configuration.
    #[must_use]
    pub const fn from_config(config: Config) -> Self {
        Self {
            sampling_frequencies: config.frequency.mask(),
            channel_modes: config.channel_mode.mask(),
            blocks: config.blocks.mask(),
            subbands: config.subbands.mask(),
            allocation_methods: config.allocation.mask(),
            min_bitpool: config.bitpool,
            max_bitpool: config.bitpool,
        }
    }

    /// Decodes the six-octet SBC Media Codec capability element.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != CAPABILITY_LEN {
            return Err(Error::InvalidParameter);
        }
        if bytes[0] != MEDIA_TYPE_AUDIO || bytes[1] != CODEC_TYPE_SBC {
            return Err(Error::UnsupportedConfiguration);
        }
        let capabilities = Self {
            sampling_frequencies: bytes[2] & 0xF0,
            channel_modes: bytes[2] & 0x0F,
            blocks: bytes[3] & 0xF0,
            subbands: bytes[3] & 0x0C,
            allocation_methods: bytes[3] & 0x03,
            min_bitpool: bytes[4],
            max_bitpool: bytes[5],
        };
        capabilities.validate()?;
        Ok(capabilities)
    }

    /// Encodes the six-octet SBC Media Codec capability element.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.validate()?;
        if out.len() < CAPABILITY_LEN {
            return Err(Error::BufferTooSmall);
        }
        out[0] = MEDIA_TYPE_AUDIO;
        out[1] = CODEC_TYPE_SBC;
        out[2] = self.sampling_frequencies | self.channel_modes;
        out[3] = self.blocks | self.subbands | self.allocation_methods;
        out[4] = self.min_bitpool;
        out[5] = self.max_bitpool;
        Ok(CAPABILITY_LEN)
    }

    /// Validates the capability masks and bitpool range.
    pub fn validate(&self) -> Result<(), Error> {
        if self.sampling_frequencies & 0x0F != 0
            || self.channel_modes & 0xF0 != 0
            || self.blocks & 0x0F != 0
            || self.subbands & 0xF3 != 0
            || self.allocation_methods & 0xFC != 0
        {
            return Err(Error::InvalidParameter);
        }
        if self.sampling_frequencies == 0
            || self.channel_modes == 0
            || self.blocks == 0
            || self.subbands == 0
            || self.allocation_methods == 0
        {
            return Err(Error::InvalidParameter);
        }
        if self.min_bitpool < MIN_BITPOOL
            || self.max_bitpool > MAX_BITPOOL
            || self.min_bitpool > self.max_bitpool
        {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }

    /// Intersects two capability sets.
    pub fn intersect(&self, other: &Self) -> Result<Self, Error> {
        let capabilities = Self {
            sampling_frequencies: self.sampling_frequencies & other.sampling_frequencies,
            channel_modes: self.channel_modes & other.channel_modes,
            blocks: self.blocks & other.blocks,
            subbands: self.subbands & other.subbands,
            allocation_methods: self.allocation_methods & other.allocation_methods,
            min_bitpool: self.min_bitpool.max(other.min_bitpool),
            max_bitpool: self.max_bitpool.min(other.max_bitpool),
        };
        if capabilities.sampling_frequencies == 0
            || capabilities.channel_modes == 0
            || capabilities.blocks == 0
            || capabilities.subbands == 0
            || capabilities.allocation_methods == 0
            || capabilities.min_bitpool > capabilities.max_bitpool
        {
            return Err(Error::NoCommonConfiguration);
        }
        capabilities.validate()?;
        Ok(capabilities)
    }

    /// Chooses one deterministic configuration and bitpool from this set.
    ///
    /// The preferred values are tried first. If a preference is unavailable,
    /// the codec falls back in this documented order:
    ///
    /// - frequency: 44.1 kHz, 48 kHz, 32 kHz, 16 kHz;
    /// - channel mode: joint stereo, stereo, dual channel, mono;
    /// - blocks: 16, 12, 8, 4;
    /// - subbands: 8, 4;
    /// - allocation: loudness, SNR.
    pub fn select(&self, preferences: &Preferences) -> Result<Config, Error> {
        self.validate()?;
        let frequency = select_frequency(self.sampling_frequencies, preferences.frequency)?;
        let channel_mode = select_channel_mode(self.channel_modes, preferences.channel_mode)?;
        let blocks = select_blocks(self.blocks, preferences.blocks)?;
        let subbands = select_subbands(self.subbands, preferences.subbands)?;
        let allocation = select_allocation(self.allocation_methods, preferences.allocation)?;

        let mut config = Config {
            frequency,
            channel_mode,
            blocks,
            subbands,
            allocation,
            bitpool: self.min_bitpool,
        };
        config.bitpool = preferences
            .bitpool
            .choose(config, self.min_bitpool, self.max_bitpool)?;
        config.validate()?;
        Ok(config)
    }
}

fn has_bit(mask: u8, bit: u8) -> bool {
    mask & bit != 0
}

fn select_frequency(mask: u8, preferred: SamplingFrequency) -> Result<SamplingFrequency, Error> {
    if has_bit(mask, preferred.mask()) {
        return Ok(preferred);
    }
    for frequency in [
        SamplingFrequency::Hz44100,
        SamplingFrequency::Hz48000,
        SamplingFrequency::Hz32000,
        SamplingFrequency::Hz16000,
    ] {
        if has_bit(mask, frequency.mask()) {
            return Ok(frequency);
        }
    }
    Err(Error::NoCommonConfiguration)
}

fn select_channel_mode(mask: u8, preferred: ChannelMode) -> Result<ChannelMode, Error> {
    if has_bit(mask, preferred.mask()) {
        return Ok(preferred);
    }
    for mode in [
        ChannelMode::JointStereo,
        ChannelMode::Stereo,
        ChannelMode::DualChannel,
        ChannelMode::Mono,
    ] {
        if has_bit(mask, mode.mask()) {
            return Ok(mode);
        }
    }
    Err(Error::NoCommonConfiguration)
}

fn select_blocks(mask: u8, preferred: Blocks) -> Result<Blocks, Error> {
    if has_bit(mask, preferred.mask()) {
        return Ok(preferred);
    }
    for blocks in [Blocks::Sixteen, Blocks::Twelve, Blocks::Eight, Blocks::Four] {
        if has_bit(mask, blocks.mask()) {
            return Ok(blocks);
        }
    }
    Err(Error::NoCommonConfiguration)
}

fn select_subbands(mask: u8, preferred: Subbands) -> Result<Subbands, Error> {
    if has_bit(mask, preferred.mask()) {
        return Ok(preferred);
    }
    for subbands in [Subbands::Eight, Subbands::Four] {
        if has_bit(mask, subbands.mask()) {
            return Ok(subbands);
        }
    }
    Err(Error::NoCommonConfiguration)
}

fn select_allocation(mask: u8, preferred: AllocationMethod) -> Result<AllocationMethod, Error> {
    if has_bit(mask, preferred.mask()) {
        return Ok(preferred);
    }
    for allocation in [AllocationMethod::Loudness, AllocationMethod::Snr] {
        if has_bit(mask, allocation.mask()) {
            return Ok(allocation);
        }
    }
    Err(Error::NoCommonConfiguration)
}

/// Chooses a bitpool from an explicit range using `policy`.
pub fn choose_bitpool(
    config: Config,
    min: u8,
    max: u8,
    policy: BitpoolPolicy,
) -> Result<u8, Error> {
    policy.choose(config, min, max)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A2DP_VECTOR: [u8; 6] = [0x00, 0x00, 0x33, 0x27, 0x02, 0x35];

    #[test]
    fn decodes_the_a2dp_capability_vector() {
        let capabilities = Capabilities::decode(&A2DP_VECTOR).unwrap();
        assert_eq!(capabilities.sampling_frequencies, 0x30);
        assert_eq!(capabilities.channel_modes, 0x03);
        assert_eq!(capabilities.blocks, 0x20);
        assert_eq!(capabilities.subbands, 0x04);
        assert_eq!(capabilities.allocation_methods, 0x03);
        assert_eq!(capabilities.min_bitpool, 2);
        assert_eq!(capabilities.max_bitpool, 53);

        let mut encoded = [0u8; CAPABILITY_LEN];
        assert_eq!(capabilities.encode(&mut encoded), Ok(CAPABILITY_LEN));
        assert_eq!(encoded, A2DP_VECTOR);
    }

    #[test]
    fn rejects_malformed_capabilities() {
        assert_eq!(
            Capabilities::decode(&[0x00, 0x00, 0x33, 0x27, 0x02]),
            Err(Error::InvalidParameter)
        );
        let mut bad = A2DP_VECTOR;
        bad[0] = 0x10;
        assert_eq!(
            Capabilities::decode(&bad),
            Err(Error::UnsupportedConfiguration)
        );
        let mut bad = A2DP_VECTOR;
        bad[4] = 54;
        assert_eq!(Capabilities::decode(&bad), Err(Error::InvalidParameter));
        let mut bad = A2DP_VECTOR;
        bad[5] = 1;
        assert_eq!(Capabilities::decode(&bad), Err(Error::InvalidParameter));
    }

    #[test]
    fn intersection_is_deterministic() {
        let local = Capabilities::a2dp_mandatory();
        let remote = Capabilities {
            sampling_frequencies: SamplingFrequency::Hz48000.mask()
                | SamplingFrequency::Hz44100.mask(),
            channel_modes: ChannelMode::JointStereo.mask() | ChannelMode::Mono.mask(),
            blocks: Blocks::Sixteen.mask() | Blocks::Eight.mask(),
            subbands: Subbands::Eight.mask(),
            allocation_methods: AllocationMethod::Loudness.mask(),
            min_bitpool: 10,
            max_bitpool: 40,
        };
        let common = local.intersect(&remote).unwrap();
        let config = common.select(&Preferences::default()).unwrap();
        assert_eq!(config.frequency, SamplingFrequency::Hz44100);
        assert_eq!(config.channel_mode, ChannelMode::JointStereo);
        assert_eq!(config.blocks, Blocks::Sixteen);
        assert_eq!(config.subbands, Subbands::Eight);
        assert_eq!(config.allocation, AllocationMethod::Loudness);
        assert_eq!(config.bitpool, 40);

        let disjoint = Capabilities {
            sampling_frequencies: SamplingFrequency::Hz16000.mask(),
            ..remote
        };
        assert_eq!(
            local.intersect(&disjoint),
            Err(Error::NoCommonConfiguration)
        );
    }

    #[test]
    fn selects_a_config_from_a_single_config_set() {
        let config = Config {
            frequency: SamplingFrequency::Hz48000,
            channel_mode: ChannelMode::Mono,
            blocks: Blocks::Four,
            subbands: Subbands::Four,
            allocation: AllocationMethod::Snr,
            bitpool: 17,
        };
        let capabilities = Capabilities::from_config(config);
        assert_eq!(capabilities.select(&Preferences::default()), Ok(config));
    }
}
