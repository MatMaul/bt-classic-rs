//! AVDTP SBC codec capabilities and deterministic negotiation.

use crate::config::{
    A2DP_MANDATORY_MAX_BITPOOL, AllocationMethod, BitpoolPolicy, Blocks, ChannelMode, Config,
    MAX_BITPOOL, MIN_BITPOOL, Preferences, SamplingFrequency, Subbands, max_bitpool_for,
};
use crate::error::Error;

/// The length of an SBC Media Codec capability element, in octets.
pub const CAPABILITY_LEN: usize = 6;

/// The maximum bitpool value defined by A2DP.
pub const MAX_BITPOOL_VALUE: u8 = MAX_BITPOOL;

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

/// A single-value SBC configuration request from Set Configuration or
/// Reconfigure.
///
/// The bitpool is a range because A2DP carries minimum and maximum bitpool
/// values in these procedures; the other fields each select exactly one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Configuration {
    /// Selected sampling frequency.
    pub frequency: SamplingFrequency,
    /// Selected channel mode.
    pub channel_mode: ChannelMode,
    /// Selected block length.
    pub blocks: Blocks,
    /// Selected number of subbands.
    pub subbands: Subbands,
    /// Selected allocation method.
    pub allocation: AllocationMethod,
    /// Minimum bitpool value.
    pub min_bitpool: u8,
    /// Maximum bitpool value.
    pub max_bitpool: u8,
}

/// Why a single-value SBC configuration was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ConfigurationError {
    /// The SBC codec-specific information elements are not four octets long.
    #[display("invalid SBC configuration length")]
    InvalidLength,
    /// No sampling frequency or more than one was selected.
    #[display("invalid SBC sampling frequency")]
    InvalidSamplingFrequency,
    /// The selected sampling frequency is not supported locally.
    #[display("unsupported SBC sampling frequency")]
    UnsupportedSamplingFrequency,
    /// No channel mode or more than one was selected.
    #[display("invalid SBC channel mode")]
    InvalidChannelMode,
    /// The selected channel mode is not supported locally.
    #[display("unsupported SBC channel mode")]
    UnsupportedChannelMode,
    /// No block length or more than one was selected.
    #[display("invalid SBC block length")]
    InvalidBlockLength,
    /// The selected block length is not supported locally.
    #[display("unsupported SBC block length")]
    UnsupportedBlockLength,
    /// No subband count or more than one was selected.
    #[display("invalid SBC subband count")]
    InvalidSubbands,
    /// The selected subband count is not supported locally.
    #[display("unsupported SBC subband count")]
    UnsupportedSubbands,
    /// No allocation method or more than one was selected.
    #[display("invalid SBC allocation method")]
    InvalidAllocationMethod,
    /// The selected allocation method is not supported locally.
    #[display("unsupported SBC allocation method")]
    UnsupportedAllocationMethod,
    /// The minimum bitpool value is outside its protocol-defined range or
    /// exceeds the maximum.
    #[display("invalid SBC minimum bitpool")]
    InvalidMinimumBitpool,
    /// The minimum bitpool value is not supported locally.
    #[display("unsupported SBC minimum bitpool")]
    UnsupportedMinimumBitpool,
    /// The maximum bitpool value is outside its protocol-defined range or
    /// exceeds the B.5.1 bound for the selected channel mode and subbands.
    #[display("invalid SBC maximum bitpool")]
    InvalidMaximumBitpool,
    /// The maximum bitpool value is not supported locally.
    #[display("unsupported SBC maximum bitpool")]
    UnsupportedMaximumBitpool,
}

impl Configuration {
    /// Decodes the four SBC codec-specific information elements from a Set
    /// Configuration or Reconfigure request.
    ///
    /// Each bitfield must select exactly one value, and the bitpool range must
    /// be valid for the selected channel mode and subbands (§B.5.1).
    pub fn decode(parameters: &[u8]) -> Result<Self, ConfigurationError> {
        if parameters.len() != 4 {
            return Err(ConfigurationError::InvalidLength);
        }
        let sampling = parameters[0] & 0xF0;
        let frequency = match sampling {
            0x80 => SamplingFrequency::Hz16000,
            0x40 => SamplingFrequency::Hz32000,
            0x20 => SamplingFrequency::Hz44100,
            0x10 => SamplingFrequency::Hz48000,
            _ => return Err(ConfigurationError::InvalidSamplingFrequency),
        };
        let mode = parameters[0] & 0x0F;
        let channel_mode = match mode {
            0x08 => ChannelMode::Mono,
            0x04 => ChannelMode::DualChannel,
            0x02 => ChannelMode::Stereo,
            0x01 => ChannelMode::JointStereo,
            _ => return Err(ConfigurationError::InvalidChannelMode),
        };
        let block = parameters[1] & 0xF0;
        let blocks = match block {
            0x80 => Blocks::Four,
            0x40 => Blocks::Eight,
            0x20 => Blocks::Twelve,
            0x10 => Blocks::Sixteen,
            _ => return Err(ConfigurationError::InvalidBlockLength),
        };
        let subband = parameters[1] & 0x0C;
        let subbands = match subband {
            0x08 => Subbands::Four,
            0x04 => Subbands::Eight,
            _ => return Err(ConfigurationError::InvalidSubbands),
        };
        let allocation = match parameters[1] & 0x03 {
            0x02 => AllocationMethod::Snr,
            0x01 => AllocationMethod::Loudness,
            _ => return Err(ConfigurationError::InvalidAllocationMethod),
        };
        let min_bitpool = parameters[2];
        let max_bitpool = parameters[3];
        if !(MIN_BITPOOL..=MAX_BITPOOL_VALUE).contains(&max_bitpool) {
            return Err(ConfigurationError::InvalidMaximumBitpool);
        }
        if min_bitpool < MIN_BITPOOL || min_bitpool > max_bitpool {
            return Err(ConfigurationError::InvalidMinimumBitpool);
        }
        if max_bitpool > max_bitpool_for(channel_mode, subbands) {
            return Err(ConfigurationError::InvalidMaximumBitpool);
        }
        Ok(Self {
            frequency,
            channel_mode,
            blocks,
            subbands,
            allocation,
            min_bitpool,
            max_bitpool,
        })
    }

    /// Decodes a configuration request and validates it against local
    /// capabilities.
    pub fn decode_against(
        parameters: &[u8],
        local: &Capabilities,
    ) -> Result<Self, ConfigurationError> {
        let configuration = Self::decode(parameters)?;
        configuration.validate_against(local)?;
        Ok(configuration)
    }

    /// Validates this configuration against local capabilities.
    pub fn validate_against(&self, local: &Capabilities) -> Result<(), ConfigurationError> {
        if local.sampling_frequencies & self.frequency.mask() == 0 {
            return Err(ConfigurationError::UnsupportedSamplingFrequency);
        }
        if local.channel_modes & self.channel_mode.mask() == 0 {
            return Err(ConfigurationError::UnsupportedChannelMode);
        }
        if local.blocks & self.blocks.mask() == 0 {
            return Err(ConfigurationError::UnsupportedBlockLength);
        }
        if local.subbands & self.subbands.mask() == 0 {
            return Err(ConfigurationError::UnsupportedSubbands);
        }
        if local.allocation_methods & self.allocation.mask() == 0 {
            return Err(ConfigurationError::UnsupportedAllocationMethod);
        }
        if self.min_bitpool < local.min_bitpool {
            return Err(ConfigurationError::UnsupportedMinimumBitpool);
        }
        if self.max_bitpool > local.max_bitpool {
            return Err(ConfigurationError::UnsupportedMaximumBitpool);
        }
        Ok(())
    }

    /// Builds a codec [`Config`] with an explicit `bitpool` in this range.
    pub fn to_config(&self, bitpool: u8) -> Result<Config, Error> {
        if bitpool < self.min_bitpool || bitpool > self.max_bitpool {
            return Err(Error::InvalidParameter);
        }
        let config = Config {
            frequency: self.frequency,
            channel_mode: self.channel_mode,
            blocks: self.blocks,
            subbands: self.subbands,
            allocation: self.allocation,
            bitpool,
        };
        config.validate()?;
        Ok(config)
    }

    /// Chooses a bitpool with `policy` and builds a codec [`Config`].
    pub fn resolve(&self, policy: BitpoolPolicy) -> Result<Config, Error> {
        let base = self.to_config(self.min_bitpool)?;
        let bitpool = policy.choose(base, self.min_bitpool, self.max_bitpool)?;
        self.to_config(bitpool)
    }
}

impl Capabilities {
    /// The mandatory A2DP SBC capability set: 44.1/48 kHz, every channel mode,
    /// 4/8/12/16 blocks, 4/8 subbands, SNR and loudness allocation, bitpool
    /// 2-53 (the required High Quality minimum, §4.3.2.6).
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
            max_bitpool: A2DP_MANDATORY_MAX_BITPOOL,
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
        let max_bitpool = self
            .max_bitpool
            .min(max_bitpool_for(channel_mode, subbands));
        if self.min_bitpool > max_bitpool {
            return Err(Error::NoCommonConfiguration);
        }
        config.bitpool = preferences
            .bitpool
            .choose(config, self.min_bitpool, max_bitpool)?;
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
    fn accepts_peer_bitpool_ranges_up_to_the_protocol_maximum() {
        // The mandatory local range stops at 53, but the protocol allows
        // 2..250 and a peer advertising a wider range must decode.
        let mut wider = A2DP_VECTOR;
        wider[5] = 64;
        let capabilities = Capabilities::decode(&wider).unwrap();
        assert_eq!(capabilities.max_bitpool, 64);

        let mut widest = A2DP_VECTOR;
        widest[2] = SamplingFrequency::Hz44100.mask() | ChannelMode::JointStereo.mask();
        widest[3] =
            Blocks::Sixteen.mask() | Subbands::Eight.mask() | AllocationMethod::Loudness.mask();
        widest[5] = 250;
        let capabilities = Capabilities::decode(&widest).unwrap();
        assert_eq!(capabilities.max_bitpool, 250);

        let mut too_high = A2DP_VECTOR;
        too_high[5] = 251;
        assert_eq!(
            Capabilities::decode(&too_high),
            Err(Error::InvalidParameter)
        );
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

    fn parameters(
        frequency: SamplingFrequency,
        channel_mode: ChannelMode,
        blocks: Blocks,
        subbands: Subbands,
        allocation: AllocationMethod,
        min_bitpool: u8,
        max_bitpool: u8,
    ) -> [u8; 4] {
        [
            frequency.mask() | channel_mode.mask(),
            blocks.mask() | subbands.mask() | allocation.mask(),
            min_bitpool,
            max_bitpool,
        ]
    }

    #[test]
    fn decodes_and_validates_single_value_configurations() {
        let params = parameters(
            SamplingFrequency::Hz48000,
            ChannelMode::Mono,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
            10,
            30,
        );
        let configuration =
            Configuration::decode_against(&params, &Capabilities::a2dp_mandatory()).unwrap();
        assert_eq!(configuration.frequency, SamplingFrequency::Hz48000);
        assert_eq!(configuration.channel_mode, ChannelMode::Mono);
        assert_eq!(configuration.blocks, Blocks::Sixteen);
        assert_eq!(configuration.subbands, Subbands::Eight);
        assert_eq!(configuration.allocation, AllocationMethod::Loudness);
        assert_eq!(configuration.min_bitpool, 10);
        assert_eq!(configuration.max_bitpool, 30);
        let config = configuration.resolve(BitpoolPolicy::Fixed(20)).unwrap();
        assert_eq!(config.bitpool, 20);
        assert_eq!(config.frequency, SamplingFrequency::Hz48000);
    }

    #[test]
    fn rejects_invalid_single_values() {
        let valid = parameters(
            SamplingFrequency::Hz44100,
            ChannelMode::JointStereo,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
            2,
            53,
        );
        assert_eq!(
            Configuration::decode(&valid[..3]),
            Err(ConfigurationError::InvalidLength)
        );

        let mut params = valid;
        params[0] = 0x30 | ChannelMode::Mono.mask();
        assert_eq!(
            Configuration::decode(&params),
            Err(ConfigurationError::InvalidSamplingFrequency)
        );
        params[0] = SamplingFrequency::Hz44100.mask();
        assert_eq!(
            Configuration::decode(&params),
            Err(ConfigurationError::InvalidChannelMode)
        );
        params = valid;
        params[1] = 0x30 | Subbands::Eight.mask() | AllocationMethod::Loudness.mask();
        assert_eq!(
            Configuration::decode(&params),
            Err(ConfigurationError::InvalidBlockLength)
        );
        params[1] = Blocks::Sixteen.mask() | 0x0C | AllocationMethod::Loudness.mask();
        assert_eq!(
            Configuration::decode(&params),
            Err(ConfigurationError::InvalidSubbands)
        );
        params[1] = Blocks::Sixteen.mask() | Subbands::Eight.mask() | 0x03;
        assert_eq!(
            Configuration::decode(&params),
            Err(ConfigurationError::InvalidAllocationMethod)
        );

        let mut params = valid;
        params[2] = 0;
        assert_eq!(
            Configuration::decode(&params),
            Err(ConfigurationError::InvalidMinimumBitpool)
        );
        params = valid;
        params[3] = 251;
        assert_eq!(
            Configuration::decode(&params),
            Err(ConfigurationError::InvalidMaximumBitpool)
        );
        // B.5.1: mono allows at most 16 * subbands = 64.
        params = parameters(
            SamplingFrequency::Hz44100,
            ChannelMode::Mono,
            Blocks::Sixteen,
            Subbands::Four,
            AllocationMethod::Loudness,
            2,
            65,
        );
        assert_eq!(
            Configuration::decode(&params),
            Err(ConfigurationError::InvalidMaximumBitpool)
        );
    }

    #[test]
    fn rejects_single_values_outside_local_capabilities() {
        let local = Capabilities {
            sampling_frequencies: SamplingFrequency::Hz44100.mask(),
            channel_modes: ChannelMode::Mono.mask(),
            blocks: Blocks::Sixteen.mask(),
            subbands: Subbands::Eight.mask(),
            allocation_methods: AllocationMethod::Loudness.mask(),
            min_bitpool: 10,
            max_bitpool: 30,
        };
        let base = parameters(
            SamplingFrequency::Hz44100,
            ChannelMode::Mono,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
            10,
            30,
        );
        assert!(Configuration::decode_against(&base, &local).is_ok());

        let mut params = parameters(
            SamplingFrequency::Hz48000,
            ChannelMode::Mono,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
            10,
            30,
        );
        assert_eq!(
            Configuration::decode_against(&params, &local),
            Err(ConfigurationError::UnsupportedSamplingFrequency)
        );
        params = parameters(
            SamplingFrequency::Hz44100,
            ChannelMode::JointStereo,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
            10,
            30,
        );
        assert_eq!(
            Configuration::decode_against(&params, &local),
            Err(ConfigurationError::UnsupportedChannelMode)
        );
        params = parameters(
            SamplingFrequency::Hz44100,
            ChannelMode::Mono,
            Blocks::Eight,
            Subbands::Eight,
            AllocationMethod::Loudness,
            10,
            30,
        );
        assert_eq!(
            Configuration::decode_against(&params, &local),
            Err(ConfigurationError::UnsupportedBlockLength)
        );
        params = parameters(
            SamplingFrequency::Hz44100,
            ChannelMode::Mono,
            Blocks::Sixteen,
            Subbands::Four,
            AllocationMethod::Loudness,
            10,
            30,
        );
        assert_eq!(
            Configuration::decode_against(&params, &local),
            Err(ConfigurationError::UnsupportedSubbands)
        );
        params = parameters(
            SamplingFrequency::Hz44100,
            ChannelMode::Mono,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Snr,
            10,
            30,
        );
        assert_eq!(
            Configuration::decode_against(&params, &local),
            Err(ConfigurationError::UnsupportedAllocationMethod)
        );
        params = parameters(
            SamplingFrequency::Hz44100,
            ChannelMode::Mono,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
            5,
            30,
        );
        assert_eq!(
            Configuration::decode_against(&params, &local),
            Err(ConfigurationError::UnsupportedMinimumBitpool)
        );
        params = parameters(
            SamplingFrequency::Hz44100,
            ChannelMode::Mono,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
            10,
            40,
        );
        assert_eq!(
            Configuration::decode_against(&params, &local),
            Err(ConfigurationError::UnsupportedMaximumBitpool)
        );
    }
}
