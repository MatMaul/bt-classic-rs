//! Codec configurations shared by the suite bodies and the backend defaults.

use bt_classic_a2dp::{SinkConfig, SourceConfig};
use bt_classic_sbc::{
    AllocationMethod, BitpoolPolicy, Blocks, Capabilities, ChannelMode, Config as SbcConfig,
    Preferences, SamplingFrequency, Subbands,
};

/// Builds an SBC configuration with the suite's default bitpool.
pub(super) fn sbc_config(
    frequency: SamplingFrequency,
    channel_mode: ChannelMode,
    blocks: Blocks,
    subbands: Subbands,
    allocation: AllocationMethod,
) -> SbcConfig {
    SbcConfig {
        frequency,
        channel_mode,
        blocks,
        subbands,
        allocation,
        bitpool: 32,
    }
}

/// Builds a source that advertises exactly `config` and selects it.
pub(super) fn source_config_for(config: SbcConfig) -> SourceConfig {
    SourceConfig {
        local_capabilities: Capabilities::from_config(config),
        preferences: Preferences {
            frequency: config.frequency,
            channel_mode: config.channel_mode,
            blocks: config.blocks,
            subbands: config.subbands,
            allocation: config.allocation,
            bitpool: BitpoolPolicy::Fixed(config.bitpool),
        },
        ..SourceConfig::default()
    }
}

/// A sink that accepts both 44.1 and 48 kHz so a peer can reconfigure it.
pub(super) fn default_reconfigure_sink_config() -> SinkConfig {
    let base = SbcConfig {
        frequency: SamplingFrequency::Hz44100,
        channel_mode: ChannelMode::JointStereo,
        blocks: Blocks::Sixteen,
        subbands: Subbands::Eight,
        allocation: AllocationMethod::Loudness,
        bitpool: 41,
    };
    let mut local_capabilities = Capabilities::from_config(base);
    local_capabilities.sampling_frequencies |= SamplingFrequency::Hz48000.mask();
    SinkConfig {
        local_capabilities,
        preferences: Preferences {
            frequency: SamplingFrequency::Hz44100,
            channel_mode: base.channel_mode,
            blocks: base.blocks,
            subbands: base.subbands,
            allocation: base.allocation,
            bitpool: BitpoolPolicy::Fixed(base.bitpool),
        },
        ..SinkConfig::default()
    }
}
