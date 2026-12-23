//! A2DP action application, event mapping, and shared test configuration.

use bt_classic_a2dp::SinkConfig;
use bt_classic_core::{DefaultHost, ErtmParams, L2capAction, L2capModeMask, OwnerId, PsmPolicy};
use bt_classic_sbc::{
    AllocationMethod, BitpoolPolicy, Blocks, Capabilities, ChannelMode, Config as SbcConfig,
    Preferences, SamplingFrequency, Subbands,
};
use bt_core::Instant;

use crate::support::{l2cap, pending::PendingL2cap, record::CoreRecord};

/// The AVDTP PSM every A2DP harness registers.
pub const PSM: u16 = 0x0019;

/// The L2CAP policy every A2DP harness uses for AVDTP.
pub fn policy() -> PsmPolicy {
    PsmPolicy::manual(672)
        .with_accept_modes(L2capModeMask::BASIC.union(L2capModeMask::ENHANCED_RETRANSMISSION))
        .with_ertm(ErtmParams::default())
}

/// The narrow SBC configuration used by the Bumble narrowband test.
pub fn narrow_sbc_config() -> SbcConfig {
    SbcConfig {
        frequency: SamplingFrequency::Hz44100,
        channel_mode: ChannelMode::JointStereo,
        blocks: Blocks::Sixteen,
        subbands: Subbands::Four,
        allocation: AllocationMethod::Loudness,
        bitpool: 41,
    }
}

/// A sink locked to [`narrow_sbc_config`].
pub fn narrow_sink_config() -> SinkConfig {
    let config = narrow_sbc_config();
    SinkConfig {
        local_capabilities: Capabilities::from_config(config),
        preferences: Preferences {
            frequency: config.frequency,
            channel_mode: config.channel_mode,
            blocks: config.blocks,
            subbands: config.subbands,
            allocation: config.allocation,
            bitpool: BitpoolPolicy::Fixed(config.bitpool),
        },
        ..SinkConfig::default()
    }
}

/// Applies one A2DP facade action to the core stack.
pub fn apply_action(
    stack: &mut DefaultHost,
    now: Instant,
    action: L2capAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    l2cap::apply_action(stack, now, action, pending)
}

/// Applies one A2DP facade action on behalf of `owner`.
pub fn apply_action_for(
    stack: &mut DefaultHost,
    now: Instant,
    action: L2capAction<'_>,
    pending: &mut PendingL2cap,
    owner: OwnerId,
) -> Result<(), String> {
    l2cap::apply_action_for(stack, now, action, pending, owner)
}

/// Rebuilds the core event a facade consumes from an owned record.
pub fn input(record: &CoreRecord) -> Option<bt_classic_core::Event<'_>> {
    Some(record.event())
}
