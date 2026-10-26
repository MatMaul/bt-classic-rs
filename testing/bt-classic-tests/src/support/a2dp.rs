//! A2DP action application, event mapping, and shared test configuration.

use bt_classic_a2dp::{A2dpAction, A2dpInput, SinkConfig};
use bt_classic_core::{AttributeList, DefaultStack, ErtmParams, Instant, L2capModeMask, PsmPolicy};
use bt_classic_sbc::{
    AllocationMethod, BitpoolPolicy, Blocks, Capabilities, ChannelMode, Config as SbcConfig,
    Preferences, SamplingFrequency, Subbands,
};

use crate::support::{pending::PendingL2cap, record::CoreRecord};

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
    stack: &mut DefaultStack,
    now: Instant,
    action: A2dpAction<'_>,
    pending: &mut PendingL2cap,
) -> Result<(), String> {
    match action {
        A2dpAction::SdpConnect { handle } => {
            let _ = stack.sdp_connect(now, handle);
        }
        A2dpAction::SdpSearch {
            handle,
            pattern,
            attributes,
            max_bytes,
        } => {
            let _ = stack.sdp_search_attributes(handle, pattern, attributes, max_bytes);
        }
        A2dpAction::SdpContinue { handle } => {
            let _ = stack.sdp_continue(handle);
        }
        A2dpAction::SdpDisconnect { handle } => {
            let _ = stack.sdp_disconnect(handle);
        }
        A2dpAction::L2capConnect {
            handle,
            psm,
            params,
        } => pending.connect(stack, now, handle, psm, params)?,
        A2dpAction::L2capAccept { cid, params } => {
            stack
                .l2cap_accept_with_params(cid, params)
                .map_err(|error| format!("inbound L2CAP accept failed: {error:?}"))?;
        }
        A2dpAction::L2capReject { cid, result } => {
            let _ = stack.l2cap_reject(cid, result);
        }
        A2dpAction::L2capSend { cid, data } => pending.send(stack, cid, data)?,
        A2dpAction::L2capDisconnect { cid } => pending.disconnect(stack, cid)?,
    }
    Ok(())
}

/// Maps an owned core event to the A2DP facade input.
pub fn input(record: &CoreRecord) -> Option<A2dpInput<'_>> {
    Some(match record {
        CoreRecord::Connected { handle, addr } => A2dpInput::Connected {
            handle: *handle,
            addr: *addr,
        },
        CoreRecord::Request { handle, cid, psm } => A2dpInput::L2capChannelRequest {
            handle: *handle,
            cid: *cid,
            psm: *psm,
        },
        CoreRecord::Opened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        } => A2dpInput::L2capChannelOpened {
            handle: *handle,
            cid: *cid,
            psm: *psm,
            mtu: *mtu,
            direction: *direction,
        },
        CoreRecord::Data { handle, cid, data } => A2dpInput::L2capData {
            handle: *handle,
            cid: *cid,
            data,
        },
        CoreRecord::Closed {
            handle,
            cid,
            reason,
        } => A2dpInput::L2capChannelClosed {
            handle: *handle,
            cid: *cid,
            reason: *reason,
        },
        CoreRecord::TxReady { cid } => A2dpInput::L2capTxReady { cid: *cid },
        CoreRecord::SecurityRequired {
            handle,
            requirements,
        } => A2dpInput::SecurityRequired {
            handle: *handle,
            requirements: *requirements,
        },
        CoreRecord::Disconnected { handle, reason } => A2dpInput::Disconnected {
            handle: *handle,
            reason: *reason,
        },
        CoreRecord::SdpRecord {
            handle,
            record_handle,
            attributes,
        } => A2dpInput::SdpServiceRecord {
            handle: *handle,
            record_handle: *record_handle,
            attributes: AttributeList::new(attributes),
        },
        CoreRecord::SdpComplete {
            handle,
            total_records,
        } => A2dpInput::SdpComplete {
            handle: *handle,
            total_records: *total_records,
        },
        CoreRecord::SdpMore { handle } => A2dpInput::SdpMore { handle: *handle },
        CoreRecord::SdpError { handle, error } => A2dpInput::SdpError {
            handle: *handle,
            error: *error,
        },
        CoreRecord::ScoRequest { .. }
        | CoreRecord::ScoConnected { .. }
        | CoreRecord::ScoFailed { .. }
        | CoreRecord::ScoDisconnected { .. }
        | CoreRecord::ScoData { .. }
        | CoreRecord::ScoTxReady { .. } => return None,
    })
}
