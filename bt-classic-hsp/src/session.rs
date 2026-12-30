//! The role-neutral HSP state machine shared by both facades.

use bt_core::{debug, info, warn};

use bt_classic_core::{
    ChannelDirection, EscoParams, Event, L2capEvent, LinkEvent, PacketStatusFlag, ScoLinkType,
    ScoParams, SecurityState, sdp::SDP_PSM, sdp::SdpProbe, sdp::SdpProbeOutcome,
};
use bt_classic_rfcomm::{MAX_DATA_EVENT, RfcommEvent, RfcommSession, ServerChannel};
use bt_core::collections::Deque;
use bt_core::{BdAddr, ConnHandle, Duration, HostRejectReason, Instant, Status};

use super::at::{AtCommand, AtParser};
use super::sdp::{self, RecordInfo, discovery};
use super::{AT_TX_CAPACITY, CONTROL_ACTIONS, HspAction, HspConfig, HspEvent, HspRole, HspState};
use crate::error::Error;
use bt_classic_core::{pcm::PcmBuffers, pcm::PcmRing};
use bt_core::collections::ByteQueue;

pub(crate) use crate::Rfcomm;

const PCM_SAMPLE_RATE: u64 = 8_000;

#[derive(Clone, Copy, Debug)]
enum ControlAction {
    Setup {
        handle: ConnHandle,
        params: ScoParams,
    },
    Accept {
        handle: ConnHandle,
        params: ScoParams,
    },
    Reject {
        handle: ConnHandle,
        reason: HostRejectReason,
    },
    Disconnect {
        handle: ConnHandle,
    },
}

/// The source that [`Engine::poll_action`] would take next.
///
/// `poll_action` and `has_action` share this classification, so the probe can
/// never disagree with the action `poll_action` will consume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActionKind {
    Control,
    Discovery,
    Audio,
    Rfcomm,
}

#[derive(Clone, Copy, Debug)]
enum RfcommStep {
    None,
    Incoming(u8),
    Opened(ConnHandle, u8),
    Data(usize),
    Closed(ConnHandle, u8, Status),
    Error(bt_classic_rfcomm::Error),
}

/// The shared HSP implementation.
pub(crate) struct Engine<'a, const SCO_PACKET: usize, const EVENTS: usize> {
    role: HspRole,
    config: HspConfig,
    discovery: SdpProbe<RecordInfo>,
    at: AtParser,
    at_tx: ByteQueue<AT_TX_CAPACITY>,
    now: Instant,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    dlci: Option<u8>,
    sco_handle: Option<ConnHandle>,
    state: HspState,
    connect_requested: bool,
    listening: bool,
    awaiting_security: bool,
    security: SecurityState,
    session_active: bool,
    local_speaker_gain: u8,
    local_microphone_gain: u8,
    peer_speaker_gain: u8,
    peer_microphone_gain: u8,
    peer_volume_control: Option<bool>,
    tx_pcm: PcmRing<'a, u8>,
    rx_pcm: PcmRing<'a, u8>,
    tx_scratch: [u8; SCO_PACKET],
    next_audio: Option<Instant>,
    tx_underrun_reported: bool,
    rx_underrun_reported: bool,
    sco_pending: bool,
    /// Octets of one PCM sample on the requested link.
    sco_sample_octets: usize,
    control: Deque<ControlAction, CONTROL_ACTIONS>,
    events: Deque<HspEvent, EVENTS>,
    events_dropped: u32,
    protocol_errors: u32,
}

mod api;
mod at;
mod audio;
mod events;
mod link;
mod output;
mod pcm;
mod polling;
mod roles;

fn format_ckpd(duration: u8, out: &mut [u8; 16]) -> usize {
    const PREFIX: &[u8] = b"AT+CKPD=";
    out[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut offset = PREFIX.len();
    offset += write_decimal(duration, &mut out[offset..]);
    out[offset] = b'\r';
    offset + 1
}

fn format_gain(prefix: &[u8], gain: u8, out: &mut [u8; 16]) -> usize {
    out[..prefix.len()].copy_from_slice(prefix);
    let mut offset = prefix.len();
    offset += write_decimal(gain, &mut out[offset..]);
    out[offset] = b'\r';
    offset + 1
}

fn write_decimal(value: u8, out: &mut [u8]) -> usize {
    if value >= 100 {
        out[0] = b'0' + value / 100;
        out[1] = b'0' + (value / 10) % 10;
        out[2] = b'0' + value % 10;
        3
    } else if value >= 10 {
        out[0] = b'0' + value / 10;
        out[1] = b'0' + value % 10;
        2
    } else {
        out[0] = b'0' + value;
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ckpd_and_gain_lines() {
        let mut buffer = [0u8; 16];
        let len = format_ckpd(200, &mut buffer);
        assert_eq!(&buffer[..len], b"AT+CKPD=200\r");

        let len = format_gain(b"AT+VGS=", 9, &mut buffer);
        assert_eq!(&buffer[..len], b"AT+VGS=9\r");

        let len = format_gain(b"+VGM=", 15, &mut buffer);
        assert_eq!(&buffer[..len], b"+VGM=15\r");
    }

    #[test]
    fn writes_decimal_values_without_padding() {
        let mut buffer = [0u8; 3];
        assert_eq!(write_decimal(0, &mut buffer), 1);
        assert_eq!(&buffer[..1], b"0");
        assert_eq!(write_decimal(10, &mut buffer), 2);
        assert_eq!(&buffer[..2], b"10");
        assert_eq!(write_decimal(255, &mut buffer), 3);
        assert_eq!(&buffer[..3], b"255");
    }
}
